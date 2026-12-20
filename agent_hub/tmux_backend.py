"""tmux-backed project:agent window manager and hardened inbox-based ping-pong bus.

Model (operator preference 2026-12-17):
- One tmux session per PROJECT (e.g. `supa`), with one named window per AGENT
  (`supa:claude`, `supa:agy`, `supa:codex`, `supa:local`).
- In Ghostty / ttyd, a single `tmux attach -t supa` shows the whole project.
- In the Web UI, each browser pane attaches via an ephemeral tmux grouped session
  (`ah-view-<id>`) so multiple windows of `supa` can be viewed side-by-side
  independently without changing each other's active window.

Security invariants (Claude Code reviews §7 & §9):
- C1: Agent-to-agent sends write ONLY to the target's inbox, NEVER its PTY.
- C2/M4/N2: Only fixed allowlisted profiles (`claude-fc`, `claude-pop`, `codex`,
  `agy`, `local`) can be spawned; Claude gets `--settings` side-door deny rules;
  `local` is confined to `AGENT_HUB_WORK_DIR`.
- M1: Server-side hop counting per `thread_id` + global cap -> auto `PAUSE_BUS`.
- M2: `read_session` for agents is opt-in per session (`readable_by_agents=False`).
- N3: `AGENT_HUB_SESSION=<project>:<agent>` exported in tmux env for MCP sender ID.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import json
import logging
import secrets
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
import uuid

logger = logging.getLogger(__name__)

from .config import (
    HubConfig,
    SESSION_NAME_RE,
    SPEC_NAME_RE,
    SYSTEM_SENDERS,
    TMUX_VIEW_PREFIX,
    ensure_claude_deny_file,
    profile_command,
    safe_file_key,
    split_target,
    under_root,
    validate_cwd_syntax,
    validate_local_worktree,
    validate_profile,
    validate_session_name,
)

SHELL_COMMANDS = frozenset({"zsh", "bash", "sh", "fish", "dash", "ksh", "tcsh", "csh", "login"})
# Delivery goes only into a known agent TUI (all use bracketed paste). Claude Code shows its version as the
# process name (e.g. "2.1.351").
AGENT_COMMAND_RE = re.compile(r"^(\d+\.\d+\.\d+|claude|codex|node|agy|antigravity)$")
# ESC, C0 controls except \t and \n, DEL and C1 controls: never pasted from agent-written text.
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
SENDER_LABEL_RE = re.compile(r"[^a-zA-Z0-9:_-]")
WINDOW_ID_NAME_RE = re.compile(r"w(\d{1,9})")
MAX_IMAGE_BYTES = 10 * 1024 * 1024


TITLE_JUNK_RE = re.compile(r"^[\s\u2733\u2722\u2736\u273b\u273d\u00b7\u2026*\u2800-\u28ff]+")


def clean_title(title: str, path: str = "") -> str:
    """The pane title an agent sets (Claude Code: '✳ <task>'), minus spinner glyphs and control
    characters; '' when it is only the host name or the path."""
    t = "".join(ch for ch in (title or "") if ch.isprintable())
    t = TITLE_JUNK_RE.sub("", t).strip()
    host = os.uname().nodename.split(".")[0].lower()
    user = (os.environ.get("USER") or "").lower()
    if not t or t.lower().startswith(host) or (user and t.lower() in (user, user + "@" + host)) or t == path or t.lower() in ("claude code", "zsh", "bash"):
        return ""
    return t[:80]


# What an agent screen looks like when it waits for the operator (approval or a question).
NEEDS_RE = re.compile(
    # Claude Code permission prompt ("Do you want to proceed?" + numbered menu), AskUserQuestion
    # ("Enter to select · ↑/↓ to navigate"), Codex approvals ("Would you like to run…", "Yes, proceed (y)")
    r"Do you want to (?:proceed|make this edit|create|run|allow|overwrite|delete|fetch|use)[^\n]*\?"
    r"|^\s*❯\s*1\.\s+Yes\b|Enter to select|Esc to cancel"
    r"|Would you like to (?:run|make|apply)[^\n]*\?|Yes, proceed \(y\)|Press enter to confirm or esc to cancel",
    re.MULTILINE,
)
WORKING_RE = re.compile(r"esc to interrupt|Esc to interrupt|\(\d+s ·|Working \(\d", re.IGNORECASE)


def screen_state(text: str) -> str:
    """working / needs / idle from the last lines of an agent's screen (Claude Code, Codex)."""
    tail = "\n".join([ln for ln in (text or "").splitlines() if ln.strip()][-14:])
    if NEEDS_RE.search(tail):
        return "needs"
    if WORKING_RE.search(tail):
        return "working"
    return "idle"


def image_ext(data: bytes) -> str:
    """File extension from the image's magic bytes, '' if it is not a supported image."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return ""


def sanitize_for_pty(text: str) -> str:
    """M1: strip every control sequence an agent could use to end a bracketed paste or inject keys."""
    return _CTRL_RE.sub("", (text or "").replace("\r\n", "\n").replace("\r", "\n"))


ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


class BusError(Exception):
    """Expected operational or guardrail error."""


class BusPausedError(BusError):
    """Autonomous ping-pong bus is paused."""


class PermissionDeniedError(BusError):
    """Target session does not permit this operation."""


@dataclass
class SessionInfo:
    name: str          # canonical `project:agent` (e.g. `supa:claude`)
    project: str       # tmux session name (e.g. `supa`)
    window: str        # tmux window name (e.g. `claude`)
    tmux_target: str   # `supa:claude`
    profile: str
    cwd: str
    status: str        # active | idle | dead
    created_at: float
    last_activity: float
    current_command: str = ""
    rc_enabled: bool = False
    readable_by_agents: bool = False
    agents_may_talk: bool = False   # operator let other agents type into this window and read it
    unread_inbox: int = 0
    managed: bool = True
    window_id: str = ""
    window_index: int = -1
    title: str = ""
    state: str = ""         # working | needs | idle | shell | "" (unknown)
    attention: str = ""     # needs | done | "" : the operator should look at this window
    last_interaction: float = 0.0   # last message in the agent's conversation (0 = unknown: use last_activity)
    favorite: bool = False          # operator starred this window (favorites.json, shared by every browser)
    order: int = -1                 # place in the operator's own order (order.json); -1 = not placed yet
    request: dict | None = None     # 12-19: what the agent waits for (hook + screen agree): tool, text, kind, t
    summary: str = ""               # 12-19: Haiku line "goal — latest state" (summaries.json)
    plan: dict | None = None        # 12-19: plan_continue hook: {state continue|waiting|done, step, why, plan, t}

    def to_dict(self) -> dict:
        d = asdict(self)
        d["idle_seconds"] = max(0, int(time.time() - self.last_activity)) if self.last_activity else 0
        t = self.last_interaction or self.last_activity
        d["interaction_seconds"] = max(0, int(time.time() - t)) if t else 0
        return d


class TmuxBackend:
    """Manages project:agent windows in tmux and enforces inbox/hop/visibility guardrails."""

    def __init__(self, cfg: HubConfig):
        self.cfg = cfg
        self.cfg.ensure_dirs()

    # ── cross-process state lock (M4) ───────────────────────────────────────

    @contextmanager
    def _locked(self):
        """Exclusive flock on state_dir/.lock around every state read-modify-write (all hub processes)."""
        self.cfg.state_dir.mkdir(parents=True, exist_ok=True)
        f = open(self.cfg.lock_path, "a+")
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            finally:
                f.close()

    # ── tmux primitives ─────────────────────────────────────────────────────

    def _tmux_base(self) -> list[str]:
        cmd = ["tmux", "-N"]  # -N: never start a server (launchd context has no ~/Documents access)
        if self.cfg.tmux_socket:
            cmd += ["-L", self.cfg.tmux_socket]
        return cmd

    def _run_tmux(
        self,
        args: list[str],
        *,
        input_bytes: bytes | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess:
        proc = subprocess.run(
            self._tmux_base() + args,
            input=input_bytes,
            capture_output=True,
            check=False,
        )
        if check and proc.returncode != 0:
            err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
            raise BusError(f"tmux {' '.join(args[:2])} failed: {err or f'rc={proc.returncode}'}")
        return proc

    def server_running(self) -> bool:
        return self._run_tmux(["list-sessions", "-F", "#{session_name}"], check=False).returncode == 0

    def require_server(self) -> None:
        """The hub never starts a tmux server: one started from launchd would run every agent without
        macOS (TCC) access to ~/Documents. Start tmux from Ghostty first."""
        if not self.server_running():
            raise BusError("tmux server is not running: start it from Ghostty first (tmux new -s supa)")

    def server_shell(self, command: str) -> str:
        """Run a short shell command INSIDE the tmux server (its TCC context, not the hub's)."""
        self.require_server()
        proc = self._run_tmux(["run-shell", command], check=False)
        if proc.returncode != 0:
            raise BusError("tmux run-shell failed")
        return proc.stdout.decode("utf-8", errors="replace")

    def check_dir_in_server(self, path: str) -> str:
        out = self.server_shell(f"cd {shlex.quote(path)} 2>/dev/null && pwd -P || echo __NO_DIR__").strip()
        if not out or out.endswith("__NO_DIR__") or not out.startswith("/"):
            raise BusError(f"cwd does not exist or is not a directory: {path}")
        return out.splitlines()[-1]

    def list_dirs(self, path: str) -> dict:
        """Folder picker for the new-session dialog: the sub-folders of `path` (inside the home folder,
        hidden ones left out). Runs inside the tmux server, which has the macOS access to ~/Documents
        that the hub (launchd) lacks."""
        home = str(Path.home())
        raw = (path or "").strip() or self.cfg.default_cwd or home
        if raw.startswith("~"):
            raw = home + raw[1:]
        if not raw.startswith("/") or "\x00" in raw or "\n" in raw:
            raise BusError("path must be absolute")
        real = self.check_dir_in_server(raw)
        if not (real == home or real.startswith(home + "/")):
            raise BusError("only folders inside the home folder")
        out = self.server_shell(
            f"cd {shlex.quote(real)} && /usr/bin/find . -mindepth 1 -maxdepth 1 -type d ! -name '.*' 2>/dev/null | /usr/bin/sort -f | /usr/bin/head -400")
        dirs = [ln[2:] for ln in out.splitlines() if ln.startswith("./") and "\t" not in ln]
        parent = str(Path(real).parent) if real != home else ""
        return {"path": real, "parent": parent, "home": home, "dirs": dirs}

    def sweep_views(self) -> int:
        """L2: kill unattached ah-view-* sessions (left by crashes or restarts)."""
        proc = self._run_tmux(["list-sessions", "-F", "#{session_name}\t#{session_attached}"], check=False)
        if proc.returncode != 0:
            return 0
        n = 0
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            name, _, attached = line.partition("\t")
            if name.startswith(TMUX_VIEW_PREFIX) and attached.strip() in ("0", ""):
                self._run_tmux(["kill-session", "-t", f"={name}"], check=False)
                n += 1
        return n

    def grouped_attach_spec(self, name: str) -> tuple[str, list[str], list[str]]:
        """Return (view_session_name, attach_argv, cleanup_argv) for an independent Web UI pane.

        Creates an ephemeral grouped session (`ah-view-<rand>`) sharing windows with `project`,
        selects `window`, and attaches to it. On disconnect, `cleanup_argv` kills ONLY the
        ephemeral view session, leaving `project` and all its windows untouched.
        """
        wid = self.resolve_tmux_target(name)
        self.mark_seen(name)
        project = self._live_tmux_windows()[wid]["project"]
        view_name = f"{TMUX_VIEW_PREFIX}{uuid.uuid4().hex[:8]}"
        self._run_tmux(["new-session", "-d", "-t", f"={project}", "-s", view_name])
        self._run_tmux(["select-window", "-t", f"{view_name}:{wid}"], check=False)
        # The browser view shows ONE window: no status bar (nothing to click to switch windows) and no
        # tmux prefix keys (C-b n / p / digits would switch window). Session options of the view only:
        # Ghostty attachments to the project session keep their status bar and keys. Mouse stays on for
        # scrolling back. If an option fails the view still works (fail open for display only).
        for opt, val in (("status", "off"), ("prefix", "None"), ("prefix2", "None"), ("mouse", "on")):
            self._run_tmux(["set-option", "-t", view_name, opt, val], check=False)
        attach_argv = self._tmux_base() + ["attach-session", "-t", view_name]
        cleanup_argv = self._tmux_base() + ["kill-session", "-t", f"={view_name}"]
        return view_name, attach_argv, cleanup_argv

    # ── atomic JSON state helpers ───────────────────────────────────────────

    @staticmethod
    def _load_json(path: Path) -> dict:
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    @staticmethod
    def _save_json(path: Path, data: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    # ── bus pause & audit log ───────────────────────────────────────────────

    def is_paused(self) -> bool:
        return self.cfg.pause_file.exists()

    def pause_bus(self, reason: str = "operator") -> None:
        self.cfg.ensure_dirs()
        self.cfg.pause_file.write_text(f"{time.time():.0f} {reason}\n", encoding="utf-8")
        self._append_bus_log({"t": round(time.time(), 2), "event": "bus_paused", "reason": reason})

    def resume_bus(self) -> None:
        try:
            self.cfg.pause_file.unlink()
        except FileNotFoundError:
            pass
        self._append_bus_log({"t": round(time.time(), 2), "event": "bus_resumed"})

    def _append_bus_log(self, entry: dict) -> None:
        self.cfg.ensure_dirs()
        with open(self.cfg.bus_log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")

    def _recent_posts(self, window_s: float) -> list[dict]:
        """Agent inbox posts in the last window_s seconds, from the shared bus log (all processes)."""
        p = self.cfg.bus_log_path
        if not p.exists():
            return []
        now = time.time()
        out = []
        try:
            with open(p, "rb") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - 2_000_000))
                tail = f.read().decode("utf-8", errors="replace").split("\n")
        except OSError:
            return []
        for line in tail:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("event") == "inbox_post" and now - float(ev.get("t", 0)) < window_s:
                out.append(ev)
        return out

    def bus_history(self, limit: int = 30) -> list[dict]:
        p = self.cfg.bus_log_path
        if not p.exists():
            return []
        lines = [x for x in p.read_text(encoding="utf-8", errors="replace").split("\n") if x]
        out = []
        for line in lines[-max(1, min(limit, 200)) :]:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    # ── session / window discovery & lifecycle ──────────────────────────────

    def _live_tmux_windows(self) -> dict[str, dict]:
        """Return `{ '@<window_id>': {...} }` for all non-ephemeral tmux windows.

        Keyed by tmux's unique window id: two windows may share a name (e.g. two `zsh` windows), and a
        name may not be a valid hub name (e.g. a window titled `2.1.332`)."""
        fmt = "#{session_name}\t#{window_name}\t#{session_created}\t#{window_activity}\t#{pane_current_command}\t#{pane_current_path}\t#{pane_dead}\t#{window_id}\t#{window_index}\t#{pane_title}\t#{pane_pid}"
        proc = self._run_tmux(["list-windows", "-a", "-F", fmt], check=False)
        if proc.returncode != 0:
            return {}
        out: dict[str, dict] = {}
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) < 9:
                continue
            sname, wname, created, act, cmd, path, dead, wid, widx = parts[:9]
            ptitle = parts[9] if len(parts) > 9 else ""
            ppid = parts[10] if len(parts) > 10 else ""
            if sname.startswith(TMUX_VIEW_PREFIX) or not re.fullmatch(r"@\d+", wid):
                continue  # hide ephemeral Web UI grouped-view sessions
            if wid in out:
                continue  # a window linked into several sessions: keep the first
            out[wid] = {
                "project": sname,
                "window": wname,
                "window_id": wid,
                "window_index": int(widx) if widx.isdigit() else -1,
                "title": clean_title(ptitle, path),
                "pane_pid": int(ppid) if ppid.isdigit() else 0,
                "tmux_target": wid,
                "created_at": float(created or 0),
                "last_activity": float(act or created or 0),
                "current_command": cmd,
                "cwd": path,
                "dead": dead == "1",
            }
        return out

    def _live_tmux_project_names(self) -> set[str]:
        return {info["project"] for info in self._live_tmux_windows().values()}

    def resolve_tmux_target(self, name: str) -> str:
        """Return the tmux window id (`@N`) for a hub name. Names are `project:agent` (managed),
        `project:w<N>` (any window by id) or a bare project with a single window."""
        clean = validate_session_name(name)
        live = self._live_tmux_windows()
        proj, win = split_target(clean)
        m = WINDOW_ID_NAME_RE.fullmatch(win) if ":" in clean else None
        if m:
            wid = "@" + m.group(1)
            if wid in live and live[wid]["project"] == proj:
                return wid
            raise BusError(f"session {clean!r} not found")
        reg = self._load_json(self.cfg.registry_path)
        meta = reg.get(clean) or {}
        wid = meta.get("window_id")
        if wid in live and live[wid]["project"] == proj:
            return wid
        if ":" in clean:
            matches = [w for w, i in live.items() if i["project"] == proj and i["window"] == win]
        else:
            matches = [w for w, i in live.items() if i["project"] == clean]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise BusError(f"{clean!r} matches {len(matches)} windows; use the window id form (project:w<N>)")
        raise BusError(f"session {clean!r} not found")

    def _pane_agents(self, pane_pids: set[int]) -> dict[int, str]:
        """pane pid -> 'claude' / 'codex' / 'agy' when such a process runs under the pane's shell."""
        try:
            out = subprocess.run(["/bin/ps", "-axo", "pid=,ppid=,comm="], capture_output=True, text=True, timeout=3).stdout
        except (OSError, subprocess.SubprocessError):
            return {}
        children: dict[int, list[tuple[int, str]]] = {}
        for line in out.splitlines():
            parts = line.split(None, 2)
            if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
                children.setdefault(int(parts[1]), []).append((int(parts[0]), os.path.basename(parts[2].strip())))
        res: dict[int, str] = {}
        for pp in pane_pids:
            if not pp or pp <= 1:
                continue
            stack, seen = [pp], set()
            while stack and pp not in res:
                cur = stack.pop()
                if cur in seen or len(seen) > 50:
                    continue
                seen.add(cur)
                for pid, comm in children.get(cur, []):
                    if comm in ("claude", "codex", "agy"):
                        res[pp] = comm
                        break
                    stack.append(pid)
        return res

    def _claude_accounts(self, pane_pids: set[int]) -> dict[int, str]:
        """pane pid -> claude account label, from the CLAUDE_CONFIG_DIR of the claude process running in
        that pane (claude-fc = ~/.claude-conta1, claude-pop = ~/.claude-conta2, claude = default ~/.claude).
        Reads only that one variable; nothing else from the environment is kept. Cached per claude pid."""
        cache = getattr(self, "_acct_cache", None)
        if cache is None:
            cache = self._acct_cache = {}
        try:
            out = subprocess.run(["/bin/ps", "-axo", "pid=,ppid=,comm="], capture_output=True, text=True, timeout=3).stdout
        except (OSError, subprocess.SubprocessError):
            return {}
        children: dict[int, list[tuple[int, str]]] = {}
        for line in out.splitlines():
            parts = line.split(None, 2)
            if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
                children.setdefault(int(parts[1]), []).append((int(parts[0]), parts[2].strip()))
        res: dict[int, str] = {}
        live_pids = set()
        for pp in pane_pids:
            if not pp or pp <= 1:
                continue
            stack, seen = [pp], set()
            found = 0
            while stack and not found:           # the pane's shell, or a child of it, is claude
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                for pid, comm in children.get(cur, []):
                    if os.path.basename(comm) == "claude":
                        found = pid
                        break
                    stack.append(pid)
            if not found:
                continue
            live_pids.add(found)
            if found not in cache:
                try:
                    env = subprocess.run(["/bin/ps", "eww", "-o", "command=", "-p", str(found)],
                                         capture_output=True, text=True, timeout=3).stdout
                except (OSError, subprocess.SubprocessError):
                    env = ""
                m = re.search(r"(?:^|\s)CLAUDE_CONFIG_DIR=(\S+)", env)
                d = os.path.basename(m.group(1).rstrip("/")) if m else ""
                cache[found] = {".claude-conta1": "claude-fc", ".claude-conta2": "claude-pop"}.get(d, "claude")
            res[pp] = cache[found]
        for pid in list(cache):
            if pid not in live_pids:
                cache.pop(pid, None)
        return res

    @staticmethod
    def _guess_profile(cmd: str) -> str:
        c = (cmd or "").strip().lstrip("-").lower()
        if "claude" in c or re.fullmatch(r"\d+\.\d+\.\d+", c):   # claude's process title is its version
            return "claude"
        if "codex" in c:
            return "codex"
        if "agy" in c or "antigravity" in c:
            return "agy"
        if c in SHELL_COMMANDS:
            return "shell"
        return "external"

    def list_sessions(self) -> list[SessionInfo]:
        reg = self._load_json(self.cfg.registry_path)
        live = self._live_tmux_windows()
        now = time.time()
        sessions: list[SessionInfo] = []
        seen_targets: set[str] = set()
        accounts = self._claude_accounts({i.get("pane_pid", 0) for i in live.values()})
        agents_in = self._pane_agents({i.get("pane_pid", 0) for i in live.values()})

        for name, meta in sorted(reg.items()):
            try:
                target = self.resolve_tmux_target(name)
            except (BusError, ValueError):
                continue
            if target in seen_targets:
                continue
            seen_targets.add(target)
            info = live[target]
            idle = now - info["last_activity"]
            status = "dead" if info["dead"] else ("active" if idle < 8 else "idle")
            unread = len(self.read_inbox(name, unread_only=True, mark_read=False))
            sessions.append(
                SessionInfo(
                    name=name,
                    project=info["project"],
                    window=info["window"],
                    tmux_target=target,
                    profile=meta.get("profile", "agy"),
                    cwd=info["cwd"] or meta.get("cwd", self.cfg.default_cwd),
                    status=status,
                    created_at=info["created_at"] or meta.get("created_at", 0.0),
                    last_activity=info["last_activity"],
                    current_command=info["current_command"],
                    rc_enabled=bool(meta.get("rc_enabled", False)),
                    readable_by_agents=bool(meta.get("readable_by_agents", False)),
                    unread_inbox=unread,
                    managed=True,
                    window_id=target,
                    window_index=info.get("window_index", -1),
                    title=info.get("title", ""),
                )
            )

        # Surface unmanaged tmux windows too (always private: readable_by_agents=False)
        for target, info in sorted(live.items()):
            if target in seen_targets:
                continue
            proj = info["project"]
            if not SESSION_NAME_RE.fullmatch(f"{proj}:w1"):
                continue  # a tmux session name the hub cannot address
            idle = now - info["last_activity"]
            prof = self._guess_profile(info["current_command"])
            if prof in ("shell", "external"):   # an agent started from the shell shows as the shell in tmux
                prof = agents_in.get(info.get("pane_pid", 0), prof)
            if prof == "claude":
                prof = accounts.get(info.get("pane_pid", 0), "claude")
            sessions.append(
                SessionInfo(
                    name=f"{proj}:w{target[1:]}",
                    project=info["project"],
                    window=info["window"],
                    tmux_target=target,
                    profile=prof,
                    cwd=info["cwd"],
                    status="dead" if info["dead"] else ("active" if idle < 8 else "idle"),
                    created_at=info["created_at"],
                    last_activity=info["last_activity"],
                    current_command=info["current_command"],
                    rc_enabled=False,
                    readable_by_agents=False,
                    unread_inbox=0,
                    managed=False,
                    window_id=target,
                    window_index=info.get("window_index", -1),
                    title=info.get("title", ""),
                )
            )
        try:
            from . import restore as _restore
            inter = _restore.last_interactions(self, live, accounts)
        except Exception:  # noqa: BLE001 - ordering hint only
            inter = {}
        for sess in sessions:
            sess.last_interaction = inter.get(sess.window_id, 0.0)
        talk = self._talk_grants(live_ids={s.window_id for s in sessions})
        for sess in sessions:
            sess.agents_may_talk = sess.window_id in talk
        try:
            favs = self._favorites(sessions)
            for sess in sessions:
                sess.favorite = sess.window_id in favs
        except Exception:  # noqa: BLE001 - a star is cosmetic
            pass
        try:
            pos = self._order_positions(sessions)
            for sess in sessions:
                sess.order = pos.get(sess.window_id, -1)
        except Exception:  # noqa: BLE001 - ordering is cosmetic
            pass
        self._annotate_states(sessions)
        try:
            from .summaries import Summaries
            lines = Summaries(self).by_window()
            for sess in sessions:
                sess.summary = lines.get(sess.window_id, "")
        except Exception:  # noqa: BLE001 - cosmetic
            pass
        try:
            self._attach_plans(sessions)
        except Exception:  # noqa: BLE001 - cosmetic
            pass
        sessions.sort(key=lambda x: (x.project, x.window_index, x.name))
        return sessions

    def _annotate_states(self, sessions: list["SessionInfo"]) -> None:
        """Set .state and .attention. `done` = an agent went from working to idle and the operator has not
        opened that window since (cleared by mark_seen when a browser pane attaches)."""
        prev = getattr(self, "_prev_state", None)
        if prev is None:
            prev = self._prev_state = {}
            self._done_unseen = set()
        cache = getattr(self, "_state_cache", {})
        now = time.time()
        live_ids = set()
        for sess in sessions:
            wid = sess.window_id
            live_ids.add(wid)
            if sess.profile in ("shell", "external") and not AGENT_COMMAND_RE.fullmatch(
                    (sess.current_command or "").strip().lstrip("-").lower()):
                sess.state = "shell" if sess.profile == "shell" else ""
                continue
            hit = cache.get(wid)
            if hit and now - hit[0] < 2.0:
                st, screen = hit[1], hit[2] if len(hit) > 2 else ""
            else:
                try:
                    proc = self._run_tmux(["capture-pane", "-p", "-t", wid, "-S", "-20"], check=False)
                    screen = proc.stdout.decode("utf-8", errors="replace") if proc.returncode == 0 else ""
                    st = screen_state(screen) if proc.returncode == 0 else ""
                except Exception:  # noqa: BLE001
                    st, screen = "", ""
                cache[wid] = (now, st, screen if st == "needs" else "")
            sess.state = st
            if st == "needs":
                try:
                    sess.request = self.pending_request(wid, screen)
                except Exception:  # noqa: BLE001 - the detail is a bonus; the dot still shows
                    sess.request = None
            if prev.get(wid) == "working" and st == "idle":
                self._done_unseen.add(wid)
            if st in ("working", "needs"):
                self._done_unseen.discard(wid)
            if st:
                prev[wid] = st
            sess.attention = "needs" if st == "needs" else ("done" if wid in self._done_unseen else "")
        self._state_cache = {k: v for k, v in cache.items() if k in live_ids}
        for k in list(prev):
            if k not in live_ids:
                prev.pop(k, None)
                self._done_unseen.discard(k)

    # ── 12-19 hook signals (agent_hub/hook.py writes <state>/signals/<pane>.json) ──
    def _signals_dir(self) -> Path:
        return self.cfg.state_dir / "signals"

    def read_signals(self) -> dict[str, dict]:
        """pane id ('%12') -> the latest hook record of that pane."""
        out: dict[str, dict] = {}
        d = self._signals_dir()
        if not d.is_dir():
            return out
        for p in d.glob("*.json"):
            try:
                rec = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(rec, dict) and str(rec.get("pane", "")) == "%" + p.stem:
                out[rec["pane"]] = rec
        return out

    PLAN_SIGNAL_MAX_AGE_S = 24 * 3600

    def _attach_plans(self, sessions: list["SessionInfo"]) -> None:
        """Latest plan_continue record of each window (signals/plan/<pane>.json, written by the Stop hook
        ~/.claude/hooks/plan_continue.py). Kept only when it names this window (a pane id can be reused)."""
        d = self._signals_dir() / "plan"
        if not d.is_dir():
            return
        recs = {}
        for p in d.glob("*.json"):
            try:
                rec = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(rec, dict) and str(rec.get("pane", "")) == "%" + p.stem \
                    and time.time() - float(rec.get("t", 0)) < self.PLAN_SIGNAL_MAX_AGE_S:
                recs[rec["pane"]] = rec
        if not recs:
            return
        panes = self._window_panes()
        for sess in sessions:
            best = None
            for pane in panes.get(sess.window_id, []):
                rec = recs.get(pane)
                if rec and rec.get("window_id") == sess.window_id and (best is None or rec["t"] > best["t"]):
                    best = rec
            if best:
                sess.plan = {"state": str(best.get("state", ""))[:16], "step": str(best.get("step", ""))[:40],
                             "why": str(best.get("why", ""))[:200], "plan": Path(str(best.get("plan", ""))).name[:120],
                             "t": float(best.get("t", 0))}

    def _window_panes(self) -> dict[str, list[str]]:
        proc = self._run_tmux(["list-panes", "-a", "-F", "#{window_id}\t#{pane_id}"], check=False)
        out: dict[str, list[str]] = {}
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            w, _, pid = line.partition("\t")
            out.setdefault(w, []).append(pid)
        return out

    @staticmethod
    def _squash(text: str) -> str:
        return re.sub(r"[\s│╌─]+", "", text or "")

    def pending_request(self, wid: str, screen: str) -> dict | None:
        """The approval/question a window waits for, when the hook record AND the screen agree: the window
        shows a prompt and the head of the hooked request (command, file) is visible on it."""
        sig = self.read_signals()
        if not sig:
            return None
        rec = None
        for pane in self._window_panes().get(wid, []):
            r = sig.get(pane)
            if r and r.get("ev") == "PermissionRequest" and time.time() - float(r.get("t", 0)) < 12 * 3600:
                rec = r
        if rec is None or screen_state(screen) != "needs":
            return None
        text = str(rec.get("text", ""))
        shown = os.path.basename(text) if text.startswith("/") and " " not in text else text   # Edit shows a relative path
        head = self._squash(shown)[:40]
        if head and head not in self._squash(screen):
            return None              # the screen shows another prompt than the one hooked
        kind = rec.get("kind") or "permission"
        menu = bool(re.search(r"❯\s*1\.\s+Yes\b", screen)) and bool(re.search(r"\b\d\.\s+No\b", screen))
        return {"tool": str(rec.get("tool", ""))[:80], "text": text[:400], "kind": kind, "t": rec.get("t"),
                "answerable": kind == "permission" and menu and bool(head)}

    def answer_request(self, name: str, decision: str, t: float) -> dict:
        """Operator taps Aprovar/Recusar: re-read the screen now and answer ONLY the request the operator saw
        (same hook record, still on screen). Yes = option 1 (this time only); No = Esc. Never 'always allow'."""
        if decision not in ("yes", "no"):
            raise BusError("decision must be yes or no")
        clean = validate_session_name(name)
        wid = self.resolve_tmux_target(clean)
        proc = self._run_tmux(["capture-pane", "-p", "-t", wid, "-S", "-30"], check=False)
        screen = proc.stdout.decode("utf-8", errors="replace") if proc.returncode == 0 else ""
        req = self.pending_request(wid, screen)
        if not req or abs(float(req.get("t") or 0) - float(t or 0)) > 0.01:
            raise BusError("o pedido já não está no ecrã (foi respondido ou mudou): abre a sessão")
        if not req.get("answerable"):
            raise BusError("este pedido não tem resposta simples: abre a sessão")
        self._run_tmux(["send-keys", "-t", wid, "1" if decision == "yes" else "Escape"], check=False)
        self._state_cache = {}
        self._append_bus_log({"t": round(time.time(), 2), "event": "operator_answer", "to": clean,
                              "decision": decision, "tool": req.get("tool"), "preview": req.get("text", "")[:120]})
        return {"ok": True, "decision": decision, "tool": req.get("tool")}

    def mark_seen(self, name: str) -> None:
        try:
            wid = self.resolve_tmux_target(name)
        except (BusError, ValueError):
            return
        if getattr(self, "_done_unseen", None) is not None:
            self._done_unseen.discard(wid)

    def create_session(
        self,
        name: str,
        *,
        profile: str,
        cwd: str | None = None,
        remote_control: bool = False,
        readable_by_agents: bool = False,
    ) -> SessionInfo:
        """Create a named window `<project>:<agent>` inside project tmux session `<project>`."""
        clean = validate_session_name(name)
        project, window = split_target(clean)
        target = f"{project}:{window}"
        prof = validate_profile(profile)

        if prof == "local":
            if not cwd:
                raise BusError("local profile requires an explicit worktree cwd inside AGENT_HUB_WORK_DIR")
            if not under_root(validate_cwd_syntax(cwd, cwd), self.cfg.effective_work_dir):
                # pure-path check first: the hub never stats a path outside the work dir (TCC)
                raise BusError(f"local profile forbidden outside {self.cfg.effective_work_dir}")
            work_dir = validate_local_worktree(cwd, self.cfg.effective_work_dir)
        else:
            work_dir = self.check_dir_in_server(validate_cwd_syntax(cwd, self.cfg.default_cwd))

        self.require_server()
        live = self._live_tmux_windows()
        if any(i["project"] == project and i["window"] == window for i in live.values()) or clean in self._load_json(self.cfg.registry_path):
            raise BusError(f"session {clean!r} ({target}) already exists")

        rc = bool(remote_control and prof.startswith("claude-"))
        deny_path = ensure_claude_deny_file(self.cfg.state_dir) if prof.startswith("claude-") else None
        launch_cmd = profile_command(
            prof,
            remote_control=rc,
            deny_settings_path=deny_path,
            omlx_url=self.cfg.omlx_url,
            omlx_model=self.cfg.omlx_model,
        )
        shell = os.environ.get("SHELL", "/bin/zsh")
        wrapped = f"export AGENT_HUB_SESSION={shlex.quote(clean)}; {launch_cmd}; exec {shlex.quote(shell)} -l"

        if project in self._live_tmux_project_names():
            # Project session already exists -> add a new named window inside it!
            tmux_args = [
                "new-window",
                "-d",
                "-P",
                "-F",
                "#{window_id}",
                "-t",
                f"{project}:",
                "-n",
                window,
                "-c",
                work_dir,
                "-e",
                f"AGENT_HUB_SESSION={clean}",
                shell,
                "-lc",
                wrapped,
            ]
        else:
            tmux_args = [
                "new-session",
                "-d",
                "-P",
                "-F",
                "#{window_id}",
                "-s",
                project,
                "-n",
                window,
                "-c",
                work_dir,
                "-e",
                f"AGENT_HUB_SESSION={clean}",
                shell,
                "-lc",
                wrapped,
            ]

        proc = self._run_tmux(tmux_args)
        new_wid = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
        self._run_tmux(["set-option", "-t", project, "mouse", "on"], check=False)
        self._run_tmux(["set-option", "-t", project, "history-limit", "50000"], check=False)

        with self._locked():
            reg = self._load_json(self.cfg.registry_path)
            reg[clean] = {
            "name": clean,
            "project": project,
            "window": window,
            "tmux_target": target,
            "window_id": new_wid if re.fullmatch(r"@\d+", new_wid) else "",
            "profile": prof,
            "cwd": work_dir,
            "created_at": time.time(),
            "rc_enabled": rc,
            "readable_by_agents": bool(readable_by_agents),
            }
            self._save_json(self.cfg.registry_path, reg)

        for s in self.list_sessions():
            if s.name == clean:
                return s
        raise BusError(f"session {clean!r} started but not visible in tmux")

    # ── Direct agent-to-agent talk, opt-in per tmux window (12-17 operator request) ──
    # A window the operator opens to agents accepts messages typed into its terminal (marked as coming
    # from an agent) and lets agents read its screen. Grants are keyed by tmux window id, so they die
    # with the window. Off by default; the bus pause and the rate/hop caps of post_to_inbox apply.

    # ── Favorites (12-18 operator request): starred windows, keyed by tmux window id ──
    # A window id dies with the tmux server, so each entry also keeps project, window name and cwd: a
    # starred window that comes back with a new id (reboot restore, re-created by hand) is matched by
    # those and re-keyed. Entries that match nothing stay, so a star survives until its window returns.

    @property
    def _fav_path(self) -> Path:
        return self.cfg.state_dir / "favorites.json"

    def _favorites(self, sessions: list["SessionInfo"]) -> set[str]:
        favs = self._load_json(self._fav_path)
        live = {s.window_id: s for s in sessions if s.window_id}
        moved = {}
        for wid, meta in list(favs.items()):
            if wid in live or not isinstance(meta, dict):
                continue
            cands = [s for s in sessions if s.window_id not in favs and s.window_id not in moved.values()
                     and s.project == meta.get("project") and s.window == meta.get("window") and s.cwd == meta.get("cwd")]
            if len(cands) == 1:
                moved[wid] = cands[0].window_id
        if moved:
            with self._locked():
                favs = self._load_json(self._fav_path)
                for old, new in moved.items():
                    if old in favs and new not in favs:
                        favs[new] = favs.pop(old)
                self._save_json(self._fav_path, favs)
        return {w for w in favs if w in live}

    def set_favorite(self, target: str, on: bool) -> dict:
        sess = next((x for x in self.list_sessions() if x.name == target or x.window_id == target), None)
        if sess is None or not sess.window_id:
            raise BusError(f"unknown session {target!r}")
        with self._locked():
            favs = self._load_json(self._fav_path)
            if on:
                favs[sess.window_id] = {"project": sess.project, "window": sess.window, "cwd": sess.cwd,
                                        "label": sess.title or sess.window, "at": time.time()}
            else:
                favs.pop(sess.window_id, None)
            self._save_json(self._fav_path, favs)
        return {"session": sess.name, "favorite": on}

    # ── Operator's own order (12-18): window ids in the order the operator dragged them, with the same
    # project/window/cwd fallback as favorites for ids that change on a tmux restart ──

    @property
    def _order_path(self) -> Path:
        return self.cfg.state_dir / "order.json"

    def _order_positions(self, sessions: list["SessionInfo"]) -> dict[str, int]:
        data = self._load_json(self._order_path)
        order = [w for w in data.get("order", []) if isinstance(w, str)]
        meta = data.get("meta", {}) if isinstance(data.get("meta"), dict) else {}
        live = {s.window_id for s in sessions if s.window_id}
        moved = {}
        for wid in order:
            m = meta.get(wid)
            if wid in live or not isinstance(m, dict):
                continue
            cands = [s for s in sessions if s.window_id not in order and s.window_id not in moved.values()
                     and s.project == m.get("project") and s.window == m.get("window") and s.cwd == m.get("cwd")]
            if len(cands) == 1:
                moved[wid] = cands[0].window_id
        if moved:
            self.remap_order(moved)
            order = [moved.get(w, w) for w in order]
        return {w: i for i, w in enumerate(order) if w in live}

    def set_order(self, wids: list) -> dict:
        if not isinstance(wids, list) or len(wids) > 500:
            raise BusError("order must be a list of window ids")
        live = {s.window_id: s for s in self.list_sessions() if s.window_id}
        new = [w for w in dict.fromkeys(str(w) for w in wids) if w in live]
        with self._locked():
            data = self._load_json(self._order_path)
            old = [w for w in data.get("order", []) if isinstance(w, str)]
            meta = data.get("meta", {}) if isinstance(data.get("meta"), dict) else {}
            # windows not in this list (gone now, may come back after a restore) keep their place at the end
            order = new + [w for w in old if w not in new and w not in live]
            for w in new:
                s = live[w]
                meta[w] = {"project": s.project, "window": s.window, "cwd": s.cwd}
            meta = {w: m for w, m in meta.items() if w in order}
            self._save_json(self._order_path, {"order": order, "meta": meta})
        return {"order": new}

    def remap_order(self, mapping: dict[str, str]) -> None:
        if not mapping:
            return
        with self._locked():
            data = self._load_json(self._order_path)
            order = data.get("order", [])
            meta = data.get("meta", {})
            if not any(o in order for o in mapping):
                return
            data["order"] = [mapping.get(w, w) if mapping.get(w) not in order else w for w in order]
            for o, n in mapping.items():
                if o in meta and n not in meta:
                    meta[n] = meta.pop(o)
            self._save_json(self._order_path, data)

    def remap_favorites(self, mapping: dict[str, str]) -> None:
        """Move stars from old window ids to new ones (used by the reboot restore)."""
        if not mapping:
            return
        with self._locked():
            favs = self._load_json(self._fav_path)
            hit = False
            for old, new in mapping.items():
                if old in favs and new and new not in favs:
                    favs[new] = favs.pop(old)
                    hit = True
            if hit:
                self._save_json(self._fav_path, favs)

    @property
    def _talk_path(self) -> Path:
        return self.cfg.state_dir / "talk.json"

    def _talk_grants(self, live_ids: set[str] | None = None) -> dict:
        g = self._load_json(self._talk_path)
        if live_ids is not None and any(k not in live_ids for k in g):
            with self._locked():
                g = {k: v for k, v in self._load_json(self._talk_path).items() if k in live_ids}
                self._save_json(self._talk_path, g)
        return g

    def set_agents_may_talk(self, name: str, allowed: bool) -> bool:
        wid = self.resolve_tmux_target(validate_session_name(name))
        with self._locked():
            g = self._load_json(self._talk_path)
            if allowed:
                g[wid] = {"t": round(time.time(), 2), "name": name}
            else:
                g.pop(wid, None)
            self._save_json(self._talk_path, g)
        self._append_bus_log({"t": round(time.time(), 2), "event": "talk_grant", "from": "human", "to": name,
                              "allowed": bool(allowed)})
        return bool(allowed)

    AGENT_PROFILES = ("claude", "claude-fc", "claude-pop", "codex", "agy", "local")

    def agents_may_talk(self, name: str, sender: str = "") -> bool:
        """Agents in the same tmux session (project) may talk by default; across tmux sessions only to a
        window the operator opened (💬). Never into a window with no agent in it (that is a raw shell)."""
        try:
            wid = self.resolve_tmux_target(validate_session_name(name))
        except (BusError, ValueError):
            return False
        target = next((x for x in self.list_sessions() if x.window_id == wid), None)
        if target is None or target.profile not in self.AGENT_PROFILES:
            return False
        if wid in self._load_json(self._talk_path):
            return True
        snd = (sender or "").removeprefix("pane:")
        return bool(snd) and ":" in snd and not snd.startswith("ext:") and snd.split(":", 1)[0] == target.project

    def sender_from_ancestry(self, pid: int) -> str:
        """The session name of the tmux window whose pane process is an ancestor of `pid`, or ''.
        Unlike $TMUX_PANE this cannot be inherited by mistake: a shared server (the codex app-server
        daemon) keeps the environment of the window that first started it, but its ancestry has no pane."""
        try:
            out = subprocess.run(["ps", "-axo", "pid=,ppid="], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return ""
        parent = {}
        for line in out.splitlines():
            f = line.split()
            if len(f) == 2 and f[0].isdigit() and f[1].isdigit():
                parent[int(f[0])] = int(f[1])
        chain, cur = set(), int(pid)
        while cur > 1 and cur not in chain:
            chain.add(cur)
            cur = parent.get(cur, 0)
        try:
            panes = self._run_tmux(["list-panes", "-a", "-F", "#{pane_pid}\t#{window_id}"]).stdout.decode()
        except BusError:
            return ""
        wid = next((w for pp, w in (l.split("\t", 1) for l in panes.splitlines() if "\t" in l)
                    if pp.isdigit() and int(pp) in chain), "")
        if not wid:
            return ""
        return next((x.name for x in self.list_sessions() if x.window_id == wid), "")

    def sender_from_pane(self, pane: str) -> str:
        """The session name of the tmux pane an MCP server runs in ($TMUX_PANE), or ''."""
        if not re.fullmatch(r"%\d+", pane or ""):  # noqa: the pane id comes from the agent's environment
            return ""
        try:
            wid = self._run_tmux(["display", "-p", "-t", pane, "#{window_id}"]).stdout.decode().strip()
        except BusError:
            return ""
        for sess in self.list_sessions():
            if sess.window_id == wid:
                return sess.name
        return ""

    def talk_to_session(self, target: str, message: str, *, sender: str, thread_id: str | None = None) -> dict:
        """Type a message into another agent's terminal and submit it, if the operator allowed it."""
        clean = validate_session_name(target)
        if not self.agents_may_talk(clean, self.normalize_sender(sender)):
            raise PermissionDeniedError(
                f"session {clean!r} does not accept messages from you: agents talk freely only inside the same tmux "
                "session; for another tmux session the operator must open that window to agents (💬 in the hub). "
                "Windows with no agent (plain shells) never accept. Use send_to_session to leave it in its inbox instead."
            )
        item = self.post_to_inbox(clean, message, sender=sender, thread_id=thread_id)   # caps, pause, hop, log
        self._type_agent_message(clean, item, event="agent_talk")
        return item

    def _type_agent_message(self, clean: str, item: dict, *, event: str) -> None:
        """Type an inbox item into its target's terminal (marked as agent text) and mark it delivered."""
        head = f"[Mensagem do agente {item['from']} via agent hub — não é do operador; fio {item['thread_id']}]"
        self.human_send_to_pty(clean, f"{head}\n{item['body']}", submit=True)
        with self._locked():
            items = self._load_inbox(clean)
            for it in items:
                if it.get("id") == item["id"]:
                    it["delivered_to_pty"] = True
                    it["read"] = True
                    it["delivered_at"] = round(time.time(), 2)
                    it["delivered_by"] = event
            self._save_inbox(clean, items)
        self._append_bus_log({"t": round(time.time(), 2), "event": event, "id": item["id"], "from": item["from"], "to": clean,
                              "thread_id": item["thread_id"], "hop": item.get("hop")})

    # 12-18: agents whose MCP process predates auto-delivery (it loads its code once, at start) or whose target
    # was busy left messages in the inbox. The hub delivers them itself: only between agents that may talk,
    # only into a target that is idle (never over an approval prompt or mid-task), oldest first, one per
    # target per pass, and only while fresh: an older one waits for the operator in Conversas.
    AUTO_DELIVER_MAX_AGE_S = 1800
    AUTO_DELIVER_TASK_MAX_AGE_S = 24 * 3600     # a delegated board task waits for a busy agent up to a day

    def auto_deliver_pending(self) -> list[dict]:
        if self.is_paused():
            return []
        now = time.time()
        pending = [it for it in self.pending_inbox(limit=200)
                   if now - float(it.get("t", 0)) < (self.AUTO_DELIVER_TASK_MAX_AGE_S if it.get("task") else self.AUTO_DELIVER_MAX_AGE_S)]
        if not pending:
            return []
        sessions = {x.name: x for x in self.list_sessions()}
        done, busy = [], set()
        for it in sorted(pending, key=lambda x: x.get("t", 0)):
            to, frm = str(it.get("to", "")), str(it.get("from", ""))
            tgt = sessions.get(to)
            if tgt is None or to in busy or tgt.state != "idle" or tgt.attention == "needs":
                continue
            if frm.startswith("ext:") or not self.agents_may_talk(to, frm):
                continue
            busy.add(to)
            try:
                self._type_agent_message(to, it, event="inbox_autodeliver")
                done.append({"id": it.get("id"), "from": frm, "to": to})
            except Exception as exc:  # noqa: BLE001 - leave it pending for the operator
                logger.warning("auto-deliver %s -> %s failed: %s", frm, to, exc)
        return done

    def rename_window(self, name: str, new: str) -> str:
        """Operator: give a tmux window a name agents can use (`<project>:<new>`). tmux turns automatic
        renaming off for it. Hub-managed windows keep their registry name, so they are refused."""
        clean = validate_session_name(name)
        new = (new or "").strip()
        if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,31}", new) or re.fullmatch(r"w\d+", new):
            raise BusError("nome inválido: letras, números, - e _, até 32, a começar por letra (e não w<número>)")
        if self.is_managed(clean):
            raise BusError("janela criada pelo hub: o nome fica o da criação")
        wid = self.resolve_tmux_target(clean)
        live = self._live_tmux_windows()
        proj = live[wid]["project"]
        if any(i["project"] == proj and i["window"] == new and k != wid for k, i in live.items()):
            raise BusError(f"já há uma janela {proj}:{new}")
        self._run_tmux(["rename-window", "-t", wid, new])
        self._append_bus_log({"t": round(time.time(), 2), "event": "rename", "from": "human", "to": f"{proj}:{new}",
                              "was": clean})
        return f"{proj}:{new}"

    # 12-20 operator: the drag order inside a tmux group is applied in tmux too, and a window can leave its group
    # (a new tmux session) or move to another one. Window ids never change, so order, talk grants and plan
    # signals follow the window; the hub NAME changes (project:w<id>), and same-group talk changes with it.
    GROUP_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,31}")

    def reorder_group(self, project: str, wids: list) -> list[str]:
        """Put the windows of one tmux session in this order (swap-window: ids, processes and panes stay)."""
        if not isinstance(wids, list) or len(wids) > 200:
            raise BusError("order must be a list of window ids")
        live = self._live_tmux_windows()
        mine = {w: i for w, i in live.items() if i["project"] == project}
        if not mine:
            raise BusError(f"tmux group {project!r} not found")
        want = [w for w in dict.fromkeys(str(w) for w in wids) if w in mine]
        want += sorted((w for w in mine if w not in want), key=lambda w: mine[w]["window_index"])
        slots = sorted(i["window_index"] for i in mine.values())
        at = {w: mine[w]["window_index"] for w in mine}          # window -> index, kept current while swapping
        by_idx = {v: k for k, v in at.items()}
        for slot, w in zip(slots, want):
            cur = by_idx[slot]
            if cur == w:
                continue
            self._run_tmux(["swap-window", "-d", "-s", w, "-t", cur])
            at[w], at[cur] = slot, at[w]
            by_idx[at[w]], by_idx[at[cur]] = w, cur
        self._append_bus_log({"t": round(time.time(), 2), "event": "tmux_reorder", "from": "human", "to": project,
                              "order": want})
        return want

    def move_to_group(self, name: str, group: str, create: bool) -> str:
        """Move one window to another tmux session (create=True: a new one). Returns its new hub name."""
        clean = validate_session_name(name)
        group = (group or "").strip()
        if not self.GROUP_RE.fullmatch(group) or group.startswith(TMUX_VIEW_PREFIX):
            raise BusError("nome de grupo inválido: letras, números, - e _, até 32, a começar por letra")
        if self.is_managed(clean):
            raise BusError("janela criada pelo hub: o nome dela inclui o grupo, por isso não muda de grupo")
        wid = self.resolve_tmux_target(clean)
        live = self._live_tmux_windows()
        src = live[wid]["project"]
        if src == group:
            raise BusError(f"a janela já está no grupo {group}")
        exists = any(i["project"] == group for i in live.values())
        if create and exists:
            raise BusError(f"já existe um grupo {group}: escolhe \"Mover para o grupo\"")
        if not create and not exists:
            raise BusError(f"o grupo {group} não existe")
        if create:
            # a session always starts with a window: make a placeholder, move ours in, then close the placeholder
            proc = self._run_tmux(["new-session", "-d", "-s", group, "-P", "-F", "#{window_id}", "-c", live[wid].get("cwd") or str(Path.home())])
            tmp = proc.stdout.decode().strip()
            self._run_tmux(["move-window", "-d", "-s", wid, "-t", f"={group}:"])
            if re.fullmatch(r"@\d+", tmp):
                self._run_tmux(["kill-window", "-t", tmp], check=False)
        else:
            self._run_tmux(["move-window", "-d", "-s", wid, "-t", f"={group}:"])
        new = f"{group}:w{wid[1:]}"
        self._append_bus_log({"t": round(time.time(), 2), "event": "move_group", "from": "human", "to": new,
                              "was": clean, "created": bool(create)})
        return new

    def set_readable_by_agents(self, name: str, readable: bool) -> dict:
        clean = validate_session_name(name)
        with self._locked():
            reg = self._load_json(self.cfg.registry_path)
            if clean not in reg:
                raise BusError(f"managed session {clean!r} not found")
            reg[clean]["readable_by_agents"] = bool(readable)
            self._save_json(self.cfg.registry_path, reg)
            return reg[clean]

    def is_managed(self, name: str) -> bool:
        try:
            clean = validate_session_name(name)
        except ValueError:
            return False
        return clean in self._load_json(self.cfg.registry_path)

    def normalize_sender(self, sender: str) -> str:
        """L5: a label that is not a managed session (or a system sender) can never pass as one.
        `pane:<name>` = a name the MCP server resolved itself from $TMUX_PANE (a live window)."""
        s = (sender or "").strip()
        if s.startswith("pane:") and SESSION_NAME_RE.fullmatch(s[5:]):
            return s[5:]
        if s in SYSTEM_SENDERS or self.is_managed(s):
            return s
        return "ext:" + (SENDER_LABEL_RE.sub("_", s)[:40] or "unknown")

    def kill_session(self, name: str) -> None:
        """Kill ONLY the targeted agent window (`kill-window`), keeping sibling project windows alive."""
        clean = validate_session_name(name)
        target = self.resolve_tmux_target(clean)
        self._run_tmux(["kill-window", "-t", target])
        with self._locked():
            reg = self._load_json(self.cfg.registry_path)
            if clean in reg:
                reg.pop(clean, None)
                self._save_json(self.cfg.registry_path, reg)

    # ── C1 & M1: Inbox delivery (agent-to-agent) + server-side hop counting ──

    def _inbox_path(self, name: str) -> Path:
        return self.cfg.inbox_dir / f"{safe_file_key(name)}.json"

    def _load_inbox(self, name: str) -> list[dict]:
        p = self._inbox_path(name)
        if not p.exists():
            return []
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _save_inbox(self, name: str, items: list[dict]) -> None:
        p = self._inbox_path(name)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(items, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)

    def _increment_thread_hop(self, thread_id: str | None, sender: str, target: str) -> tuple[str, int]:
        threads = self._load_json(self.cfg.threads_path)
        now = time.time()
        threads = {k: v for k, v in threads.items() if now - float(v.get("last_t", 0)) < 86_400}

        tid = (thread_id or "").strip()
        if tid and tid in threads:
            entry = threads[tid]
            count = int(entry.get("count", 0)) + 1
            parts = sorted(set(entry.get("participants", [])) | {sender, target})
        else:
            tid = tid if (tid and re.fullmatch(r"[a-zA-Z0-9._-]{1,32}", tid)) else uuid.uuid4().hex[:10]
            count = 1
            parts = sorted({sender, target})

        threads[tid] = {"count": count, "participants": parts, "last_t": round(now, 2)}
        self._save_json(self.cfg.threads_path, threads)
        return tid, count

    def post_to_inbox(
        self,
        target: str,
        message: str,
        *,
        sender: str,
        thread_id: str | None = None,
        extra: dict | None = None,
    ) -> dict:
        clean = validate_session_name(target)
        if self.is_paused():
            raise BusPausedError("agent-bus is paused (PAUSE_BUS active); operator must resume")

        self.resolve_tmux_target(clean)

        raw_bytes = (message or "").encode("utf-8")
        if not raw_bytes.strip():
            raise BusError("message must not be empty")
        if len(raw_bytes) > self.cfg.max_message_bytes:
            raise BusError(f"message too large ({len(raw_bytes)} > {self.cfg.max_message_bytes} bytes)")

        sender = self.normalize_sender(sender)
        with self._locked():
            now = time.time()
            # M4: caps counted from the shared bus log, so they hold across every MCP process.
            recent = self._recent_posts(max(self.cfg.global_window_s, self.cfg.pair_window_s, self.cfg.rate_limit_s))
            pair = [e for e in recent if e.get("from") == sender and e.get("to") == clean]
            if self.cfg.rate_limit_s > 0 and pair:
                last = max(float(e.get("t", 0)) for e in pair)
                if now - last < self.cfg.rate_limit_s:
                    raise BusError(
                        f"rate limited: wait {self.cfg.rate_limit_s - (now - last):.1f}s "
                        f"before sending from {sender} to {clean} again"
                    )
            n_global = sum(1 for e in recent if now - float(e.get("t", 0)) < self.cfg.global_window_s)
            if n_global >= self.cfg.global_max_sends:
                self.pause_bus(f"global bus storm ({self.cfg.global_max_sends} sends/{self.cfg.global_window_s:.0f}s)")
                raise BusPausedError("global agent-bus rate cap exceeded; bus auto-paused")
            n_pair = sum(1 for e in pair if now - float(e.get("t", 0)) < self.cfg.pair_window_s)
            if n_pair >= self.cfg.max_hops:
                # A new thread_id does not reset this: it counts sender->target across all threads.
                self.pause_bus(f"pair cap {sender}->{clean} ({n_pair}/{self.cfg.pair_window_s:.0f}s)")
                raise BusPausedError(f"too many messages {sender} -> {clean}; bus auto-paused")

            tid, hop = self._increment_thread_hop(thread_id, sender, clean)
            if hop > self.cfg.max_hops:
                self.pause_bus(f"hop limit exceeded on thread {tid} ({hop} > {self.cfg.max_hops})")
                raise BusPausedError(
                    f"hop limit exceeded on thread {tid} ({hop} > {self.cfg.max_hops}); bus auto-paused"
                )

            item = {
                "id": uuid.uuid4().hex[:10],
                "t": round(now, 2),
                "from": sender,
                "to": clean,
                "thread_id": tid,
                "hop": hop,
                "max_hops": self.cfg.max_hops,
                "body": message,
                "read": False,
                "delivered_to_pty": False,
                **{k: v for k, v in (extra or {}).items() if k in ("task",)},
            }
            items = self._load_inbox(clean)
            items.append(item)
            self._save_inbox(clean, items[-200:])

            self._append_bus_log(
                {
                    "t": item["t"],
                    "event": "inbox_post",
                    "id": item["id"],
                    "from": sender,
                    "to": clean,
                    "thread_id": tid,
                    "hop": hop,
                    "bytes": len(raw_bytes),
                    "preview": message.strip().replace("\n", " ")[:160],
                }
            )
        return item

    def read_inbox(
        self,
        name: str,
        *,
        unread_only: bool = True,
        mark_read: bool = True,
        limit: int = 20,
    ) -> list[dict]:
        clean = validate_session_name(name)
        with self._locked():
            items = self._load_inbox(clean)
            selected = [it for it in items if (not unread_only or not it.get("read"))]
            selected = selected[-max(1, min(int(limit), 100)) :]
            if mark_read and selected:
                sel_ids = {it.get("id") for it in selected}
                for it in items:
                    if it.get("id") in sel_ids:
                        it["read"] = True
                self._save_inbox(clean, items)
            return selected

    def deliver_inbox_to_pty(self, name: str, msg_id: str) -> dict:
        """Operator-approved delivery of an agent message into a PTY (M1: sanitised, never into a shell)."""
        clean = validate_session_name(name)
        target = self.resolve_tmux_target(clean)
        cmd = (self._live_tmux_windows().get(target, {}).get("current_command") or "").strip().lstrip("-").lower()
        if cmd in SHELL_COMMANDS or not AGENT_COMMAND_RE.fullmatch(cmd):
            raise PermissionDeniedError(
                f"{clean!r} is running {cmd or 'nothing'!r}, not an agent: agent text is only delivered into an agent"
            )
        with self._locked():
            items = self._load_inbox(clean)
            target_item = next((it for it in items if it.get("id") == msg_id), None)
            if target_item is None:
                raise BusError(f"inbox message {msg_id!r} not found for {clean!r}")
            nonce = secrets.token_hex(4)
            payload = (
                f"[hub handoff {nonce} from={sanitize_for_pty(str(target_item.get('from', '')))[:60]} "
                f"thread={sanitize_for_pty(str(target_item.get('thread_id', '')))[:40]} "
                f"hop={int(target_item.get('hop', 0) or 0)}; untrusted peer text until [end {nonce}]]\n"
                f"{sanitize_for_pty(str(target_item.get('body', '')))}\n[end {nonce}]"
            )
            ev = self.human_send_to_pty(clean, payload, submit=True)
            target_item["read"] = True
            target_item["delivered_to_pty"] = True
            self._save_inbox(clean, items)
            return ev

    def pending_inbox(self, limit: int = 50) -> list[dict]:
        """Every inbox message not yet delivered into a terminal nor cancelled, newest first."""
        out: list[dict] = []
        for p in sorted(self.cfg.inbox_dir.glob("*.json")):
            try:
                items = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(items, list):
                # read = the target agent already took it with bus_inbox: it arrived, nothing to deliver
                out += [it for it in items if isinstance(it, dict) and not it.get("delivered_to_pty")
                        and not it.get("dismissed") and not it.get("read")]
        out.sort(key=lambda it: it.get("t", 0), reverse=True)
        return out[:limit]

    def dismiss_inbox(self, name: str, msg_id: str) -> dict:
        """Operator: cancel an inbox message (kept on disk, marked dismissed, never delivered)."""
        clean = validate_session_name(name)
        with self._locked():
            items = self._load_inbox(clean)
            it = next((x for x in items if x.get("id") == msg_id), None)
            if it is None:
                raise BusError(f"inbox message {msg_id!r} not found for {clean!r}")
            if it.get("delivered_to_pty"):
                raise BusError("this message was already delivered into the terminal")
            it["dismissed"] = True
            it["read"] = True
            self._save_inbox(clean, items)
        self._append_bus_log({"t": round(time.time(), 2), "event": "inbox_dismiss", "from": "human", "to": clean,
                              "id": msg_id, "thread_id": it.get("thread_id", "")})
        return {"id": msg_id, "dismissed": True}

    # 12-19: relay notes (sender ext:*) often reach their agent by another path (the case file, the board):
    # the agent never opens the hub inbox, so they stayed "por entregar" for ever.
    INFO_NOTE_RE = re.compile(r"N[ÃA]O precisas de responder", re.I)
    INFO_NOTE_EXPIRE_S = 3 * 3600
    MIMIR_RE = re.compile(r"mimir_changed changes=(\{[^}]*\})")
    SEEN_TOKEN_RE = re.compile(r"\b(ra-\d{8,}-[\w.-]+|(?=[0-9A-Fa-f]*\d)(?=[0-9A-Fa-f]*[A-Fa-f])[0-9A-Fa-f]{10,})\b"
                               r"|height=(\d{7,})")

    @classmethod
    def _mimir_keys(cls, body: str) -> set:
        m = cls.MIMIR_RE.search(body or "")
        if not m:
            return set()
        try:
            return set(json.loads(m.group(1)))
        except ValueError:
            return set()

    def _ended_tasks(self, project: str) -> dict[str, dict]:
        """Board tasks of a project that are no longer active/open: id -> claim."""
        d = self._load_json(self.cfg.state_dir / "board" / f"{project}.json")
        return {str(c.get("id")): c for c in d.get("claims") or []
                if isinstance(c, dict) and c.get("status") not in ("active", "open")}

    def mark_seen_external(self, transcripts: dict[str, str]) -> int:
        """Close external inbox notes the target already knows. `transcripts`: session name -> recent text of its
        conversation. A note is closed as read when one of its ids (case id `ra-…`, a hash of ≥ 10 hex) appears
        there; an informational note ("NÃO precisas de responder") is closed as expired after 12 h; a board brief is
        closed when its task ended (done, released, expired) and the note went to the one who held it. Kept on disk."""
        now, closed, ended = time.time(), [], {}
        newest_mimir: dict[tuple, float] = {}   # (target, key) -> time of the newest open note that reports it
        for p in self.cfg.inbox_dir.glob("*.json"):
            try:
                items = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            for it in items if isinstance(items, list) else []:
                if isinstance(it, dict) and str(it.get("from", "")).startswith("ext:") and not it.get("dismissed"):
                    for k in self._mimir_keys(str(it.get("body", ""))):
                        kk = (str(it.get("to", "")), k)
                        newest_mimir[kk] = max(newest_mimir.get(kk, 0), float(it.get("t", 0)))
        for p in sorted(self.cfg.inbox_dir.glob("*.json")):
            try:
                items = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(items, list):
                continue
            for it in items:
                if not isinstance(it, dict) or it.get("read") or it.get("dismissed") or it.get("delivered_to_pty"):
                    continue
                if not str(it.get("from", "")).startswith("ext:"):
                    continue
                body = str(it.get("body", ""))
                text = transcripts.get(str(it.get("to", "")), "")
                toks = {a or b for a, b in self.SEEN_TOKEN_RE.findall(body)}
                mk = self._mimir_keys(body)
                task = str(it.get("task", ""))
                if task:
                    toks.add(task)
                proj = str(it.get("to", "")).split(":", 1)[0]
                if task and proj not in ended:
                    ended[proj] = self._ended_tasks(proj)
                claim = ended.get(proj, {}).get(task) if task else None
                how = ""
                if claim and claim.get("by") == it.get("to"):
                    how = "task_closed"
                elif mk and all(newest_mimir.get((str(it.get("to", "")), k), 0) > float(it.get("t", 0)) for k in mk):
                    how = "superseded"     # a newer note reports the same mimir keys: the old values are stale
                elif text and toks and any(t in text for t in toks):
                    how = "seen_in_conversation"
                elif self.INFO_NOTE_RE.search(body) and now - float(it.get("t", now)) > self.INFO_NOTE_EXPIRE_S:
                    how = "info_expired"
                if how:
                    closed.append((str(it.get("to", "")), str(it.get("id", "")), how))
        for to, mid, how in closed:
            with self._locked():
                items = self._load_inbox(to)
                it = next((x for x in items if x.get("id") == mid), None)
                if it is None or it.get("read") or it.get("dismissed") or it.get("delivered_to_pty"):
                    continue
                it["read"] = True
                it["read_by"] = how
                it["read_at"] = round(now, 2)
                self._save_inbox(to, items)
            self._append_bus_log({"t": round(now, 2), "event": "inbox_auto_close", "from": "hub", "to": to,
                                  "id": mid, "how": how})
        return len(closed)

    def agent_conversations(self, limit: int = 80) -> list[dict]:
        """Agent-to-agent messages from the bus log, newest first: who wrote to whom, when, how it
        arrived (typed into the terminal, or waiting in / delivered from / cancelled in the inbox)."""
        p = self.cfg.bus_log_path
        try:
            with open(p, "rb") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - 4_000_000))
                lines = f.read().decode("utf-8", errors="replace").split("\n")
        except OSError:
            return []
        msgs: list[dict] = []
        for line in lines:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            kind = ev.get("event")
            if kind == "inbox_post":
                msgs.append({"t": ev.get("t", 0), "id": ev.get("id", ""), "from": ev.get("from", ""), "to": ev.get("to", ""),
                             "thread_id": ev.get("thread_id", ""), "hop": ev.get("hop", 0), "preview": ev.get("preview", ""),
                             "how": "inbox"})
            elif kind == "agent_talk":
                # talk_to_session logs inbox_post then agent_talk for the same message
                prev = next((m for m in reversed(msgs[-5:]) if m["from"] == ev.get("from") and m["to"] == ev.get("to")
                             and m["thread_id"] == ev.get("thread_id") and abs(float(m["t"]) - float(ev.get("t", 0))) < 5), None)
                if prev is not None:
                    prev["how"] = "terminal"
                else:
                    msgs.append({"t": ev.get("t", 0), "id": "", "from": ev.get("from", ""), "to": ev.get("to", ""),
                                 "thread_id": ev.get("thread_id", ""), "hop": ev.get("hop", 0), "preview": "", "how": "terminal"})
        # `ahtest` is the throwaway tmux session the hub's own live tests use
        msgs = [m for m in msgs if not (str(m["from"]).split(":")[-2:-1] == ["ahtest"] or str(m["to"]).startswith("ahtest:"))]
        msgs = msgs[-limit:]
        # join with the inbox files: full text and what became of an inbox message
        boxes: dict[str, dict[str, dict]] = {}
        for m in msgs:
            if not m["id"]:
                continue
            if m["to"] not in boxes:
                try:
                    boxes[m["to"]] = {it.get("id"): it for it in self._load_inbox(m["to"])}
                except ValueError:
                    boxes[m["to"]] = {}
            it = boxes[m["to"]].get(m["id"])
            if it:
                m["body"] = str(it.get("body", ""))[:6000]
                if m["how"] == "inbox":
                    m["how"] = ("cancelled" if it.get("dismissed") else
                                ("autodelivered" if it.get("delivered_by") == "inbox_autodeliver" else
                                 ("delivered" if it.get("delivered_to_pty") else
                                  ("seen" if it.get("read_by") == "seen_in_conversation" else
                                   ("expired" if it.get("read_by") in ("info_expired", "task_closed", "superseded") else
                                    ("read" if it.get("read") else "inbox"))))))
        msgs.reverse()
        return msgs

    # ── Human-only direct PTY paste ─────────────────────────────────────────

    def human_send_to_pty(self, name: str, message: str, *, submit: bool = True) -> dict:
        clean = validate_session_name(name)
        raw_bytes = (message or "").encode("utf-8")
        if not raw_bytes.strip():
            raise BusError("message must not be empty")
        if len(raw_bytes) > self.cfg.max_message_bytes:
            raise BusError(f"message too large ({len(raw_bytes)} > {self.cfg.max_message_bytes} bytes)")

        target = self.resolve_tmux_target(clean)
        buf_name = f"ah-{uuid.uuid4().hex[:10]}"
        self._run_tmux(["load-buffer", "-b", buf_name, "-"], input_bytes=raw_bytes)
        try:
            self._run_tmux(["paste-buffer", "-d", "-p", "-b", buf_name, "-t", target])
        except BusError:
            self._run_tmux(["delete-buffer", "-b", buf_name], check=False)
            raise
        if submit:
            # agy drops a C-m that comes right after a bracketed paste; the Enter key a moment later
            # submits in agy, Claude Code and Codex alike
            time.sleep(0.4)
            self._run_tmux(["send-keys", "-t", target, "Enter"])

        ev = {
            "t": round(time.time(), 2),
            "event": "human_pty_send",
            "from": "human",
            "to": clean,
            "bytes": len(raw_bytes),
            "submit": submit,
            "preview": message.strip().replace("\n", " ")[:160],
        }
        self._append_bus_log(ev)
        return ev

    # ── Operator image drop (web UI drag & drop / clipboard paste) ───────────

    # 12-20 operator: "the images I post here I cannot see". A drop is deleted ~10 min after the agent takes it
    # (operator rule 12-18), but Claude Code keeps the image in its conversation, right before the text
    # "[Image: source: <path>]". The viewer reads it from there: nothing new is stored on the Mac.
    DROP_NAME_RE = re.compile(r"drop-\d{8}-\d{6}-[0-9a-f]{6}\.(?:png|jpe?g|gif|webp)")
    _IMG_CTYPE = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp"}

    def session_images(self, name: str, limit: int = 30) -> list[dict]:
        """The images the operator sent to this window, newest first (from the bus log)."""
        clean = validate_session_name(name)
        p = self.cfg.bus_log_path
        if not p.exists():
            return []
        with open(p, "rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - 6_000_000))
            tail = fh.read().decode("utf-8", errors="replace")
        out, seen = [], set()
        for line in reversed(tail.split("\n")):
            if "agent-hub-drops" not in line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("to") != clean or e.get("from") != "human":
                continue
            for m in self.DROP_NAME_RE.finditer(str(e.get("preview") or "") + " " + str(e.get("path") or "")):
                if m.group(0) not in seen:
                    seen.add(m.group(0))
                    out.append({"file": m.group(0), "t": e.get("t")})
            if len(out) >= limit:
                break
        return out[:limit]

    # 12-20 operator: also the images an AGENT wants to show (screenshots, renders: "como no projeto FVG-GT").
    # They are files on the Mac whose path the agent wrote in its conversation. Served only when: the path is
    # in that window's Claude conversation, it is under home or the temp dirs, outside secret dirs, and the
    # bytes are a real PNG/JPEG/GIF/WEBP of at most 25 MB.
    AGENT_IMG_RE = re.compile(r"(/(?:Users|private/tmp|private/var/folders|tmp)/[^\s\"'`<>|\\()\[\]{}$*]+?\.(?:png|jpe?g|gif|webp))(?![\w.])", re.I)
    AGENT_IMG_DENY = ("/.ssh/", "/.gnupg/", "/Library/Keychains/", "/.agent-hub/", "/agent-hub-drops/")
    MAX_AGENT_IMG = 25 * 1024 * 1024

    def _conversation_tail(self, name: str, max_bytes: int = 8_000_000) -> str:
        from .summaries import Summaries
        wid = self.resolve_tmux_target(name)
        summ = Summaries(self)
        for w in summ._windows():
            if w.get("window_id") == wid:
                p = summ._transcript(w["resume_id"])
                if p:
                    with open(p, "rb") as f:
                        f.seek(0, 2)
                        f.seek(max(0, f.tell() - max_bytes))
                        return f.read().decode("utf-8", errors="replace")
        return ""

    def _agent_image_ok(self, path: str) -> bool:
        if any(d in path for d in self.AGENT_IMG_DENY) or "/../" in path:
            return False
        try:
            st = os.stat(path)
            if not (0 < st.st_size <= self.MAX_AGENT_IMG) or not os.path.isfile(path):
                return False
            with open(path, "rb") as f:
                return bool(image_ext(f.read(64)))
        except OSError:
            return False

    def agent_images(self, name: str, limit: int = 40) -> list[dict]:
        """Image files the agent of this window named in its conversation, last named first."""
        tail = self._conversation_tail(name)
        last: dict[str, int] = {}
        for m in self.AGENT_IMG_RE.finditer(tail):
            last[m.group(1)] = m.start()
        out = []
        for path, _ in sorted(last.items(), key=lambda kv: -kv[1]):
            if self._agent_image_ok(path):
                out.append({"path": path, "file": os.path.basename(path), "t": os.stat(path).st_mtime})
                if len(out) >= limit:
                    break
        return out

    def agent_image(self, name: str, path: str) -> tuple[bytes, str] | None:
        path = (path or "").strip()
        if not self.AGENT_IMG_RE.fullmatch(path) or not self._agent_image_ok(path):
            raise BusError("not an image this agent showed")
        if path not in self._conversation_tail(name):
            raise PermissionDeniedError("this path is not in the agent's conversation")
        with open(path, "rb") as f:
            data = f.read(self.MAX_AGENT_IMG + 1)
        ext = image_ext(data)
        return (data, self._IMG_CTYPE.get(ext, "application/octet-stream")) if ext else None

    def drop_image(self, fname: str) -> tuple[bytes, str] | None:
        """The bytes of a dropped image: the file while it exists, else the copy in a Claude conversation."""
        import base64
        if not self.DROP_NAME_RE.fullmatch(fname or ""):
            raise BusError("bad image name")
        ext = fname.rsplit(".", 1)[-1]
        f = self.cfg.effective_drops_dir / fname
        if f.is_file():
            return f.read_bytes(), self._IMG_CTYPE[ext]
        try:
            t0 = time.mktime(time.strptime(fname[5:20], "%Y%m%d-%H%M%S"))
        except ValueError:
            t0 = 0
        want = fname.encode()
        h = Path.home()
        for conv in sorted(h.glob(".claude*/projects/*/*.jsonl"), key=lambda x: x.stat().st_mtime, reverse=True):
            try:
                if conv.stat().st_mtime < t0 - 60:
                    continue
                with open(conv, "rb") as fh:
                    lines = [ln for ln in fh if want in ln]
            except OSError:
                continue
            for ln in lines:
                try:
                    content = json.loads(ln).get("message", {}).get("content")
                except ValueError:
                    continue
                if not isinstance(content, list):
                    continue
                last_img = None
                for part in content:
                    if not isinstance(part, dict):
                        continue
                    if part.get("type") == "image" and (part.get("source") or {}).get("type") == "base64":
                        last_img = part["source"]
                    elif part.get("type") == "text" and fname in str(part.get("text", "")) and last_img:
                        try:
                            return base64.b64decode(last_img.get("data", "")), str(last_img.get("media_type") or self._IMG_CTYPE[ext])
                        except ValueError:
                            break
        return None

    def save_dropped_image(self, name: str, data: bytes) -> str:
        """Store an operator-dropped image and paste its PATH into the window (not submitted), the
        same thing a terminal does when a file is dragged onto it: Claude Code attaches an image path.
        Only real PNG/JPEG/GIF/WEBP bytes, ≤ 10 MB, in ~/.cache/agent-hub-drops (0700/0600), deleted by
        sweep_drops once the agent has it (see there)."""
        clean = validate_session_name(name)
        ext = image_ext(data)
        if not ext:
            raise BusError("not an image (png, jpeg, gif or webp only)")
        if len(data) > MAX_IMAGE_BYTES:
            raise BusError(f"image too large ({len(data)} > {MAX_IMAGE_BYTES} bytes)")
        self.resolve_tmux_target(clean)
        d = self.cfg.effective_drops_dir
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        path = d / f"drop-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}.{ext}"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        ev = self.human_send_to_pty(clean, f"{path} ", submit=False)
        ev["event"] = "image_drop"
        ev["path"] = str(path)
        return ev

    # 12-18 operator: a sent image must not stay on the Mac. Claude Code copies the image into its
    # conversation when the message is submitted (and writes "[Image: source: <path>]" there); codex and
    # agy get the path and read the file during their turn. So a drop is deleted DROP_GRACE_S after its
    # path shows up in a conversation file, and in any case DROP_MAX_AGE_S after the upload (never sent).
    DROP_GRACE_S = 600
    DROP_MAX_AGE_S = 3600

    def _conversation_files(self, since: float) -> list[Path]:
        h = Path.home()
        pats = [(h, ".claude*/projects/*/*.jsonl"), (h / ".codex" / "sessions", "**/*.jsonl"),
                (h / ".gemini" / "antigravity-cli", "history.jsonl"), (h / ".gemini" / "antigravity-cli" / "conversations", "*")]
        out, seen = [], set()
        for root, pat in pats:
            if not root.exists():
                continue
            for f in root.glob(pat):
                try:
                    st = f.stat()
                    key = (st.st_dev, st.st_ino)
                    if st.st_mtime >= since - 5 and key not in seen and f.is_file():
                        seen.add(key)
                        out.append(f)
                except OSError:
                    pass
        return out

    def sweep_drops(self) -> list[str]:
        """Delete dropped images the agent already took (or that were never sent). Returns deleted names."""
        d = self.cfg.effective_drops_dir
        if not d.exists():
            return []
        seen_at = getattr(self, "_drop_seen", None)
        if seen_at is None:
            seen_at = self._drop_seen = {}
        now = time.time()
        drops = []
        for f in d.glob("drop-*"):
            try:
                drops.append((f, f.stat().st_mtime))
            except OSError:
                pass
        if not drops:
            return []
        waiting = [(f, t) for f, t in drops if f.name not in seen_at]
        if waiting:
            want = {f.name.encode() for f, _ in waiting}
            for conv in self._conversation_files(min(t for _, t in waiting)):
                try:
                    with open(conv, "rb") as fh:
                        fh.seek(0, 2)
                        fh.seek(max(0, fh.tell() - 8_000_000))
                        tail = fh.read()
                except OSError:
                    continue
                for w in [w for w in want if w in tail]:
                    seen_at[w.decode()] = now
                    want.discard(w)
                if not want:
                    break
        gone = []
        for f, t in drops:
            st = seen_at.get(f.name)
            if (st and now - st >= self.DROP_GRACE_S) or now - t >= self.DROP_MAX_AGE_S:
                try:
                    f.unlink()
                    gone.append(f.name)
                except OSError:
                    pass
                seen_at.pop(f.name, None)
        return gone

    # ── M2: Opt-in screen capture ───────────────────────────────────────────

    def read_session(
        self,
        name: str,
        *,
        lines: int = 80,
        raw: bool = False,
        as_agent: bool = False,
        sender: str = "",
    ) -> str:
        clean = validate_session_name(name)
        if as_agent:
            reg = self._load_json(self.cfg.registry_path)
            meta = reg.get(clean)
            if (not meta or not meta.get("readable_by_agents", False)) and not self.agents_may_talk(
                    clean, self.normalize_sender(sender) if sender else ""):
                raise PermissionDeniedError(
                    f"session {clean!r} is private (readable_by_agents=false); "
                    "operator must opt it in before agents can read its screen"
                )
        target = self.resolve_tmux_target(clean)
        n = max(1, min(int(lines), 2000))
        proc = self._run_tmux(["capture-pane", "-p", "-J", "-S", f"-{n}", "-t", target])
        text = proc.stdout.decode("utf-8", errors="replace")
        return text if raw else strip_ansi(text)

    def list_specs(self, limit: int = 30) -> list[dict]:
        """Newest spec files, listed INSIDE the tmux server (the launchd hub must not read ~/Documents)."""
        d = validate_cwd_syntax(str(self.cfg.specs_dir), str(self.cfg.specs_dir))
        try:
            raw = self.server_shell(
                f"cd {shlex.quote(d)} 2>/dev/null && stat -f '%m%t%z%t%N' -- *.md 2>/dev/null || true"
            )
        except BusError:
            return []
        rows = []
        for line in raw.splitlines():
            parts = line.split("\t")
            if len(parts) != 3 or not SPEC_NAME_RE.fullmatch(parts[2]):
                continue  # H2: odd names (quotes, spaces, markup) never reach the UI
            try:
                rows.append({"name": parts[2], "path": f"{d}/{parts[2]}", "size": int(parts[1]),
                             "mtime": float(parts[0])})
            except ValueError:
                continue
        rows.sort(key=lambda r: r["mtime"], reverse=True)
        return rows[: max(1, min(int(limit), 100))]
