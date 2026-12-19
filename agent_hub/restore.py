"""Snapshot the tmux windows every minute and bring them back after a reboot or a tmux server restart.

A snapshot records, per window: tmux session and window name, index, folder, which agent ran there
(claude with its account, codex, agy, or a plain shell) and the id of the conversation to resume. It
keeps no environment values and no command arguments except a short whitelist of claude flags.

The restore runs once per new tmux server: when the hub sees a server whose start time differs from
the one in the last snapshot, it recreates the windows that are missing and types the resume command
into each. Agents come back open and idle with their history; none is given a prompt. A command whose
conversation could not be identified is typed but not submitted, so the operator decides.

The hub never starts the tmux server itself (TCC: see TmuxBackend.require_server). At login a
LaunchAgent opens Ghostty with `tmux new -A -s supa`; the next hub tick restores the rest.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shlex
import subprocess
import time
from pathlib import Path

logger = logging.getLogger("agent_hub.restore")

HOME = Path.home()
CLAUDE_DIRS = {
    "claude-fc": HOME / ".claude-conta1",
    "claude-pop": HOME / ".claude-conta2",
    "claude": HOME / ".claude",
}
AGY_HISTORY = HOME / ".gemini" / "antigravity-cli" / "history.jsonl"
CODEX_SESSIONS = HOME / ".codex" / "sessions"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
AGENT_COMMS = ("claude", "codex", "agy")
SNAP_VERSION = 1


def _paths(state_dir: Path) -> dict[str, Path]:
    return {
        "snap": state_dir / "snapshot.json",
        "prev": state_dir / "snapshot.prev.json",
        "done": state_dir / "restore-done.json",
        "off": state_dir / "NO_AUTO_RESTORE",
    }


def _load(p: Path) -> dict:
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(p: Path, data: dict) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, p)


def _etime_seconds(s: str) -> int:
    """ps etime: [[dd-]hh:]mm:ss -> seconds."""
    s = s.strip()
    days = 0
    if "-" in s:
        d, s = s.split("-", 1)
        days = int(d) if d.isdigit() else 0
    parts = [int(x) if x.isdigit() else 0 for x in s.split(":")]
    while len(parts) < 3:
        parts.insert(0, 0)
    h, m, sec = parts[-3:]
    return days * 86400 + h * 3600 + m * 60 + sec


def _process_table() -> tuple[dict[int, list[int]], dict[int, tuple[str, float]]]:
    """children map and pid -> (basename of comm, start epoch)."""
    try:
        out = subprocess.run(["/bin/ps", "-axo", "pid=,ppid=,etime=,comm="], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return {}, {}
    now = time.time()
    children: dict[int, list[int]] = {}
    info: dict[int, tuple[str, float]] = {}
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) != 4 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        pid, ppid = int(parts[0]), int(parts[1])
        children.setdefault(ppid, []).append(pid)
        info[pid] = (os.path.basename(parts[3].strip()), now - _etime_seconds(parts[2]))
    return children, info


def _find_agent(pane_pid: int, children: dict[int, list[int]], info: dict[int, tuple[str, float]]) -> tuple[int, str]:
    """The first claude/codex/agy process at or under the pane's process."""
    if not pane_pid or pane_pid <= 1:
        return 0, ""
    stack, seen = [pane_pid], set()
    while stack:
        cur = stack.pop(0)
        if cur in seen or len(seen) > 80:
            continue
        seen.add(cur)
        comm = info.get(cur, ("", 0))[0].lower()      # agy may run under the process name "Agy"
        if comm in AGENT_COMMS:
            return cur, comm
        stack.extend(children.get(cur, []))
    return 0, ""


def _claude_flags(pid: int, deny_file: Path) -> list[str]:
    """Whitelisted flags of a running claude, from its argv (never its environment)."""
    try:
        args = shlex.split(subprocess.run(["/bin/ps", "-o", "args=", "-p", str(pid)], capture_output=True, text=True, timeout=3).stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    keep: list[str] = []
    i = 1
    while i < len(args):
        a = args[i]
        val = args[i + 1] if i + 1 < len(args) else ""
        if a in ("--permission-mode", "--model") and re.fullmatch(r"[A-Za-z0-9._\[\]-]{1,40}", val):
            keep += [a, val]
            i += 2
            continue
        if a == "--settings" and val and os.path.realpath(val) == os.path.realpath(deny_file):
            keep += [a, str(deny_file)]
            i += 2
            continue
        if a == "--dangerously-skip-permissions":
            keep.append(a)
        i += 1
    return keep


def _claude_session(pid: int, account: str) -> str:
    order = [account] + [a for a in CLAUDE_DIRS if a != account]
    for acct in order:
        p = CLAUDE_DIRS.get(acct, Path("/nonexistent")) / "sessions" / f"{pid}.json"
        d = _load(p)
        sid = str(d.get("sessionId") or "")
        if d.get("pid") == pid and UUID_RE.fullmatch(sid):
            return sid
    return ""


def _codex_session(pid: int, cwd: str, started: float) -> str:
    try:
        out = subprocess.run(["/usr/sbin/lsof", "-p", str(pid), "-Fn"], capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            if line.startswith("n") and "/rollout-" in line:
                m = UUID_RE.findall(line)
                if m:
                    return m[-1]
    except (OSError, subprocess.SubprocessError):
        pass
    # fallback: newest rollout for this folder written since the process started
    try:
        files = sorted(CODEX_SESSIONS.glob("*/*/*/rollout-*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)[:40]
    except OSError:
        return ""
    for f in files:
        try:
            if f.stat().st_mtime < started:
                break
            with f.open("r", encoding="utf-8", errors="replace") as fh:
                first = json.loads(fh.readline() or "{}")
        except (OSError, ValueError):
            continue
        payload = first.get("payload") or {}
        if payload.get("cwd") == cwd:
            m = UUID_RE.findall(f.name)
            if m:
                return m[-1]
    return ""


AGY_BRAIN_RE = re.compile(r"/antigravity-cli/brain/(" + UUID_RE.pattern + r")(?:/|$)")


def _agy_open_conversation(pid: int) -> str:
    """The conversation an agy process has open: its brain/<id> folder (exact, even for two agy in one folder)."""
    try:
        out = subprocess.run(["/usr/sbin/lsof", "-n", "-P", "-p", str(pid), "-Fn"],
                             capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    ids = {m.group(1) for m in AGY_BRAIN_RE.finditer(out)}
    return ids.pop() if len(ids) == 1 else ""


def _agy_conversations(windows: list[dict]) -> None:
    """Fill resume_id for agy windows: first from the brain folder the process has open, else from agy's
    history.jsonl (workspace + time; two agy windows in one folder are ambiguous there and stay without id)."""
    agy = [w for w in windows if w["kind"] == "agy"]
    for w in agy:
        if w.get("_pid"):
            w["resume_id"] = _agy_open_conversation(w["_pid"])
    agy = [w for w in agy if not w.get("resume_id")]
    if not agy:
        return
    try:
        with AGY_HISTORY.open("rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 2_000_000))
            tail = fh.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return
    latest: dict[str, tuple[float, str]] = {}
    for line in tail:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        cid, ws = str(d.get("conversationId") or ""), str(d.get("workspace") or "")
        try:
            ts = float(d.get("timestamp") or 0) / 1000.0
        except (TypeError, ValueError):
            continue
        if UUID_RE.fullmatch(cid) and ws:
            latest.setdefault(ws, (0.0, ""))
            if ts >= latest[ws][0]:
                latest[ws] = (ts, cid)
    by_cwd: dict[str, int] = {}
    for w in agy:
        by_cwd[w["cwd"]] = by_cwd.get(w["cwd"], 0) + 1
    for w in agy:
        ts, cid = latest.get(w["cwd"], (0.0, ""))
        if cid and by_cwd[w["cwd"]] == 1 and ts >= w.get("_started", 0) - 5:
            w["resume_id"] = cid


def take_snapshot(backend) -> dict:
    """Describe every live tmux window (hub views excluded)."""
    live = backend._live_tmux_windows()
    accounts = backend._claude_accounts({i.get("pane_pid", 0) for i in live.values()})
    children, info = _process_table()
    reg = backend._load_json(backend.cfg.registry_path)
    managed_by_wid = {m.get("window_id"): n for n, m in reg.items() if isinstance(m, dict) and m.get("window_id")}
    grants = backend._talk_grants(set(live))
    autorename = _automatic_rename(backend)
    deny_file = backend.cfg.state_dir / "claude-deny-settings.json"
    windows: list[dict] = []
    for wid, i in sorted(live.items(), key=lambda kv: (kv[1]["project"], kv[1]["window_index"])):
        pp = i.get("pane_pid", 0)
        apid, comm = _find_agent(pp, children, info)
        w = {
            "project": i["project"],
            "window": i["window"],
            "index": i["window_index"],
            "window_id": wid,
            "cwd": i["cwd"],
            "title": i.get("title", ""),
            "kind": comm or ("shell" if backend._guess_profile(i["current_command"]) == "shell" else "other"),
            "command": "" if comm else os.path.basename(i["current_command"] or "")[:40],
            "account": "",
            "resume_id": "",
            "flags": [],
            "managed_name": managed_by_wid.get(wid, ""),
            "talk": wid in grants,
            "automatic_rename": autorename.get(wid, False),
            "_started": info.get(apid, ("", 0.0))[1] if apid else 0.0,
            "_pid": apid,
        }
        if comm == "claude":
            w["account"] = accounts.get(pp, "claude")
            w["resume_id"] = _claude_session(apid, w["account"])
            w["flags"] = _claude_flags(apid, deny_file)
        elif comm == "codex":
            w["resume_id"] = _codex_session(apid, i["cwd"], w["_started"])
        windows.append(w)
    _agy_conversations(windows)
    for w in windows:
        w.pop("_started", None)
        w.pop("_pid", None)
    return {
        "version": SNAP_VERSION,
        "taken_at": time.time(),
        "server_start": server_start(backend),
        "windows": windows,
    }


def _automatic_rename(backend) -> dict[str, bool]:
    proc = backend._run_tmux(["list-windows", "-a", "-F", "#{window_id}\t#{automatic-rename}"], check=False)
    out: dict[str, bool] = {}
    if proc.returncode == 0:
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            wid, _, val = line.partition("\t")
            out[wid] = val.strip() == "1"
    return out


def server_start(backend) -> int:
    proc = backend._run_tmux(["list-sessions", "-F", "#{start_time}"], check=False)
    if proc.returncode != 0:
        return 0
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        if line.strip().isdigit():
            return int(line.strip())
    return 0


def resume_command(w: dict, shared_history: bool) -> tuple[str, bool]:
    """(command to type, submit?) for one snapshot window. Shell windows return ('', False)."""
    kind, rid = w.get("kind"), w.get("resume_id", "")
    rid = rid if UUID_RE.fullmatch(rid or "") else ""
    if kind == "claude":
        acct = w.get("account") or "claude"
        flags = " ".join(shlex.quote(f) for f in w.get("flags") or [])
        if acct == "claude" and shared_history:
            acct = "claude-fc"   # ~/.claude merged into conta1 by claude-share-sessions.sh
        if acct in ("claude-fc", "claude-pop"):
            base = f"CLAUDE_CONFIG_DIR=$HOME/{CLAUDE_DIRS[acct].name} claude"
        else:
            base = "command claude"   # plain ~/.claude history not shared yet: resume where it lives
        if rid:
            return f"{base} --resume {rid}{(' ' + flags) if flags else ''}", True
        return f"{base}{(' ' + flags) if flags else ''} --continue", False
    if kind == "codex":
        return (f"codex resume --no-daemon {rid}", True) if rid else ("codex resume --no-daemon --last", False)
    if kind == "agy":
        return (f"agy --conversation {rid}", True) if rid else ("agy --continue", False)
    return "", False


def _shared_history() -> bool:
    return (HOME / ".claude" / "projects").is_symlink()


def restore(backend, snap: dict, *, dry_run: bool = False) -> dict:
    """Recreate the snapshot's windows missing from the live server. Returns a summary."""
    backend.require_server()
    live = backend._live_tmux_windows()
    present: dict[tuple[str, str], int] = {}
    for i in live.values():
        present[(i["project"], i["window"])] = present.get((i["project"], i["window"]), 0) + 1
    projects = {i["project"] for i in live.values()}
    shared = _shared_history()
    shell = os.environ.get("SHELL", "/bin/zsh")
    reg_updates: dict[str, str] = {}
    talk_new: list[str] = []
    fav_moves: dict[str, str] = {}
    done: list[dict] = []
    skipped: list[str] = []
    for w in snap.get("windows") or []:
        proj, win = str(w.get("project") or ""), str(w.get("window") or "")
        if not proj or not win or proj.startswith("ah-view-"):
            continue
        cmd, submit = resume_command(w, shared)
        # a window already there under that name (one per copy: two `zsh` windows need two) is kept
        # as is; only the missing ones are created. The `tmux new -s supa` bootstrap window counts.
        if present.get((proj, win), 0) > 0:
            present[(proj, win)] -= 1
            skipped.append(f"{proj}:{win}")
            continue
        cwd = str(w.get("cwd") or "")
        try:
            cwd = backend.check_dir_in_server(cwd) if cwd else str(HOME)
        except Exception:  # noqa: BLE001
            cwd = str(HOME)
        item = {"name": f"{proj}:{win}", "kind": w.get("kind"), "command": cmd, "submitted": bool(cmd and submit)}
        if dry_run:
            done.append(item)
            continue
        env = ["-e", f"AGENT_HUB_SESSION={w['managed_name']}"] if w.get("managed_name") else []
        if proj in projects:
            args = ["new-window", "-d", "-P", "-F", "#{window_id}", "-t", f"{proj}:", "-n", win, "-c", cwd, *env, shell, "-l"]
        else:
            args = ["new-session", "-d", "-P", "-F", "#{window_id}", "-s", proj, "-n", win, "-c", cwd, *env, shell, "-l"]
        proc = backend._run_tmux(args, check=False)
        wid = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
        if proc.returncode != 0 or not re.fullmatch(r"@\d+", wid):
            item["error"] = (proc.stderr or b"").decode("utf-8", errors="replace").strip()[:200] or "tmux failed"
            done.append(item)
            continue
        projects.add(proj)
        if w.get("automatic_rename"):
            backend._run_tmux(["set-window-option", "-t", wid, "automatic-rename", "on"], check=False)
        if cmd:
            backend._run_tmux(["send-keys", "-t", wid, "-l", cmd], check=False)
            if submit:
                backend._run_tmux(["send-keys", "-t", wid, "Enter"], check=False)
        if w.get("managed_name"):
            reg_updates[w["managed_name"]] = wid
        if w.get("talk"):
            talk_new.append(wid)
        if w.get("window_id"):
            fav_moves[w["window_id"]] = wid
        item["window_id"] = wid
        done.append(item)
    if not dry_run and fav_moves:
        try:
            from .board import Board
            Board(backend).remap(fav_moves)
        except Exception:  # noqa: BLE001 - an orphaned claim only expires; never block the restore
            pass
        try:
            backend.remap_favorites(fav_moves)
            backend.remap_order(fav_moves)
        except Exception:  # noqa: BLE001 - stars are cosmetic; the name/cwd match is the fallback
            pass
    if not dry_run and (reg_updates or talk_new):
        with backend._locked():
            if reg_updates:
                reg = backend._load_json(backend.cfg.registry_path)
                for name, wid in reg_updates.items():
                    if isinstance(reg.get(name), dict):
                        reg[name]["window_id"] = wid
                backend._save_json(backend.cfg.registry_path, reg)
            if talk_new:
                grants = backend._load_json(backend._talk_path)
                for wid in talk_new:
                    grants[wid] = {"at": time.time()}
                backend._save_json(backend._talk_path, grants)
    return {"restored": done, "skipped": skipped, "from_snapshot": snap.get("taken_at"), "at": time.time(), "dry_run": dry_run}


def tick(backend) -> dict | None:
    """One hub cycle: restore once for a new tmux server, then write a fresh snapshot."""
    if not backend.server_running():
        return None
    p = _paths(backend.cfg.state_dir)
    ss = server_start(backend)
    if not ss:
        return None
    snap = _load(p["snap"])
    result = None
    if snap and snap.get("server_start") and snap["server_start"] != ss:
        _save(p["prev"], snap)
        marker = _load(p["done"])
        if marker.get("server_start") != ss:
            if p["off"].exists():
                result = {"restored": [], "skipped": [], "disabled": True, "at": time.time()}
            else:
                result = restore(backend, snap)
            result["server_start"] = ss
            _save(p["done"], result)
            logger.warning("tmux server restarted: restored %d windows from the snapshot of %s",
                           len([r for r in result["restored"] if "error" not in r]), snap.get("taken_at"))
    _save(p["snap"], take_snapshot(backend))
    return result


def status(backend) -> dict:
    p = _paths(backend.cfg.state_dir)
    snap, prev, done = _load(p["snap"]), _load(p["prev"]), _load(p["done"])
    counts: dict[str, int] = {}
    for w in snap.get("windows") or []:
        counts[w.get("kind", "?")] = counts.get(w.get("kind", "?"), 0) + 1
    resumable = sum(1 for w in snap.get("windows") or [] if w.get("resume_id"))
    agents = sum(1 for w in snap.get("windows") or [] if w.get("kind") in AGENT_COMMS)
    return {
        "auto": not p["off"].exists(),
        "snapshot_at": snap.get("taken_at"),
        "windows": len(snap.get("windows") or []),
        "kinds": counts,
        "agents": agents,
        "agents_resumable": resumable,
        "prev_snapshot_at": prev.get("taken_at"),
        "prev_windows": len(prev.get("windows") or []),
        "last_restore": done or None,
    }


def restore_previous(backend) -> dict:
    """Operator button: restore the missing windows of the previous tmux server's last snapshot."""
    p = _paths(backend.cfg.state_dir)
    prev = _load(p["prev"])
    if not prev.get("windows"):
        raise ValueError("não há fotografia de um arranque anterior do tmux")
    result = restore(backend, prev)
    result["manual"] = True
    _save(p["done"], {**result, "server_start": server_start(backend)})
    return result


# ── last interaction per window (sort "Recentes" in the UI) ─────────────────
# tmux's window_activity moves on every redraw (claude repaints its status line), so it says nothing
# about when the conversation last moved. The conversation file's mtime does: claude's
# projects/*/<sessionId>.jsonl, agy's conversations/<id>.db, codex's rollout file. Shells keep tmux's.

_INTER_CACHE: dict = {"t": 0.0, "data": {}, "paths": {}, "claude": {}}


def _claude_last_message(p: Path) -> float:
    """Timestamp of the last user/assistant entry of a claude .jsonl. Claude also appends metadata
    lines with no time (bridge-session, system...), so the file's mtime overstates activity."""
    try:
        st = p.stat()
    except OSError:
        return 0.0
    memo = _INTER_CACHE["claude"]
    key = str(p)
    if key in memo and memo[key][0] == (st.st_mtime, st.st_size):
        return memo[key][1]
    best = 0.0
    try:
        with p.open("rb") as fh:
            for back in (65536, 1048576, 8388608):
                fh.seek(max(0, st.st_size - back))
                lines = fh.read().splitlines()
                for line in reversed(lines[1:] if st.st_size > back else lines):
                    if b'"type":"user"' not in line and b'"type":"assistant"' not in line:
                        continue
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue
                    if d.get("type") in ("user", "assistant") and d.get("timestamp"):
                        try:
                            best = time.mktime(time.strptime(d["timestamp"][:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
                        except (ValueError, TypeError):
                            continue
                        break
                if best or st.st_size <= back:
                    break
    except OSError:
        return 0.0
    memo[key] = ((st.st_mtime, st.st_size), best)
    return best


def _conv_path(kind: str, rid: str, account: str = "") -> Path | None:
    key = f"{kind}:{rid}"
    paths = _INTER_CACHE["paths"]
    if key in paths and paths[key].exists():
        return paths[key]
    found: Path | None = None
    if kind == "claude":
        for acct in [account] + [a for a in CLAUDE_DIRS if a != account]:
            d = CLAUDE_DIRS.get(acct)
            if d is None:
                continue
            hits = list((d / "projects").glob(f"*/{rid}.jsonl"))
            if hits:
                found = hits[0]
                break
    elif kind == "agy":
        p = AGY_HISTORY.parent / "conversations" / f"{rid}.db"
        found = p if p.exists() else None
    elif kind == "codex":
        hits = list(CODEX_SESSIONS.glob(f"*/*/*/rollout-*{rid}.jsonl"))
        found = hits[0] if hits else None
    if found is not None:
        paths[key] = found
    return found


def last_interactions(backend, live: dict, accounts: dict[int, str], ttl: float = 15.0) -> dict[str, float]:
    """window id -> epoch of the last message in its agent's conversation (missing = unknown)."""
    now = time.time()
    if now - _INTER_CACHE["t"] < ttl and set(_INTER_CACHE["data"]) <= set(live):
        return _INTER_CACHE["data"]
    children, info = _process_table()
    out: dict[str, float] = {}
    agy_ws: list[dict] = []
    for wid, i in live.items():
        pp = i.get("pane_pid", 0)
        apid, comm = _find_agent(pp, children, info)
        rid, acct = "", ""
        if comm == "claude":
            acct = accounts.get(pp, "claude")
            rid = _claude_session(apid, acct)
        elif comm == "codex":
            rid = _codex_session(apid, i["cwd"], info.get(apid, ("", 0.0))[1])
        elif comm == "agy":
            agy_ws.append({"wid": wid, "kind": "agy", "cwd": i["cwd"], "_started": info.get(apid, ("", 0.0))[1], "resume_id": ""})
            continue
        if rid:
            p = _conv_path(comm, rid, acct)
            try:
                if p is not None:
                    t = _claude_last_message(p) if comm == "claude" else p.stat().st_mtime
                    if t:
                        out[wid] = t
            except OSError:
                pass
    if agy_ws:
        _agy_conversations(agy_ws)
        for w in agy_ws:
            p = _conv_path("agy", w["resume_id"]) if w["resume_id"] else None
            try:
                if p is not None:
                    out[w["wid"]] = p.stat().st_mtime
            except OSError:
                pass
    _INTER_CACHE["t"], _INTER_CACHE["data"] = now, out
    return out
