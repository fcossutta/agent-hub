"""Configuration, fixed agent profiles, worktree confinement, and fail-closed security guardrails.

Round 3 (Claude Code, 2026-12-17): the hub listens on 127.0.0.1 only and is reached through the
a Caddy gateway as https://<public host> (AGENT_HUB_PUBLIC_HOST). Caddy terminates TLS, accepts only tailnet clients,
and passes the real client address plus a shared secret; the hub then identifies the person with
`tailscale whois <client ip>` (see web_server.py). There is no token login any more.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re

# `project:agent` (e.g. `supa:claude`) or a standalone name. A letter first (tmux reads an all-digit
# target as a window INDEX) and no `.` (tmux rewrites it in session names and uses it for panes).
SESSION_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,31}(:[a-zA-Z][a-zA-Z0-9_-]{0,31})?$")
SPEC_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,159}\.md$")
TMUX_VIEW_PREFIX = "ah-view-"
VALID_PROFILES = ("claude-fc", "claude-pop", "codex", "agy", "local")
# Profiles an agent may start through MCP (only when AGENT_HUB_ALLOW_SPAWN=1): sandboxed ones only.
SPAWNABLE_BY_AGENTS = ("codex", "local")
# Sender labels allowed besides managed sessions (the local runner's own notes).
SYSTEM_SENDERS = ("local-runner",)
PUBLIC_HOST = (os.environ.get("AGENT_HUB_PUBLIC_HOST") or "hub.example.com").strip().lower()
# Folder of the Caddy gateway config (it holds the shared secret): agents started by the hub may not touch it.
GATEWAY_DIR = (os.environ.get("AGENT_HUB_GATEWAY_DIR") or "~/Services/gateway").rstrip("/")


def split_target(name: str) -> tuple[str, str]:
    """Split validated `project:window` into (project, window); standalone `x` -> (x, x)."""
    clean = validate_session_name(name)
    if ":" in clean:
        proj, win = clean.split(":", 1)
        return proj, win
    return clean, clean


def safe_file_key(name: str) -> str:
    """Collision-free inbox file key: a digest of the exact name (macOS paths are case-insensitive, and
    'a:b' vs 'a__b' used to share a file)."""
    import hashlib
    return hashlib.sha256(validate_session_name(name).encode("utf-8")).hexdigest()[:32]


# N2 side doors for claude-fc / claude-pop sessions started by the hub (passed with --settings).
# These are a speed bump against an agent that follows its permission rules, not an OS boundary:
# every hub session runs as the same macOS user (see the threat model in the spec, §11).
CLAUDE_DENY_RULES = [
    "Bash(*tmux*)",
    "Bash(*agent-hub*)",
    "Bash(*agent_hub*)",
    "Bash(*8765*)",
    f"Bash(*{PUBLIC_HOST}*)",
    "Bash(*.agent-hub*)",
    "Bash(*gateway.secret*)",
    "Bash(*hub-gateway.caddy*)",
    "Read(~/.agent-hub/**)",
    "Edit(~/.agent-hub/**)",
    "Write(~/.agent-hub/**)",
    "Read(~/Services/agent-hub/**)",
    "Edit(~/Services/agent-hub/**)",
    "Write(~/Services/agent-hub/**)",
    f"Read({GATEWAY_DIR}/**)",
    f"Edit({GATEWAY_DIR}/**)",
    f"Write({GATEWAY_DIR}/**)",
]

# §9 local model, through the gpu-gate relay (Caddy 127.0.0.1:18181 -> forward_auth gpu-gate -> oMLX :8081):
# the gate refuses generation with 503 while another model task holds the GPU.
OMLX_BASE_URL = "http://127.0.0.1:18181/v1"
OMLX_MODEL = "qwen4-35b"


def claude_deny_settings_payload() -> dict:
    return {"permissions": {"deny": list(CLAUDE_DENY_RULES)}}


def ensure_claude_deny_file(state_dir: Path) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    p = state_dir / "claude-deny-settings.json"
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(claude_deny_settings_payload(), indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    return p


def local_codex_argv(
    *,
    exec_mode: bool = False,
    base_url: str = OMLX_BASE_URL,
    model: str = OMLX_MODEL,
) -> list[str]:
    """Build exact argv for Codex CLI talking to the local model in a workspace-write sandbox."""
    argv = ["codex"]
    if exec_mode:
        argv.append("exec")
    argv += [
        "-c",
        "model_provider=omlx",
        "-c",
        f'model_providers.omlx={{name="omlx",base_url="{base_url}",wire_api="chat"}}',
        "-m",
        model,
        "--sandbox",
        "workspace-write",
    ]
    return argv


def profile_command(
    profile: str,
    *,
    remote_control: bool = False,
    deny_settings_path: Path | None = None,
    omlx_url: str = OMLX_BASE_URL,
    omlx_model: str = OMLX_MODEL,
) -> str:
    """Return the fixed command for an allowed agent profile."""
    import shlex

    p = validate_profile(profile)
    if p in ("claude-fc", "claude-pop"):
        cfg_dir = "$HOME/.claude-conta1" if p == "claude-fc" else "$HOME/.claude-conta2"
        sub = " remote-control" if remote_control else ""
        settings_flag = f" --settings {shlex.quote(str(deny_settings_path))}" if deny_settings_path else ""
        return f'CLAUDE_CONFIG_DIR="{cfg_dir}" claude{sub}{settings_flag}'
    if p == "codex":
        # --no-daemon: the shared codex app-server runs MCP servers for every codex at once, with the
        # environment of whatever window started it, so the hub would see the wrong sender (12-18)
        return "codex --no-daemon --sandbox workspace-write"
    if p == "agy":
        # TRUSTED, UNBOUNDED profile: agy has no sandbox. Only the operator starts it (never via MCP).
        return "agy"
    if p == "local":
        return " ".join(shlex.quote(a) for a in local_codex_argv(exec_mode=False, base_url=omlx_url, model=omlx_model))
    raise ValueError(f"unsupported profile: {p!r}")


def validate_session_name(name: str) -> str:
    s = (name or "").strip()
    if not SESSION_NAME_RE.fullmatch(s):
        raise ValueError(
            f"invalid session name {name!r}: must match {SESSION_NAME_RE.pattern}"
        )
    return s


def validate_profile(profile: str) -> str:
    p = (profile or "").strip().lower()
    if p not in VALID_PROFILES:
        raise ValueError(
            f"invalid profile {profile!r}: must be one of {', '.join(VALID_PROFILES)}"
        )
    return p


def validate_cwd_syntax(cwd: str | None, fallback: str) -> str:
    """Absolute, normalised path; no filesystem access (the launchd hub may not stat ~/Documents:
    macOS TCC would hang it). Existence is checked inside the tmux server (TmuxBackend)."""
    raw = (cwd or fallback or "").strip()
    if raw.startswith("~/"):
        raw = str(Path.home() / raw[2:])
    if not raw.startswith("/") or "\x00" in raw or "\n" in raw:
        raise ValueError(f"cwd must be an absolute path: {raw!r}")
    return os.path.normpath(raw)


def validate_cwd(cwd: str | None, fallback: str) -> str:
    p = Path(cwd or fallback).expanduser().resolve()
    if not p.is_dir():
        raise ValueError(f"cwd does not exist or is not a directory: {p}")
    return str(p)


def validate_local_worktree(cwd: str, work_dir: Path) -> str:
    """§9 item 2: `local` profile may ONLY operate inside a worktree under `work_dir`."""
    root = work_dir.expanduser().resolve()
    target = Path(cwd).expanduser().resolve()
    if not target.is_dir():
        raise ValueError(f"local worktree does not exist: {target}")
    if target == root or not target.is_relative_to(root):
        raise ValueError(
            f"local profile forbidden outside worktree root {root} (got {target}); "
            "never allow writes to live repo, /opt, or ~/.claude*"
        )
    return str(target)


def under_root(path: str, root: Path) -> bool:
    """Pure-path containment (no filesystem access): `path` strictly inside `root`."""
    p = Path(os.path.normpath(path))
    r = Path(os.path.normpath(str(root.expanduser())))
    return p != r and p.is_relative_to(r)


@dataclass(frozen=True)
class HubConfig:
    state_dir: Path
    specs_dir: Path
    default_cwd: str
    work_dir: Path | None = None
    omlx_url: str = OMLX_BASE_URL
    omlx_model: str = OMLX_MODEL
    tmux_socket: str | None = None
    host: str = "127.0.0.1"
    port: int = 8765
    public_host: str = PUBLIC_HOST
    # Operator Tailscale logins, checked with `tailscale whois` of the client address Caddy reports.
    allowed_logins: tuple[str, ...] = ()
    # The Mac's own tailnet IPs (always refused). Auto-detected at `serve` start and merged in.
    self_tailnet_ips: tuple[str, ...] = ()
    # Shared secret Caddy adds as X-Hub-Gateway; read from this file (0600) at start.
    gateway_secret_file: Path | None = None
    drops_dir: Path | None = None
    max_message_bytes: int = 32_768
    max_hops: int = 6
    global_window_s: float = 60.0
    global_max_sends: int = 12
    pair_window_s: float = 600.0
    rate_limit_s: float = 3.0
    allow_spawn: bool = False
    local_lock_wait_s: float = 1800.0

    @property
    def effective_work_dir(self) -> Path:
        return self.work_dir if self.work_dir is not None else (Path.home() / "Services" / "agent-hub" / "work")

    @property
    def effective_gateway_secret_file(self) -> Path:
        return self.gateway_secret_file if self.gateway_secret_file is not None else (self.state_dir / "gateway.secret")

    @property
    def effective_drops_dir(self) -> Path:
        # outside ~/.agent-hub: hub-started claude sessions are denied Read on ~/.agent-hub/**,
        # and they must be able to open a dropped image
        return self.drops_dir if self.drops_dir is not None else (Path.home() / ".cache" / "agent-hub-drops")

    @property
    def registry_path(self) -> Path:
        return self.state_dir / "sessions.json"

    @property
    def threads_path(self) -> Path:
        return self.state_dir / "threads.json"

    @property
    def inbox_dir(self) -> Path:
        return self.state_dir / "inbox"

    @property
    def diffs_dir(self) -> Path:
        return self.state_dir / "diffs"

    @property
    def bus_log_path(self) -> Path:
        return self.state_dir / "bus.jsonl"

    @property
    def pause_file(self) -> Path:
        return self.state_dir / "PAUSE_BUS"

    @property
    def lock_path(self) -> Path:
        return self.state_dir / ".lock"

    @property
    def local_lock_path(self) -> Path:
        return self.state_dir / ".local-exec.lock"

    def auth_configured(self) -> bool:
        return bool(self.allowed_logins)

    def effective_origins(self) -> frozenset[str]:
        return frozenset({f"https://{self.public_host}"})

    def ensure_dirs(self) -> None:
        for d in (self.state_dir, self.inbox_dir, self.diffs_dir):
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "HubConfig":
        e = os.environ if env is None else env
        repo_root = Path(__file__).resolve().parents[2]
        state_dir = Path(e.get("AGENT_HUB_STATE_DIR") or (Path.home() / ".agent-hub")).expanduser()
        specs_dir = Path(e.get("AGENT_HUB_SPECS_DIR") or (repo_root / "specs")).expanduser()
        work_dir = Path(
            e.get("AGENT_HUB_WORK_DIR") or (Path.home() / "Services" / "agent-hub" / "work")
        ).expanduser()
        default_cwd = e.get("AGENT_HUB_DEFAULT_CWD") or str(repo_root)
        logins = tuple(
            x.strip().lower()
            for x in (e.get("AGENT_HUB_ALLOWED_LOGINS") or "").split(",")
            if x.strip()
        )
        self_ips = tuple(
            x.strip()
            for x in (e.get("AGENT_HUB_SELF_TAILNET_IPS") or "").split(",")
            if x.strip()
        )
        secret_file = (e.get("AGENT_HUB_GATEWAY_SECRET_FILE") or "").strip()
        return cls(
            state_dir=state_dir,
            specs_dir=specs_dir,
            default_cwd=default_cwd,
            work_dir=work_dir,
            omlx_url=(e.get("AGENT_HUB_OMLX_URL") or OMLX_BASE_URL).strip(),
            omlx_model=(e.get("AGENT_HUB_OMLX_MODEL") or OMLX_MODEL).strip(),
            tmux_socket=(e.get("AGENT_HUB_TMUX_SOCKET") or "").strip() or None,
            host=(e.get("AGENT_HUB_HOST") or "127.0.0.1").strip(),
            port=int(e.get("AGENT_HUB_PORT") or 8765),
            public_host=(e.get("AGENT_HUB_PUBLIC_HOST") or PUBLIC_HOST).strip().lower(),
            allowed_logins=logins,
            self_tailnet_ips=self_ips,
            gateway_secret_file=Path(secret_file).expanduser() if secret_file else None,
            max_message_bytes=int(e.get("AGENT_HUB_MAX_MSG_BYTES") or 32_768),
            max_hops=int(e.get("AGENT_HUB_MAX_HOPS") or 6),
            global_window_s=float(e.get("AGENT_HUB_GLOBAL_WINDOW_S") or 60.0),
            global_max_sends=int(e.get("AGENT_HUB_GLOBAL_MAX_SENDS") or 12),
            pair_window_s=float(e.get("AGENT_HUB_PAIR_WINDOW_S") or 600.0),
            rate_limit_s=float(e.get("AGENT_HUB_RATE_LIMIT_S") or 3.0),
            allow_spawn=(e.get("AGENT_HUB_ALLOW_SPAWN", "0").strip().lower() in ("1", "true")),
            local_lock_wait_s=float(e.get("AGENT_HUB_LOCAL_LOCK_WAIT_S") or 1800.0),
        )
