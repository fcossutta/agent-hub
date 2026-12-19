"""Unified CLI for Agent Hub (`serve`, `mcp`, `local exec`, and TTY-gated operator commands)."""
from __future__ import annotations

import argparse
import asyncio
from dataclasses import replace
import json
import logging
import sys

from .config import HubConfig, VALID_PROFILES
from .local_runner import run_local_exec
from .mcp_server import run_mcp
from .tmux_backend import BusError, TmuxBackend
from .web_server import AgentHubServer


def _require_interactive_tty(cmd: str, *, confirm_prompt: str | None = None, yes: bool = False) -> None:
    """N2 speed bump, NOT a security boundary: an agent can fake a TTY (`script`, `pty.spawn`).
    It stops accidental non-interactive use; the real boundaries are listed in the spec §11."""
    if not sys.stdin.isatty():
        raise BusError(
            f"'{cmd}' requires an interactive TTY (non-interactive agent calls are forbidden)"
        )
    if confirm_prompt and not yes:
        ans = input(f"{confirm_prompt} [y/N]: ").strip().lower()
        if ans not in ("y", "yes"):
            raise BusError("aborted by operator")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-hub",
        description="Unified CLI & Tailscale UI for claude-fc / claude-pop / codex / agy / local",
    )
    parser.add_argument("--socket", help="Optional isolated tmux socket (-L)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Run the dashboard on 127.0.0.1 (reached via Caddy as the public host)")
    p_serve.add_argument("--port", type=int, help="Bind port (default 8765)")

    p_mcp = sub.add_parser("mcp", help="Run MCP JSON-RPC 2.0 server over stdio")
    p_mcp.add_argument("--sender", default="agent", help="Fallback sender label if AGENT_HUB_SESSION is unset")

    # §9 item 3: One-shot local oMLX helper (non-interactive, `< /dev/null` friendly)
    p_local = sub.add_parser("local", help="Local oMLX coding helper (sandboxed worktree)")
    local_sub = p_local.add_subparsers(dest="local_cmd", required=True)
    p_lexec = local_sub.add_parser("exec", help="Run one bounded coding task in a worktree under GPU lock")
    p_lexec.add_argument("--worktree", required=True, help="Git worktree strictly under AGENT_HUB_WORK_DIR")
    p_lexec.add_argument("--task-file", required=True, help="Path to task prompt file")
    p_lexec.add_argument("--timeout", type=int, default=900, help="Timeout in seconds (default 900)")
    p_lexec.add_argument("--notify-session", help="Optional session name to notify via inbox with diff path")

    sub.add_parser("list", help="List live sessions")

    p_new = sub.add_parser("new", help="Operator (TTY): create a new named agent session")
    p_new.add_argument("name", help="Session name")
    p_new.add_argument("--profile", choices=VALID_PROFILES, required=True)
    p_new.add_argument("--cwd", help="Working directory (required under work_dir for profile=local)")
    p_new.add_argument("--rc", action="store_true", help="Enable Claude Remote Control (claude-fc/claude-pop)")
    p_new.add_argument("--readable", action="store_true", help="Opt-in: allow other agents to read_session")

    p_inbox = sub.add_parser("inbox", help="Read a session's inbox")
    p_inbox.add_argument("name", help="Session name")
    p_inbox.add_argument("--all", action="store_true", help="Include already-read messages")

    p_deliver = sub.add_parser("deliver", help="Operator (TTY): deliver an inbox message into PTY")
    p_deliver.add_argument("name", help="Target session name")
    p_deliver.add_argument("msg_id", help="Inbox message ID")
    p_deliver.add_argument("--yes", action="store_true", help="Skip confirmation prompt (still requires TTY)")

    p_send = sub.add_parser("send", help="Operator (TTY): paste a message into a session PTY")
    p_send.add_argument("name", help="Target session name")
    p_send.add_argument("message", help="Message text")
    p_send.add_argument("--no-submit", action="store_true")
    p_send.add_argument("--yes", action="store_true", help="Skip confirmation prompt (still requires TTY)")

    p_read = sub.add_parser("read", help="Read recent output of a session (operator)")
    p_read.add_argument("name")
    p_read.add_argument("--lines", type=int, default=80)

    p_kill = sub.add_parser("kill", help="Operator (TTY): kill a session")
    p_kill.add_argument("name")
    p_kill.add_argument("--yes", action="store_true", help="Skip confirmation prompt (still requires TTY)")

    p_rest = sub.add_parser("restore", help="Snapshot/restore of tmux windows (status by default)")
    p_rest.add_argument("action", nargs="?", choices=("status", "snapshot", "dry-run", "previous"), default="status")

    sub.add_parser("pause", help="Operator (TTY): pause autonomous agent-to-agent inbox bus")
    sub.add_parser("resume", help="Operator (TTY): resume autonomous agent-to-agent inbox bus")

    args = parser.parse_args(argv)
    cfg = HubConfig.from_env()
    if args.socket:
        cfg = replace(cfg, tmux_socket=args.socket)

    if args.cmd == "mcp":
        return run_mcp(cfg, sender=args.sender)

    if args.cmd == "serve":
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(name)s] %(message)s")
        if args.port:
            cfg = replace(cfg, port=args.port)
        srv = AgentHubServer(cfg)
        try:
            asyncio.run(srv.serve_forever())
        except KeyboardInterrupt:
            return 0
        return 0

    backend = TmuxBackend(cfg)
    if args.cmd == "restore":
        from . import restore as rst
        if args.action == "status":
            out = rst.status(backend)
        elif args.action == "snapshot":
            out = rst.take_snapshot(backend)
        elif args.action == "dry-run":
            prev = rst._load(rst._paths(cfg.state_dir)["prev"]) or rst._load(rst._paths(cfg.state_dir)["snap"])
            out = rst.restore(backend, prev, dry_run=True)
        else:
            out = rst.restore_previous(backend)
        print(json.dumps(out, indent=1, ensure_ascii=False))
        return 0
    try:
        if args.cmd == "local" and args.local_cmd == "exec":
            res = run_local_exec(
                cfg,
                worktree=args.worktree,
                task_file=args.task_file,
                timeout=args.timeout,
                notify_session=args.notify_session,
                backend=backend,
            )
            print(json.dumps(res, indent=2))
            return 0 if res["ok"] else 1

        if args.cmd == "list":
            out = {"paused": backend.is_paused(), "sessions": [s.to_dict() for s in backend.list_sessions()]}
            print(json.dumps(out, indent=2))
            return 0
        if args.cmd == "inbox":
            _require_interactive_tty("inbox")
            msgs = backend.read_inbox(args.name, unread_only=not args.all, mark_read=False)
            print(json.dumps({"session": args.name, "messages": msgs}, indent=2))
            return 0
        if args.cmd == "read":
            _require_interactive_tty("read")
            print(backend.read_session(args.name, lines=args.lines, as_agent=False))
            return 0

        # N2: All state-changing operator CLI commands require an interactive TTY.
        if args.cmd == "new":
            _require_interactive_tty("new")
            s = backend.create_session(
                args.name,
                profile=args.profile,
                cwd=args.cwd,
                remote_control=args.rc,
                readable_by_agents=args.readable,
            )
            print(json.dumps(s.to_dict(), indent=2))
            return 0
        if args.cmd == "deliver":
            _require_interactive_tty("deliver", confirm_prompt=f"Deliver {args.msg_id} to {args.name} PTY?", yes=args.yes)
            ev = backend.deliver_inbox_to_pty(args.name, args.msg_id)
            print(json.dumps(ev, indent=2))
            return 0
        if args.cmd == "send":
            _require_interactive_tty("send", confirm_prompt=f"Paste message into {args.name} PTY?", yes=args.yes)
            ev = backend.human_send_to_pty(args.name, args.message, submit=not args.no_submit)
            print(json.dumps(ev, indent=2))
            return 0
        if args.cmd == "kill":
            _require_interactive_tty("kill", confirm_prompt=f"Kill session {args.name}?", yes=args.yes)
            backend.kill_session(args.name)
            print(f"killed {args.name}")
            return 0
        if args.cmd == "pause":
            _require_interactive_tty("pause")
            backend.pause_bus("cli")
            print("agent-bus PAUSED")
            return 0
        if args.cmd == "resume":
            _require_interactive_tty("resume")
            backend.resume_bus()
            print("agent-bus RESUMED")
            return 0
    except (BusError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
