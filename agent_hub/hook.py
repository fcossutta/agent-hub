"""Claude Code hook for the agent hub (12-19 operator OK): tells the hub at once that an agent in a tmux
pane asks for approval (PermissionRequest, also AskUserQuestion) or finished a turn (Stop).

Run as `python3 -I -S hook.py <Event>` with the hook JSON on stdin. Notify-only: it never prints, never
blocks, always exits 0, and does nothing outside tmux. It keeps the minimum: event, pane, time, tool and a
short description of the request (never the prompt text). One file per pane, overwritten, mode 0600.
The hub trusts it only as a hint: the agent's screen stays the authority for "still waiting".
"""
import json
import os
import sys
import time

MAX_TEXT = 400


def describe(tool: str, inp: dict) -> tuple[str, str]:
    """(kind, text) for a permission request."""
    if not isinstance(inp, dict):
        return "permission", ""
    if tool == "AskUserQuestion":
        qs = inp.get("questions") or []
        q = qs[0].get("question", "") if qs and isinstance(qs[0], dict) else ""
        return "question", str(q)
    if tool == "Bash":
        return "permission", str(inp.get("command", ""))
    for k in ("file_path", "notebook_path", "path", "url", "pattern"):
        if inp.get(k):
            return "permission", str(inp[k])
    return "permission", ""


def main() -> None:
    pane = os.environ.get("TMUX_PANE", "")
    if not pane.startswith("%") or not pane[1:].isdigit():
        return
    ev = sys.argv[1] if len(sys.argv) > 1 else ""
    if ev not in ("PermissionRequest", "Stop"):
        return
    try:
        data = json.loads(sys.stdin.read(2_000_000) or "{}")
    except ValueError:
        data = {}
    rec = {"ev": ev, "pane": pane, "t": round(time.time(), 3), "sid": str(data.get("session_id", ""))[:64]}
    if ev == "PermissionRequest":
        tool = str(data.get("tool_name", ""))[:80]
        kind, text = describe(tool, data.get("tool_input") or {})
        rec.update(tool=tool, kind=kind, text=" ".join(text.split())[:MAX_TEXT])
    state = os.environ.get("AGENT_HUB_STATE_DIR") or os.path.join(os.path.expanduser("~"), ".agent-hub")
    d = os.path.join(state, "signals")
    os.makedirs(d, mode=0o700, exist_ok=True)
    path = os.path.join(d, pane[1:] + ".json")
    tmp = path + ".tmp%d" % os.getpid()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(rec, f)
    os.replace(tmp, path)


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - a hook must never disturb the agent
        pass
    sys.exit(0)
