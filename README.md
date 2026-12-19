# Agent Hub

A small self-hosted hub for one operator who runs many coding agents (Claude Code, Codex CLI, Antigravity/agy)
in tmux windows on one Mac. It gives a phone-friendly web dashboard and an MCP server that lets the agents talk
to each other and share a per-project board. Python standard library only (Web Push uses a separate venv).

It is a personal tool, written for one machine and one person. Paths, the gateway and the login model reflect
that setup; read the code before you run it.

## What it does
- **Dashboard (PWA):** every tmux window with its state (working / waiting for you / done), a live terminal over
  WebSocket, quick keys a phone lacks (Esc, Tab, 1/2/3, arrows, Shift+Tab, Ctrl+C, Ctrl+X chords), image upload
  into a session (deleted after use), favorites, drag ordering, rename, account usage limits.
- **Approvals:** Claude Code hooks (`PermissionRequest`, `Stop`) tell the hub at once what an agent waits for.
  The list shows the command and Approve / Deny buttons. The hub re-reads the screen at the tap and refuses if
  the request changed; Approve means "this time only".
- **Web Push (opt-in per device):** a notice when an agent waits for you (optionally when it finishes). The
  notice shows the window and the tool name, never the command.
- **One-line summaries:** Haiku writes "goal and latest state" per Claude session from the end of its
  transcript (rate-limited, no tools, no hooks, no saved session).
- **Agent-to-agent MCP bus:** `list_sessions`, `send_to_session`, `talk_to_session`, `read_session`,
  `bus_inbox`. Agents of the same tmux session (project) may talk; other projects only when the operator opens
  a window. The sender is identified by process ancestry (its tmux pane), not by what it claims. Hop, pair and
  global caps pause the bus on loops.
- **Project board:** task claims with overlap warnings, delegation to another agent (the result is typed
  back to the requester) or open "help wanted" tasks, and shared findings that require a source.
- **Restore:** a snapshot every 60 s; after a tmux or Mac restart every window is recreated and its agent
  resumed (`claude --resume`, `codex resume`, `agy --conversation`).

## How it is reached
- The hub listens on 127.0.0.1:8765 only (a launchd job; see `launchd/agent-hub.plist.example`).
- A Caddy gateway terminates TLS, refuses non-tailnet clients and adds `X-Hub-Gateway` (a shared secret read
  from `~/.agent-hub/gateway.secret`, 0600) and `X-Hub-Peer` (the real client address).
- The hub accepts a request only if the secret matches and `tailscale whois` of that address is an allowed
  login (`AGENT_HUB_ALLOWED_LOGINS`) on an untagged device that is not the Mac itself.
- tmux must already be running: the hub never starts a tmux server (launchd jobs cannot read `~/Documents`
  on macOS without extra permissions).

## Install (macOS)
```sh
bash scripts/install_to_services.sh          # copies the code to ~/Services/agent-hub
cp launchd/agent-hub.plist.example ~/Library/LaunchAgents/<label>.plist   # edit login, paths, host
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/<label>.plist
```
MCP registration for an agent:
```json
{"mcpServers": {"agent-hub": {"command": "/Users/YOU/Services/agent-hub/bin/agent-hub", "args": ["mcp"]}}}
```
Claude Code hooks (notify-only, never block):
```json
{"hooks": {"PermissionRequest": [{"matcher": "", "hooks": [{"type": "command", "timeout": 5,
  "command": "python3 -I -S /Users/YOU/Services/agent-hub/agent_hub/hook.py PermissionRequest"}]}],
  "Stop": [{"matcher": "", "hooks": [{"type": "command", "timeout": 5,
  "command": "python3 -I -S /Users/YOU/Services/agent-hub/agent_hub/hook.py Stop"}]}]}}
```
Web Push needs `python3 -m venv ~/Services/agent-hub-push/venv && ~/Services/agent-hub-push/venv/bin/pip install pywebpush`.

## Tests
`python3 tests/test_agent_hub.py`

## License
MIT No Attribution (MIT-0), see `LICENSE`: use it freely, no notice to keep.

## Third-party
`agent_hub/static/vendor/` holds xterm.js and its fit addon (MIT, see `LICENSE-xterm`).
