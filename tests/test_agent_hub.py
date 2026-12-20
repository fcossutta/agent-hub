"""Security & functional tests for Agent Hub (rounds 1-3: C1-C4, M1-M9, N1-N3, H1-H3, L1-L8)."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import re
import time
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent_hub import cli
from agent_hub.config import (
    CLAUDE_DENY_RULES,
    HubConfig,
    ensure_claude_deny_file,
    profile_command,
    under_root,
    validate_local_worktree,
    validate_profile,
    validate_session_name,
)
from agent_hub.local_runner import run_local_exec
from agent_hub.mcp_server import MCPServer
from agent_hub.tmux_backend import (
    BusError, BusPausedError, PermissionDeniedError, TmuxBackend, sanitize_for_pty, strip_ansi,
)
from agent_hub.web_server import STATIC_DIR, AgentHubServer, is_allowed_origin, is_loopback_host, is_tailscale_ip
from agent_hub.ws import OP_TEXT, accept_key, encode_frame, read_frame

SECRET = "s" * 48
OPERATOR = "operator@example.com"
SELF_IP = "100.64.0.10"
PHONE_IP = "100.101.0.7"


class FakeTmuxBackend(TmuxBackend):
    """In-memory tmux stub that records pastes, launches and view sessions; run-shell uses real sh."""

    def __init__(self, cfg: HubConfig, *, server: bool = True):
        super().__init__(cfg)
        self.server = server
        self.panes: dict[str, dict] = {}
        self.views: dict[str, int] = {}
        self.buffers: dict[str, bytes] = {}
        self.pty_writes: list[tuple[str, str]] = []
        self.launch_argvs: dict[str, list[str]] = {}

    def _ok(self, args, out=b""):
        return subprocess.CompletedProcess(args, 0, out, b"")

    def _add(self, proj, win, cwd, args):
        target = f"{proj}:{win}"
        self.launch_argvs[target] = list(args)
        wid = f"@{len(self.panes) + 100}"
        self.panes[target] = {"project": proj, "window": win, "created": time.time(), "activity": time.time(),
                              "cmd": "2.1.351", "cwd": cwd, "buf": "INITIAL SCREEN SECRET=xyz\n", "id": wid}
        self.server = True
        return wid

    def _key(self, target):
        """Fake panes are keyed by `proj:win`; tmux targets are window ids `@N` (or `view:@N`)."""
        t = target.split(":")[-1] if ":@" in target else target
        for k, p in self.panes.items():
            if p["id"] == t or k == t:
                return k
        raise KeyError(target)

    def _run_tmux(self, args, *, input_bytes=None, check=True):
        cmd = args[0]
        if cmd == "list-sessions":
            if not self.server:
                return subprocess.CompletedProcess(args, 1, b"", b"no server running")
            names = {p["project"]: 1 for p in self.panes.values()}
            lines = [f"{n}\t1" for n in names] + [f"{v}\t{a}" for v, a in self.views.items()]
            return self._ok(args, ("\n".join(lines) + "\n").encode())
        if cmd == "list-windows":
            if not self.server:
                return subprocess.CompletedProcess(args, 1, b"", b"no server running")
            lines = [f"{p['project']}\t{p['window']}\t{p['created']}\t{p['activity']}\t{p['cmd']}\t{p['cwd']}\t0"
                     f"\t{p['id']}\t{i}" for i, p in enumerate(self.panes.values())]
            return self._ok(args, ("\n".join(lines) + "\n").encode())
        if cmd == "run-shell":
            proc = subprocess.run(["/bin/sh", "-c", args[1]], capture_output=True)
            return subprocess.CompletedProcess(args, proc.returncode, proc.stdout, proc.stderr)
        if cmd == "new-session":
            name = args[args.index("-s") + 1]
            if "-t" in args:
                self.views[name] = 0
                return self._ok(args)
            wid = self._add(name, args[args.index("-n") + 1], args[args.index("-c") + 1], args)
            return self._ok(args, wid.encode() + b"\n")
        if cmd == "new-window":
            wid = self._add(args[args.index("-t") + 1].rstrip(":"), args[args.index("-n") + 1], args[args.index("-c") + 1], args)
            return self._ok(args, wid.encode() + b"\n")
        if cmd in ("set-option", "delete-buffer", "select-window"):
            return self._ok(args)
        if cmd == "kill-window":
            self.panes.pop(self._key(args[args.index("-t") + 1]), None)
            return self._ok(args)
        if cmd == "kill-session":
            self.views.pop(args[args.index("-t") + 1].lstrip("="), None)
            return self._ok(args)
        if cmd == "load-buffer":
            self.buffers[args[args.index("-b") + 1]] = input_bytes or b""
            return self._ok(args)
        if cmd == "paste-buffer":
            target = self._key(args[args.index("-t") + 1])
            data = self.buffers.pop(args[args.index("-b") + 1], b"").decode("utf-8", errors="replace")
            self.panes[target]["buf"] += data
            self.pty_writes.append((target, data))
            return self._ok(args)
        if cmd == "send-keys":
            target = self._key(args[args.index("-t") + 1])
            if "C-m" in args or "Enter" in args:
                self.panes[target]["buf"] += "\n"
            return self._ok(args)
        if cmd == "capture-pane":
            return self._ok(args, self.panes[self._key(args[args.index("-t") + 1])]["buf"].encode())
        raise AssertionError(f"unexpected tmux args: {args}")


class FakeWriter:
    def __init__(self, peer=("127.0.0.1", 55555)):
        self.buf = bytearray()
        self._peer = peer

    def get_extra_info(self, name, default=None):
        return self._peer if name == "peername" else default

    def write(self, data):
        self.buf.extend(data)

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass


def whois_table(ip):
    return {
        PHONE_IP: {"login": OPERATOR, "tags": [], "addresses": [PHONE_IP]},
        SELF_IP: {"login": OPERATOR, "tags": [], "addresses": [SELF_IP]},
        "100.70.0.1": {"login": OPERATOR, "tags": ["tag:server"], "addresses": ["100.70.0.1"]},
        "100.70.0.2": {"login": "someone@else.com", "tags": [], "addresses": ["100.70.0.2"]},
    }.get(ip)


class Base(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.specs = self.root / "specs"
        self.work_dir = self.root / "work"
        self.task_wt = self.work_dir / "task-alpha"
        self.specs.mkdir()
        self.task_wt.mkdir(parents=True)
        (self.specs / "REVIEW_test.md").write_text("# test\n", encoding="utf-8")
        self.cfg = HubConfig(
            state_dir=self.root / "state",
            specs_dir=self.specs,
            default_cwd=str(self.root),
            work_dir=self.work_dir,
            allowed_logins=(OPERATOR,),
            max_hops=3,
            global_max_sends=5,
            rate_limit_s=0.0,
        )
        self.backend = FakeTmuxBackend(self.cfg)

    def tearDown(self):
        self.td.cleanup()

    def server(self, **kw):
        return AgentHubServer(self.cfg, self.backend, whois_fn=whois_table, gateway_secret=SECRET,
                              self_ips=kw.get("self_ips", (SELF_IP,)))

    def request(self, srv, method, path, *, headers=None, body=b"", peer=("127.0.0.1", 1)):
        h = {"Host": "hub.example.com", **(headers or {})}
        if body:
            h["Content-Length"] = str(len(body))
        raw = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"

        async def run():
            reader = asyncio.StreamReader()
            reader.feed_data(raw.encode("latin1") + body)
            reader.feed_eof()
            w = FakeWriter(peer)
            await srv._handle_client(reader, w)
            return w.buf.decode("utf-8", errors="replace")

        out = asyncio.run(run())
        return int(out.split(" ", 2)[1]), out

    def gw(self, peer_ip=PHONE_IP, **extra):
        return {"X-Hub-Gateway": SECRET, "X-Hub-Peer": peer_ip, **extra}


class TestValidation(Base):
    def test_l1_session_names(self):
        for ok in ("supa:claude", "claude-liq", "supa:codex_2"):
            self.assertEqual(validate_session_name(ok), ok)
        for bad in ("supa:2", "2", "a.b", "supa:agy.x", "x;kill-server", "-t", "supa:agy;rm", "", "a b"):
            with self.assertRaises(ValueError, msg=bad):
                validate_session_name(bad)

    def test_profiles_and_local_route(self):
        self.assertEqual(validate_profile("CODEX"), "codex")
        with self.assertRaises(ValueError):
            validate_profile("shell")
        cmd = profile_command("local")
        self.assertIn("127.0.0.1:18181/v1", cmd)  # through gpu-gate
        self.assertIn("--sandbox workspace-write", cmd)
        p = ensure_claude_deny_file(self.cfg.state_dir)
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        rules = json.loads(p.read_text())["permissions"]["deny"]
        for r in ("Bash(*tmux*)", "Bash(*agent_hub*)", "Edit(~/.agent-hub/**)", "Read(~/Services/gateway/**)"):
            self.assertIn(r, rules)
        self.assertEqual(rules, CLAUDE_DENY_RULES)

    def test_worktree_confinement(self):
        validate_local_worktree(str(self.task_wt), self.work_dir)
        evil = self.root / "work-evil"
        evil.mkdir()
        for bad in (str(self.work_dir), str(evil), str(self.task_wt / ".." / ".." / "specs")):
            with self.assertRaises(ValueError):
                validate_local_worktree(bad, self.work_dir)
        self.assertTrue(under_root(str(self.task_wt), self.work_dir))
        self.assertFalse(under_root(str(evil), self.work_dir))
        self.assertFalse(under_root(str(self.work_dir / ".." / "x"), self.work_dir))

    def test_ip_helpers(self):
        self.assertTrue(is_tailscale_ip("100.101.49.58"))
        self.assertTrue(is_tailscale_ip("fd7a:115c:a1e0::9f39:dd1a"))
        self.assertFalse(is_tailscale_ip("10.0.0.1"))
        self.assertTrue(is_loopback_host("::1"))
        self.assertFalse(is_allowed_origin(None, frozenset({"https://hub.example.com"})))

    def test_ws_codec(self):
        self.assertEqual(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

        async def run():
            r = asyncio.StreamReader()
            r.feed_data(encode_frame(b"hi", OP_TEXT))
            r.feed_eof()
            return await read_frame(r)

        self.assertEqual(asyncio.run(run()), (OP_TEXT, b"hi"))


class TestH1Auth(Base):
    def test_only_remote_operator_through_gateway(self):
        srv = self.server()
        self.assertEqual(self.request(srv, "GET", "/api/health", headers=self.gw())[0], 200)
        cases = {
            "no secret": {"X-Hub-Peer": PHONE_IP},
            "wrong secret": {"X-Hub-Gateway": "x" * 48, "X-Hub-Peer": PHONE_IP},
            "self ip": self.gw(SELF_IP),
            "loopback peer": self.gw("127.0.0.1"),
            "not tailnet": self.gw("8.8.8.8"),
            "garbage": self.gw("100.101.0.7, 1.2.3.4"),
            "tagged server": self.gw("100.70.0.1"),
            "other login": self.gw("100.70.0.2"),
            "whois unknown": self.gw("100.70.0.9"),
            "legacy header": {"Tailscale-User-Login": OPERATOR, "X-Hub-Peer": PHONE_IP},
        }
        for label, h in cases.items():
            self.assertEqual(self.request(srv, "GET", "/api/health", headers=h)[0], 401, label)

    def test_self_ip_refused_even_when_not_configured(self):
        # the auto-detected self IPs are merged in, the config list is empty here
        srv = self.server(self_ips=(SELF_IP,))
        self.assertEqual(self.request(srv, "GET", "/api/health", headers=self.gw(SELF_IP))[0], 401)

    def test_whois_node_with_self_address_refused(self):
        srv = AgentHubServer(self.cfg, self.backend, gateway_secret=SECRET, self_ips=(SELF_IP,),
                             whois_fn=lambda ip: {"login": OPERATOR, "tags": [], "addresses": [SELF_IP]})
        self.assertEqual(self.request(srv, "GET", "/api/health", headers=self.gw())[0], 401)

    def test_direct_tcp_from_tailnet_refused(self):
        srv = self.server()
        self.assertEqual(self.request(srv, "GET", "/api/health", headers=self.gw(), peer=(PHONE_IP, 1))[0], 401)

    def test_host_origin_and_sec_fetch(self):
        srv = self.server()
        self.assertEqual(self.request(srv, "GET", "/api/health", headers={**self.gw(), "Host": "evil.com"})[0], 421)
        self.assertEqual(self.request(srv, "POST", "/api/bus/pause", headers=self.gw(), body=b"{}")[0], 403)
        self.assertEqual(self.request(srv, "POST", "/api/bus/pause",
                                      headers=self.gw(Origin="https://evil.ts.net"), body=b"{}")[0], 403)
        self.assertEqual(self.request(srv, "POST", "/api/bus/pause",
                                      headers=self.gw(Origin="https://hub.example.com"), body=b"{}")[0], 200)
        self.assertEqual(self.request(srv, "GET", "/api/health",
                                      headers=self.gw(**{"Sec-Fetch-Site": "cross-site"}))[0], 403)
        self.assertEqual(self.request(srv, "GET", "/api/auth/login", headers=self.gw())[0], 404)

    def test_bad_input_is_400_and_headers_limited(self):
        srv = self.server()
        self.assertEqual(self.request(srv, "GET", "/api/specs?limit=abc", headers=self.gw())[0], 400)
        many = {f"X-{i}": "1" for i in range(80)}
        self.assertEqual(self.request(srv, "GET", "/api/health", headers={**self.gw(), **many})[0], 431)

    def test_security_headers_and_static_allowlist(self):
        srv = self.server()
        code, out = self.request(srv, "GET", "/", headers=self.gw())
        self.assertEqual(code, 200)
        self.assertIn("Content-Security-Policy: default-src 'none'; script-src 'self';", out)
        self.assertIn("X-Frame-Options: DENY", out)
        self.assertEqual(self.request(srv, "GET", "/static/../config.py", headers=self.gw())[0], 404)
        # static files need the operator too
        self.assertEqual(self.request(srv, "GET", "/static/app.js", headers={"X-Hub-Peer": PHONE_IP})[0], 401)

    def test_refuses_non_loopback_bind_and_missing_secret_file(self):
        from dataclasses import replace
        with self.assertRaises(ValueError):
            AgentHubServer(replace(self.cfg, host="100.64.0.10"), self.backend, gateway_secret=SECRET, self_ips=(SELF_IP,))
        with self.assertRaises(RuntimeError):
            AgentHubServer(self.cfg, self.backend, self_ips=(SELF_IP,))  # no gateway.secret file
        f = self.cfg.state_dir / "gateway.secret"
        f.write_text(SECRET)
        os.chmod(f, 0o644)
        with self.assertRaises(RuntimeError):
            AgentHubServer(self.cfg, self.backend, self_ips=(SELF_IP,))
        os.chmod(f, 0o600)
        AgentHubServer(self.cfg, self.backend, self_ips=(SELF_IP,))


class TestH2Ui(Base):
    def test_no_inline_handlers_or_cdn(self):
        for name in ("index.html", "app.js"):
            text = (STATIC_DIR / name).read_text()
            self.assertIsNone(re.search(r"\son[a-z]+\s*=\s*[\"']", text), name)
            self.assertNotIn("cdn.jsdelivr", text)
            self.assertNotIn("innerHTML", text)
        self.assertNotIn("<style", (STATIC_DIR / "index.html").read_text())
        self.assertTrue((STATIC_DIR / "vendor" / "xterm.js").stat().st_size > 100_000)

    def test_spec_names_filtered(self):
        (self.specs / "x');fetch(1);('.md").write_text("evil")
        (self.specs / "<img src=x>.md").write_text("evil")
        names = [s["name"] for s in self.backend.list_specs()]
        self.assertEqual(names, ["REVIEW_test.md"])


class TestBus(Base):
    def make(self, *names):
        for n in names:
            self.backend.create_session(n, profile="claude-fc", cwd=str(self.root))

    def test_c1_inbox_never_pty_and_sender_relabel(self):
        self.make("supa:claude", "supa:codex")
        item = self.backend.post_to_inbox("supa:codex", "hello", sender="supa:claude")
        self.assertEqual(item["from"], "supa:claude")
        self.assertEqual(self.backend.pty_writes, [])
        spoof = self.backend.post_to_inbox("supa:codex", "hi", sender="operator")
        self.assertEqual(spoof["from"], "ext:operator")

    def test_m1_delivery_sanitised_and_never_into_shell(self):
        self.make("supa:claude", "supa:codex")
        evil = "ok\x1b[201~\nrm -rf ~\r\x07\x9b2J\x7fend"
        item = self.backend.post_to_inbox("supa:codex", evil, sender="supa:claude")
        self.backend.deliver_inbox_to_pty("supa:codex", item["id"])
        _, pasted = self.backend.pty_writes[-1]
        self.assertNotRegex(pasted, r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
        self.assertIn("[hub handoff ", pasted)
        self.assertEqual(sanitize_for_pty("a\r\nb\x1b[0m"), "a\nb[0m")
        self.backend.panes["supa:codex"]["cmd"] = "zsh"
        item2 = self.backend.post_to_inbox("supa:codex", "x", sender="supa:claude")
        with self.assertRaises(PermissionDeniedError):
            self.backend.deliver_inbox_to_pty("supa:codex", item2["id"])

    def test_m2_bus_inbox_only_own(self):
        self.make("supa:claude", "supa:codex")
        self.backend.post_to_inbox("supa:codex", "private", sender="supa:claude")
        intruder = MCPServer(self.backend, sender="supa:claude")
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "bus_inbox", "arguments": {"session": "supa:codex"}}}
        out = intruder.handle_request(call)
        self.assertNotIn("private", json.dumps(out))  # the 'session' argument is ignored: own inbox only
        own = MCPServer(self.backend, sender="supa:codex").handle_request(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "bus_inbox", "arguments": {}}})
        self.assertIn("private", own["result"]["content"][0]["text"])
        ext = MCPServer(self.backend, sender="ext:x").handle_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "bus_inbox", "arguments": {}}})
        self.assertTrue(ext["result"].get("isError"))

    def test_m3_spawn_off_by_default_and_restricted(self):
        self.make("supa:claude")
        m = MCPServer(self.backend, sender="supa:claude")

        def spawn(profile, cwd):
            return m.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "create_session", "arguments": {"name": "supa:x", "profile": profile, "cwd": cwd}}})

        self.assertIn("disabled", spawn("codex", str(self.task_wt))["result"]["content"][0]["text"])
        from dataclasses import replace
        self.backend.cfg = replace(self.cfg, allow_spawn=True)
        self.assertIn("may only start", spawn("agy", str(self.task_wt))["result"]["content"][0]["text"])
        self.assertIn("may only start", spawn("claude-fc", str(self.task_wt))["result"]["content"][0]["text"])
        self.assertIn("must be inside", spawn("codex", "/")["result"]["content"][0]["text"])
        ok = spawn("codex", str(self.task_wt))
        self.assertFalse(ok["result"].get("isError"), ok)

    def test_m4_caps_shared_across_processes(self):
        self.make("supa:claude", "supa:codex", "supa:agy")
        other = FakeTmuxBackend(self.cfg)
        other.panes = self.backend.panes
        sends = 0
        with self.assertRaises(BusPausedError):
            for i in range(10):
                b = self.backend if i % 2 else other
                b.post_to_inbox("supa:codex", f"m{i}", sender="supa:claude")  # new thread every time
                sends += 1
        self.assertLessEqual(sends, self.cfg.max_hops)
        self.assertTrue(self.backend.is_paused())

    def test_m4_global_cap(self):
        names = [f"supa:a{i}" for i in range(7)]
        self.make(*names)
        with self.assertRaises(BusPausedError):
            for i in range(7):
                self.backend.post_to_inbox(names[(i + 1) % 7], "x", sender=names[i])

    def test_read_opt_in_and_hop_limit(self):
        self.make("supa:claude", "supa:codex")
        with self.assertRaises(PermissionDeniedError):
            self.backend.read_session("supa:codex", as_agent=True)
        self.backend.set_readable_by_agents("supa:codex", True)
        self.assertIn("SECRET", self.backend.read_session("supa:codex", as_agent=True))
        item = self.backend.post_to_inbox("supa:codex", "a", sender="supa:claude")
        self.backend.post_to_inbox("supa:claude", "b", sender="supa:codex", thread_id=item["thread_id"])
        self.backend.post_to_inbox("supa:codex", "c", sender="supa:claude", thread_id=item["thread_id"])
        with self.assertRaises(BusPausedError):
            self.backend.post_to_inbox("supa:claude", "d", sender="supa:codex", thread_id=item["thread_id"])

    def test_no_server_start_and_cwd_checked_in_server(self):
        b = FakeTmuxBackend(self.cfg, server=False)
        with self.assertRaises(BusError):
            b.create_session("supa:claude", profile="claude-fc", cwd=str(self.root))
        self.assertEqual(b.launch_argvs, {})
        with self.assertRaises(BusError):
            self.backend.create_session("supa:claude", profile="claude-fc", cwd=str(self.root / "nope"))

    def test_window_model_views_and_sweep(self):
        self.make("supa:claude", "supa:agy")
        view, attach, cleanup = self.backend.grouped_attach_spec("supa:agy")
        self.assertTrue(view.startswith("ah-view-"))
        self.assertEqual(cleanup[-1], f"={view}")
        self.backend.views["ah-view-busy"] = 1
        self.assertEqual(self.backend.sweep_views(), 1)
        self.assertIn("ah-view-busy", self.backend.views)
        self.backend.kill_session("supa:agy")
        self.assertIn("supa:claude", self.backend.panes)
        launch = self.backend.launch_argvs["supa:claude"]
        self.assertIn("AGENT_HUB_SESSION=supa:claude", launch)
        self.assertIn("--settings", launch[-1])


class TestCliAndLocal(Base):
    def test_tty_gate(self):
        r = subprocess.run([sys.executable, "-m", "agent_hub", "read", "supa:claude"], cwd=str(Path(__file__).parents[1]),
                           stdin=subprocess.DEVNULL, capture_output=True,
                           env={**os.environ, "AGENT_HUB_STATE_DIR": str(self.root / "st")})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"interactive TTY", r.stderr)

    def test_local_exec_safe_git_and_notify(self):
        self.backend.create_session("supa:claude", profile="claude-fc", cwd=str(self.root))
        task = self.root / "task.txt"
        task.write_text("do it")
        calls = []

        def runner(argv, **kw):
            calls.append((argv, kw))
            if argv[0] == "git" and "ls-files" in argv:
                return subprocess.CompletedProcess(argv, 0, b"new_test.py\n", b"")
            return subprocess.CompletedProcess(argv, 0, b"diff --git a b\n" if argv[0] == "git" else b"done", b"")

        res = run_local_exec(self.cfg, worktree=str(self.task_wt), task_file=str(task), notify_session="supa:claude",
                             backend=self.backend, runner=runner)
        self.assertTrue(res["ok"])
        self.assertEqual(res["new_files"], ["new_test.py"])
        git_diff = next(a for a, _ in calls if a[0] == "git" and "diff" in a)
        for flag in ("core.fsmonitor=false", "core.hooksPath=/dev/null", "--no-ext-diff", "--no-textconv"):
            self.assertIn(flag, git_diff)
        env = next(kw["env"] for a, kw in calls if a[0] == "git")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], "/dev/null")
        inbox = self.backend.read_inbox("supa:claude", mark_read=False)
        self.assertEqual(inbox[-1]["from"], "local-runner")
        with self.assertRaises(ValueError):
            run_local_exec(self.cfg, worktree=str(self.root), task_file=str(task), runner=runner)


class TestRestoreCommands(unittest.TestCase):
    def test_resume_commands(self):
        from agent_hub import restore as r
        sid = "3b09e3dc-27af-4608-a675-1683638f484b"
        self.assertEqual(r.resume_command({"kind": "claude", "account": "claude-pop", "resume_id": sid,
                                           "flags": ["--permission-mode", "auto"]}, False),
                         (f"CLAUDE_CONFIG_DIR=$HOME/.claude-conta2 claude --resume {sid} --permission-mode auto", True))
        self.assertEqual(r.resume_command({"kind": "claude", "account": "claude", "resume_id": sid}, False),
                         (f"command claude --resume {sid}", True))
        self.assertEqual(r.resume_command({"kind": "claude", "account": "claude", "resume_id": sid}, True)[0],
                         f"CLAUDE_CONFIG_DIR=$HOME/.claude-conta1 claude --resume {sid}")
        # unknown conversation: typed, never submitted
        self.assertEqual(r.resume_command({"kind": "claude", "account": "claude-fc", "resume_id": ""}, False)[1], False)
        self.assertEqual(r.resume_command({"kind": "agy", "resume_id": "x; rm -rf ~"}, False), ("agy --continue", False))
        self.assertEqual(r.resume_command({"kind": "codex", "resume_id": sid}, False), (f"codex resume --no-daemon {sid}", True))
        self.assertEqual(r.resume_command({"kind": "shell"}, False), ("", False))

    def test_etime(self):
        from agent_hub import restore as r
        self.assertEqual(r._etime_seconds("05:03"), 303)
        self.assertEqual(r._etime_seconds("2-01:00:01"), 2 * 86400 + 3601)



class TestRound3Review(Base):
    def test_inbox_keys_do_not_collide(self):
        from agent_hub.config import safe_file_key
        self.assertNotEqual(safe_file_key("a:b"), safe_file_key("a__b"))
        self.assertNotEqual(safe_file_key("Supa:x"), safe_file_key("supa:x"))

    def test_history_for_agents_has_no_previews(self):
        for n in ("supa:claude", "supa:codex"):
            self.backend.create_session(n, profile="claude-fc", cwd=str(self.root))
        self.backend.post_to_inbox("supa:codex", "secret plan", sender="supa:claude")
        out = MCPServer(self.backend, sender="supa:claude").handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "bus_history", "arguments": {}}})
        self.assertNotIn("secret plan", json.dumps(out))

    def test_delivery_only_into_agent_process(self):
        for n in ("supa:claude", "supa:codex"):
            self.backend.create_session(n, profile="claude-fc", cwd=str(self.root))
        for cmd in ("vim", "python3", "ssh", ""):
            self.backend.panes["supa:codex"]["cmd"] = cmd
            item = self.backend.post_to_inbox("supa:codex", "x", sender="supa:claude")
            with self.assertRaises(PermissionDeniedError):
                self.backend.deliver_inbox_to_pty("supa:codex", item["id"])
            self.backend.cfg = self.cfg  # keep
            self.backend.resume_bus()
            (self.cfg.bus_log_path).unlink()

    def test_local_cwd_outside_workdir_never_stat(self):
        with self.assertRaises(BusError):
            self.backend.create_session("supa:local", profile="local", cwd="/Users/someone/Documents/x")


class TestWindowIds(Base):
    """12-17: two windows with the same name, and a window titled like a version, are all addressable."""

    def test_duplicate_and_numeric_window_names(self):
        b = self.backend
        b._add("cottimo", "codificador", "/", [])
        z1 = b._add("cottimo", "zsh", "/", [])
        b.panes["cottimo:zsh"]["cmd"] = "zsh"
        v = b._add("cottimo", "2.1.332", "/", [])
        # second window with the same name: the fake keys by name, so give it its own key
        b.panes["cottimo:zsh#2"] = dict(b.panes["cottimo:zsh"], id="@999", buf="second\n")
        names = {s.name: s for s in b.list_sessions() if s.project == "cottimo"}
        self.assertIn(f"cottimo:w{z1[1:]}", names)
        self.assertIn("cottimo:w999", names)
        self.assertIn(f"cottimo:w{v[1:]}", names)                   # the `2.1.332` window is listed
        self.assertEqual(names[f"cottimo:w{v[1:]}"].profile, "claude")
        self.assertEqual(names[f"cottimo:w{z1[1:]}"].profile, "shell")
        self.assertEqual(b.resolve_tmux_target("cottimo:w999"), "@999")
        with self.assertRaises(BusError):
            b.resolve_tmux_target("cottimo:zsh")                       # ambiguous by name
        with self.assertRaises(BusError):
            b.resolve_tmux_target("supa:w999")                         # id belongs to another project
        _, argv, _ = b.grouped_attach_spec("cottimo:w999")
        self.assertIn("attach-session", argv)


class TestImageDrop(Base):
    def test_image_drop_saves_and_pastes_path_without_enter(self):
        b = self.backend
        b._add("supa", "claude", "/", [])
        b.cfg = __import__("dataclasses").replace(b.cfg, drops_dir=self.root / "drops")
        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
        ev = b.save_dropped_image("supa:claude", png)
        p = Path(ev["path"])
        self.assertTrue(p.is_file() and p.suffix == ".png")
        self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")
        target, pasted = b.pty_writes[-1]
        self.assertEqual(pasted, f"{p} ")
        self.assertFalse(b.panes["supa:claude"]["buf"].endswith("\n"))      # pasted, not submitted
        with self.assertRaises(BusError):
            b.save_dropped_image("supa:claude", b"<script>alert(1)</script>")


class TestAgentTalk(Base):
    def test_talk_needs_operator_grant_then_types_and_submits(self):
        from agent_hub.tmux_backend import PermissionDeniedError
        b = self.backend
        b._add("main", "claude", "/", [])
        b._add("supa", "agy", "/", [])
        with self.assertRaises(PermissionDeniedError):
            b.talk_to_session("supa:agy", "ola", sender="pane:main:claude")
        with self.assertRaises(PermissionDeniedError):     # not readable either
            b.read_session("supa:agy", as_agent=True)
        b.set_agents_may_talk("supa:agy", True)
        self.assertTrue([x for x in b.list_sessions() if x.window == "agy"][0].agents_may_talk)
        item = b.talk_to_session("supa:agy", "olha para o kr08", sender="pane:main:claude")
        self.assertEqual(item["from"], "main:claude")
        target, pasted = b.pty_writes[-1]
        self.assertIn("Mensagem do agente main:claude", pasted)
        self.assertIn("não é do operador", pasted)
        self.assertTrue(pasted.endswith("olha para o kr08"))
        self.assertTrue(b.panes["supa:agy"]["buf"].endswith("\n"))          # submitted
        b.read_session("supa:agy", as_agent=True)                           # grant also allows reading
        b.set_agents_may_talk("supa:agy", False)
        with self.assertRaises(PermissionDeniedError):
            b.talk_to_session("supa:agy", "outra", sender="pane:main:claude")

    def test_same_tmux_talks_by_default_other_tmux_needs_grant_shell_never(self):
        from agent_hub.tmux_backend import PermissionDeniedError
        b = self.backend
        b._add("supa", "claude", "/", [])
        b._add("supa", "agy", "/", [])
        b._add("main", "claude", "/", [])
        b._add("supa", "zsh", "/", [])
        b.panes["supa:zsh"]["cmd"] = "zsh"
        names = {x.window + "@" + x.project: x.name for x in b.list_sessions()}
        agy, me, other, shell = names["agy@supa"], names["claude@supa"], names["claude@main"], names["zsh@supa"]
        b.talk_to_session(agy, "mesmo tmux", sender="pane:" + me)                 # same tmux: allowed
        with self.assertRaises(PermissionDeniedError):
            b.talk_to_session(agy, "outro tmux", sender="pane:" + other)          # other tmux: needs 💬
        b.set_agents_may_talk(agy, True)
        b.talk_to_session(agy, "outro tmux com 💬", sender="pane:" + other)
        with self.assertRaises(PermissionDeniedError):
            b.talk_to_session(shell, "ls", sender="pane:" + me)                   # a plain shell: never
        b.set_agents_may_talk(shell, True)
        with self.assertRaises(PermissionDeniedError):
            b.talk_to_session(shell, "ls", sender="pane:" + me)

    def test_rename_window(self):
        b = self.backend
        b._add("supa", "claude", "/", [])
        b._add("supa", "agy", "/", [])
        n = [x.name for x in b.list_sessions() if x.window == "claude"][0]
        with self.assertRaises(BusError):
            b.rename_window(n, "agy")          # taken
        with self.assertRaises(BusError):
            b.rename_window(n, "w12")          # looks like an id
        with self.assertRaises(BusError):
            b.rename_window(n, "bad name")

    def test_paused_bus_blocks_talk(self):
        from agent_hub.tmux_backend import BusPausedError
        b = self.backend
        b._add("supa", "agy", "/", [])
        b.set_agents_may_talk("supa:agy", True)
        b.pause_bus("test")
        with self.assertRaises(BusPausedError):
            b.talk_to_session("supa:agy", "x", sender="pane:supa:claude")


class TestScreenStateAndUsage(unittest.TestCase):
    def test_screen_state(self):
        from agent_hub.tmux_backend import screen_state
        self.assertEqual(screen_state(" Do you want to proceed?\n ❯ 1. Yes\n   2. No (esc)\n"), "needs")
        self.assertEqual(screen_state(" ❯ 1. A\n   2. B\n Enter to select · ↑/↓ to navigate · Esc to cancel\n"), "needs")
        self.assertEqual(screen_state("Would you like to run the following command?\n› 1. Yes, proceed (y)\n"), "needs")
        # a question in the agent's own reply is not a prompt
        self.assertEqual(screen_state("Do you want me to go on, if you approve?\n────\n❯ \n────\n  ⏵⏵ auto mode on\n"), "idle")
        self.assertEqual(screen_state("✶ Thinking… (22s · ↓ 2.1k tokens)\n❯ \n  ⏵⏵ auto mode on · esc to interrupt\n"), "working")

    def test_usage_reads_claude_and_codex(self):
        import json as _j
        from unittest import mock
        from agent_hub import usage
        with tempfile.TemporaryDirectory() as td:
            ud = Path(td) / "u"; ud.mkdir()
            (ud / "claude-pop.json").write_text(_j.dumps({"account": "claude-pop", "five_hour": {"used_percentage": 30, "resets_at": 1},
                                                           "seven_day": None, "updated": 5}))
            cd = Path(td) / "c" / "2026" / "12" / "17"; cd.mkdir(parents=True)
            (cd / "rollout-x.jsonl").write_text('{"x":1,"rate_limits":{"primary":null}}\n{"payload":{"rate_limits":{"limit_id":"codex","primary":'
                                                '{"used_percent":25.0,"window_minutes":300,"resets_at":9},"secondary":{"used_percent":9.0,'
                                                '"window_minutes":10080,"resets_at":10},"credits":{"balance":null}}}}\n')
            with mock.patch.object(usage, "USAGE_DIR", ud), mock.patch.object(usage, "CODEX_DIR", Path(td) / "c"), \
                    mock.patch.object(usage, "agy_account", lambda: None):
                d = usage.all_accounts()
        names = [a["account"] for a in d["accounts"]]
        self.assertEqual(names, ["claude-pop", "codex"])
        self.assertEqual(d["missing"], ["claude-fc"])
        self.assertEqual(d["accounts"][0]["windows"][0]["used_percentage"], 30.0)
        self.assertEqual([w["used_percentage"] for w in d["accounts"][1]["windows"]], [25.0, 9.0])

    def test_parse_agy(self):
        from agent_hub.usage import parse_agy
        doc = {"command": {"data": {"groups": [{"name": "Gemini Models", "buckets": [
            {"window": "weekly", "remaining_fraction": 0.68, "reset_time": "2026-12-20T11:02:46Z"},
            {"window": "5h", "remaining_fraction": 0.84, "reset_time": "2026-12-17T17:59:16Z"}]}]}}}
        a = parse_agy(doc)
        self.assertEqual([w["label"] for w in a["windows"]], ["Gemini · 5 horas", "Gemini · 7 dias"])
        self.assertEqual([w["used_percentage"] for w in a["windows"]], [16.0, 32.0])
        self.assertIsNone(parse_agy({"status": "ERROR"}))


class TestInboxDismissAndHistory(Base):
    def test_dismiss_and_history(self):
        self.backend.create_session("supa:claude", profile="claude-fc")
        self.backend.create_session("supa:codex", profile="codex")
        a = self.backend.post_to_inbox("supa:codex", "first", sender="supa:claude")
        b = self.backend.post_to_inbox("supa:codex", "second", sender="supa:claude")
        self.assertEqual({m["id"] for m in self.backend.pending_inbox()}, {a["id"], b["id"]})
        self.backend.dismiss_inbox("supa:codex", a["id"])
        self.assertEqual([m["id"] for m in self.backend.pending_inbox()], [b["id"]])
        hist = {m["id"]: m for m in self.backend.agent_conversations()}
        self.assertEqual(hist[a["id"]]["how"], "cancelled")
        self.assertEqual(hist[b["id"]]["how"], "inbox")
        self.assertEqual(hist[b["id"]]["body"], "second")
        with self.assertRaises(BusError):
            self.backend.dismiss_inbox("supa:codex", "nope")


class TestInboxAutoDeliver(Base):
    def test_read_is_not_pending_and_autodeliver_rules(self):
        from unittest import mock
        self.backend.create_session("supa:claude", profile="claude-fc")
        self.backend.create_session("supa:codex", profile="codex")
        a = self.backend.post_to_inbox("supa:codex", "first", sender="supa:claude")
        self.backend.read_inbox("supa:codex")                      # the agent took it itself
        self.assertEqual(self.backend.pending_inbox(), [])
        self.assertEqual({m["id"]: m["how"] for m in self.backend.agent_conversations()}[a["id"]], "read")
        b = self.backend.post_to_inbox("supa:codex", "second", sender="supa:claude")
        real = {x.name: x for x in self.backend.list_sessions()}
        def sessions(state, attention=""):
            out = []
            for x in real.values():
                x.state, x.attention = state, attention
                out.append(x)
            return out
        typed = []
        fake_type = lambda to, it, event: typed.append((to, it["id"], event))
        with mock.patch.object(self.backend, "_type_agent_message", side_effect=fake_type), \
             mock.patch.object(self.backend, "agents_may_talk", return_value=True):
            with mock.patch.object(self.backend, "list_sessions", return_value=sessions("working")):
                self.assertEqual(self.backend.auto_deliver_pending(), [])          # busy: wait
            with mock.patch.object(self.backend, "list_sessions", return_value=sessions("idle", "needs")):
                self.assertEqual(self.backend.auto_deliver_pending(), [])          # approval prompt: never type
            with mock.patch.object(self.backend, "list_sessions", return_value=sessions("idle")):
                self.assertEqual([d["id"] for d in self.backend.auto_deliver_pending()], [b["id"]])
        self.assertEqual(typed, [("supa:codex", b["id"], "inbox_autodeliver")])
        with mock.patch.object(self.backend, "agents_may_talk", return_value=False), \
             mock.patch.object(self.backend, "_type_agent_message", side_effect=fake_type), \
             mock.patch.object(self.backend, "list_sessions", return_value=sessions("idle")):
            self.assertEqual(self.backend.auto_deliver_pending(), [])              # not allowed to talk


class TestDropSweep(Base):
    def test_sweep_drops(self):
        import os, tempfile
        from pathlib import Path
        from unittest import mock
        d = Path(tempfile.mkdtemp())
        conv = d / "conv.jsonl"
        import dataclasses
        self.backend.cfg = dataclasses.replace(self.backend.cfg, drops_dir=d)
        sent, unsent, old = d / "drop-a.png", d / "drop-b.png", d / "drop-c.png"
        for f in (sent, unsent, old):
            f.write_bytes(b"x")
        os.utime(old, (time.time() - 4000, time.time() - 4000))
        conv.write_text('{"text":"[Image: source: %s]"}' % sent)
        with mock.patch.object(self.backend, "_conversation_files", return_value=[conv]):
            self.assertEqual(self.backend.sweep_drops(), ["drop-c.png"])          # never sent, too old
            self.assertTrue(sent.exists())                                        # seen: grace starts
            self.backend._drop_seen["drop-a.png"] -= self.backend.DROP_GRACE_S + 1
            self.assertEqual(self.backend.sweep_drops(), ["drop-a.png"])
        self.assertTrue(unsent.exists())


class TestBoard(Base):
    def test_project_scoped_claims_and_findings(self):
        from agent_hub.board import Board
        for n in ("supa:a", "supa:b", "main:c"):
            self.backend.create_session(n, profile="claude-fc")
        bd = Board(self.backend)
        c = bd.claim("supa:a", "XLAYER future_height fix", "spec in specs/")
        with self.assertRaises(BusError):
            bd.claim("supa:b", "xlayer  FUTURE_height fix!")                    # same topic, other agent
        self.assertTrue(bd.claim("supa:a", "XLAYER future_height fix").get("renewed"))
        bd.claim("main:c", "XLAYER future_height fix")                         # other project: independent
        self.assertEqual([x["by"] for x in bd.claims("supa")], ["supa:a"])
        with self.assertRaises(BusError):
            bd.release("supa:b", "supa", c["id"])                              # not the holder
        bd.release("supa:a", "supa", c["id"], "done in abc123")
        self.assertEqual(bd.claims("supa"), [])
        bd.note("supa:a", "LCD tip reads fail ~6 %", "specs/x.md:12", ["lcd"])
        with self.assertRaises(BusError):
            bd.note("supa:a", "no source", "")
        self.assertEqual(len(bd.search("supa", "lcd tip")), 1)
        self.assertEqual(bd.search("main", "lcd"), [])                         # never crosses projects
        with self.assertRaises(BusError):
            bd.claim("ext:someone", "x")                                       # unverified: no board

    def test_claim_context_overlap_and_findings(self):
        from agent_hub.board import Board
        for n in ("supa:a", "supa:b"):
            self.backend.create_session(n, profile="claude-fc")
        bd = Board(self.backend)
        bd.note("supa:a", "XLAYER ladder fills stop at 3 rungs on BTC", "logs/xlayer.log", ["xlayer"])
        bd.claim("supa:a", "XLAYER ladder sizing + stream forecaster",
                 "Files: supa_bot/xlayer/admission.py, xlayer/stream/. Do not edit these meanwhile.")
        bd.claim("supa:b", "unrelated dashboard colours", "dash/app.css")
        c = bd.claim("supa:b", "ladder rung tuning", "touches xlayer/admission.py")
        self.assertEqual(len(c["other_claims"]), 2)
        first = c["other_claims"][0]
        self.assertTrue(first.get("overlap"))                                  # same file → flagged first
        self.assertIn("admission.py", first["shared"])
        self.assertFalse(c["other_claims"][1].get("overlap"))
        self.assertEqual(len(c["related_findings"]), 1)

    def test_remap_after_restore(self):
        from agent_hub.board import Board
        bd = Board(self.backend)
        path = self.backend.cfg.state_dir / "board" / "supa.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        self.backend._save_json(path, {"claims": [
            {"id": "1", "by": "supa:w61", "status": "active", "topic": "t", "key": "t", "t": 1, "expires_at": 9e12},
            {"id": "2", "by": "supa:liquidate", "status": "active", "topic": "u", "key": "u", "t": 1, "expires_at": 9e12},
            {"id": "3", "by": "supa:w61", "status": "done", "topic": "v", "key": "v", "t": 1}], "findings": []})
        self.assertEqual(bd.remap({"@61": "@17"}), 1)
        by = {c["id"]: c["by"] for c in self.backend._load_json(path)["claims"]}
        self.assertEqual(by, {"1": "supa:w17", "2": "supa:liquidate", "3": "supa:w61"})

    def test_mcp_initialize_has_instructions(self):
        from agent_hub.mcp_server import MCPServer
        r = MCPServer(self.backend).handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIn("board_claim", r["result"]["instructions"])

    def test_board_post_keeps_unmanaged_window_verified(self):
        # 12-19: supa:w20 (unmanaged window) delegated to selfimprove; the note arrived as ext:supa:w20 and
        # was never typed. A board name was checked at entry, so it must stay a verified agent.
        from agent_hub.board import _as_verified
        self.assertEqual(self.backend.normalize_sender(_as_verified("supa:w20")), "supa:w20")
        self.assertTrue(self.backend.normalize_sender(_as_verified("ext:x")).startswith("ext:"))
        self.assertTrue(self.backend.normalize_sender("supa:w20").startswith("ext:"))   # the old path

    def test_sent_images_viewable_after_sweep(self):
        # 12-20: a drop is deleted after the agent takes it; the viewer reads Claude's copy in the conversation
        import base64, json as _j
        from unittest import mock
        self.backend.create_session("supa:img", profile="claude-fc")
        fname = "drop-20261219-212206-bddd59.png"
        self.backend._append_bus_log({"t": 1.0, "event": "human_pty_send", "from": "human", "to": "supa:img",
                                      "preview": f"/x/agent-hub-drops/{fname}"})
        self.assertEqual([i["file"] for i in self.backend.session_images("supa:img")], [fname])
        home = self.root / "home"
        conv = home / ".claude-x" / "projects" / "p" / "c.jsonl"
        conv.parent.mkdir(parents=True)
        png = b"\x89PNG\r\n\x1a\nfake"
        conv.write_text(_j.dumps({"message": {"content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": base64.b64encode(png).decode()}},
            {"type": "text", "text": f"[Image: source: /x/agent-hub-drops/{fname}]"}]}}) + "\n")
        with mock.patch("pathlib.Path.home", return_value=home):
            self.assertEqual(self.backend.drop_image(fname), (png, "image/png"))
            self.assertIsNone(self.backend.drop_image("drop-20261219-212206-000000.png"))
        with self.assertRaises(BusError):
            self.backend.drop_image("../secret.png")

    def test_agent_shown_images_only_from_its_conversation(self):
        # 12-20: images an agent showed = image files it named in its conversation; nothing else is served
        from unittest import mock
        self.backend.create_session("supa:art", profile="claude-fc")
        d = Path(tempfile.mkdtemp(dir="/tmp"))
        shown, other, fake = d / "render.png", d / "other.png", d / "notimg.png"
        for f in (shown, other):
            f.write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 20)
        fake.write_text("secret")
        conv = f'{{"text":"see {shown} and {fake}"}}'
        with mock.patch.object(self.backend, "_conversation_tail", return_value=conv):
            self.assertEqual([i["path"] for i in self.backend.agent_images("supa:art")], [str(shown)])
            self.assertEqual(self.backend.agent_image("supa:art", str(shown))[1], "image/png")
            with self.assertRaises(PermissionDeniedError):
                self.backend.agent_image("supa:art", str(other))        # a real image, never named
            with self.assertRaises(BusError):
                self.backend.agent_image("supa:art", str(fake))         # named, not an image

    def test_delegate_between_agents(self):
        from agent_hub.board import Board
        from agent_hub.mcp_server import MCPServer
        for n in ("supa:lead", "supa:helper", "supa:other", "main:x"):
            self.backend.create_session(n, profile="claude-fc")
        bd = Board(self.backend)
        with self.assertRaises(PermissionDeniedError):
            bd.delegate("supa:lead", "audit", session="main:x")                 # never across projects
        with self.assertRaises(BusError):
            bd.delegate("supa:lead", "audit", session="supa:lead")              # not to yourself
        t = bd.delegate("supa:lead", "Audit XLAYER admission", "files: xlayer/admission.py", session="supa:helper")
        self.assertEqual((t["by"], t["assigned_by"], t["status"]), ("supa:helper", "supa:lead", "active"))
        inbox = self.backend._load_inbox("supa:helper")
        self.assertEqual(inbox[-1]["task"], t["id"])
        self.assertIn("board_release", inbox[-1]["body"])
        with self.assertRaises(BusError):
            bd.claim("supa:other", "audit xlayer admission")                    # held by the helper
        with self.assertRaises(PermissionDeniedError):
            bd.release("supa:other", "supa", t["id"])
        bd.release("supa:helper", "supa", t["id"], "no bug; notes in specs/a.md")
        back = self.backend._load_inbox("supa:lead")[-1]
        self.assertEqual(back["from"], "supa:helper")
        self.assertIn("FEITA", back["body"])
        self.assertIn("specs/a.md", back["body"])
        # open request for help: anyone of the project takes it
        o = bd.delegate("supa:lead", "Check the LCD tip lag")
        self.assertEqual((o["status"], o["by"]), ("open", ""))
        with self.assertRaises(BusError):
            bd.claim("supa:other", "check the lcd tip lag")                     # points to the open task
        got = bd.claim("supa:other", task_id=o["id"])
        self.assertEqual((got["status"], got["by"]), ("active", "supa:other"))
        with self.assertRaises(BusError):
            bd.claim("supa:helper", task_id=o["id"])                            # already taken
        bd.release("supa:other", "supa", o["id"], "could not reproduce", done=False)
        self.assertIn("NÃO FEITA", self.backend._load_inbox("supa:lead")[-1]["body"])
        # MCP surface
        srv = MCPServer(self.backend, sender="supa:lead")
        r = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                "params": {"name": "board_delegate", "arguments": {"task": "Write tests", "session": "supa:helper"}}})
        self.assertNotIn("isError", r["result"])
        names = [t["name"] for t in srv.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})["result"]["tools"]]
        self.assertIn("board_delegate", names)

    def test_task_messages_autodeliver_longer(self):
        self.assertGreater(self.backend.AUTO_DELIVER_TASK_MAX_AGE_S, self.backend.AUTO_DELIVER_MAX_AGE_S)


class TestHooksAndPush(Base):
    SCREEN = ("⏺ Bash(echo hello > probe_b.txt)\n Bash command\n echo hello >\n   probe_b.txt\n Do you want to proceed?\n"
              " ❯ 1. Yes\n   2. Yes, and always allow\n   3. No\n esc to cancel\n")

    def _hook(self, ev, payload, pane="%7"):
        env = dict(os.environ, TMUX_PANE=pane, AGENT_HUB_STATE_DIR=str(self.backend.cfg.state_dir))
        r = subprocess.run([sys.executable, "-I", "-S", str(Path(__file__).resolve().parents[1] / "agent_hub" / "hook.py"), ev],
                           input=json.dumps(payload).encode(), env=env, capture_output=True, timeout=20)
        self.assertEqual((r.returncode, r.stdout), (0, b""))          # never prints, always 0

    def test_hook_and_pending_request(self):
        self._hook("PermissionRequest", {"session_id": "x", "tool_name": "Bash", "prompt": "SECRET PROMPT",
                                         "tool_input": {"command": "echo hello > probe_b.txt"}})
        rec = json.loads((self.backend.cfg.state_dir / "signals" / "7.json").read_text())
        self.assertEqual((rec["tool"], rec["text"], rec["kind"]), ("Bash", "echo hello > probe_b.txt", "permission"))
        self.assertNotIn("SECRET", json.dumps(rec))
        self.assertEqual(oct((self.backend.cfg.state_dir / "signals" / "7.json").stat().st_mode & 0o777), "0o600")
        self.backend._window_panes = lambda: {"@3": ["%7"]}
        req = self.backend.pending_request("@3", self.SCREEN)
        self.assertTrue(req["answerable"])
        self.assertIsNone(self.backend.pending_request("@3", self.SCREEN.replace("echo hello >", "rm -rf x >")))  # other prompt
        self.assertIsNone(self.backend.pending_request("@4", self.SCREEN))                                          # other window
        self._hook("Stop", {"session_id": "x"})
        self.assertIsNone(self.backend.pending_request("@3", self.SCREEN))                                          # answered
        self._hook("PermissionRequest", {"tool_name": "AskUserQuestion", "tool_input": {"questions": [{"question": "Red or blue?"}]}})
        q = self.backend.pending_request("@3", " Red or blue?\n ❯ 1. Red\n   2. Blue\n Enter to select\n")
        self.assertEqual((q["kind"], q["answerable"]), ("question", False))                                       # no buttons
        # outside tmux the hook does nothing
        env = dict(os.environ, AGENT_HUB_STATE_DIR=str(self.backend.cfg.state_dir)); env.pop("TMUX_PANE", None)

    def test_push_subscribe_and_scan(self):
        from types import SimpleNamespace as NS
        from agent_hub.push import Push
        pu = Push(self.backend)
        with self.assertRaises(ValueError):
            pu.subscribe({"endpoint": "https://evil.example/x", "keys": {"p256dh": "a", "auth": "b"}})
        pu.subscribe({"endpoint": "https://web.push.apple.com/abc", "keys": {"p256dh": "a", "auth": "b"}})
        sent = []
        pu.send = lambda kind, title, body, tag, url="/", only="": sent.append((kind, title, body))
        mk = lambda att, req=None: [NS(window_id="@1", name="supa:a", title="Fix", attention=att, request=req)]
        pu.scan(mk("needs"))                                   # first scan after start: learn, announce nothing
        self.assertEqual(sent, [])
        pu.scan(mk(""))
        pu.scan(mk("needs", {"tool": "Bash", "kind": "permission", "text": "rm -rf /secret"}))
        pu.scan(mk("needs", {"tool": "Bash", "kind": "permission", "text": "rm -rf /secret"}))   # same episode: once
        self.assertEqual(len(sent), 1)
        self.assertIn("Bash", sent[0][2])
        self.assertNotIn("secret", sent[0][2])                 # never the command on the lock screen
        pu.scan(mk("done"))
        self.assertEqual([k for k, *_ in sent], ["needs", "done"])


class TestSummaries(unittest.TestCase):
    def test_extract_keeps_operator_and_agent_text_only(self):
        from agent_hub.summaries import extract
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.jsonl"
            rows = [{"type": "user", "message": {"content": "Corrige o XLAYER"}},
                    {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "a", "content": "BIG"}]}},
                    {"type": "user", "message": {"content": "<system-reminder>x</system-reminder>"}},
                    {"type": "assistant", "message": {"content": [{"type": "text", "text": "Feito, testes passam."},
                                                                  {"type": "tool_use", "name": "Bash", "input": {}}]}},
                    {"type": "assistant", "isSidechain": True, "message": {"content": [{"type": "text", "text": "SUB"}]}}]
            f.write_text("\n".join(json.dumps(r) for r in rows))
            out = extract(f)
        self.assertEqual(out, "OPERADOR: Corrige o XLAYER\nAGENTE: Feito, testes passam.")


class TestPlanSignals(Base):
    def _sess(self, name, wid):
        import types
        return types.SimpleNamespace(name=name, window_id=wid, plan=None, attention="", title="", request=None)

    def test_attach_plan_only_when_session_name_matches(self):
        d = self.cfg.state_dir / "signals" / "plan"
        d.mkdir(parents=True)
        now = time.time()
        (d / "7.json").write_text(json.dumps({"t": now, "pane": "%7", "window_id": "@1", "plan": "/x/PLAN_y.md",
                                               "state": "waiting", "step": "S4", "why": "operador"}))
        (d / "8.json").write_text(json.dumps({"t": now, "pane": "%8", "window_id": "@9", "state": "continue", "step": "S1"}))
        (d / "9.json").write_text(json.dumps({"t": now - 2 * 86400, "pane": "%9", "window_id": "@3", "state": "waiting"}))
        self.backend._window_panes = lambda: {"@1": ["%7"], "@2": ["%8"], "@3": ["%9"]}
        ss = [self._sess("p:a", "@1"), self._sess("p:b", "@2"), self._sess("p:c", "@3")]
        self.backend._attach_plans(ss)
        self.assertEqual((ss[0].plan["state"], ss[0].plan["step"], ss[0].plan["plan"]), ("waiting", "S4", "PLAN_y.md"))
        self.assertIsNone(ss[1].plan)      # pane reused by another window: ignore
        self.assertIsNone(ss[2].plan)      # too old

    def test_push_announces_plan_wait_once(self):
        from agent_hub.push import Push
        sent = []
        pu = Push.__new__(Push)
        pu.backend = self.backend
        pu._episode, pu._done_seen, pu._done_last = set(), set(), {}
        pu._subs = lambda: [1]
        pu.send = lambda *a, **k: sent.append(a)
        pu._url = lambda n: "/?s=" + n
        s = self._sess("p:a", "@1")
        pu.scan([s])                        # primes
        s.plan = {"state": "waiting", "step": "S4", "why": "operador", "plan": "PLAN_y.md", "t": time.time()}
        pu.scan([s]); pu.scan([s])
        self.assertEqual(len(sent), 1)
        self.assertIn("S4", sent[0][2])


class TestInboxAutoClose(Base):
    def test_close_seen_and_expired_external_notes(self):
        b = self.backend
        now = time.time()
        b._save_inbox("p:a", [
            {"id": "m1", "t": now, "from": "ext:relay", "to": "p:a", "body": "NÃO precisas de responder. CASO ra-1797688461-b-blind: x"},
            {"id": "m2", "t": now, "from": "ext:relay", "to": "p:a", "body": "NÃO precisas de responder. mimir HALTETHTRADING 0->1"},
            {"id": "m3", "t": now, "from": "ext:relay", "to": "p:a", "body": "Pede ação: verifica 0x9f3c2a7b1d4e"},
            {"id": "m4", "t": now, "from": "p:b", "to": "p:a", "body": "ra-1797688461-b-blind de um agente"}])
        self.assertEqual(len(b.pending_inbox()), 4)
        n = b.mark_seen_external({"p:a": "... a tratar o caso ra-1797688461-b-blind ..."})
        self.assertEqual(n, 1)
        left = {it["body"][:30] for it in b.pending_inbox()}
        self.assertEqual(len(left), 3)                 # agent-to-agent and unseen notes stay
        items = b._load_inbox("p:a")
        for it in items:
            if "HALTETH" in it["body"]:
                it["t"] = time.time() - 13 * 3600
        b._save_inbox("p:a", items)
        self.assertEqual(b.mark_seen_external({}), 1)  # info note older than 12 h: expired
        self.assertEqual(len(b.pending_inbox()), 2)    # the action request and the agent note stay

    def test_mimir_note_superseded_by_newer(self):
        b = self.backend
        now = time.time()
        mk = lambda i, t, ch: {"id": i, "t": t, "from": "ext:ext:unverified", "to": "p:a",
                               "body": "[research relay] NÃO precisas de responder. RUJIRA mimir_changed changes=%s height=2916%04d" % (ch, int(t) % 9999)}
        b._save_inbox("p:a", [mk("o1", now - 300, '{"HALTSIGNINGETH": [1, 0]}'),
                              mk("o2", now - 200, '{"HALTETHTRADING": [0, 1], "HALTSIGNINGETH": [0, 1]}'),
                              mk("o3", now - 100, '{"HALTSIGNINGETH": [1, 0]}')])
        self.assertEqual(b.mark_seen_external({}), 1)   # o1 only: o2 also reports HALTETHTRADING, still the newest for it
        self.assertEqual(sorted(it["id"] for it in b.pending_inbox()), ["o2", "o3"])

    def test_close_brief_of_ended_task_and_seen_result(self):
        b = self.backend
        (self.cfg.state_dir / "board").mkdir(parents=True, exist_ok=True)
        b._save_json(self.cfg.state_dir / "board" / "p.json", {"claims": [
            {"id": "97faf137", "status": "done", "by": "p:a", "assigned_by": "p:b"},
            {"id": "11112222", "status": "active", "by": "p:a", "assigned_by": "p:b"}], "findings": []})
        now = time.time()
        b._save_inbox("p:a", [
            {"id": "a1", "t": now, "from": "ext:p:b", "to": "p:a", "task": "97faf137", "body": "[tarefa delegada 97faf137] x"},
            {"id": "a2", "t": now, "from": "ext:p:b", "to": "p:a", "task": "11112222", "body": "[tarefa delegada 11112222] y"}])
        b._save_inbox("p:b", [
            {"id": "b1", "t": now, "from": "ext:p:a", "to": "p:b", "task": "97faf137", "body": "[a tarefa 97faf137 está FEITA] z"}])
        self.assertEqual(b.mark_seen_external({}), 1)              # only the brief of the ended task
        self.assertEqual(b.mark_seen_external({"p:b": "li o 97faf137"}), 1)   # result seen by the requester
        self.assertEqual([it["id"] for it in b.pending_inbox()], ["a2"])


class TestAgyDetection(unittest.TestCase):
    def test_capitalised_process_and_open_brain_folder(self):
        from unittest import mock
        from agent_hub import restore
        pid, comm = restore._find_agent(10, {10: [11]}, {10: ("zsh", 0), 11: ("Agy", 0)})
        self.assertEqual((pid, comm), (11, "agy"))
        lsof = ("p11\nn/Users/x/.gemini/antigravity-cli/brain\n"
                "n/Users/x/.gemini/antigravity-cli/brain/98146669-a5c5-4bb4-93d7-bc0451deaca0\n"
                "n/Users/x/.gemini/antigravity-cli/brain/98146669-a5c5-4bb4-93d7-bc0451deaca0/.user_uploaded\n")
        with mock.patch.object(restore.subprocess, "run", return_value=mock.Mock(stdout=lsof)):
            self.assertEqual(restore._agy_open_conversation(11), "98146669-a5c5-4bb4-93d7-bc0451deaca0")
        two = lsof + "n/Users/x/.gemini/antigravity-cli/brain/11111111-2222-3333-4444-555555555555\n"
        with mock.patch.object(restore.subprocess, "run", return_value=mock.Mock(stdout=two)):
            self.assertEqual(restore._agy_open_conversation(11), "")          # ambiguous: no guess


if __name__ == "__main__":
    unittest.main()
