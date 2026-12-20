"""Hardened async HTTP + WebSocket server for Agent Hub, behind a Caddy gateway.

Round 3 (Claude Code, 2026-12-17), replacing the direct-tailnet + token design:
- The hub listens on 127.0.0.1 only. Caddy (AGENT_HUB_GATEWAY_DIR) terminates TLS for
  https://<public host>, aborts every non-tailnet client, and adds two headers it always overwrites:
  `X-Hub-Gateway: <shared secret>` and `X-Hub-Peer: {remote_host}` (the real TCP client address).
- A request counts as the operator only if: the TCP peer is loopback, the secret matches (constant
  time), X-Hub-Peer is a tailnet address that is not loopback and not one of the Mac's own tailnet
  addresses (auto-detected at start), and `tailscale whois` of that address returns an allowed
  login on an untagged node that is not the Mac itself. Everything else is 401 (fail closed).
  A local process that goes through Caddy arrives from the Mac's own address and is refused; one
  that connects to 127.0.0.1:8765 directly has no secret.
- Host must be the public name; Origin must be https://<public name> on POST/DELETE/PUT and on the
  WebSocket; GETs with a cross-site Sec-Fetch-Site are refused (no DNS rebinding, no CSRF).
- Strict CSP (no inline script), allowlisted static files, no token login.
"""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import logging
from pathlib import Path
import shutil
import subprocess
import time
from typing import Callable
from urllib.parse import parse_qs, unquote, urlparse

from . import __version__, restore, usage
from .config import HubConfig, VALID_PROFILES
from .tmux_backend import MAX_IMAGE_BYTES, BusError, BusPausedError, PermissionDeniedError, TmuxBackend
from .ws import accept_key, bridge_tmux_websocket

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).resolve().parent / "static"
TAILSCALE_NETS = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))
MAX_HEADERS = 64
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
SECURITY_HEADERS = [
    f"Content-Security-Policy: {CSP}",
    "X-Content-Type-Options: nosniff",
    "X-Frame-Options: DENY",
    "Referrer-Policy: no-referrer",
    "Cross-Origin-Opener-Policy: same-origin",
    "Cross-Origin-Resource-Policy: same-origin",
]
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/vendor/xterm.js": ("vendor/xterm.js", "text/javascript; charset=utf-8"),
    "/static/vendor/xterm.css": ("vendor/xterm.css", "text/css; charset=utf-8"),
    "/static/vendor/addon-fit.js": ("vendor/addon-fit.js", "text/javascript; charset=utf-8"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
    "/static/icon.svg": ("icon.svg", "image/svg+xml"),
    "/static/icon-192.png": ("icon-192.png", "image/png"),
    "/static/icon-512.png": ("icon-512.png", "image/png"),
    "/apple-touch-icon.png": ("icon-180.png", "image/png"),
    "/sw.js": ("sw.js", "text/javascript; charset=utf-8"),
}
TS_BIN_CANDIDATES = ("/Applications/Tailscale.app/Contents/MacOS/Tailscale",)


class BadRequest(ValueError):
    pass


def is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def is_tailscale_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address((host or "").strip())
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in TAILSCALE_NETS)


def is_allowed_origin(origin: str | None, allowed_origins: frozenset[str]) -> bool:
    """Exact origin match only. Missing Origin is refused."""
    if not origin:
        return False
    return origin.strip().rstrip("/") in allowed_origins


def _ts_bin() -> str:
    for c in TS_BIN_CANDIDATES:
        if Path(c).exists():
            return c
    return shutil.which("tailscale") or ""


def detect_self_ips() -> tuple[str, ...]:
    """The Mac's own tailnet addresses, from `tailscale status --json`. Raises if unavailable."""
    ts = _ts_bin()
    if not ts:
        raise RuntimeError("tailscale CLI not found: cannot detect the Mac's own tailnet IPs")
    proc = subprocess.run([ts, "status", "--json"], capture_output=True, timeout=10, check=False)
    if proc.returncode != 0:
        raise RuntimeError("tailscale status failed: cannot detect the Mac's own tailnet IPs")
    ips = tuple((json.loads(proc.stdout).get("Self") or {}).get("TailscaleIPs") or ())
    if not ips:
        raise RuntimeError("tailscale status returned no self IPs")
    return ips


def tailscale_whois(peer_ip: str) -> dict | None:
    """`tailscale whois --json <ip>` -> {"login", "tags", "addresses"}; None on any failure (fail closed)."""
    if not is_tailscale_ip(peer_ip):
        return None
    ts = _ts_bin()
    if not ts:
        return None
    try:
        proc = subprocess.run([ts, "whois", "--json", peer_ip], capture_output=True, timeout=3.0, check=False)
        if proc.returncode != 0:
            return None
        data = json.loads(proc.stdout.decode("utf-8", errors="replace"))
        node = data.get("Node") or {}
        login = ((data.get("UserProfile") or {}).get("LoginName") or "").strip().lower()
        addrs = [str(a).split("/")[0] for a in (node.get("Addresses") or [])]
        return {"login": login, "tags": list(node.get("Tags") or []), "addresses": addrs} if login else None
    except Exception:  # noqa: BLE001
        return None


def _int_param(qs: dict[str, list[str]], key: str, default: int, lo: int, hi: int) -> int:
    raw = (qs.get(key) or [str(default)])[0]
    try:
        v = int(raw)
    except ValueError as exc:
        raise BadRequest(f"{key} must be an integer") from exc
    return max(lo, min(v, hi))


class AgentHubServer:
    def __init__(
        self,
        cfg: HubConfig,
        backend: TmuxBackend | None = None,
        *,
        whois_fn: Callable[[str], dict | None] | None = None,
        gateway_secret: str | None = None,
        self_ips: tuple[str, ...] | None = None,
    ):
        if not is_loopback_host(cfg.host):
            raise ValueError(f"refusing to bind {cfg.host!r}: the hub listens on 127.0.0.1 behind Caddy only")
        self.cfg = cfg
        self.backend = backend or TmuxBackend(cfg)
        self.whois_fn = whois_fn or tailscale_whois
        self._secret = gateway_secret if gateway_secret is not None else self._read_secret()
        self._detect_self = self_ips is None
        detected = self_ips if self_ips is not None else detect_self_ips()
        self.self_ips = frozenset(str(ipaddress.ip_address(x)) for x in (*cfg.self_tailnet_ips, *detected))
        self._whois_cache: dict[str, tuple[float, dict | None]] = {}
        self._server: asyncio.AbstractServer | None = None
        self._sweeper: asyncio.Task | None = None
        self._deliverer: asyncio.Task | None = None
        self._notifier: asyncio.Task | None = None

    def _read_secret(self) -> str:
        p = self.cfg.effective_gateway_secret_file
        try:
            if p.stat().st_mode & 0o077:
                raise RuntimeError(f"{p} must be mode 0600")
            s = p.read_text(encoding="utf-8").strip()
        except FileNotFoundError as exc:
            raise RuntimeError(f"gateway secret file missing: {p}") from exc
        if len(s) < 32:
            raise RuntimeError("gateway secret too short")
        return s

    async def start(self) -> tuple[str, int]:
        if not self.cfg.auth_configured():
            logger.warning("AGENT_HUB_ALLOWED_LOGINS empty: every request will be refused (401)")
        self._server = await asyncio.start_server(self._handle_client, self.cfg.host, self.cfg.port)
        sock = self._server.sockets[0]
        host, port = sock.getsockname()[:2]
        logger.info("agent-hub listening on http://%s:%d (public https://%s via Caddy)", host, port, self.cfg.public_host)
        self._sweeper = asyncio.create_task(self._sweep_loop())
        self._deliverer = asyncio.create_task(self._deliver_loop())
        self._notifier = asyncio.create_task(self._notify_loop())
        return host, port

    async def _sweep_loop(self) -> None:
        while True:
            if self._detect_self:
                try:
                    fresh = await asyncio.to_thread(detect_self_ips)
                    merged = self.self_ips | frozenset(str(ipaddress.ip_address(x)) for x in fresh)
                    if merged != self.self_ips:
                        logger.warning("self tailnet IPs changed: now %s", sorted(merged))
                        self._whois_cache.clear()
                    self.self_ips = merged  # only ever grows: an old self IP stays refused
                except Exception:  # noqa: BLE001
                    logger.exception("self IP refresh failed (keeping the known set)")
            try:
                n = await asyncio.to_thread(self.backend.sweep_views)
                if n:
                    logger.info("removed %d orphan ah-view sessions", n)
            except Exception:  # noqa: BLE001
                logger.exception("view sweep failed")
            try:
                gone = await asyncio.to_thread(self.backend.sweep_drops)
                if gone:
                    logger.info("deleted %d sent images", len(gone))
            except Exception:  # noqa: BLE001
                logger.exception("image sweep failed")
            try:
                await asyncio.to_thread(restore.tick, self.backend)
            except Exception:  # noqa: BLE001
                logger.exception("snapshot/restore tick failed")
            await asyncio.sleep(60)

    async def _deliver_loop(self) -> None:
        """Deliver fresh inbox messages between agents that may talk, once their target is idle."""
        while True:
            await asyncio.sleep(15)
            try:
                for d in await asyncio.to_thread(self.backend.auto_deliver_pending):
                    logger.info("auto-delivered inbox %s %s -> %s", d["id"], d["from"], d["to"])
            except Exception:  # noqa: BLE001
                logger.exception("inbox auto-delivery failed")

    async def _notify_loop(self) -> None:
        """Web Push: a Claude hook signal triggers a check at once; a 20 s scan covers the rest."""
        from .push import Push
        self.push = Push(self.backend)
        n = 0
        while True:
            await asyncio.sleep(2)
            n += 1
            try:
                fresh = await asyncio.to_thread(self.push.new_signals)
                if fresh:
                    await asyncio.sleep(1.5)          # let the prompt reach the screen (the screen is the authority)
                if fresh or n % 10 == 0:
                    await asyncio.to_thread(self.push.scan)
                if n % 30 == 0:
                    await asyncio.to_thread(self._summarize_one)
                if n % 30 == 15:
                    await asyncio.to_thread(self._close_seen_inbox)
            except Exception:  # noqa: BLE001
                logger.exception("push notify failed")

    def _close_seen_inbox(self) -> None:
        """Close external inbox notes the target agent already knows (see TmuxBackend.mark_seen_external)."""
        from .summaries import Summaries
        b = self.backend
        if not any(str(it.get("from", "")).startswith("ext:") for it in b.pending_inbox()):
            return
        texts = Summaries(b).recent_text_by_window()
        by_name = {s.name: texts[s.window_id] for s in b.list_sessions() if s.window_id in texts}
        n = b.mark_seen_external(by_name)
        if n:
            logger.info("closed %d external inbox note(s) the agent already had", n)

    def _summarize_one(self) -> None:
        from .summaries import Summaries
        if not hasattr(self, "_summ"):
            self._summ = Summaries(self.backend)
        idle = {x.window_id for x in self.backend.list_sessions() if x.state == "idle"}
        rid = self._summ.tick(idle)
        if rid:
            logger.info("session summary updated for %s", rid[:8])

    async def close(self) -> None:
        if self._sweeper is not None:
            self._sweeper.cancel()
            self._sweeper = None
        if self._deliverer is not None:
            self._deliverer.cancel()
            self._deliverer = None
        if self._notifier is not None:
            self._notifier.cancel()
            self._notifier = None
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def serve_forever(self) -> None:
        await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    # ── auth ─────────────────────────────────────────────────────────────────

    def _peer_ip(self, writer: asyncio.StreamWriter) -> str:
        try:
            peer = writer.get_extra_info("peername")
        except Exception:  # noqa: BLE001
            peer = None
        return str(peer[0]) if peer else ""

    async def _whois(self, ip: str) -> dict | None:
        now = time.monotonic()
        hit = self._whois_cache.get(ip)
        if hit and now - hit[0] < 30:
            return hit[1]
        info = await asyncio.to_thread(self.whois_fn, ip)
        if len(self._whois_cache) > 256:
            self._whois_cache.clear()
        self._whois_cache[ip] = (now, info)
        return info

    async def _check_auth(self, headers: dict[str, str], writer: asyncio.StreamWriter) -> str | None:
        """Return the operator login, or None (fail closed)."""
        if not self.cfg.allowed_logins or not self._secret:
            return None
        if not is_loopback_host(self._peer_ip(writer)):
            return None
        if not hmac.compare_digest(headers.get("x-hub-gateway", "").encode(), self._secret.encode()):
            return None
        raw_peer = headers.get("x-hub-peer", "").strip()
        try:
            peer = str(ipaddress.ip_address(raw_peer))
        except ValueError:
            return None
        if is_loopback_host(peer) or not is_tailscale_ip(peer) or peer in self.self_ips:
            return None
        info = await self._whois(peer)
        if not info:
            return None
        if info.get("tags"):
            return None  # servers are tagged: never an operator device
        if any(a in self.self_ips for a in info.get("addresses") or []):
            return None
        login = (info.get("login") or "").strip().lower()
        return login if login in self.cfg.allowed_logins else None

    def _host_ok(self, headers: dict[str, str]) -> bool:
        return headers.get("host", "").strip().lower() == self.cfg.public_host

    def _check_origin(self, headers: dict[str, str]) -> bool:
        return is_allowed_origin(headers.get("origin"), self.cfg.effective_origins())

    # ── HTTP/1.1 + WS dispatcher ────────────────────────────────────────────

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not req_line:
                return
            parts = req_line.decode("latin1").strip().split(" ")
            if len(parts) < 2:
                await self._send_json(writer, 400, {"error": "bad request"})
                return
            method, target = parts[0].upper(), parts[1]

            headers: dict[str, str] = {}
            n = 0
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=10.0)
                if not line or line in (b"\r\n", b"\n"):
                    break
                n += 1
                if n > MAX_HEADERS or len(line) > 8192:
                    await self._send_json(writer, 431, {"error": "headers too large"})
                    return
                k, _, v = line.decode("latin1").partition(":")
                headers[k.strip().lower()] = v.strip()

            if not self._host_ok(headers):
                await self._send_json(writer, 421, {"error": "misdirected request"})
                return

            parsed = urlparse(target)
            path = unquote(parsed.path)
            qs = parse_qs(parsed.query)

            if method == "GET" and headers.get("upgrade", "").lower() == "websocket":
                await self._handle_ws(reader, writer, path, qs, headers)
                return

            try:
                content_length = int(headers.get("content-length") or 0)
            except ValueError:
                await self._send_json(writer, 400, {"error": "bad content-length"})
                return
            limit = MAX_IMAGE_BYTES if (method == "POST" and path.endswith("/image")) else 262_144
            if content_length < 0 or content_length > limit:
                await self._send_json(writer, 413, {"error": "body too large"})
                return
            body = await reader.readexactly(content_length) if content_length > 0 else b""

            await self._route_http(writer, method, path, qs, headers, body)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            pass
        except Exception:  # noqa: BLE001
            logger.exception("request failed")
            try:
                await self._send_json(writer, 500, {"error": "internal error"})
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _route_http(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        path: str,
        qs: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
    ) -> None:
        if method in ("POST", "DELETE", "PUT") and not self._check_origin(headers):
            await self._send_json(writer, 403, {"error": "origin missing or not allowed"})
            return
        if method == "GET" and headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
            await self._send_json(writer, 403, {"error": "cross-site request refused"})
            return

        login = await self._check_auth(headers, writer)
        if not login:
            await self._send_json(writer, 401, {"error": "unauthorized"})
            return

        if method == "GET" and path in STATIC_FILES:
            fname, ctype = STATIC_FILES[path]
            await self._send_raw(writer, 200, (STATIC_DIR / fname).read_bytes(), ctype)
            return

        b = self.backend
        try:
            if method == "GET" and path == "/api/health":
                await self._send_json(writer, 200, {"ok": True, "version": __version__, "paused": b.is_paused()})
                return

            if method == "GET" and path == "/api/sessions":
                sessions = [s.to_dict() for s in await asyncio.to_thread(b.list_sessions)]
                await self._send_json(writer, 200, {
                    "paused": b.is_paused(),
                    "default_cwd": self.cfg.default_cwd,
                    "work_dir": str(self.cfg.effective_work_dir),
                    "profiles": list(VALID_PROFILES),
                    "sessions": sessions,
                })
                return

            if method == "POST" and path == "/api/sessions":
                data = self._json(body)
                if "command" in data or "kind" in data:
                    await self._send_json(writer, 400, {"error": "use a fixed 'profile'; command/shell forbidden"})
                    return
                s = await asyncio.to_thread(
                    b.create_session,
                    str(data.get("name", "")),
                    profile=str(data.get("profile", "")),
                    cwd=(str(data.get("cwd")) if data.get("cwd") else None),
                    remote_control=bool(data.get("remote_control", False)),
                    readable_by_agents=bool(data.get("readable_by_agents", False)),
                )
                await self._send_json(writer, 201, {"ok": True, "session": s.to_dict()})
                return

            if path.startswith("/api/sessions/"):
                rest = path[len("/api/sessions/"):].strip("/")
                parts = rest.split("/")
                sname = parts[0]

                if len(parts) == 1 and method == "DELETE":
                    await asyncio.to_thread(b.kill_session, sname)
                    await self._send_json(writer, 200, {"ok": True})
                    return
                if len(parts) == 2 and parts[1] == "send" and method == "POST":
                    data = self._json(body)
                    ev = await asyncio.to_thread(
                        b.human_send_to_pty, sname, str(data.get("message", "")), submit=bool(data.get("submit", True))
                    )
                    await self._send_json(writer, 200, {"ok": True, "event": ev})
                    return
                if len(parts) == 2 and parts[1] == "rename" and method == "POST":
                    data = self._json(body)
                    newname = await asyncio.to_thread(b.rename_window, sname, str(data.get("name", "")))
                    await self._send_json(writer, 200, {"ok": True, "name": newname})
                    return
                if len(parts) == 2 and parts[1] == "group" and method == "POST":
                    data = self._json(body)
                    newname = await asyncio.to_thread(b.move_to_group, sname, str(data.get("group", "")), bool(data.get("create")))
                    await self._send_json(writer, 200, {"ok": True, "name": newname})
                    return
                if len(parts) == 2 and parts[1] == "talk" and method == "POST":
                    data = self._json(body)
                    ok = await asyncio.to_thread(b.set_agents_may_talk, sname, bool(data.get("allowed", False)))
                    await self._send_json(writer, 200, {"ok": True, "agents_may_talk": ok})
                    return
                if len(parts) == 2 and parts[1] == "answer" and method == "POST":
                    data = self._json(body)
                    out = await asyncio.to_thread(b.answer_request, sname, str(data.get("decision", "")),
                                                  float(data.get("t") or 0))
                    await self._send_json(writer, 200, out)
                    return
                if len(parts) == 2 and parts[1] == "seen" and method == "POST":
                    await asyncio.to_thread(b.mark_seen, sname)
                    await self._send_json(writer, 200, {"ok": True})
                    return
                if len(parts) == 2 and parts[1] == "image" and method == "POST":
                    ev = await asyncio.to_thread(b.save_dropped_image, sname, body)
                    await self._send_json(writer, 200, {"ok": True, "event": ev})
                    return
                if len(parts) == 2 and parts[1] == "visibility" and method == "POST":
                    data = self._json(body)
                    meta = await asyncio.to_thread(b.set_readable_by_agents, sname, bool(data.get("readable_by_agents", False)))
                    await self._send_json(writer, 200, {"ok": True, "readable_by_agents": meta["readable_by_agents"]})
                    return
                if len(parts) == 2 and parts[1] == "inbox" and method == "GET":
                    unread_only = (qs.get("unread_only") or ["0"])[0] in ("1", "true")
                    items = await asyncio.to_thread(b.read_inbox, sname, unread_only=unread_only, mark_read=False, limit=40)
                    await self._send_json(writer, 200, {"session": sname, "messages": items})
                    return
                if len(parts) == 4 and parts[1] == "inbox" and parts[3] == "dismiss" and method == "POST":
                    await self._send_json(writer, 200, {"ok": True, **await asyncio.to_thread(b.dismiss_inbox, sname, parts[2])})
                    return
                if len(parts) == 4 and parts[1] == "inbox" and parts[3] == "deliver" and method == "POST":
                    ev = await asyncio.to_thread(b.deliver_inbox_to_pty, sname, parts[2])
                    await self._send_json(writer, 200, {"ok": True, "event": ev})
                    return
                if len(parts) == 2 and parts[1] == "images" and method == "GET":
                    sent = await asyncio.to_thread(b.session_images, sname)
                    try:
                        shown = await asyncio.to_thread(b.agent_images, sname)
                    except (BusError, OSError):
                        shown = []
                    await self._send_json(writer, 200, {"session": sname, "images": sent, "agent": shown})
                    return
                if len(parts) == 2 and parts[1] == "image" and method == "GET":
                    got = await asyncio.to_thread(b.agent_image, sname, (qs.get("path") or [""])[0])
                    if not got:
                        await self._send_json(writer, 404, {"error": "not an image"})
                        return
                    await self._send_raw(writer, 200, got[0], got[1])
                    return
                if len(parts) == 2 and parts[1] == "capture" and method == "GET":
                    lines = _int_param(qs, "lines", 120, 1, 2000)
                    text = await asyncio.to_thread(b.read_session, sname, lines=lines, raw=False, as_agent=False)
                    await self._send_json(writer, 200, {"session": sname, "text": text})
                    return

            if method == "GET" and path.startswith("/api/drops/"):
                got = await asyncio.to_thread(b.drop_image, path[len("/api/drops/"):])
                if not got:
                    await self._send_json(writer, 404, {"error": "image gone (not in any conversation)"})
                    return
                await self._send_raw(writer, 200, got[0], got[1])
                return
            if method == "GET" and path == "/api/inbox":
                pending = await asyncio.to_thread(b.pending_inbox)
                talk = await asyncio.to_thread(b.agent_conversations)
                await self._send_json(writer, 200, {"pending": pending, "conversations": talk})
                return
            if path.startswith("/api/push/"):
                from .push import Push
                pu = getattr(self, "push", None) or Push(b)
                data = self._json(body) if method == "POST" else {}
                if path == "/api/push/key" and method == "GET":
                    await self._send_json(writer, 200, {"key": await asyncio.to_thread(pu.public_key)})
                    return
                if path == "/api/push/status" and method == "POST":
                    await self._send_json(writer, 200, await asyncio.to_thread(pu.status, str(data.get("endpoint", ""))))
                    return
                if path == "/api/push/subscribe" and method == "POST":
                    out = await asyncio.to_thread(pu.subscribe, data.get("subscription") or {}, data.get("prefs") or {})
                    await self._send_json(writer, 200, out)
                    return
                if path == "/api/push/unsubscribe" and method == "POST":
                    await self._send_json(writer, 200, await asyncio.to_thread(pu.unsubscribe, str(data.get("endpoint", ""))))
                    return
                if path == "/api/push/test" and method == "POST":
                    out = await asyncio.to_thread(pu.send, "needs", "👁 Agent Hub", "Teste: os avisos chegam a este aparelho.",
                                                  "teste", "/", str(data.get("endpoint", "")))
                    await self._send_json(writer, 200, out)
                    return
            if path == "/api/board" and method == "GET":
                from .board import Board
                bd = Board(b)
                projects = await asyncio.to_thread(bd.projects)
                proj = (qs.get("project") or [""])[0][:64] or (projects[0] if projects else "")
                if not proj:
                    await self._send_json(writer, 200, {"projects": [], "project": "", "claims": [], "findings": []})
                    return
                q = (qs.get("q") or [""])[0][:200]
                claims = await asyncio.to_thread(bd.claims, proj, 20)
                findings = await asyncio.to_thread(bd.search, proj, q, 200)
                await self._send_json(writer, 200, {"projects": projects, "project": proj, "claims": claims, "findings": findings})
                return
            if path.startswith("/api/board/") and method == "POST":
                from .board import Board
                parts = path.split("/")[3:]          # <project>/claims/<id>/release | <project>/findings/<id>/delete
                if len(parts) == 4 and parts[1] == "claims" and parts[3] == "release":
                    out = await asyncio.to_thread(Board(b).release, None, parts[0], parts[2], "", False)
                    await self._send_json(writer, 200, out)
                    return
                if len(parts) == 4 and parts[1] == "findings" and parts[3] == "delete":
                    await asyncio.to_thread(Board(b).delete_finding, parts[0], parts[2])
                    await self._send_json(writer, 200, {"ok": True})
                    return
            if method == "POST" and path == "/api/tmux-order":
                data = self._json(body)
                order = await asyncio.to_thread(b.reorder_group, str(data.get("project", "")), data.get("order"))
                await self._send_json(writer, 200, {"ok": True, "order": order})
                return
            if method == "POST" and path == "/api/order":
                data = self._json(body)
                await self._send_json(writer, 200, await asyncio.to_thread(b.set_order, data.get("order")))
                return
            if method == "POST" and path == "/api/favorite":
                data = self._json(body)
                out = await asyncio.to_thread(b.set_favorite, str(data.get("session", ""))[:200], bool(data.get("on")))
                await self._send_json(writer, 200, out)
                return
            if method == "GET" and path == "/api/restore":
                await self._send_json(writer, 200, await asyncio.to_thread(restore.status, b))
                return
            if method == "POST" and path == "/api/restore":
                await self._send_json(writer, 200, await asyncio.to_thread(restore.restore_previous, b))
                return
            if method == "GET" and path == "/api/usage":
                await self._send_json(writer, 200, await asyncio.to_thread(usage.all_accounts))
                return
            if method == "GET" and path == "/api/dirs":
                want = (qs.get("path") or [""])[0][:1024]
                await self._send_json(writer, 200, await asyncio.to_thread(b.list_dirs, want))
                return
            if method == "GET" and path == "/api/specs":
                limit = _int_param(qs, "limit", 30, 1, 100)
                await self._send_json(writer, 200, {"specs": await asyncio.to_thread(b.list_specs, limit=limit)})
                return
            if method == "GET" and path == "/api/bus":
                limit = _int_param(qs, "limit", 40, 1, 200)
                await self._send_json(writer, 200, {"paused": b.is_paused(), "events": b.bus_history(limit=limit)})
                return
            if method == "POST" and path == "/api/bus/pause":
                b.pause_bus("web-ui")
                await self._send_json(writer, 200, {"ok": True, "paused": True})
                return
            if method == "POST" and path == "/api/bus/resume":
                b.resume_bus()
                await self._send_json(writer, 200, {"ok": True, "paused": False})
                return

            await self._send_json(writer, 404, {"error": "not found"})
        except BusPausedError as exc:
            await self._send_json(writer, 423, {"error": str(exc)})
        except PermissionDeniedError as exc:
            await self._send_json(writer, 403, {"error": str(exc)})
        except (BusError, ValueError, KeyError, TypeError) as exc:
            await self._send_json(writer, 400, {"error": str(exc)[:300]})

    @staticmethod
    def _json(body: bytes) -> dict:
        try:
            data = json.loads(body.decode("utf-8") or "{}")
        except ValueError as exc:
            raise BadRequest("invalid JSON body") from exc
        if not isinstance(data, dict):
            raise BadRequest("JSON body must be an object")
        return data

    async def _handle_ws(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        path: str,
        qs: dict[str, list[str]],
        headers: dict[str, str],
    ) -> None:
        if not self._check_origin(headers):
            await self._send_json(writer, 403, {"error": "origin missing or not allowed"})
            return
        if not await self._check_auth(headers, writer):
            await self._send_json(writer, 401, {"error": "unauthorized"})
            return
        if not path.startswith("/ws/term/"):
            await self._send_json(writer, 404, {"error": "unknown ws path"})
            return
        ws_key = headers.get("sec-websocket-key")
        if not ws_key:
            await self._send_json(writer, 400, {"error": "missing Sec-WebSocket-Key"})
            return
        try:
            cols = _int_param(qs, "cols", 120, 20, 500)
            rows = _int_param(qs, "rows", 36, 5, 200)
        except BadRequest as exc:
            await self._send_json(writer, 400, {"error": str(exc)})
            return
        sname = path[len("/ws/term/"):].strip("/")
        try:
            _, argv, cleanup_argv = await asyncio.to_thread(self.backend.grouped_attach_spec, sname)
        except (BusError, ValueError) as exc:
            await self._send_json(writer, 404, {"error": str(exc)[:300]})
            return
        try:
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept_key(ws_key)}\r\n"
                "\r\n"
            )
            writer.write(resp.encode("ascii"))
            await writer.drain()
            await bridge_tmux_websocket(reader, writer, argv, cleanup_argv=cleanup_argv, cols=cols, rows=rows)
        finally:
            # bridge_tmux_websocket cleans up on its own exit; this covers failures before it ran.
            await asyncio.to_thread(subprocess.run, cleanup_argv, capture_output=True, check=False)

    @staticmethod
    async def _send_raw(
        writer: asyncio.StreamWriter,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: list[str] | None = None,
    ) -> None:
        reasons = {
            200: "OK", 201: "Created", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
            404: "Not Found", 413: "Payload Too Large", 421: "Misdirected Request", 423: "Locked",
            431: "Request Header Fields Too Large", 500: "Internal Server Error",
        }
        extra = "".join(f"{h}\r\n" for h in [*SECURITY_HEADERS, *(extra_headers or [])])
        head = (
            f"HTTP/1.1 {status} {reasons.get(status, 'OK')}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            f"{extra}"
            "Connection: close\r\n\r\n"
        )
        writer.write(head.encode("ascii") + body)
        await writer.drain()

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        data: dict,
        extra_headers: list[str] | None = None,
    ) -> None:
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        await self._send_raw(writer, status, payload, "application/json; charset=utf-8", extra_headers)
