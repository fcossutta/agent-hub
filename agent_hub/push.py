"""Web Push to the operator's phone (12-19 operator OK). Opt-in only: nothing is sent until the operator
taps "Ativar avisos" in the hub on that device.

- When: an agent waits for the operator (`needs`: approval or question) and, if the operator wants it, when
  an agent finishes (`done`). The Claude hook makes `needs` instant; a 20 s scan covers Codex/agy too.
- What: the window name, the agent's title and the KIND of request (tool name). Never the command or the
  file: the text shows on the lock screen and goes through Apple's push service.
- How: the hub stays stdlib; the encryption runs in a separate venv (push_send.py) as a subprocess.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import time
import urllib.parse
from pathlib import Path

logger = logging.getLogger(__name__)

PUSH_PY = Path(os.environ.get("AGENT_HUB_PUSH_PYTHON")
               or Path.home() / "Services" / "agent-hub-push" / "venv" / "bin" / "python")
SENDER = Path(__file__).with_name("push_send.py")
DEFAULT_PREFS = {"needs": True, "done": False}
DONE_MIN_GAP_S = 180


class Push:
    def __init__(self, backend):
        self.backend = backend
        self.dir = backend.cfg.state_dir
        self._subs_path = self.dir / "push.json"
        self._vapid_path = self.dir / "vapid.json"
        self._episode: set[str] = set()       # windows already announced in their current `needs`
        self._done_seen: set[str] = set()     # windows whose `done` was already announced
        self._done_last: dict[str, float] = {}
        self._sig_seen: dict[str, float] = {}

    # ── keys and subscriptions ──
    def available(self) -> bool:
        return PUSH_PY.exists()

    def _run(self, mode: str, job: dict | None = None, timeout: float = 60) -> dict:
        proc = subprocess.run([str(PUSH_PY), "-I", str(SENDER), mode], input=json.dumps(job or {}).encode(),
                              capture_output=True, timeout=timeout, check=False)
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or b"").decode("utf-8", "replace")[-300:] or "push helper failed")
        return json.loads(proc.stdout.decode() or "{}")

    def _vapid(self) -> dict:
        with self.backend._locked():
            v = self.backend._load_json(self._vapid_path)
            if not v.get("public"):
                v = self._run("genkeys")
                self.backend._save_json(self._vapid_path, v)
                os.chmod(self._vapid_path, 0o600)
            return v

    def public_key(self) -> str:
        return self._vapid()["public"]

    def _subs(self) -> dict:
        return self.backend._load_json(self._subs_path)

    def subscribe(self, sub: dict, prefs: dict | None = None) -> dict:
        ep = str((sub or {}).get("endpoint", ""))
        host = urllib.parse.urlparse(ep).hostname or ""
        if not ep.startswith("https://") or not (sub.get("keys") or {}).get("p256dh"):
            raise ValueError("invalid push subscription")
        if not host.endswith(("push.apple.com", "googleapis.com", "mozilla.com", "windows.com", "mozaws.net")):
            raise ValueError(f"unexpected push service {host}")
        with self.backend._locked():
            subs = self._subs()
            old = subs.get(ep, {})
            p = dict(DEFAULT_PREFS, **(old.get("prefs") or {}), **{k: bool(v) for k, v in (prefs or {}).items() if k in DEFAULT_PREFS})
            subs[ep] = {"sub": {"endpoint": ep, "keys": sub["keys"]}, "prefs": p, "t": old.get("t") or time.time()}
            self.backend._save_json(self._subs_path, subs)
            os.chmod(self._subs_path, 0o600)
        return {"ok": True, "prefs": p}

    def unsubscribe(self, endpoint: str) -> dict:
        with self.backend._locked():
            subs = self._subs()
            subs.pop(endpoint, None)
            self.backend._save_json(self._subs_path, subs)
        return {"ok": True}

    def status(self, endpoint: str) -> dict:
        s = self._subs().get(endpoint)
        return {"available": self.available(), "subscribed": bool(s), "prefs": (s or {}).get("prefs", DEFAULT_PREFS),
                "devices": len(self._subs())}

    def send(self, kind: str, title: str, body: str, tag: str, url: str = "/", only: str = "") -> dict:
        subs = self._subs()
        targets = [v["sub"] for ep, v in subs.items()
                   if (only and ep == only) or (not only and (v.get("prefs") or DEFAULT_PREFS).get(kind))]
        if not targets:
            return {"sent": 0}
        v = self._vapid()
        out = self._run("send", {"private_pem": v["private_pem"], "subs": targets, "ttl": 900,
                                 "subject": f"https://{self.backend.cfg.public_host}",
                                 "payload": {"title": title[:80], "body": body[:160], "tag": tag[:64], "url": url}})
        if out.get("gone"):
            with self.backend._locked():
                subs = self._subs()
                for ep in out["gone"]:
                    subs.pop(ep, None)
                self.backend._save_json(self._subs_path, subs)
        if out.get("errors"):
            logger.warning("push errors: %s", out["errors"][:3])
        return out

    # ── what to announce ──
    @staticmethod
    def _url(name: str) -> str:
        return "/?s=" + urllib.parse.quote(name, safe="")

    def _announce_needs(self, s) -> None:
        req = s.request or {}
        what = ("Tem uma pergunta para ti" if req.get("kind") == "question"
                else f"Pede aprovação ({req['tool']})" if req.get("tool") else "Precisa de ti")
        self.send("needs", f"👁 {s.name}", f"{what}{' · ' + s.title if s.title else ''}", s.name, self._url(s.name))

    def scan(self, sessions=None) -> None:
        """Announce new `needs` (once per episode) and, for who wants it, new `done`."""
        if not self._subs():
            return
        sessions = sessions if sessions is not None else self.backend.list_sessions()
        now = time.time()
        if not getattr(self, "_primed", False):     # after a hub restart: learn the current state, announce nothing
            self._primed = True
            self._episode = {s.window_id for s in sessions if s.attention == "needs"}
            self._done_seen = {s.window_id for s in sessions if s.attention == "done"}
            self._plan_seen = {s.window_id: s.plan["t"] for s in sessions if getattr(s, "plan", None)}
            return
        live = set()
        for s in sessions:
            wid = s.window_id
            live.add(wid)
            if s.attention == "needs":
                if wid not in self._episode:
                    self._episode.add(wid)
                    self._announce_needs(s)
            else:
                self._episode.discard(wid)
            if s.attention == "done":
                if wid not in self._done_seen:
                    self._done_seen.add(wid)
                    if now - self._done_last.get(wid, 0) > DONE_MIN_GAP_S:
                        self._done_last[wid] = now
                        self.send("done", f"✓ {s.name}", f"Terminou{' · ' + s.title if s.title else ''}", s.name, self._url(s.name))
            else:
                self._done_seen.discard(wid)
            pl = getattr(s, "plan", None)
            if pl and pl.get("t", 0) > self._plan_seen.get(wid, 0):
                self._plan_seen[wid] = pl["t"]
                if pl.get("state") == "waiting" and now - pl["t"] < 600:
                    self.send("needs", f"⏸ {s.name}", f"Plano parado em {pl.get('step') or '?'}: {pl.get('why', '')}"[:180],
                              s.name, self._url(s.name))
        self._episode &= live
        self._done_seen &= live

    def new_signals(self) -> bool:
        """True when a hook wrote a PermissionRequest we have not looked at yet (cheap: reads a few small files)."""
        fresh = False
        for pane, rec in self.backend.read_signals().items():
            t = float(rec.get("t", 0))
            if t > self._sig_seen.get(pane, 0):
                self._sig_seen[pane] = t
                if rec.get("ev") == "PermissionRequest" and time.time() - t < 120:
                    fresh = True
        return fresh
