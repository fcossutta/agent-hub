"""Plan limits per account for the hub's Contas tab (2026-12-17).

- Claude accounts: ~/.cache/agent-hub-usage/<account>.json, written by bin/claude-statusline from the
  rate_limits Claude Code passes to the status line (5-hour and 7-day %, reset times). Updated whenever a
  session of that account shows its status line; `updated` says how fresh it is.
- Codex: the last `rate_limits` event in the newest ~/.codex/sessions rollout files (primary = 5 h,
  secondary = 7 d).
- Antigravity (agy): `agy usage --json` (its own quota command; per model group a 5 h and a weekly bucket
  with remaining_fraction). Cached for 5 minutes.
No credentials are read.
"""
from __future__ import annotations

from datetime import datetime
import json
import subprocess
import threading
from pathlib import Path
import time

USAGE_DIR = Path.home() / ".cache" / "agent-hub-usage"
CODEX_DIR = Path.home() / ".codex" / "sessions"
ORDER = ("claude-pop", "claude-fc", "claude")
AGY_BIN = Path.home() / ".local" / "bin" / "agy"
AGY_TTL_S = 300
_agy_cache: dict = {"t": 0.0, "val": None}
_agy_lock = threading.Lock()


def _win(pct, resets):
    try:
        return {"used_percentage": float(pct), "resets_at": float(resets) if resets else None}
    except (TypeError, ValueError):
        return None


def claude_accounts(now: float | None = None) -> list[dict]:
    out = []
    for p in sorted(USAGE_DIR.glob("*.json")) if USAGE_DIR.is_dir() else []:
        try:
            d = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        acct = str(d.get("account") or p.stem)
        rows = []
        for key, label in (("five_hour", "5 horas"), ("seven_day", "7 dias")):
            w = d.get(key) or {}
            win = _win(w.get("used_percentage"), w.get("resets_at"))
            if win:
                win["label"] = label
                rows.append(win)
        out.append({"account": acct, "kind": "claude", "windows": rows, "updated": d.get("updated"),
                    "model": d.get("model") or ""})
    out.sort(key=lambda a: (ORDER.index(a["account"]) if a["account"] in ORDER else 9, a["account"]))
    return out


def codex_account() -> dict | None:
    if not CODEX_DIR.is_dir():
        return None
    files = sorted(CODEX_DIR.glob("*/*/*/rollout-*.jsonl"), key=lambda f: f.stat().st_mtime, reverse=True)[:5]
    for f in files:
        try:
            with open(f, "rb") as fh:
                fh.seek(0, 2)
                size = fh.tell()
                fh.seek(max(0, size - 400_000))
                tail = fh.read()
        except OSError:
            continue
        rl, end = None, len(tail)
        while True:                       # the newest rate_limits event that carries a window
            i = tail.rfind(b'"rate_limits":{', 0, end)
            if i < 0:
                break
            end = i
            try:
                cand, _ = json.JSONDecoder().raw_decode(tail[i + len(b'"rate_limits":'):].decode("utf-8", errors="replace"))
            except ValueError:
                continue
            if isinstance(cand, dict) and (cand.get("primary") or cand.get("secondary")):
                rl = cand
                break
        if rl is None:
            continue
        rows = []
        for key, label in (("primary", "5 horas"), ("secondary", "7 dias")):
            w = rl.get(key) or {}
            win = _win(w.get("used_percent", w.get("used_percentage")), w.get("resets_at"))
            if win:
                mins = w.get("window_minutes")
                win["label"] = label if mins in (300, 10080, None) else f"{int(mins) // 60} h"
                rows.append(win)
        return {"account": "codex", "kind": "codex", "windows": rows, "updated": f.stat().st_mtime, "model": ""}
    return None


def _iso_ts(v) -> float | None:
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp() if v else None
    except ValueError:
        return None


def parse_agy(doc: dict) -> dict | None:
    groups = ((doc.get("command") or {}).get("data") or {}).get("groups") or []
    rows = []
    for g in groups:
        gname = str(g.get("name") or "").replace(" models", "").replace(" Models", "")
        for bk in g.get("buckets") or []:
            frac = bk.get("remaining_fraction")
            if frac is None:
                continue
            win = {"5h": "5 horas", "weekly": "7 dias"}.get(bk.get("window"), str(bk.get("window") or ""))
            w = _win(round((1.0 - float(frac)) * 100, 1), _iso_ts(bk.get("reset_time")))
            # a bucket with nothing used and no reset time is a group that is not used (e.g. Claude and GPT)
            if w and w["used_percentage"] <= 0 and not w["resets_at"]:
                continue
            if w:
                w["label"] = f"{gname} · {win}" if gname else win
                rows.append(w)
    if not rows:
        return None
    rows.sort(key=lambda w: (w["label"].split(" · ")[0] != "Gemini", "7 dias" in w["label"]))
    return {"account": "agy", "kind": "agy", "windows": rows, "updated": time.time(), "model": ""}


def agy_account() -> dict | None:
    """`agy usage --json`, at most once per AGY_TTL_S; a failure keeps the last good answer."""
    with _agy_lock:
        if time.time() - _agy_cache["t"] < AGY_TTL_S:
            return _agy_cache["val"]
        _agy_cache["t"] = time.time()
        if not AGY_BIN.exists():
            return None
        try:
            out = subprocess.run([str(AGY_BIN), "usage", "--json"], capture_output=True, text=True,
                                 timeout=25, stdin=subprocess.DEVNULL).stdout
            val = parse_agy(json.loads(out))
        except (OSError, subprocess.SubprocessError, ValueError):
            val = None
        if val is not None:
            _agy_cache["val"] = val
        return _agy_cache["val"]


def all_accounts() -> dict:
    accts = claude_accounts()
    cx = codex_account()
    if cx:
        accts.append(cx)
    ag = agy_account()
    if ag:
        accts.append(ag)
    known = {a["account"] for a in accts}
    missing = [a for a in ("claude-pop", "claude-fc") if a not in known]
    return {"accounts": accts, "missing": missing, "now": time.time()}
