"""Per-project board (12-18 operator request, idea taken from Microsoft Agensh): agents of ONE tmux
session (= project) reserve topics before working on them and leave short verified findings that the
others search before investigating. Nothing crosses projects: an agent only ever sees and writes the
board of its own project, and an unverified sender (ext:...) has no board at all.

Storage: <state_dir>/board/<project>.json  {"claims": [...], "findings": [...]}
"""
from __future__ import annotations

import re
import time
import uuid
from pathlib import Path

from .config import SESSION_NAME_RE
from .tmux_backend import BusError, PermissionDeniedError, validate_session_name

MAX_TOPIC = 200
MAX_NOTE = 600
MAX_TEXT = 2000
MAX_SOURCE = 300
MAX_TAGS = 8
MAX_FINDINGS = 1000
DEFAULT_HOURS = 4.0
MAX_HOURS = 24.0
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _norm(topic: str) -> str:
    return " ".join(re.findall(r"[\w]+", topic.lower()))


_STOP = {"the", "and", "for", "with", "from", "into", "this", "that", "then", "when", "only", "not", "new", "fix",
         "add", "use", "via", "per", "all", "any", "one", "two", "after", "before", "test", "tests", "files", "file",
         "spec", "specs", "operator", "implement", "edit", "these", "meanwhile", "live", "shadow", "check"}


def _words(text: str) -> set[str]:
    return {w for w in _norm(text).split() if len(w) >= 4 and w not in _STOP and not w.isdigit()}


def _files(text: str) -> set[str]:
    """File-like tokens (a/b.py, name.rs, dir/): the strongest overlap signal between two claims."""
    out = set()
    for t in re.findall(r"[\w./-]+", text or ""):
        t = t.strip("./")
        if "/" in t or re.search(r"\.(py|rs|go|ts|js|sql|md|toml|json|sh|yaml|yml)$", t):
            out.add(t.rsplit("/", 1)[-1] if t.endswith((".py", ".rs", ".go", ".ts", ".js", ".sql", ".sh")) else t)
    return out


def _as_verified(name: str) -> str:
    """A board name was checked when it entered the board (the MCP sender or a claim holder). post_to_inbox
    normalizes every sender again and turns an UNMANAGED window name (supa:w20) into ext:..., which never
    reaches a terminal; the pane: mark keeps it a verified agent."""
    s = (name or "").strip()
    return f"pane:{s}" if s and not s.startswith("ext:") and SESSION_NAME_RE.fullmatch(s) else s


def project_of(sender: str) -> str:
    """The project of a verified agent sender (`project:window`); '' for anyone else."""
    s = (sender or "").strip()
    if s.startswith("ext:") or not SESSION_NAME_RE.fullmatch(s):
        return ""
    return s.split(":", 1)[0]


class Board:
    def __init__(self, backend):
        self.backend = backend

    # ── storage ──
    def _path(self, project: str) -> Path:
        if not PROJECT_RE.fullmatch(project or ""):
            raise BusError(f"invalid project {project!r}")
        return self.backend.cfg.state_dir / "board" / f"{project}.json"

    def _load(self, project: str) -> dict:
        d = self.backend._load_json(self._path(project))
        d.setdefault("claims", [])
        d.setdefault("findings", [])
        return d

    def _save(self, project: str, d: dict) -> None:
        self.backend._save_json(self._path(project), d)

    @staticmethod
    def _expire(d: dict, now: float) -> bool:
        changed = False
        for c in d["claims"]:
            if c.get("status") in ("active", "open") and now >= float(c.get("expires_at", 0)):
                c["status"], c["ended_at"] = "expired", round(now, 2)
                changed = True
        # keep the last 200 ended claims as history
        active = [c for c in d["claims"] if c.get("status") in ("active", "open")]
        ended = [c for c in d["claims"] if c.get("status") not in ("active", "open")][-200:]
        if len(active) + len(ended) != len(d["claims"]):
            changed = True
        d["claims"] = ended + active
        return changed

    def _project(self, sender: str) -> str:
        p = project_of(self.backend.normalize_sender(sender))
        if not p:
            raise PermissionDeniedError("the board is only for agents in a tmux window the hub can verify")
        return p

    # ── claims ──
    def claim(self, sender: str, topic: str = "", note: str = "", hours: float | None = None,
              task_id: str = "") -> dict:
        if task_id:
            return self._take(sender, task_id, hours)
        project = self._project(sender)
        who = self.backend.normalize_sender(sender)
        topic = (topic or "").strip()[:MAX_TOPIC]
        if not _norm(topic):
            raise BusError("topic must not be empty")
        h = min(MAX_HOURS, max(0.25, float(hours or DEFAULT_HOURS)))
        now = time.time()
        with self.backend._locked():
            d = self._load(project)
            self._expire(d, now)
            key = _norm(topic)
            for c in d["claims"]:
                if c.get("status") == "open" and c.get("key") == key:
                    raise BusError(f"open task {c['id']} (from {c.get('assigned_by')}) has this topic: "
                                   f"take it with board_claim(task_id='{c['id']}')")
                if c.get("status") == "active" and c.get("key") == key:
                    if c.get("by") != who:
                        raise BusError(f"already reserved by {c['by']} since "
                                       f"{time.strftime('%H:%M', time.localtime(c['t']))} "
                                       f"(claim {c['id']}, note: {c.get('note') or '-'}); talk to that agent or pick another topic")
                    c["expires_at"] = round(now + h * 3600, 2)      # renewal by the holder
                    if note:
                        c["note"] = note.strip()[:MAX_NOTE]
                    self._save(project, d)
                    others = [x for x in d["claims"] if x.get("status") in ("active", "open") and x.get("id") != c["id"]]
                    return dict(c, renewed=True, **self._context(project, c, others))
            c = {"id": uuid.uuid4().hex[:8], "project": project, "topic": topic, "key": key, "by": who,
                 "note": (note or "").strip()[:MAX_NOTE], "t": round(now, 2),
                 "expires_at": round(now + h * 3600, 2), "status": "active"}
            d["claims"].append(c)
            self._save(project, d)
            others = [x for x in d["claims"] if x.get("status") in ("active", "open") and x.get("id") != c["id"]]
        self.backend._append_bus_log({"t": round(now, 2), "event": "board_claim", "from": who, "project": project,
                                      "id": c["id"], "preview": topic[:160]})
        return dict(c, **self._context(project, c, others))

    # ── delegation between the agents of one project (12-19 operator: complex plans can hand parts to
    #    other agents or ask for help). The task is a claim held by the helper (`assigned_by` = who asked), or
    #    an `open` task anyone of the project may take; ending it tells the agent who asked.
    MAX_OPEN_PER_AGENT = 10

    def delegate(self, sender: str, task: str, note: str = "", session: str = "", hours: float | None = None) -> dict:
        project = self._project(sender)
        who = self.backend.normalize_sender(sender)
        task = (task or "").strip()[:MAX_TOPIC]
        if not _norm(task):
            raise BusError("task must not be empty")
        note = (note or "").strip()[:MAX_TEXT]
        target = ""
        if session:
            target = self.backend.normalize_sender(validate_session_name(session))
            if project_of(target) != project:
                raise PermissionDeniedError("tasks are delegated only inside your own project (tmux session)")
            if target == who:
                raise BusError("you cannot delegate to yourself")
            if not self.backend.agents_may_talk(target, who):
                raise PermissionDeniedError(f"{target} is not an agent you can talk to (plain shell or gone)")
        h = min(MAX_HOURS, max(0.25, float(hours or DEFAULT_HOURS)))
        now = time.time()
        with self.backend._locked():
            d = self._load(project)
            self._expire(d, now)
            key = _norm(task)
            for c in d["claims"]:
                if c.get("status") in ("active", "open") and c.get("key") == key:
                    raise BusError(f"already on the board: claim {c['id']} by {c.get('by') or 'nobody (open)'}")
            mine = [c for c in d["claims"] if c.get("status") in ("active", "open") and c.get("assigned_by") == who]
            if len(mine) >= self.MAX_OPEN_PER_AGENT:
                raise BusError(f"you already have {len(mine)} delegated tasks running: wait for some to end")
            c = {"id": uuid.uuid4().hex[:8], "project": project, "topic": task, "key": key, "by": target,
                 "note": note, "t": round(now, 2), "expires_at": round(now + h * 3600, 2),
                 "status": "active" if target else "open", "assigned_by": who}
            d["claims"].append(c)
            self._save(project, d)
        self.backend._append_bus_log({"t": round(now, 2), "event": "board_delegate", "from": who, "to": target or "open",
                                      "project": project, "id": c["id"], "preview": task[:160]})
        out = dict(c)
        if target:
            msg = (f"[tarefa delegada {c['id']} no quadro do projeto {project}, pedida por {who}]\n{task}\n"
                   + (f"{note}\n" if note else "")
                   + f"Faz esta tarefa (ela já está reservada em teu nome). No fim: board_release(claim_id='{c['id']}', "
                   f"result='<uma linha: resultado e onde está>'). Se não a puderes fazer: board_release(claim_id='{c['id']}', "
                   f"done=false, result='<motivo>'). Em ambos os casos {who} recebe a tua resposta.")
            try:
                item = self.backend.post_to_inbox(target, msg, sender=_as_verified(who), extra={"task": c["id"]})
                out["delivery"] = "inbox, typed into its terminal as soon as it is idle"
                out["message_id"] = item["id"]
            except Exception as exc:  # noqa: BLE001 - the task stays on the board; say so
                out["delivery"] = f"NOT delivered ({exc}); it is on the board only"
        else:
            out["delivery"] = "open task: any agent of the project sees it in board_claims and takes it with board_claim(task_id)"
        return out

    def _take(self, sender: str, task_id: str, hours: float | None) -> dict:
        """Take an open task, or accept/renew one delegated to you."""
        project = self._project(sender)
        who = self.backend.normalize_sender(sender)
        now = time.time()
        with self.backend._locked():
            d = self._load(project)
            self._expire(d, now)
            c = next((x for x in d["claims"] if x.get("id") == task_id), None)
            if c is None or c.get("status") not in ("active", "open"):
                raise BusError(f"task {task_id!r} is not open in project {project!r}")
            if c["status"] == "active" and c.get("by") != who:
                raise BusError(f"task {task_id!r} is held by {c.get('by')}")
            c["by"], c["status"] = who, "active"
            if hours:
                c["expires_at"] = round(now + min(MAX_HOURS, max(0.25, float(hours))) * 3600, 2)
            self._save(project, d)
            others = [x for x in d["claims"] if x.get("status") in ("active", "open") and x.get("id") != c["id"]]
        return dict(c, **self._context(project, c, others))

    def _tell_requester(self, c: dict) -> None:
        """A delegated task ended by its helper: tell the agent who asked (typed when it is idle)."""
        req = c.get("assigned_by")
        if not req or req == c.get("by"):
            return
        word = "FEITA" if c.get("status") == "done" else "NÃO FEITA (devolvida)"
        msg = (f"[quadro {c.get('project')}: a tarefa {c['id']} que delegaste está {word} por {c.get('by')}]\n"
               f"{c.get('topic')}\nResultado: {c.get('result') or '-'}")
        try:
            self.backend.post_to_inbox(req, msg, sender=_as_verified(c["by"]), extra={"task": c["id"]})
        except Exception as exc:  # noqa: BLE001 - the result is on the board anyway
            import logging
            logging.getLogger(__name__).warning("board: could not tell %s about %s: %s", req, c["id"], exc)

    def _context(self, project: str, c: dict, others: list[dict]) -> dict:
        """What a claimer must see: the other active claims (overlap flagged) and related findings."""
        mine = _words(c.get("topic", "") + " " + c.get("note", ""))
        mine_files = _files(c.get("topic", "") + " " + c.get("note", ""))
        out = []
        for x in others:
            theirs = _words(x.get("topic", "") + " " + x.get("note", ""))
            files = sorted(mine_files & _files(x.get("topic", "") + " " + x.get("note", "")))
            shared = mine & theirs
            item = {k: x.get(k) for k in ("id", "by", "topic", "note", "status", "assigned_by") if x.get(k)}
            item["since"] = time.strftime("%H:%M", time.localtime(float(x.get("t", 0))))
            if files or len(shared) >= 2:
                item["overlap"] = True
                item["shared"] = files or sorted(shared)[:8]
            out.append(item)
        out.sort(key=lambda i: not i.get("overlap"))
        related = self.search_any(project, " ".join(sorted(mine)), 5)
        return {"other_claims": out, "related_findings": related}

    def search_any(self, project: str, query: str, limit: int = 5) -> list[dict]:
        """Findings that share the most significant words with the query (for claim context)."""
        words = _words(query)
        if not words:
            return []
        d = self._load(project)
        scored = []
        for f in d["findings"]:
            n = len(words & _words(" ".join([f.get("text", ""), f.get("source", ""), " ".join(f.get("tags", []))])))
            if n:
                scored.append((n, f.get("t", 0), f))
        scored.sort(key=lambda x: (-x[0], -x[1]))
        return [f for _, _, f in scored[:limit]]

    def remap(self, mapping: dict[str, str]) -> int:
        """After a restore window ids change, and so do the names of unmanaged windows (`proj:w<id>`):
        move active claims to the new name so the resumed agent still holds them."""
        if not mapping:
            return 0
        bdir = self.backend.cfg.state_dir / "board"
        if not bdir.exists():
            return 0
        moved = 0
        with self.backend._locked():
            for p in bdir.glob("*.json"):
                d = self.backend._load_json(p)
                hit = False
                for c in d.get("claims", []):
                    if c.get("status") not in ("active", "open"):
                        continue
                    for field in ("by", "assigned_by"):
                        m = re.fullmatch(r"([^:]+):w(\d+)", str(c.get(field, "")))
                        if m and mapping.get("@" + m.group(2)):
                            c[field] = f"{m.group(1)}:w{mapping['@' + m.group(2)][1:]}"
                            hit = True
                            moved += field == "by"
                if hit:
                    self.backend._save_json(p, d)
        return moved

    def release(self, sender: str | None, project: str, claim_id: str, result: str = "", done: bool = True) -> dict:
        """End a claim: its holder (sender) or the operator (sender=None)."""
        if sender is not None:
            project = self._project(sender)
            who = self.backend.normalize_sender(sender)
        now = time.time()
        with self.backend._locked():
            d = self._load(project)
            self._expire(d, now)
            c = next((x for x in d["claims"] if x.get("id") == claim_id), None)
            if c is None:
                raise BusError(f"claim {claim_id!r} not found in project {project!r}")
            if c.get("status") not in ("active", "open"):
                raise BusError(f"claim {claim_id!r} is already {c.get('status')}")
            if c.get("status") == "open" and sender is not None and c.get("assigned_by") != who:
                raise PermissionDeniedError(f"open task {claim_id!r}: take it with board_claim(task_id) first")
            if c.get("status") == "active" and sender is not None and c.get("by") != who:
                raise PermissionDeniedError(f"claim {claim_id!r} belongs to {c.get('by')}")
            c["status"] = "done" if done else "released"
            c["ended_at"] = round(now, 2)
            c["ended_by"] = "operator" if sender is None else c["by"]
            if result:
                c["result"] = result.strip()[:MAX_NOTE]
            self._save(project, d)
        if sender is not None and c.get("by"):
            self._tell_requester(c)
        return c

    def claims(self, project: str, include_ended: int = 0) -> list[dict]:
        now = time.time()
        with self.backend._locked():
            d = self._load(project)
            if self._expire(d, now):
                self._save(project, d)
        live = [c for c in d["claims"] if c.get("status") in ("active", "open")]
        ended = [c for c in d["claims"] if c.get("status") not in ("active", "open")][-include_ended:] if include_ended else []
        return live + list(reversed(ended))

    # ── findings ──
    def note(self, sender: str, text: str, source: str, tags: list | None = None) -> dict:
        project = self._project(sender)
        who = self.backend.normalize_sender(sender)
        text = (text or "").strip()[:MAX_TEXT]
        source = (source or "").strip()[:MAX_SOURCE]
        if not text:
            raise BusError("text must not be empty")
        if not source:
            raise BusError("source is required: the file, command, tx, url or data the finding rests on")
        tg = [re.sub(r"[^\w.-]", "", str(t).lower())[:32] for t in (tags or [])][:MAX_TAGS]
        f = {"id": uuid.uuid4().hex[:8], "project": project, "t": round(time.time(), 2), "by": who,
             "text": text, "source": source, "tags": [t for t in tg if t]}
        with self.backend._locked():
            d = self._load(project)
            d["findings"] = (d["findings"] + [f])[-MAX_FINDINGS:]
            self._save(project, d)
        self.backend._append_bus_log({"t": f["t"], "event": "board_note", "from": who, "project": project,
                                      "id": f["id"], "preview": text[:160]})
        return f

    def search(self, project: str, query: str = "", limit: int = 20) -> list[dict]:
        d = self._load(project)
        words = [w for w in _norm(query or "").split() if w]
        out = []
        for f in reversed(d["findings"]):
            hay = _norm(" ".join([f.get("text", ""), f.get("source", ""), " ".join(f.get("tags", [])), f.get("by", "")]))
            if all(w in hay for w in words):
                out.append(f)
                if len(out) >= max(1, min(int(limit), 200)):
                    break
        return out

    def delete_finding(self, project: str, finding_id: str) -> None:
        """Operator only."""
        with self.backend._locked():
            d = self._load(project)
            n = len(d["findings"])
            d["findings"] = [f for f in d["findings"] if f.get("id") != finding_id]
            if len(d["findings"]) == n:
                raise BusError(f"finding {finding_id!r} not found")
            self._save(project, d)

    def projects(self) -> list[str]:
        live = {s.project for s in self.backend.list_sessions()}
        bdir = self.backend.cfg.state_dir / "board"
        stored = {p.stem for p in bdir.glob("*.json")} if bdir.exists() else set()
        return sorted(live | stored)
