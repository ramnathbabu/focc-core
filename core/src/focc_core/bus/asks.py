"""Decision Desk: agents file structured questions for the approvers; the Desk page answers them.

Pure logic + SQLite storage. The HTTP layer (auth, loopback guard, bus messages) lives in app.py.
Each ask is one row; the full record is JSON in `data`, with the filterable columns mirrored.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
from datetime import date, datetime, timedelta, timezone

from focc_core import desk_people
from focc_core.config import get_settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS asks (
  ask_id      TEXT PRIMARY KEY,
  from_handle TEXT NOT NULL,
  venture     TEXT NOT NULL,
  state       TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  data        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_asks_state ON asks(state);
CREATE INDEX IF NOT EXISTS idx_asks_from ON asks(from_handle);
CREATE INDEX IF NOT EXISTS idx_asks_created ON asks(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_asks_state_updated ON asks(state, updated_at);
CREATE TABLE IF NOT EXISTS desk_kv (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
"""

STATES = ("open", "answered", "deferred", "more-info", "dropped", "withdrawn")
LIVE_STATES = ("open", "more-info", "deferred")          # the owner may still withdraw these
ACTIONABLE = ("open", "more-info", "deferred")           # the Desk may act on these
BLOCKING = ("blocks-me", "not-blocking", "by-date")
VERDICTS = ("agree", "caveat", "disagree", "cant-verify")
ACTIONS = ("answer", "defer", "more-info", "drop")
ACTION_STATE = {"answer": "answered", "defer": "deferred", "more-info": "more-info", "drop": "dropped"}
CLASSES = ("admin", "team")
DEFAULT_CLASS = "team"
_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")
HIDDEN_VENTURES = tuple(get_settings().tenants.hidden)

REQUIRED_STR = ("title", "venture", "problem", "problem_eist", "recommended_why")
EDITABLE = ("title", "venture", "problem", "problem_eist", "options", "recommended", "recommended_why",
            "blocking", "needed_by", "reversible", "default_if_unanswered", "links", "bead_id")

TITLE_MAX = 100
EIST_MAX = 400
MAX_BODY = 64 * 1024

_SECRET_PATTERNS = (
    (re.compile(r"(?i)\b(pass(word|wd)?|passphrase|secret|api[_-]?key|token)\s*[=:]\s*\S{3,}"),
     "an assignment like password= / token= / secret="),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "a private key header"),
    (re.compile(r"\b[0-9a-fA-F]{41,}\b"), "a long hex string (over 40 chars)"),
)
_B64 = re.compile(r"[A-Za-z0-9+/_=-]{41,}")
_PATHISH = re.compile(r"(?:\s|^)(?:/[\w.-]+){2,}|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[\w-]+\.(?:py|sh|json|yaml|yml|md)\b|`[^`]+`")


class AskError(Exception):
    def __init__(self, status: int, errors: list[str], warnings: list[str] | None = None):
        super().__init__("; ".join(errors))
        self.status, self.errors, self.warnings = status, errors, warnings or []

    @property
    def detail(self) -> dict:
        return {"errors": self.errors, "warnings": self.warnings}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(now: datetime | None = None) -> str:
    n = now or datetime.now(timezone.utc)
    return f"ask-{n.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"


def _is_date(v) -> bool:
    try:
        date.fromisoformat(str(v))
        return isinstance(v, str) and len(v) == 10
    except ValueError:
        return False


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)


def _secret_hits(obj) -> list[str]:
    hits: list[str] = []
    for s in _strings(obj):
        for rx, what in _SECRET_PATTERNS:
            if rx.search(s) and what not in hits:
                hits.append(what)
        for m in _B64.finditer(s):
            t = m.group(0)
            # mixed case + a digit separates real base64 blobs from long slugs/words
            if re.search(r"[a-z]", t) and re.search(r"[A-Z]", t) and re.search(r"\d", t):
                w = "a long base64-looking string (over 40 chars)"
                if w not in hits:
                    hits.append(w)
    return hits


def validate(b: dict, trusted: bool = False) -> tuple[dict, list[str]]:
    """Return (clean record fields, warnings) or raise AskError(422) listing everything wrong."""
    errs: list[str] = []
    warns: list[str] = []
    if not isinstance(b, dict):
        raise AskError(422, ["body must be a JSON object"])
    out: dict = {}

    for f in REQUIRED_STR:
        v = b.get(f)
        if not isinstance(v, str) or not v.strip():
            errs.append(f"{f}: required, a non-empty string")
        else:
            out[f] = v.strip()
    if len(out.get("title", "")) > TITLE_MAX:
        errs.append(f"title: at most {TITLE_MAX} chars (got {len(out['title'])})")
    if "venture" in out:
        out["venture"] = out["venture"].lower()

    if "class" in b:
        if b["class"] not in CLASSES:
            errs.append(f"class: one of {', '.join(CLASSES)} (default {DEFAULT_CLASS})")
        else:
            out["class"] = b["class"]
    fn = b.get("function")
    if fn not in (None, ""):
        if not isinstance(fn, str) or not _KEY_RE.match(fn.strip().lower()):
            errs.append("function: a short key such as website, ops, marketing or finance")
        else:
            out["function"] = fn.strip().lower()
    ra = b.get("recommended_approver")
    if ra not in (None, ""):
        if not isinstance(ra, str) or len(ra.strip()) > 80:
            errs.append("recommended_approver: a user handle")
        else:
            out["recommended_approver"] = ra.strip()

    opts = b.get("options")
    clean_opts: list[dict] = []
    if not isinstance(opts, list) or not 2 <= len(opts) <= 6:
        errs.append("options: a list of 2 to 6 items")
    else:
        keys: list[str] = []
        for i, o in enumerate(opts, 1):
            if not isinstance(o, dict):
                errs.append(f"options[{i}]: must be an object with key, label, eist, tradeoff")
                continue
            key = o.get("key")
            if not isinstance(key, str) or not key.strip():
                errs.append(f"options[{i}].key: required")
            else:
                key = key.strip()
                if key in keys:
                    errs.append(f"options[{i}].key: duplicate key {key!r}")
                keys.append(key)
                if key.lower() == "other":
                    errs.append(f"options[{i}].key: 'other' is reserved (the Desk adds an Other choice)")
            item = {"key": key}
            for f in ("label", "eist", "tradeoff"):
                v = o.get(f)
                if not isinstance(v, str) or not v.strip():
                    errs.append(f"options[{i}].{f}: required, a non-empty string")
                else:
                    item[f] = v.strip()
            if len(item.get("eist", "")) > EIST_MAX:
                errs.append(f"options[{i}].eist: at most {EIST_MAX} chars (got {len(item['eist'])})")
            clean_opts.append(item)
    out["options"] = clean_opts
    keyset = {o["key"] for o in clean_opts if isinstance(o.get("key"), str)}

    rec = b.get("recommended")
    if not isinstance(rec, str) or not rec.strip():
        errs.append("recommended: required, one of the option keys")
    elif rec.strip() not in keyset:
        errs.append(f"recommended: {rec!r} is not one of the option keys {sorted(keyset)}")
    else:
        out["recommended"] = rec.strip()

    if len(out.get("problem_eist", "")) > 1200:
        errs.append("problem_eist: at most 1200 chars; keep it short")
    pathish = _PATHISH.findall(out.get("problem_eist", ""))
    if len(pathish) > 3:
        warns.append("problem_eist: holds more than 3 path/IP/code-like tokens; explain it in plain words")

    blk = b.get("blocking")
    if blk not in BLOCKING:
        errs.append(f"blocking: one of {', '.join(BLOCKING)}")
    else:
        out["blocking"] = blk
    nb = b.get("needed_by")
    if blk == "by-date" and not _is_date(nb):
        errs.append("needed_by: required (YYYY-MM-DD) when blocking is by-date")
    elif nb not in (None, "") and not _is_date(nb):
        errs.append("needed_by: must be a date YYYY-MM-DD")
    elif nb:
        out["needed_by"] = nb

    rv = b.get("reversible")
    if not isinstance(rv, bool):
        errs.append("reversible: required, true or false")
    else:
        out["reversible"] = rv

    d = b.get("default_if_unanswered")
    if d not in (None, {}):
        if rv is False:
            errs.append("default_if_unanswered: refused when reversible is false")
        elif not isinstance(d, dict) or d.get("option") not in keyset or not _is_date(d.get("after_date")):
            errs.append("default_if_unanswered: {option: <an option key>, after_date: YYYY-MM-DD}")
        else:
            out["default_if_unanswered"] = {"option": d["option"], "after_date": d["after_date"]}

    links = b.get("links")
    if links not in (None, []):
        if not isinstance(links, list) or not all(
                isinstance(x, dict) and isinstance(x.get("label"), str) and x["label"].strip()
                and isinstance(x.get("url"), str) and x["url"].strip() for x in links):
            errs.append("links: a list of {label, url}")
        else:
            out["links"] = [{"label": x["label"].strip(), "url": x["url"].strip()} for x in links][:12]
            bad = [x["url"] for x in out["links"] if not re.match(r"^(https?://|/|[\w.-]+$)", x["url"])]
            if bad:
                errs.append("links: url must be http(s), a /path, or a plain bead id")
    bid = b.get("bead_id")
    if bid not in (None, ""):
        if not isinstance(bid, str) or len(bid) > 60:
            errs.append("bead_id: a short string")
        else:
            out["bead_id"] = bid.strip()

    hits = [] if trusted else _secret_hits({k: v for k, v in b.items() if k in EDITABLE})   # trusted = filed by the system, not an agent
    if hits:
        errs.append("secret guard: the ask contains " + "; ".join(hits)
                    + ". Remove it; never put credentials in an ask.")
    if errs:
        raise AskError(422, errs, warns)
    return out, warns


# ---------------------------------------------------------------- storage

def init(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()
    migrate(conn)


def migrate(conn: sqlite3.Connection) -> int:
    """Cards filed before classes and approvers existed become team cards owned by the first admin."""
    rows = conn.execute("SELECT ask_id, data FROM asks WHERE json_extract(data, '$.class') IS NULL").fetchall()
    if not rows:
        return 0
    admin = desk_people.first_admin()
    for r in rows:
        d = json.loads(r["data"])
        d.update({"class": DEFAULT_CLASS, "approver": admin, "approver_source": "migration"})
        conn.execute("UPDATE asks SET data=? WHERE ask_id=?", (json.dumps(d), r["ask_id"]))
    conn.commit()
    return len(rows)


def _row(r) -> dict:
    d = json.loads(r["data"])
    d["ask_id"], d["from_handle"], d["state"] = r["ask_id"], r["from_handle"], r["state"]
    d["created_at"], d["updated_at"] = r["created_at"], r["updated_at"]
    return d


def _save(conn, rec: dict) -> None:
    rec["updated_at"] = now_iso()
    core = {k: v for k, v in rec.items() if k not in ("ask_id", "from_handle", "state", "created_at", "updated_at")}
    conn.execute("UPDATE asks SET state=?, venture=?, updated_at=?, data=? WHERE ask_id=?",
                 (rec["state"], rec["venture"], rec["updated_at"], json.dumps(core), rec["ask_id"]))
    conn.commit()


def check_supersedable(conn, handle: str, old_id: str) -> dict:
    """The card a new filing may replace: the filer's own, and still open. Raises before anything is created."""
    old = get(conn, old_id)
    if old is None or old["from_handle"] != handle:
        raise AskError(403, [f"supersedes: {old_id} is not one of your cards"])
    if old["state"] != "open":
        raise AskError(409, [f"supersedes: {old_id} is {old['state']}, only an open card can be superseded"])
    return old


def create(conn, handle: str, body: dict, trusted: bool = False, supersedes: str | None = None) -> tuple[dict, list[str]]:
    init(conn)
    fields, warns = validate(body, trusted)
    if supersedes:
        supersedes = resolve_own_open(conn, handle, supersedes)
        check_supersedable(conn, handle, supersedes)
    klass = fields.pop("class", DEFAULT_CLASS)
    approver, source = desk_people.resolve_approver(klass=klass, venture=fields["venture"], function=fields.get("function"),
                                                    recommended=fields.get("recommended_approver"))
    if fields.get("recommended_approver") and source != "recommended":
        warns.append(f"recommended_approver {fields['recommended_approver']!r} is not an active "
                     f"{'admin' if klass == 'admin' else 'user who can answer'}; resolved to {approver or 'nobody yet'} ({source})")
    rec = {**fields, "class": klass, "approver": approver, "approver_source": source,
           "informed": desk_people.informed_for(venture=fields["venture"], function=fields.get("function")), "cos_review": None, "priority": None, "why_here": None,
           "answer": None, "defer_until": None, "comments": []}
    if supersedes:
        rec["supersedes"] = supersedes
    aid, ts = new_id(), now_iso()
    conn.execute("INSERT INTO asks (ask_id, from_handle, venture, state, created_at, updated_at, data)"
                 " VALUES (?,?,?,?,?,?,?)", (aid, handle, rec["venture"], "open", ts, ts, json.dumps(rec)))
    conn.commit()
    if supersedes:
        withdraw(conn, supersedes, f"superseded by {aid[-6:]}", aid, handle, open_only=True)
    return get(conn, aid), warns


def resolve_own_open(conn, handle: str | None, ref: str) -> str:
    """A full ask id, or its short id (a unique suffix among the caller's own cards; all cards when handle is None), to the full id."""
    ref = str(ref or "").strip().lstrip("#")
    if not ref:
        raise AskError(422, ["ask_id: required"])
    if get(conn, ref):
        return ref
    hits = [r["ask_id"] for r in list_asks(conn, owner=handle) if r["ask_id"].endswith(ref)]
    if len(hits) > 1:
        raise AskError(409, ["ambiguous short id, matches: " + ", ".join(sorted(hits))])
    return hits[0] if hits else ref


def get(conn, ask_id: str) -> dict | None:
    init(conn)
    r = conn.execute("SELECT * FROM asks WHERE ask_id=?", (ask_id,)).fetchone()
    return _row(r) if r else None


def list_asks(conn, *, owner: str | None = None, state: str | None = None,
              venture: str | None = None, frm: str | None = None) -> list[dict]:
    init(conn)
    where, args = [], []
    if owner:
        where.append("from_handle=?"); args.append(owner)
    if frm:
        where.append("from_handle=?"); args.append(frm)
    if state:
        where.append("state=?"); args.append(state)
    if venture:
        where.append("venture=?"); args.append(venture.lower())
    sql = "SELECT * FROM asks" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY created_at DESC"
    return [_row(r) for r in conn.execute(sql, args)]


def _need(conn, ask_id: str) -> dict:
    rec = get(conn, ask_id)
    if rec is None:
        raise AskError(404, [f"no such ask: {ask_id}"])
    return rec


def review(conn, ask_id: str, b: dict) -> dict:
    rec = _need(conn, ask_id)
    if rec["state"] not in ACTIONABLE:
        raise AskError(409, [f"ask is {rec['state']}; only live asks can be reviewed"])
    errs = []
    if b.get("verdict") not in VERDICTS:
        errs.append(f"verdict: one of {', '.join(VERDICTS)}")
    note = b.get("note")
    if not isinstance(note, str) or not note.strip():
        errs.append("note: required")
    keys = {o["key"] for o in rec["options"]}
    pref = b.get("prefers")
    if pref not in (None, "") and pref not in keys:
        errs.append("prefers: must be an option key")
    for f in ("checks", "rulings"):
        v = b.get(f, [])
        if v is None:
            v = []
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            errs.append(f"{f}: a list of strings")
    pr = b.get("priority")
    if pr is not None and (isinstance(pr, bool) or not isinstance(pr, int)):
        errs.append("priority: an integer (higher = sooner)")
    why = b.get("why_here")
    if why is not None and not isinstance(why, str):
        errs.append("why_here: a string")
    if errs:
        raise AskError(422, errs)
    rec["cos_review"] = {"verdict": b["verdict"], "note": note.strip(), "prefers": pref or None,
                         "checks": b.get("checks") or [], "rulings": b.get("rulings") or [],
                         "reviewed_at": now_iso()}
    rec["priority"] = pr
    rec["why_here"] = (why or "").strip() or None
    _save(conn, rec)
    return rec


ACKABLE = ("answered", "deferred", "dropped", "more-info")


def ack(conn, ask_id: str, b: dict, by: str | None = None, allowed: tuple = ACKABLE) -> tuple[dict, dict | None]:
    """Someone acted on the approver's input (the coordinator or the filing agent). Does not change state; the latest ack is
    shown, every ack is kept in cos_ack_history. Returns (rec, previous)."""
    rec = _need(conn, ask_id)
    if rec["state"] not in allowed:
        raise AskError(409, [f"ask is {rec['state']}; only {', '.join(allowed)} asks can be acknowledged"])
    note = b.get("note") if isinstance(b, dict) else None
    if not isinstance(note, str) or not note.strip():
        raise AskError(422, ["note: required (what did you do with the answer?)"])
    prev = rec.get("cos_ack")
    entry = {"at": now_iso(), "by": by, "note": note.strip()[:1000]}
    rec["cos_ack"] = entry
    rec["cos_ack_history"] = list(rec.get("cos_ack_history") or ([prev] if prev else [])) + [entry]
    _save(conn, rec)
    return rec, prev


def touch_cos_checked(conn) -> str:
    init(conn)
    ts = now_iso()
    conn.execute("INSERT INTO desk_kv (k, v) VALUES ('cos_last_checked', ?) "
                 "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (ts,))
    conn.commit()
    return ts


def cos_last_checked(conn) -> str | None:
    init(conn)
    r = conn.execute("SELECT v FROM desk_kv WHERE k='cos_last_checked'").fetchone()
    return r["v"] if r else None


def withdraw(conn, ask_id: str, reason: str | None = None, superseded_by: str | None = None,
             by: str | None = None, open_only: bool = False) -> dict:
    rec = _need(conn, ask_id)
    if open_only and rec["state"] != "open":
        raise AskError(409, [f"ask is {rec['state']}; only an open card can be withdrawn"])
    if rec["state"] not in LIVE_STATES:
        raise AskError(409, [f"ask is already {rec['state']}"])
    if open_only and not (reason or "").strip():
        raise AskError(422, ["reason: required"])
    rec["state"] = "withdrawn"
    rec["withdrawn"] = {"at": now_iso(), "by": by or rec["from_handle"], "reason": (reason or "").strip()[:500] or None,
                        "superseded_by": (superseded_by or None) and str(superseded_by)}
    _save(conn, rec)
    return rec


def update(conn, ask_id: str, b: dict) -> dict:
    rec = _need(conn, ask_id)
    if rec["state"] not in ("open", "more-info"):
        raise AskError(409, [f"ask is {rec['state']}; only open or more-info asks can be revised"])
    if not isinstance(b, dict):
        raise AskError(422, ["body must be a JSON object"])
    merged = {k: rec.get(k) for k in EDITABLE}
    merged.update({k: v for k, v in b.items() if k in EDITABLE})
    fields, _ = validate(merged)
    # drop optional fields the owner explicitly cleared
    for k in ("needed_by", "default_if_unanswered", "links", "bead_id"):
        if k not in fields:
            rec.pop(k, None)
    rec.update(fields)
    rec["state"] = "open"
    rec["cos_review"], rec["priority"], rec["why_here"] = None, None, None
    rec["defer_until"] = None
    _save(conn, rec)
    return rec


def card_class(rec: dict) -> str:
    return rec.get("class") or DEFAULT_CLASS


def visible_to(rec: dict, *, is_admin: bool = False, agent: str | None = None) -> bool:
    """Team cards are for everyone. Admin cards: admin users, and the agent that filed the card."""
    if card_class(rec) != "admin":
        return True
    return bool(is_admin or (agent and rec.get("from_handle") == agent))


def filter_visible(items: list[dict], *, is_admin: bool = False, agent: str | None = None) -> list[dict]:
    return [r for r in items if visible_to(r, is_admin=is_admin, agent=agent)]


def reassign(conn, ask_id: str, to: str, reason: str, by: str, by_is_admin: bool) -> tuple[dict, str]:
    """Move a live team card to another active user. The current approver or an admin may; a reason is required."""
    rec = _need(conn, ask_id)
    if rec["state"] not in ACTIONABLE:
        raise AskError(409, [f"ask is {rec['state']}; only live cards can be reassigned"])
    if card_class(rec) == "admin":
        raise AskError(409, ["admin cards stay with an admin and cannot be reassigned"])
    if not (by_is_admin or by == rec.get("approver")):
        raise AskError(403, ["only the current approver or an admin can reassign this card"])
    reason = reason.strip() if isinstance(reason, str) else ""
    if not reason:
        raise AskError(422, ["reason: required"])
    to = to.strip() if isinstance(to, str) else ""
    if not desk_people.can_approve(to):
        raise AskError(422, [f"to: {to or '(empty)'} is not an active user who can answer cards"])
    prev = rec.get("approver") or ""
    if to == prev:
        raise AskError(409, [f"{to} is already the approver"])
    rec["approver"], rec["approver_source"] = to, "reassigned"
    rec.setdefault("reassignments", []).append({"at": now_iso(), "from": prev, "to": to, "by": by, "reason": reason[:500]})
    _save(conn, rec)
    return rec, prev


def propose_approver(conn, ask_id: str, handle: str, approver: str, reason: str) -> dict:
    """An agent's suggestion: recorded as a note only. A person makes the change."""
    rec = _need(conn, ask_id)
    approver = approver.strip() if isinstance(approver, str) else ""
    reason = reason.strip() if isinstance(reason, str) else ""
    if not approver or not reason:
        raise AskError(422, ["approver and reason are both required"])
    if rec["state"] not in ACTIONABLE:
        raise AskError(409, [f"ask is {rec['state']}; only live cards take a proposal"])
    rec.setdefault("notes", []).append({"at": now_iso(), "by": handle, "kind": "approver-proposal",
                                        "approver": approver[:80], "reason": reason[:500]})
    _save(conn, rec)
    return rec


def act(conn, b: dict) -> tuple[dict, str]:
    """Apply a Desk action. Returns (ask, action). Raises AskError."""
    ask_id = b.get("ask_id")
    rec = _need(conn, str(ask_id or ""))
    action = b.get("action")
    if action not in ACTIONS:
        raise AskError(422, [f"action: one of {', '.join(ACTIONS)}"])
    if rec["state"] not in ACTIONABLE:
        raise AskError(409, [f"ask is {rec['state']}; nothing to do"])
    comment = b.get("comment")
    comment = comment.strip() if isinstance(comment, str) and comment.strip() else None
    ts = now_iso()
    actor = b.get("answered_by")
    if not isinstance(actor, str) or not actor.strip():
        raise AskError(422, ["answered_by: the authenticated approver's handle is required"])
    actor = actor.strip()[:80]
    if "actor_may_override" in b and not b["actor_may_override"] and actor != rec.get("approver"):
        if card_class(rec) == "admin":
            raise AskError(404, [f"no such ask: {rec['ask_id']}"])
        raise AskError(403, [f"only the approver ({rec.get('approver') or 'nobody yet'}) or an admin can answer this card"])
    if action == "answer":
        opt = b.get("option")
        keys = {o["key"] for o in rec["options"]}
        other = b.get("other_text")
        other = other.strip() if isinstance(other, str) and other.strip() else None
        if opt != "other" and opt not in keys:
            raise AskError(422, ["option: an option key or 'other'"])
        if opt == "other" and not other:
            raise AskError(422, ["other_text: required when option is 'other'"])
        rec["answer"] = {"option": opt, "other_text": other if opt == "other" else None,
                         "comment": comment, "answered_at": ts, "actor": actor}
        rec["defer_until"] = None
    elif action == "defer":
        until = b.get("until")
        if not _is_date(until):
            raise AskError(422, ["until: a date YYYY-MM-DD"])
        rec["defer_until"] = until
    elif action == "more-info":
        if not comment:
            raise AskError(422, ["comment: required (say what you need to know)"])
    rec["state"] = ACTION_STATE[action]
    if comment and action != "answer":
        rec.setdefault("comments", []).append({"action": action, "comment": comment, "at": ts, "actor": actor})
    _save(conn, rec)
    return rec, action


def queue(conn, today: date | None = None, now: datetime | None = None) -> dict:
    """Asks the Desk should show: open + more-info + deferred whose date has come."""
    t = (today or datetime.now(timezone.utc).date()).isoformat()
    rows = []
    for r in list_asks(conn):
        if r["state"] in ("open", "more-info"):
            rows.append(r)
        elif r["state"] == "deferred" and (r.get("defer_until") or "") <= t:
            rows.append(r)
    for r in rows:
        d = r.get("default_if_unanswered")
        r["default_due"] = bool(d and d.get("after_date", "9999") <= t)
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=7)
    answered = [r for r in list_asks(conn, state="answered")
                if (r.get("answer") or {}).get("answered_at", "") >= cutoff.isoformat(timespec="seconds")]
    answered.sort(key=lambda r: (r.get("answer") or {}).get("answered_at", ""), reverse=True)
    wd = list_asks(conn, state="withdrawn")
    wd.sort(key=lambda r: (r.get("withdrawn") or {}).get("at", ""), reverse=True)
    return {"asks": rows, "today": t, "answered_recent": answered, "withdrawn": wd, "cos_last_checked": cos_last_checked(conn)}


def option_label(rec: dict, key: str) -> str:
    for o in rec["options"]:
        if o["key"] == key:
            return f"{key}: {o['label']}"
    return key


def desk_secret_path() -> str:
    return os.environ.get("BUSD_DESK_SECRET") or str(get_settings().secret("desk-secret"))


def read_desk_secret() -> str | None:
    p = desk_secret_path()
    try:
        with open(p) as fh:
            s = fh.read().strip()
        return s or None
    except OSError:
        return None
