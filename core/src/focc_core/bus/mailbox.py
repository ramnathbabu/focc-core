"""Messages + per-recipient receipts: send, inbox, read, done(+reply)."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

from focc_core.bus import directory


def _now(now: datetime | None) -> datetime:
    return now or datetime.now(timezone.utc)


def normalise_subject(subject: str | None) -> str:
    """Lowercase, digit runs -> '#', whitespace collapsed. Empty stays empty."""
    s = re.sub(r"\d+", "#", (subject or "").lower())
    return re.sub(r"\s+", " ", s).strip()


KINDS = ("ask", "fyi", "broadcast")
WAKES_SQL = "m.kind != 'fyi'"            # which messages wake a recipient (m = messages); an fyi never does


_MERGE_PREFIX = re.compile(r"^\[merged x\d+; latest at [^\]]*\]\n")


def _norm_body(body: str | None) -> str:
    return normalise_subject(_MERGE_PREFIX.sub("", body or ""))


def merge_window_h() -> float:
    return float(os.environ.get("BUSD_MERGE_WINDOW_H", "6"))


def try_merge(conn: sqlite3.Connection, *, frm: str, to: list[str], cc: list[str],
              subject: str | None, body: str | None, kind: str = "ask",
              now: datetime | None = None) -> tuple[str, int] | None:
    """If an identical-looking message from `frm` to the same recipient set is still
    unread for EVERY recipient inside the window, fold this send into it (bump
    repeat_count, replace body) and return (id, repeat_count). Else None.
    Receipts are untouched, so unread counts do not rise and nobody is re-woken."""
    norm = normalise_subject(subject)
    if not norm:
        return None
    n = _now(now)
    cutoff = (n - timedelta(hours=merge_window_h())).isoformat()
    recips = directory.resolve_recipients(conn, sender=frm, to=to, cc=cc, now=now)
    want = {h for h, _ in recips}
    if not want:
        return None
    for m in conn.execute(
            "SELECT id, subject, body, repeat_count, kind FROM messages WHERE from_handle=? "
            "AND created >= ? ORDER BY created DESC", (frm, cutoff)).fetchall():
        if _norm_body(m["body"]) != _norm_body(body):
            continue
        if normalise_subject(m["subject"]) != norm or (m["kind"] or "ask") != kind:
            continue
        rc = conn.execute("SELECT handle, state FROM receipts WHERE msg_id=?",
                          (m["id"],)).fetchall()
        if {r["handle"] for r in rc} != want or any(r["state"] != "unread" for r in rc):
            continue
        count = (m["repeat_count"] or 1) + 1
        ts = n.isoformat()
        conn.execute(
            "UPDATE messages SET repeat_count=?, last_repeat_at=?, body=? WHERE id=?",
            (count, ts, f"[merged x{count}; latest at {ts}]\n{body or ''}", m["id"]))
        conn.commit()
        return m["id"], count
    return None


def send(conn: sqlite3.Connection, *, frm: str, to: list[str], cc: list[str],
         subject: str | None, body: str | None, in_reply_to: str | None = None,
         project: str | None = None, perspective: str | None = None,
         kind: str = "ask", now: datetime | None = None) -> str:
    if kind not in KINDS:
        raise ValueError(f"invalid kind: {kind!r}")
    recips = directory.resolve_recipients(conn, sender=frm, to=to, cc=cc, now=now)
    mid = uuid.uuid4().hex[:8]
    ts = _now(now).isoformat()
    to_h = [h for h, r in recips if r == "to"]
    cc_h = [h for h, r in recips if r == "cc"]
    conn.execute(
        """INSERT INTO messages
             (id, created, from_handle, to_handles, cc_handles, subject, body,
              in_reply_to, project, perspective, kind, to_all)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (mid, ts, frm, json.dumps(to_h), json.dumps(cc_h), subject, body,
         in_reply_to, project, perspective, kind, int("all" in to or "all" in cc)),
    )
    for handle, role in recips:
        conn.execute(
            "INSERT INTO receipts (msg_id, handle, role, state) VALUES (?,?,?, 'unread')",
            (mid, handle, role),
        )
    conn.commit()
    return mid


def get_inbox(conn: sqlite3.Connection, handle: str,
              state: str = "unread", *, sender: str | None = None,
              since: str | None = None, q: str | None = None,
              limit: int | None = None, include_body: bool = True,
              kind: str | None = None, wake_only: bool = False) -> list[dict]:
    """Server-side filtered inbox. All filters optional + additive; defaults
    reproduce the original (state=unread, full rows). include_body=False drops
    the body and adds body_len — a cheap triage view (§15 token economy)."""
    if state not in ("unread", "read", "done", "all"):
        raise ValueError(f"invalid inbox state: {state!r}")
    where = ["r.handle=?"]
    params: list = [handle]
    if state != "all":
        where.append("r.state=?"); params.append(state)
    if sender:
        where.append("m.from_handle=?"); params.append(sender)
    if since:
        where.append("m.created > ?"); params.append(since)
    if kind:
        where.append("m.kind=?"); params.append(kind)
    if wake_only:
        where.append(WAKES_SQL)
    if q:
        where.append("(m.subject LIKE ? OR m.body LIKE ?)")
        params += [f"%{q}%", f"%{q}%"]
    sql = (f"""SELECT m.*, r.role, r.state AS receipt_state
                 FROM receipts r JOIN messages m ON m.id = r.msg_id
                WHERE {' AND '.join(where)}
                ORDER BY m.created ASC""")
    if limit and limit > 0:
        sql += f" LIMIT {int(limit)}"
    rows = [dict(x) for x in conn.execute(sql, params).fetchall()]
    if not include_body:
        for r in rows:
            r["body_len"] = len(r.get("body") or "")
            r.pop("body", None)
    return rows


def inbox_counts(conn: sqlite3.Connection, handle: str,
                 state: str = "unread", **filters) -> dict:
    """Cheapest triage view: totals + counts by sender (no bodies)."""
    rows = get_inbox(conn, handle, state=state, include_body=False, **filters)
    by_sender: dict[str, int] = {}
    for r in rows:
        by_sender[r["from_handle"]] = by_sender.get(r["from_handle"], 0) + 1
    return {"total": len(rows),
            "by_sender": dict(sorted(by_sender.items(), key=lambda kv: -kv[1]))}


def mark_read(conn: sqlite3.Connection, handle: str, ids: list[str],
              now: datetime | None = None) -> int:
    ts = _now(now).isoformat()
    n = 0
    for mid in ids:
        cur = conn.execute(
            """UPDATE receipts SET state='read', read_at=?
                 WHERE msg_id=? AND handle=? AND state='unread'""",
            (ts, mid, handle),
        )
        n += cur.rowcount
    conn.commit()
    return n


def mark_done(conn: sqlite3.Connection, handle: str, msg_id: str,
              reply: str | None = None, now: datetime | None = None) -> str | None:
    ts = _now(now).isoformat()
    cur = conn.execute(
        "UPDATE receipts SET state='done', done_at=? WHERE msg_id=? AND handle=?",
        (ts, msg_id, handle),
    )
    conn.commit()
    if cur.rowcount == 0:
        return None          # caller has no receipt for this message — nothing to do, no reply
    if not reply:
        return None
    orig = conn.execute("SELECT from_handle, subject FROM messages WHERE id=?",
                        (msg_id,)).fetchone()
    if not orig:
        return None
    subj = orig["subject"] or ""
    re_subj = subj if subj.startswith("re: ") else f"re: {subj}"
    return send(conn, frm=handle, to=[orig["from_handle"]], cc=[],
                subject=re_subj, body=reply, in_reply_to=msg_id, now=now)


MARK_DONE_CAP = 500


def mark_done_many(conn: sqlite3.Connection, handle: str, ids: list[str] | None = None,
                   before: str | None = None, sender: str | None = None,
                   now: datetime | None = None, cap: int = MARK_DONE_CAP) -> list[str]:
    """Mark the caller's OWN not-yet-done receipts done (oldest first, at most `cap`). Never sends, and only ever
    touches receipts of `handle`: ids that belong to another inbox simply match nothing."""
    if not ids and not before:
        raise ValueError("give ids or before")
    where = ["r.handle=?", "r.state != 'done'"]
    params: list = [handle]
    if ids:
        where.append(f"r.msg_id IN ({','.join('?' * len(ids))})"); params += list(ids)
    if before:
        where.append("m.created < ?"); params.append(before)
    if sender:
        where.append("m.from_handle=?"); params.append(sender)
    rows = conn.execute(
        f"""SELECT r.msg_id FROM receipts r JOIN messages m ON m.id = r.msg_id
             WHERE {' AND '.join(where)} ORDER BY m.created ASC LIMIT ?""", params + [int(cap)]).fetchall()
    got = [r[0] for r in rows]
    ts = _now(now).isoformat()
    for mid in got:
        conn.execute("UPDATE receipts SET state='done', done_at=? WHERE msg_id=? AND handle=?", (ts, mid, handle))
    conn.commit()
    return got


def sent_receipts(conn: sqlite3.Connection, handle: str, since: str | None = None,
                  ids: list[str] | None = None, limit: int = 100) -> list[dict]:
    """Read receipts for messages SENT by `handle` (sender-only view).
    Per recipient: state (unread/read/done), read_at, done_at and whether that recipient
    has replied (any message from it with in_reply_to = this id). Note: agents may act on
    mail without marking it, so 'unread' is a lower bound, never proof of non-delivery."""
    where, args = ["m.from_handle = ?"], [handle]
    if since:
        where.append("m.created > ?"); args.append(since)
    if ids:
        where.append(f"m.id IN ({','.join('?' * len(ids))})"); args.extend(ids)
    rows = conn.execute(
        f"""SELECT m.id, m.created, m.subject, r.handle, r.role, r.state, r.read_at, r.done_at,
                   (SELECT MIN(x.created) FROM messages x
                     WHERE x.in_reply_to = m.id AND x.from_handle = r.handle) AS replied_at
              FROM messages m JOIN receipts r ON r.msg_id = m.id
             WHERE {' AND '.join(where)}
             ORDER BY m.created DESC, r.handle LIMIT ?""", (*args, max(1, min(limit, 1000)) * 20)
    ).fetchall()
    out: dict[str, dict] = {}
    for r in rows:
        m = out.setdefault(r["id"], {"id": r["id"], "created": r["created"],
                                     "subject": r["subject"], "recipients": []})
        m["recipients"].append({k: r[k] for k in
                                ("handle", "role", "state", "read_at", "done_at", "replied_at")})
    return list(out.values())[:limit]


def list_interactions(conn: sqlite3.Connection, handle: str | None = None,
                      project: str | None = None, state: str | None = None,
                      limit: int = 500) -> list[dict]:
    rows = conn.execute(
        """SELECT m.rowid AS rowid, m.id, m.created, m.from_handle, m.to_handles,
                  m.cc_handles, m.subject, m.in_reply_to, m.project,
                  r.handle AS recipient, r.role, r.state
             FROM messages m LEFT JOIN receipts r ON r.msg_id = m.id
            ORDER BY m.created DESC LIMIT ?""",
        (limit,),
    ).fetchall()
    out = []
    for x in rows:
        d = dict(x)
        # best-effort fallback when a message had no explicit project: infer from the
        # sender handle's prefix. Sender-based only (not recipients), so it's a hint
        # for the admin view, not an authoritative project tag.
        if not d["project"] and d["from_handle"]:
            d["project"] = d["from_handle"].split("/")[0]
        if project and d["project"] != project:
            continue
        if state and d["state"] != state:
            continue
        if handle and handle not in (d["from_handle"], d["recipient"]):
            continue
        out.append(d)
    return out
