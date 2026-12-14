"""Read-only bus observability: who is active, and how much they talk. Metadata only, never a message body."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from focc_core.bus import directory

TRAFFIC_DEFAULT_LIMIT = 50
TRAFFIC_MAX_LIMIT = 200


def _now(now: datetime | None) -> datetime:
    return now or datetime.now(timezone.utc)


def sessions(conn: sqlite3.Connection, now: datetime | None = None) -> list[dict]:
    """One row per registered handle. last_seen is the last time the bus heard from the handle in any way
    (a heartbeat or an authenticated call); last_session_seen / last_cron_seen narrow that to interactive
    sessions and scheduled runs."""
    cutoff = (_now(now) - timedelta(hours=24)).isoformat()
    unread = {r["handle"]: r["n"] for r in conn.execute(
        "SELECT handle, COUNT(*) AS n FROM receipts WHERE state='unread' GROUP BY handle")}
    sent = {r["from_handle"]: r["n"] for r in conn.execute(
        "SELECT from_handle, COUNT(*) AS n FROM messages WHERE created >= ? GROUP BY from_handle", (cutoff,))}
    out = []
    for d in directory.list_directory(conn, now=now, include_archived=True):
        h = d["handle"]
        out.append({
            "handle": h, "groups": d["groups"], "enabled": bool(d["enabled"]), "archived": d["archived"],
            "liveness": d["liveness"], "last_seen": d["last_seen"],
            "last_session_seen": d.get("last_session_seen"), "last_cron_seen": d.get("last_cron_seen"),
            "unread": unread.get(h, 0), "sent_24h": sent.get(h, 0)})
    return out


def _loads(v) -> list:
    try:
        x = json.loads(v or "[]")
    except ValueError:
        return []
    return x if isinstance(x, list) else []


def traffic(conn: sqlite3.Connection, since: str | None = None, handle: str | None = None,
            limit: int | None = None) -> list[dict]:
    """Newest-first message metadata. The body column is never selected."""
    n = TRAFFIC_DEFAULT_LIMIT if not limit else max(1, min(int(limit), TRAFFIC_MAX_LIMIT))
    where, args = [], []
    if since:
        where.append("m.created > ?"); args.append(since)
    if handle:
        where.append("(m.from_handle = ? OR EXISTS (SELECT 1 FROM receipts x WHERE x.msg_id = m.id AND x.handle = ?))")
        args += [handle, handle]
    rows = conn.execute(
        "SELECT m.id, m.created, m.from_handle, m.to_handles, m.cc_handles, m.kind, m.subject, m.in_reply_to "
        f"FROM messages m {'WHERE ' + ' AND '.join(where) if where else ''} "
        "ORDER BY m.created DESC LIMIT ?", (*args, n)).fetchall()
    ids = [r["id"] for r in rows]
    rec: dict[str, list] = {}
    if ids:
        q = ",".join("?" * len(ids))
        for r in conn.execute(f"SELECT msg_id, handle, role, state FROM receipts WHERE msg_id IN ({q}) ORDER BY handle", ids):
            rec.setdefault(r["msg_id"], []).append({"handle": r["handle"], "role": r["role"], "state": r["state"]})
    return [{"id": r["id"], "created": r["created"], "from": r["from_handle"], "to": _loads(r["to_handles"]),
             "cc": _loads(r["cc_handles"]), "kind": r["kind"], "subject": r["subject"],
             "in_reply_to": r["in_reply_to"], "receipts": rec.get(r["id"], [])} for r in rows]
