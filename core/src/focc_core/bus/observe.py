"""Read-only bus observability: who is active, and how much they talk. Metadata only, never a message body."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from focc_core import desk_people
from focc_core.bus import asks as asks_mod, directory
from focc_core.bus.mailbox import WAKES_SQL

TRAFFIC_DEFAULT_LIMIT = 50
TRAFFIC_MAX_LIMIT = 200
ACTIVITY_DAYS = (30, 90)
ACTIVITY_SERIES = ("messages", "cards_filed", "cards_answered", "decisions")
NOISE_DEFAULT_DAYS = 7
NOISE_MAX_DAYS = 30
NOISE_TOP = 10
NOISY_SENT_PER_DAY = 50           # a sender is flagged when its busiest day reaches this
WIDE_BROADCAST_RECIPIENTS = 10    # a broadcast, or an ask to 'all', is flagged when it reached this many recipients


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


def noise(conn: sqlite3.Connection, days: int = NOISE_DEFAULT_DAYS, now: datetime | None = None) -> dict:
    """Who sends how much and who gets woken by it, per handle and UTC day (today included, oldest first).

    sent = messages stored; repeats = identical unread re-sends the bus folded into an earlier message (they wake nobody,
    but the sender still made the call), counted on the day of that message; woken = receipts of messages that wake,
    by the same rule as the inbox's wake_only. Only handles with something in the window are listed. The body column is
    never selected; the only free text is the shortened subject of the widest broadcasts. Those include asks addressed to
    'all' (To or Cc), which wake as many handles as a broadcast; `kind` tells them apart."""
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= NOISE_MAX_DAYS:
        raise ValueError(f"days must be 1 to {NOISE_MAX_DAYS}")
    today = _now(now).astimezone(timezone.utc).date()
    dates = [(today - timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]
    window = (dates[0], (today + timedelta(days=1)).isoformat())
    # CROSS JOIN below keeps SQLite on the messages of the window (idx_messages_created) instead of reading every receipt
    cells: dict[str, dict[str, dict]] = {}

    def add(handle: str, day: str, **counts) -> None:
        by_day = cells.setdefault(handle, {d: {"sent": 0, "repeats": 0, "woken": 0, "cards_filed": 0} for d in dates})
        if day in by_day:                    # a timestamp that is not a date cannot break the page
            for k, n in counts.items():
                by_day[day][k] += n

    for r in conn.execute(
            "SELECT from_handle AS h, substr(created,1,10) AS d, COUNT(*) AS n, SUM(MAX(COALESCE(repeat_count,1),1) - 1) AS again "
            "FROM messages WHERE created >= ? AND created < ? GROUP BY h, d", window):
        add(r["h"], r["d"], sent=r["n"], repeats=r["again"])
    for r in conn.execute(
            "SELECT x.handle AS h, substr(m.created,1,10) AS d, COUNT(*) AS n FROM messages m CROSS JOIN receipts x ON x.msg_id = m.id "
            f"WHERE {WAKES_SQL} AND m.created >= ? AND m.created < ? GROUP BY h, d", window):
        add(r["h"], r["d"], woken=r["n"])
    for r in conn.execute("SELECT from_handle AS h, substr(created_at,1,10) AS d, COUNT(*) AS n FROM asks "
                          "WHERE created_at >= ? AND created_at < ? GROUP BY h, d", window):
        add(r["h"], r["d"], cards_filed=r["n"])
    reach = {r["h"]: (r["n"], r["w"]) for r in conn.execute(
        f"SELECT m.from_handle AS h, COUNT(*) AS n, SUM(CASE WHEN {WAKES_SQL} THEN 1 ELSE 0 END) AS w "
        "FROM messages m CROSS JOIN receipts x ON x.msg_id = m.id WHERE m.created >= ? AND m.created < ? GROUP BY h", window)}

    agents, senders = [], []
    for h, by_day in cells.items():
        totals = {k: sum(c[k] for c in by_day.values()) for k in ("sent", "repeats", "woken", "cards_filed")}
        agents.append({"handle": h, "days": [{"date": d, **by_day[d]} for d in dates], "totals": totals})
        per_day = [c["sent"] + c["repeats"] for c in by_day.values() if c["sent"]]
        if per_day:
            recipients, wakes = reach.get(h, (0, 0))
            senders.append({"handle": h, "sent": totals["sent"], "repeats": totals["repeats"], "total": sum(per_day),
                            "active_days": len(per_day), "avg_per_active_day": round(sum(per_day) / len(per_day), 1),
                            "busiest_day": max(per_day), "recipients": recipients, "wakes_caused": wakes,
                            "flagged": max(per_day) >= NOISY_SENT_PER_DAY})
    agents.sort(key=lambda a: (-a["totals"]["woken"], -a["totals"]["sent"], a["handle"]))
    senders.sort(key=lambda s: (-s["total"], -s["recipients"], s["handle"]))
    wide = [{"id": r["id"], "created": r["created"], "from": r["from_handle"], "kind": r["kind"], "recipients": r["n"],
             "subject": r["subject"], "flagged": r["n"] >= WIDE_BROADCAST_RECIPIENTS} for r in conn.execute(
        "SELECT m.id, m.created, m.from_handle, m.kind, substr(m.subject,1,120) AS subject, "
        "(SELECT COUNT(*) FROM receipts x WHERE x.msg_id = m.id) AS n FROM messages m WHERE (m.kind = 'broadcast' OR (m.kind = 'ask' AND m.to_all)) "
        "AND m.created >= ? AND m.created < ? "
        "ORDER BY n DESC, m.created DESC, m.id LIMIT ?", (*window, NOISE_TOP))]
    return {"days": dates, "agents": agents, "noisy_senders": senders[:NOISE_TOP], "wide_broadcasts": wide,
            "thresholds": {"sent_per_day": NOISY_SENT_PER_DAY, "broadcast_recipients": WIDE_BROADCAST_RECIPIENTS}}


def activity(conn: sqlite3.Connection, days: int = ACTIVITY_DAYS[0], venture: str | None = None, now: datetime | None = None,
             *, include_admin: bool = False, people: set[str] | None = None) -> dict:
    """Messages, Desk cards filed, cards answered and decisions per UTC day (oldest first, empty days are zeros), each split
    into human and agent.

    Human = the handle is a person's (a user of this instance, disabled ones included); every other handle counts as agent,
    also one that nobody registered. messages and cards_filed go by the sender, cards_answered by who FILED the answered card,
    decisions by who ANSWERED it; so the last two have the same totals. Only cards in state `answered` count (a dropped card
    records no time and no person). `venture` filters the card series; a message carries no venture, so messages are never
    filtered (messages_filtered says so). Admin cards and their ventures are left out unless include_admin, as on the Desk.
    No message body, card text or subject is read."""
    if isinstance(days, bool) or days not in ACTIVITY_DAYS:
        raise ValueError("days must be " + " or ".join(map(str, ACTIVITY_DAYS)))
    human = desk_people.person_handles() if people is None else people
    venture = (venture or "").strip().lower() or None
    today = _now(now).astimezone(timezone.utc).date()
    dates = [(today - timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]
    window = (dates[0], (today + timedelta(days=1)).isoformat())
    series = {name: {d: {"human": 0, "agent": 0} for d in dates} for name in ACTIVITY_SERIES}

    def add(name: str, rows) -> None:
        for r in rows:
            if r["d"] in series[name]:
                series[name][r["d"]]["human" if r["h"] in human else "agent"] += r["n"]

    add("messages", conn.execute("SELECT from_handle AS h, substr(created,1,10) AS d, COUNT(*) AS n FROM messages "
                                 "WHERE created >= ? AND created < ? GROUP BY h, d", window))
    seen, args = ["1=1"], []
    if not include_admin:
        seen.append("COALESCE(json_extract(data,'$.class'), ?) <> 'admin'"); args.append(asks_mod.DEFAULT_CLASS)
    ventures = [r["venture"] for r in conn.execute(
        f"SELECT DISTINCT venture FROM asks WHERE {seen[0] if include_admin else seen[1]} ORDER BY venture", args)]
    if venture:
        seen.append("venture = ?"); args.append(venture)
    where = " AND ".join(seen)
    add("cards_filed", conn.execute(f"SELECT from_handle AS h, substr(created_at,1,10) AS d, COUNT(*) AS n FROM asks "
                                    f"WHERE {where} AND created_at >= ? AND created_at < ? GROUP BY h, d", (*args, *window)))
    at = "json_extract(data,'$.answer.answered_at')"
    # Answering stamps updated_at too and nothing ever sets it back, so updated_at >= ? drops no answer of the window: it only
    # lets SQLite skip the older cards by index (idx_asks_state_updated). answered_at still decides.
    for name, who in (("cards_answered", "from_handle"), ("decisions", "json_extract(data,'$.answer.actor')")):
        add(name, conn.execute(f"SELECT {who} AS h, substr({at},1,10) AS d, COUNT(*) AS n FROM asks "
                               f"WHERE {where} AND state='answered' AND updated_at >= ? AND {at} >= ? AND {at} < ? GROUP BY h, d",
                               (*args, window[0], *window)))
    return {"days": dates, "venture": venture, "ventures": ventures, "messages_filtered": False, "decisions_counted": "answered",
            "series": {k: [{"date": d, **v[d]} for d in dates] for k, v in series.items()},
            "totals": {k: {c: sum(x[c] for x in v.values()) for c in ("human", "agent")} for k, v in series.items()}}
