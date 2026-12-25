"""Which events an agent may see, and how to find them. One scan function serves the SSE stream and webhook push,
so both apply exactly the same scope filter."""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone

EVENT_TYPES = ("message", "mention", "answer", "write_request")


def allowed_types(scopes) -> set[str]:
    out: set[str] = set()
    if "bus:read" in scopes:
        out |= {"message", "mention"}
    if "desk:file" in scopes:
        out.add("answer")
    if "write:request" in scopes:
        out.add("write_request")            # a write request of mine was resolved or answered: pull it with write_request_status
    return out


@dataclass
class Event:
    kind: str
    id: str
    key: str
    data: dict = field(default_factory=dict)


class HttpSource:
    """Reads through the bus with the agent's own identity (used by the SSE stream)."""

    def __init__(self, bus, principal, writes=None):
        self.bus, self.p, self.writes = bus, principal, writes

    def requests(self) -> list[dict]:
        return self.writes.mine(self.p.handle, None, None, 200) if self.writes else []

    def unread(self, q: str | None = None) -> list[dict]:
        r = self.bus.call("GET", "/inbox", agent=self.p, params={"handle": self.p.handle, "state": "unread",
                                                                  "view": "summary", "q": q})
        return r.get("messages", [])

    def asks(self) -> list[dict]:
        return self.bus.call("GET", "/asks", agent=self.p).get("asks", [])


class DbSource:
    """Reads the bus database directly (used by webhook push, which does not hold the agent's token)."""

    def __init__(self, conn, handle: str, writes=None):
        self.conn, self.handle, self.writes = conn, handle, writes

    def requests(self) -> list[dict]:
        return self.writes.mine(self.handle, None, None, 200) if self.writes else []

    def unread(self, q: str | None = None) -> list[dict]:
        from focc_core.bus import mailbox
        return mailbox.get_inbox(self.conn, self.handle, state="unread", q=q, include_body=False)

    def asks(self) -> list[dict]:
        from focc_core.bus import asks
        return asks.list_asks(self.conn, owner=self.handle)


def _epoch(iso) -> float:
    try:
        d = datetime.fromisoformat(str(iso))
    except ValueError:
        return 0.0
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()


def scan(src, handle: str, scopes, state: dict, first: bool, types: set[str] | None = None) -> list[Event]:
    """New events since the last scan. `state` carries {"seen": set, "asks": dict}. On the first scan the unread
    backlog is returned (flagged) but old answers are not replayed, unless state["since"] (epoch seconds, server clock)
    is set: then answers and write requests that changed after it are emitted on the first scan too, so a watcher that
    re-arms between runs does not lose them. Each carries "at" (epoch, rounded up) to use as the next resume point."""
    since = state.get("since") if first else None
    allow = allowed_types(scopes) & (types if types is not None else set(EVENT_TYPES))
    out: list[Event] = []
    if allow & {"message", "mention"}:
        unread = src.unread()
        mine = {m["id"] for m in src.unread("@" + handle)}
        for m in unread:
            if m["id"] in state["seen"]:
                continue
            kind = "mention" if m["id"] in mine else "message"
            if kind == "mention" and "mention" not in allow and "message" in allow:
                kind = "message"                       # a subscriber to messages still gets mentions
            state["seen"].add(m["id"])
            if kind not in allow:
                continue
            out.append(Event(kind, m["id"], f"{kind}:{m['id']}", {
                "type": kind, "id": m["id"], "handle": handle, "from": m.get("from_handle"),
                "subject": m.get("subject"), "created": m.get("created"), "backlog": first,
                **({"kind": m["kind"]} if m.get("kind") else {})}))      # ask | fyi | broadcast; lets a watcher skip fyi
    if "answer" in allow:
        for a in src.asks():
            prev = state["asks"].get(a["ask_id"])
            state["asks"][a["ask_id"]] = a.get("state")
            at = _epoch(a.get("updated_at"))
            if a.get("state") == "open" or (first and not (since is not None and at > since)) or (not first and prev == a.get("state")):
                continue
            out.append(Event("answer", a["ask_id"], f"answer:{a['ask_id']}:{a.get('state')}", {
                "type": "answer", "id": a["ask_id"], "handle": handle, "title": a.get("title"),
                "state": a.get("state"), "answer": a.get("answer"), "at": str(math.ceil(at))}))
    if "write_request" in allow:
        state.setdefault("reqs", {})
        for r in src.requests():
            sig = f"{r['status']}|{r['updated_at']}"
            prev = state["reqs"].get(r["id"])
            state["reqs"][r["id"]] = sig
            if (r["status"] == "pending" and not r.get("reply")) or \
                    (first and not (since is not None and r["updated_at"] > since)) or (not first and prev == sig):
                continue
            out.append(Event("write_request", r["id"], f"write_request:{r['id']}:{sig}", {
                "type": "write_request", "id": r["id"], "request_id": r["id"], "handle": handle, "status": r["status"],
                "op": r["op"], "target_kind": r["target_kind"], "target_id": r.get("target_id"),
                "subject": f"write request {r['id']}: {r['status']}", "at": str(math.ceil(r["updated_at"]))}))
    return out
