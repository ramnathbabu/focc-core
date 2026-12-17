"""The agent tool surface shared by MCP and REST: one registry, one scope check, one dispatcher.

A principal is either a join code (may only call agent_enroll_request) or an agent token (pending agents may only
call agent_status; active agents get exactly the tools their granted scopes allow). Tools a principal may not use
are not listed and are refused if called anyway. Bus calls are made with the AGENT'S OWN bus identity
(X-Bus-Auth: <handle>:<token>), so the bus itself guarantees an agent only ever acts as itself.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from focc_core.agents import AgentService
from focc_core.auth.store import AGENT_SCOPES, AuthError


class ToolError(Exception):
    def __init__(self, status: int, detail):
        super().__init__(str(detail))
        self.status, self.detail = status, detail


@dataclass(frozen=True)
class Principal:
    kind: str                        # "join" | "agent"
    handle: str = ""
    status: str = ""                 # agent: pending | active
    scopes: frozenset = frozenset()
    token: str = field(default="", repr=False)
    code: str = field(default="", repr=False)
    via: str = "token"               # "token" (enrolled agent / fa_ token) | "oauth" (connector)


class BusClient:
    """Talks to the bus over HTTP. `transport` is injectable for tests."""

    def __init__(self, s, transport: Callable | None = None):
        self.base = s.urls.bus_url.rstrip("/")
        self.desk_secret = Path(s.secret("desk-secret"))
        self.transport = transport or self._urllib

    def _urllib(self, method, url, headers, body):
        req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                     method=method, headers={**headers, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            except ValueError:
                return e.code, {"detail": f"bus http {e.code}"}
        except (urllib.error.URLError, OSError) as e:
            raise ToolError(502, f"bus unreachable: {type(e).__name__}")

    def call(self, method: str, path: str, *, params: dict | None = None, body: dict | None = None,
             agent: Principal | None = None, desk: bool = False):
        url = self.base + path + (("?" + urllib.parse.urlencode({k: v for k, v in params.items() if v not in (None, "")}))
                                  if params else "")
        headers: dict = {}
        if agent is not None:
            headers["X-Bus-Auth"] = f"{agent.handle}:{agent.token}"
        if desk:
            try:
                headers["X-Desk-Secret"] = self.desk_secret.read_text().strip()
            except OSError:
                raise ToolError(503, "desk secret not configured")
        status, data = self.transport(method, url, headers, body)
        if status >= 400:
            detail = data.get("detail") if isinstance(data, dict) else data
            raise ToolError(status, detail or f"bus http {status}")
        return data


@dataclass
class Ctx:
    s: Any
    bus: BusClient
    service: AgentService
    principal: Principal


@dataclass(frozen=True)
class Tool:
    name: str
    scope: str | None                # None = identity tool, gated by principal kind instead
    kind: str                        # which principal kind may see it
    description: str
    props: dict
    required: tuple
    fn: Callable[[Ctx, dict], Any]

    @property
    def schema(self) -> dict:
        return {"type": "object", "properties": self.props, "required": list(self.required),
                "additionalProperties": False}


def _s(desc, **kw):  return {"type": "string", "description": desc, **kw}
def _i(desc, **kw):  return {"type": "integer", "description": desc, **kw}
def _b(desc, **kw):  return {"type": "boolean", "description": desc, **kw}
def _a(desc, items=None, **kw): return {"type": "array", "description": desc, "items": items or {"type": "string"}, **kw}
def _o(desc):        return {"type": "object", "description": desc}


# ---- tool implementations -------------------------------------------------------------------------------
def _own_conn(c: Ctx):
    from focc_core.bus import db
    conn = db.connect(str(c.s.paths.db))
    db.init_db(conn)
    return conn


def t_bus_inbox(c: Ctx, a: dict):
    view = a.get("view", "summary")
    if view not in ("count", "summary", "full"):
        raise ToolError(422, "view must be count | summary | full")
    if c.principal.via == "oauth":                       # connectors have no bus token: read their own inbox directly
        from focc_core.bus import mailbox
        conn = _own_conn(c)
        try:
            state = "unread" if a.get("unread_only", True) else "all"
            kw = dict(sender=a.get("sender") or None, since=a.get("since") or None, q=a.get("q") or None, limit=a.get("limit") or None)
            if view == "count":
                return mailbox.inbox_counts(conn, c.principal.handle, state=state, kind=None, **kw)
            return mailbox.get_inbox(conn, c.principal.handle, state=state, include_body=(view != "summary"), **kw)
        finally:
            conn.close()
    r = c.bus.call("GET", "/inbox", agent=c.principal, params={
        "handle": c.principal.handle, "state": "unread" if a.get("unread_only", True) else "all", "view": view,
        "sender": a.get("sender"), "since": a.get("since"), "q": a.get("q"), "limit": a.get("limit") or None})
    return r if view == "count" else (r.get("messages", []) if isinstance(r, dict) else r)


def t_bus_send(c: Ctx, a: dict):
    return c.bus.call("POST", "/send", agent=c.principal, body={
        "from": c.principal.handle, "to": a["to"], "cc": a.get("cc", []), "subject": a.get("subject"),
        "body": a.get("body"), "in_reply_to": a.get("in_reply_to"), "kind": a.get("kind", "ask")})


def t_bus_done(c: Ctx, a: dict):
    return c.bus.call("POST", "/done", agent=c.principal,
                      body={"handle": c.principal.handle, "id": a["id"], "reply": a.get("reply")})


def t_bus_mark_done(c: Ctx, a: dict):
    ids, before = a.get("ids") or None, a.get("before") or None
    if not ids and not before:
        raise ToolError(422, "give ids or before")
    if before:
        from datetime import datetime
        try:
            datetime.fromisoformat(before)
        except ValueError:
            raise ToolError(422, "before must be an ISO timestamp")
    if c.principal.via == "oauth":                       # connectors have no bus token: own inbox directly
        from focc_core.bus import mailbox
        conn = _own_conn(c)
        try:
            got = mailbox.mark_done_many(conn, c.principal.handle, ids=ids, before=before, sender=a.get("sender") or None)
        finally:
            conn.close()
        return {"marked": len(got), "ids": got}
    return c.bus.call("POST", "/mark_done", agent=c.principal, body={
        "handle": c.principal.handle, "ids": ids, "before": before, "sender": a.get("sender") or None})


def t_presence(c: Ctx, a: dict):
    if c.principal.via == "oauth":
        from focc_core.bus import presence
        conn = _own_conn(c)
        try:
            return presence.get(conn)
        finally:
            conn.close()
    return c.bus.call("GET", "/presence", agent=c.principal)


def t_bus_sessions(c: Ctx, a: dict):
    return c.bus.call("GET", "/desk/observe/sessions", desk=True)["sessions"]


def t_bus_traffic(c: Ctx, a: dict):
    return c.bus.call("GET", "/desk/observe/traffic", desk=True,
                      params={"since": a.get("since"), "handle": a.get("handle"), "limit": a.get("limit")})["messages"]


def _brief(x: dict) -> dict:
    return {"short_id": str(x.get("ask_id") or "")[-6:]} | {k: x.get(k) for k in ("ask_id", "title", "venture", "from_handle", "state", "blocking", "reversible",
                                  "needed_by", "created_at", "priority", "class", "function", "approver")}


def _desk_queue(c: Ctx) -> dict:
    """The Desk queue as this agent may see it: admin cards only if the agent filed them."""
    from focc_core.bus import asks
    q = c.bus.call("GET", "/desk/queue", desk=True)
    return {**q, **{k: asks.filter_visible(q.get(k, []), agent=c.principal.handle)
                    for k in ("asks", "answered_recent", "withdrawn")}}


def t_desk_list(c: Ctx, a: dict):
    q = _desk_queue(c)
    out = {"open": [_brief(x) for x in q.get("asks", [])],
           "answered_recent": [_brief(x) | {"answer": x.get("answer")} for x in q.get("answered_recent", [])]}
    needle = str(a.get("q") or "").strip().lstrip("#").lower()
    if a.get("include_withdrawn") or needle:
        out["open"] += [_brief(x) | {"withdrawn": x.get("withdrawn")} for x in q.get("withdrawn", [])]
    if needle:
        out = {k: [x for x in v if any(needle in str(x.get(f) or "").lower() for f in ("ask_id", "title", "from_handle"))]
               for k, v in out.items()}
    if a.get("mine_only"):
        me = c.principal.handle
        out = {k: [x for x in v if x.get("from_handle") == me] for k, v in out.items()}
    return out


def t_desk_show(c: Ctx, a: dict):
    q = _desk_queue(c)
    every = list(q.get("asks", [])) + list(q.get("answered_recent", [])) + list(q.get("withdrawn", []))
    want = str(a["ask_id"]).strip().lstrip("#")
    hits = [x for x in every if x.get("ask_id") == want]
    if not hits and want:
        hits = [x for x in every if str(x.get("ask_id") or "").endswith(want)]
    if len({x.get("ask_id") for x in hits}) > 1:
        raise ToolError(409, "ambiguous short id, matches: " + ", ".join(sorted({x["ask_id"] for x in hits})))
    if not hits:
        raise ToolError(404, "no such ask on the Desk")
    return hits[0] | {"short_id": str(hits[0].get("ask_id") or "")[-6:]}


ASK_KEYS = ("title", "venture", "problem", "problem_eist", "options", "recommended", "recommended_why", "blocking",
            "needed_by", "reversible", "default_if_unanswered", "links", "class", "function", "recommended_approver")


def t_desk_file(c: Ctx, a: dict):
    body = {k: a[k] for k in ASK_KEYS if k in a}
    if a.get("supersedes"):
        body["supersedes"] = a["supersedes"]
    return c.bus.call("POST", "/ask", agent=c.principal, body=body)


def t_desk_propose_approver(c: Ctx, a: dict):
    """Adds a note to the card. It never changes the approver: a person does that on the Desk."""
    reason = str(a.get("reason") or "").strip()
    if not reason:
        raise ToolError(422, "reason is required")
    ref = str(a["ask_id"]).strip().lstrip("#")
    return c.bus.call("POST", f"/ask/{urllib.parse.quote(ref, safe='')}/propose-approver", agent=c.principal,
                      body={"approver": str(a.get("approver") or "").strip(), "reason": reason})


def t_desk_withdraw(c: Ctx, a: dict):
    """Only the agent that filed a card may withdraw it, and only while it is open. The bus enforces both."""
    reason = str(a.get("reason") or "").strip()
    if not reason:
        raise ToolError(422, "reason is required")
    ref = str(a["ask_id"]).strip().lstrip("#")
    body = {"reason": reason, "open_only": True}
    if a.get("superseded_by"):
        body["superseded_by"] = str(a["superseded_by"]).strip().lstrip("#")
    return c.bus.call("POST", f"/ask/{urllib.parse.quote(ref, safe='')}/withdraw", agent=c.principal, body=body)


def t_desk_ack(c: Ctx, a: dict):
    """Say what you did with an answered card. The filer or the coordinator may; the bus enforces both and the state."""
    note = str(a.get("note") or "").strip()
    if not note:
        raise ToolError(422, "note is required (one line: what was done)")
    ref = str(a["ask_id"]).strip().lstrip("#")
    return c.bus.call("POST", f"/ask/{urllib.parse.quote(ref, safe='')}/ack", agent=c.principal,
                      body={"note": note, "answered_only": True})


def t_desk_review(c: Ctx, a: dict):
    body = {k: v for k, v in a.items() if k != "ask_id"}
    return c.bus.call("POST", f"/ask/{urllib.parse.quote(a['ask_id'], safe='')}/review", agent=c.principal, body=body)


def t_pub_list(c: Ctx, a: dict):
    from focc_core.web import pub_lib
    pub_lib.FLEET_PUB = Path(c.s.paths.pub_root) / "promoted"
    return [{k: r.get(k) for k in ("agent_dir", "bundle", "title", "shelf", "kind", "summary", "published_at", "url")}
            for r in pub_lib.index_json(a.get("include", ""))]


def t_pub_read(c: Ctx, a: dict):
    from focc_core.web import pub_lib
    pub_lib.FLEET_PUB = Path(c.s.paths.pub_root) / "promoted"
    hit = pub_lib.locate(a["agent_dir"], a["bundle"], a.get("page", ""))
    if hit is None or hit[0] != "file":
        raise ToolError(404, "no such page")
    path, media, _ = hit[1]
    if not (media.startswith("text/") or media in ("application/json", "image/svg+xml")):
        raise ToolError(415, f"{media} is not readable as text")
    text = path.read_text(encoding="utf-8", errors="replace")
    limit = int(a.get("max_chars") or 60000)
    return {"page": a.get("page") or "(entry)", "media": media, "truncated": len(text) > limit, "text": text[:limit]}


def t_pub_stage(c: Ctx, a: dict):
    return c.bus.call("POST", "/pub/stage", agent=c.principal, body=a["submission"])


def t_pub_submit(c: Ctx, a: dict):
    return c.bus.call("POST", f"/pub/submit/{urllib.parse.quote(a['submission_id'], safe='')}", agent=c.principal, body={})


def _wr_id(a):
    return str(a["id"]) if a.get("id") else None


def _wr(c: Ctx, op: str, a: dict):
    from focc_core.writereq import WriteRequestError
    try:
        r = c.service.writes.create(c.principal.handle, c.principal.via, op, a.get("target_kind", ""), a.get("payload"),
                                    a.get("reason", ""), a.get("target_id"))
    except WriteRequestError as e:
        raise ToolError(422, str(e))
    return {"id": r["id"], "status": r["status"], "op": op,
            "note": "Nothing was changed. The coordinator has been asked; follow it with write_request_status."}


def t_wr_create(c: Ctx, a: dict):
    return _wr(c, "create", a)


def t_wr_update(c: Ctx, a: dict):
    return _wr(c, "update", a)


def t_wr_archive(c: Ctx, a: dict):
    return _wr(c, "archive", a)


def t_wr_status(c: Ctx, a: dict):
    rows = c.service.writes.mine(c.principal.handle, a.get("status") or None, a.get("id") or None, a.get("limit") or 50)
    return [{k: r[k] for k in ("id", "op", "target_kind", "target_id", "status", "reply", "created_at", "updated_at")} for r in rows]


def t_wr_list(c: Ctx, a: dict):
    from focc_core.writereq import WriteRequestError
    try:
        return c.service.writes.list(a.get("status") or None, a.get("limit") or 50)
    except WriteRequestError as e:
        raise ToolError(422, str(e))


def t_wr_resolve(c: Ctx, a: dict):
    from focc_core.writereq import WriteRequestError
    try:
        return c.service.writes.resolve(a["id"], a["status"], a.get("reply", ""), c.principal.handle)
    except WriteRequestError as e:
        raise ToolError(422, str(e))


def t_wr_reply(c: Ctx, a: dict):
    from focc_core.writereq import WriteRequestError
    try:
        return c.service.writes.reply(a["id"], a["reply"], c.principal.handle)
    except WriteRequestError as e:
        raise ToolError(422, str(e))


def t_agent_status(c: Ctx, a: dict):
    ag = c.service.auth.agent_get(c.principal.handle)
    return {"handle": c.principal.handle, "status": ag.status if ag else "unknown",
            "scopes": list(ag.scopes) if ag else [], "requested": list(ag.requested) if ag else []}


def t_agent_enroll(c: Ctx, a: dict):
    return c.service.enroll_request(c.principal.code, a.get("note"), a.get("scopes"))


ASK_PROPS = {
    "title": _s("short question title (max 100 chars)"), "venture": _s("tenant/venture the question belongs to"),
    "problem": _s("the problem, with technical detail"), "problem_eist": _s("the problem in plain words"),
    "options": _a("2 to 6 options", {"type": "object", "properties": {"key": {"type": "string"}, "label": {"type": "string"},
                  "eist": {"type": "string"}, "tradeoff": {"type": "string"}},
                  "required": ["key", "label", "eist", "tradeoff"]}),
    "recommended": _s("key of the recommended option"), "recommended_why": _s("why"),
    "blocking": _s("blocks-me | not-blocking | by-date"), "needed_by": _s("YYYY-MM-DD when blocking is by-date"),
    "reversible": _b("is the decision reversible"), "default_if_unanswered": _o("optional default"),
    "links": _a("optional links"),
    "class": _s("admin | team (default team). admin = production, spend, credentials, deletions: only admins see it"),
    "function": _s("optional common function key (website, ops, marketing, finance...); it picks the approver"),
    "recommended_approver": _s("optional user handle you think should approve; used if that user can answer"),
    "supersedes": _s("optional: id of your own OPEN card this one replaces; it is withdrawn automatically")}

TOOLS: dict[str, Tool] = {t.name: t for t in [
    Tool("bus_inbox", "bus:read", "agent", "Read your bus inbox. Start with view=count, then summary, then full with a filter.",
         {"view": _s("count | summary | full (default summary)"), "unread_only": _b("only unread (default true)"),
          "sender": _s("only from this handle"), "since": _s("ISO timestamp"), "q": _s("substring in subject or body"),
          "limit": _i("max messages")}, (), t_bus_inbox),
    Tool("bus_send", "bus:write", "agent", "Send a bus message as yourself.",
         {"to": _a("recipient handles"), "cc": _a("cc handles"), "subject": _s("subject"), "body": _s("body"),
          "in_reply_to": _s("message id"), "kind": _s("ask | fyi | broadcast")}, ("to",), t_bus_send),
    Tool("bus_done", "bus:write", "agent", "Mark one of your inbox messages done, optionally with a reply.",
         {"id": _s("message id"), "reply": _s("optional reply text")}, ("id",), t_bus_done),
    Tool("bus_mark_done", "bus:read", "agent",
         "Mark messages in YOUR OWN inbox done (read-only agents can clear their unread count). Sends nothing. Needs ids or before; "
         "sender narrows. Oldest first, at most 500 per call; returns marked and ids.",
         {"ids": _a("message ids in your inbox"), "before": _s("ISO timestamp: every message created before it"),
          "sender": _s("only from this handle")}, (), t_bus_mark_done),
    Tool("presence", "bus:read", "agent", "Who is at screen or away (advises whether to ping or batch questions).", {}, (), t_presence),
    Tool("bus_sessions", "bus:observe", "agent",
         "Read-only: every agent handle with groups, enabled, last_seen, unread count and messages sent in 24 h. No message content.",
         {}, (), t_bus_sessions),
    Tool("bus_traffic", "bus:observe", "agent",
         "Read-only: recent message metadata (id, created, from, to, cc, kind, subject, in_reply_to, receipts). Never the body.",
         {"since": _s("ISO timestamp"), "handle": _s("only messages from or to this handle"),
          "limit": _i("max messages (default 50, max 200)")}, (), t_bus_traffic),
    Tool("desk_list", "desk:read", "agent", "List open Decision Desk questions, recent answers and (on request) withdrawn cards (brief form).",
         {"mine_only": _b("only questions you filed"), "include_withdrawn": _b("also list withdrawn cards (state withdrawn); always on when q is given"),
          "q": _s("substring of short id, ask id, title or sender")}, (), t_desk_list),
    Tool("desk_show", "desk:read", "agent", "Show one Desk question in full, including any answer.",
         {"ask_id": _s("ask id, or its short id: the last 6 characters")}, ("ask_id",), t_desk_show),
    Tool("desk_file", "desk:file", "agent", "File a question on the Decision Desk (it is attributed to you).",
         ASK_PROPS, ("title", "venture", "problem", "problem_eist", "options", "recommended", "recommended_why", "blocking"), t_desk_file),
    Tool("desk_withdraw", "desk:file", "agent",
         "Withdraw one of your own OPEN Desk questions (only its filer may). Say why; name the newer card if one replaces it.",
         {"ask_id": _s("ask id, or its short id: the last 6 characters"), "reason": _s("why it is withdrawn"),
          "superseded_by": _s("optional: id of the newer card")}, ("ask_id", "reason"), t_desk_withdraw),
    Tool("desk_ack", "desk:file", "agent",
         "Record what you did with an ANSWERED Desk card (the filer or the coordinator may). Repeatable; the Desk shows the latest.",
         {"ask_id": _s("ask id, or its short id: the last 6 characters"), "note": _s("one line: what was done")},
         ("ask_id", "note"), t_desk_ack),
    Tool("desk_propose_approver", "desk:file", "agent",
         "Suggest a different approver for a Desk card. This only adds a note; a person makes the change.",
         {"ask_id": _s("ask id, or its short id: the last 6 characters"), "approver": _s("the user handle you propose"),
          "reason": _s("why")}, ("ask_id", "approver", "reason"), t_desk_propose_approver),
    Tool("desk_review", "desk:review", "agent", "Review a Desk question (coordinator second opinion). The bus only accepts this from the coordinator handle.",
         {"ask_id": _s("ask id"), "verdict": _s("agree | caveat | disagree | cant-verify"), "note": _s("note"),
          "prefers": _s("option key"), "priority": _i("priority"), "why_here": _s("why it is on the Desk now")},
         ("ask_id", "verdict"), t_desk_review),
    Tool("pub_list", "pub:read", "agent", "List published pages.", {"include": _s("archived,scratch to widen")}, (), t_pub_list),
    Tool("pub_read", "pub:read", "agent", "Read one published page as text.",
         {"agent_dir": _s("publisher directory"), "bundle": _s("bundle name"), "page": _s("page path (default: entry page)"),
          "max_chars": _i("cap on returned text")}, ("agent_dir", "bundle"), t_pub_read),
    Tool("pub_stage", "pub:write", "agent", "Stage a pub v2 submission (manifest + files) as yourself.",
         {"submission": _o("the /pub/stage body")}, ("submission",), t_pub_stage),
    Tool("pub_submit", "pub:write", "agent", "Submit a staged pub v2 submission for review.",
         {"submission_id": _s("id returned by pub_stage")}, ("submission_id",), t_pub_submit),
    Tool("write_request_create", "write:request", "agent",
         "Ask the coordinator to create something. Nothing is written directly; the coordinator acts or replies.",
         {"target_kind": _s("what kind of thing, e.g. page, task, tracker, note"), "payload": _o("the content to create"),
          "reason": _s("why")}, ("target_kind", "payload"), t_wr_create),
    Tool("write_request_update", "write:request", "agent", "Ask the coordinator to change something that exists.",
         {"target_kind": _s("kind of thing"), "target_id": _s("which one"), "payload": _o("the change"), "reason": _s("why")},
         ("target_kind", "target_id", "payload"), t_wr_update),
    Tool("write_request_archive", "write:request", "agent",
         "Ask the coordinator to archive something. There is no delete: removing means archiving, nothing is destroyed.",
         {"target_kind": _s("kind of thing"), "target_id": _s("which one"), "reason": _s("why")},
         ("target_kind", "target_id"), t_wr_archive),
    Tool("write_request_status", "write:request", "agent", "See the status and the coordinator's reply for your own write requests.",
         {"id": _s("one request id (default: all yours)"), "status": _s("pending | accepted | rejected | done"), "limit": _i("max rows")},
         (), t_wr_status),
    Tool("write_request_list", "write:resolve", "agent", "Coordinator: list write requests from other agents and connectors.",
         {"status": _s("pending | accepted | rejected | done"), "limit": _i("max rows")}, (), t_wr_list),
    Tool("write_request_resolve", "write:resolve", "agent", "Coordinator: mark a request accepted, rejected (say why) or done, with a reply.",
         {"id": _s("request id"), "status": _s("accepted | rejected | done"), "reply": _s("what you did or why not")},
         ("id", "status"), t_wr_resolve),
    Tool("write_request_reply", "write:resolve", "agent", "Coordinator: send the requester a note or a question without changing the status.",
         {"id": _s("request id"), "reply": _s("text")}, ("id", "reply"), t_wr_reply),
    Tool("agent_status", None, "agent", "Your enrolment status and granted scopes.", {}, (), t_agent_status),
    Tool("agent_enroll_request", None, "join", "Join: uses your one-time join code to create a PENDING agent and returns its token. An admin must approve it.",
         {"note": _s("who/what you are"), "scopes": _a("scopes to request (default: what the invite offers)")}, (), t_agent_enroll),
]}


def _check_args(t: Tool, a: Any) -> dict:
    if not isinstance(a, dict):
        raise ToolError(422, "arguments must be an object")
    extra = set(a) - set(t.props)
    if extra:
        raise ToolError(422, f"unknown argument(s): {sorted(extra)}")
    missing = [k for k in t.required if k not in a]
    if missing:
        raise ToolError(422, f"missing argument(s): {missing}")
    kinds = {"string": str, "integer": int, "boolean": bool, "array": list, "object": dict}
    for k, v in a.items():
        want = kinds[t.props[k]["type"]]
        if not isinstance(v, want) or (want is int and isinstance(v, bool)):
            raise ToolError(422, f"{k}: expected {t.props[k]['type']}")
    return a


class Registry:
    """A set of tools plus the visibility and call rules. The default registry is TOOLS; another deployment (for example
    a read-mostly connector for a different system) builds its own and shares the scope check, argument validation and
    MCP/REST plumbing."""

    def __init__(self, tools: dict[str, Tool]):
        self.tools = dict(tools)

    def visible(self, p: Principal) -> list[Tool]:
        out = []
        for t in self.tools.values():
            if t.kind != p.kind:
                continue
            if t.scope is None:
                out.append(t)                                   # identity tools: any agent status / the join principal
            elif p.status == "active" and t.scope in p.scopes:
                out.append(t)
        return out

    def call(self, ctx: Ctx, name: str, args: Any):
        """Enforce visibility again at call time, validate, run."""
        t = self.tools.get(name)
        if t is None or t not in self.visible(ctx.principal):
            raise ToolError(403 if t is not None else 404, f"tool {name!r} is not available to you")
        return t.fn(ctx, _check_args(t, args if args is not None else {}))

    def describe(self, p: Principal) -> list[dict]:
        return [{"name": t.name, "scope": t.scope, "description": t.description, "input_schema": t.schema} for t in self.visible(p)]


_default = Registry(TOOLS)


def visible(p: Principal) -> list[Tool]:
    return _default.visible(p)


def call(ctx: Ctx, name: str, args: Any):
    return _default.call(ctx, name, args)


def describe(p: Principal) -> list[dict]:
    return _default.describe(p)


def resolve(auth, raw: str | None, audience: str | None = None, oauth=None) -> Principal | None:
    """Bearer value -> principal. Join codes, agent tokens and OAuth access tokens are re-checked against the stores on
    every call, so a revoke, an expired code or a scope change takes effect immediately. OAuth access tokens are only
    accepted where `audience` (the /mcp URL) matches the token's resource; REST callers pass none, so they are refused."""
    if not raw:
        return None
    if raw.startswith("fo_"):
        if oauth is None:
            return None
        tok = oauth.access(raw, audience)
        ag = auth.agent_get(tok["agent_handle"]) if tok and tok["agent_handle"] else None
        if ag is None or ag.status not in ("active",):
            return None
        return Principal("agent", handle=ag.handle, status=ag.status, scopes=frozenset(ag.scopes), token="", via="oauth")
    if raw.startswith("fj_"):
        jc = auth.join_code(raw)
        return Principal("join", handle=jc["handle"], code=raw) if jc else None
    ag = auth.agent_by_token(raw)
    if ag is None:
        return None
    return Principal("agent", handle=ag.handle, status=ag.status, scopes=frozenset(ag.scopes), token=raw)
