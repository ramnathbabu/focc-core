"""Server side of the Decision Desk: talks to the bus over loopback with the desk secret.

The bus owns the asks. This module (a) reads the Desk queue, (b) orders it, (c) forwards an action
together with the authenticated user's handle, so every answer is recorded with a name.
The secret is read per call and never logged or returned.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

from focc_core.config import Settings

_BLOCK_RANK = {"blocks-me": 0, "by-date": 1, "not-blocking": 2}


class DeskError(Exception):
    def __init__(self, status: int, detail):
        super().__init__(str(detail))
        self.status, self.detail = status, detail


SHORT_ID_LEN = 6


def short_id(ask_id) -> str:
    """The last 6 characters of an ask id: what people quote in chat."""
    return str(ask_id or "")[-SHORT_ID_LEN:]


def with_short_id(a: dict) -> dict:
    return {**a, "short_id": short_id(a.get("ask_id"))}


def sort_key(a: dict):
    reviewed = a.get("priority") is not None
    disagree = (a.get("cos_review") or {}).get("verdict") == "disagree"
    if reviewed:
        return (0, -a["priority"], 0 if disagree else 1, a.get("created_at") or "")
    return (1, _BLOCK_RANK.get(a.get("blocking"), 3), a.get("needed_by") or "9999-99-99", a.get("created_at") or "")


class BusDesk:
    def __init__(self, s: Settings):
        self.base = s.urls.bus_url.rstrip("/")
        self.secret_file = Path(s.secret("desk-secret"))
        self.hidden = list(s.tenants.hidden)

    def _secret(self) -> str:
        try:
            s = self.secret_file.read_text().strip()
        except OSError:
            s = ""
        if not s:
            raise DeskError(503, "desk secret not configured")
        return s

    def _call(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"X-Desk-Secret": self._secret(), "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                detail = json.loads(e.read()).get("detail")
            except Exception:  # noqa: BLE001
                detail = f"bus http {e.code}"
            raise DeskError(e.code, detail)
        except (urllib.error.URLError, OSError) as e:
            raise DeskError(502, f"bus unreachable: {type(e).__name__}")

    def queue(self) -> dict:
        q = self._call("GET", "/desk/queue")
        asks = [with_short_id(a) for a in sorted(q.get("asks", []), key=sort_key)]
        return {"asks": asks, "count": len(asks),
                "blocking": sum(1 for a in asks if a.get("blocking") == "blocks-me"),
                "today": q.get("today"), "hidden_ventures": self.hidden,
                "answered_recent": [with_short_id(a) for a in q.get("answered_recent", [])],
                "withdrawn": [with_short_id(a) for a in q.get("withdrawn", [])],
                "cos_last_checked": q.get("cos_last_checked")}

    def act(self, body: dict, user_handle: str) -> dict:
        allowed = {k: body.get(k) for k in ("ask_id", "action", "option", "other_text", "comment", "until", "actor_may_override")
                   if body.get(k) is not None}
        allowed["answered_by"] = user_handle
        return self._call("POST", "/desk/act", allowed)

    def reassign(self, body: dict, user_handle: str, is_admin: bool) -> dict:
        allowed = {k: body.get(k) for k in ("ask_id", "to", "reason") if body.get(k) is not None}
        allowed.update(by=user_handle, by_is_admin=bool(is_admin))
        return self._call("POST", "/desk/reassign", allowed)

    def presence_get(self) -> dict:
        return self._call("GET", "/desk/presence")

    def presence_set(self, body: dict, user_handle: str) -> dict:
        allowed = {k: body.get(k) for k in ("place", "attention") if body.get(k) is not None}
        allowed["person"] = user_handle
        allowed["set_by"] = user_handle
        return self._call("POST", "/desk/presence", allowed)


CARD_EXPORT_KEYS = ("title", "class", "venture", "function", "approver", "informed", "from_handle", "created_at", "state",
                    "blocking", "reversible", "problem", "problem_eist", "options", "recommended", "recommended_why",
                    "links", "cos_review", "cos_ack", "cos_ack_history", "withdrawn")


def export_card(a: dict) -> dict:
    """One card with every field the Desk shows, in the same shape as the page's Copy JSON button."""
    an = a.get("answer")
    out = {"id": a.get("ask_id"), "short_id": a.get("short_id") or short_id(a.get("ask_id"))}
    out.update({k: a.get(k) for k in CARD_EXPORT_KEYS})
    out["answer"] = None if not an else {"option": an.get("option"), "other_text": an.get("other_text"),
                                         "comment": an.get("comment"), "actor": an.get("actor"), "time": an.get("answered_at")}
    out["reassign_history"] = a.get("reassignments") or []
    return out


def export_cards(asks_: list, answered: list, withdrawn: list, *, me: str, is_admin: bool, q: str = "", view: str = "",
                 state: str = "", venture: str = "", approver: str = "", card: str = "") -> list:
    """The cards the Desk page would list for these filters; callers pass lists already filtered for the viewer."""
    pool = [with_short_id(a) for a in list(asks_) + list(answered) + list(withdrawn)]
    if card.strip():
        c = card.strip().lower()
        return [export_card(a) for a in pool if a["ask_id"].lower() == c or a["short_id"].lower() == c]
    view = view if view in ("me", "team", "all") or (view == "admin" and is_admin) else "me"
    if view == "all" and not is_admin:
        view = "me"
    needle = q.strip().lstrip("#").lower()
    state = state if state in ("open", "answered", "withdrawn", "all") else "open"
    keep = {"open": asks_, "answered": answered, "withdrawn": withdrawn, "all": pool}[state]
    ids = {a["ask_id"] for a in keep}
    out = []
    for a in pool:
        if needle:
            if not any(needle in str(a.get(k) or "").lower() for k in ("short_id", "ask_id", "title", "from_handle")):
                continue
        elif a["ask_id"] not in ids:
            continue
        if view == "team" and a.get("class") == "admin" or view == "admin" and a.get("class") != "admin":
            continue
        if view == "me" and a.get("approver") != me:
            continue
        if venture and a.get("venture") != venture or approver and a.get("approver") != approver:
            continue
        out.append(export_card(a))
    return out
