"""Read-only bus overview for the Desk admin page and its JSON twin. Metadata only, never a message body."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from focc_core.agent_api import ToolError

TRAFFIC_LIMIT = 100
_MSG_KEYS = ("id", "created", "from", "to", "cc", "kind", "subject", "receipts")


def collect(auth, bus, with_traffic: bool = True) -> dict:
    """Merge the Desk's agent registry with the bus's observe queries. A bus failure degrades to an
    error note; the people and agent-registry parts still render."""
    sessions: list[dict] = []
    traffic: list[dict] = []
    err = None
    try:
        sessions = bus.call("GET", "/desk/observe/sessions", desk=True)["sessions"]
        if with_traffic:
            traffic = bus.call("GET", "/desk/observe/traffic", desk=True, params={"limit": TRAFFIC_LIMIT})["messages"]
    except (ToolError, KeyError, TypeError) as e:
        err = f"bus unavailable ({getattr(e, 'status', type(e).__name__)})"
    by_handle = {x["handle"]: x for x in sessions}
    registry = {a.handle: a for a in auth.agent_list()}
    agents = []
    for h in sorted(set(by_handle) | set(registry)):
        b, a = by_handle.get(h, {}), registry.get(h)
        agents.append({
            "handle": h, "status": a.status if a else None, "scopes": list(a.scopes) if a else [],
            "groups": b.get("groups", []), "liveness": b.get("liveness"), "last_seen": b.get("last_seen"),
            "last_session_seen": b.get("last_session_seen"), "last_cron_seen": b.get("last_cron_seen"),
            "enabled": b.get("enabled"), "archived": b.get("archived"),
            "protected": None if err else bool(b.get("protected")),        # None: the bus did not say
            "unread": b.get("unread"), "sent_24h": b.get("sent_24h"),
            "watch_token": bool(a and a.status == "active" and auth.watch_exists(h)),
            "watch_last_seen": auth.watch_seen(h) if a and a.status == "active" else None})
    groups: dict[str, list[str]] = {}
    for x in sessions:
        for g in x.get("groups") or []:
            groups.setdefault(g, []).append(x["handle"])
    people = [{k: u[k] for k in ("handle", "role", "status")} for u in auth.list_users()]
    messages = [{k: m.get(k) for k in _MSG_KEYS} for m in traffic][:TRAFFIC_LIMIT]
    return {"agents": agents, "groups": [{"name": g, "members": sorted(m)} for g, m in sorted(groups.items())],
            "people": people, "messages": messages, "bus_error": err}


def _js(v) -> str:
    """A value as a JavaScript literal for an inline script: JSON, with "<" escaped so that it cannot end the script element."""
    return json.dumps(v).replace("<", "\\u003c")


def _e(v) -> str:
    return html.escape("" if v is None else str(v))


def _list(v) -> str:
    return _e(", ".join(str(i) for i in v)) if v else "-"


def _table(head: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return "<p class=dim>none</p>"
    th = "".join(f"<th>{h}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<div class=wrap><table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>"


CSS = """*,*::before,*::after{box-sizing:border-box}
:root{--bg:#f8f9fa;--card:#fff;--border:#d0d7de;--text:#1f2328;--text-dim:#57606a;--blue:#0969da;--red:#cf222e;--red-bg:rgba(207,34,46,.08)}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#f0f6fc;--text-dim:#8b949e;--blue:#58a6ff;--red:#f85149;--red-bg:rgba(248,81,73,.12)}}
html{-webkit-text-size-adjust:100%}
body{background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",sans-serif;font-size:15px;line-height:1.5;margin:0;padding:12px 16px;max-width:72rem;margin-inline:auto;overflow-wrap:anywhere}
a{color:var(--blue)}h1{font-size:1.4rem;margin:.6rem 0}h2{font-size:1.05rem;margin:1.4rem 0 .4rem}
.dim{color:var(--text-dim)}.err{border:1px solid var(--red);background:var(--red-bg);color:var(--red);padding:8px 10px;border-radius:8px}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--border);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:13.5px}th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--text-dim);font-weight:600;white-space:nowrap}tr:last-child td{border-bottom:0}"""


def _seen(t) -> str:
    if not t:
        return "never"
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def render(data: dict, org: str) -> str:
    agents = _table(
        ["handle", "status", "scopes", "groups", "liveness", "last seen", "unread", "sent 24h", "watch token", "watcher seen"],
        [[_e(a["handle"]), _e(a["status"] or "-"), _list(a["scopes"]), _list(a["groups"]), _e(a["liveness"] or "-"),
          _e(a["last_seen"] or "-"), _e("-" if a["unread"] is None else a["unread"]),
          _e("-" if a["sent_24h"] is None else a["sent_24h"]), "yes" if a["watch_token"] else "no",
          _e(_seen(a["watch_last_seen"]) if a["watch_token"] else "-")]
         for a in data["agents"]])
    groups = _table(["group", "members"], [[_e(g["name"]), _list(g["members"])] for g in data["groups"]])
    people = _table(["handle", "role", "status"], [[_e(p["handle"]), _e(p["role"]), _e(p["status"])] for p in data["people"]])
    msgs = _table(
        ["time", "from", "to", "cc", "kind", "subject", "receipts"],
        [[_e(m["created"]), _e(m["from"]), _list(m["to"]), _list(m["cc"]), _e(m["kind"]), _e(m["subject"]),
          _e(", ".join(f"{r.get('handle')}: {r.get('state')}" for r in m["receipts"] or []) or "-")]
         for m in data["messages"]])
    note = f"<p class=err>{_e(data['bus_error'])}</p>" if data["bus_error"] else ""
    title = f"Bus admin - {_e(org)}"
    return (f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=color-scheme content='light dark'><title>{title}</title><style>{CSS}</style><body>"
            f"<p><a href=/desk>Desk</a> &middot; <a href=/settings>Settings</a> &middot; <a href=/admin/sessions>Sessions</a> &middot; <a href=/admin/noise>Noise</a> &middot; <a href=/activity>Activity</a> &middot; <a href=/admin>Refresh</a></p>"
            f"<h1>Bus admin</h1><p class=dim>Read-only. Message bodies are never shown.</p>{note}"
            f"<h2>Agents</h2>{agents}<h2>Groups</h2>{groups}<h2>People</h2>{people}"
            f"<h2>Recent traffic (last {TRAFFIC_LIMIT})</h2>{msgs}</body></html>")
