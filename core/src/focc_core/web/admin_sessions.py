"""Sessions page: every agent and person on this instance, whether they are switched on, and the controls to change it.
Metadata only, never a message body."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from focc_core.web import admin_bus
from focc_core.web.admin_bus import CSS, _e, _list, _table


def _iso(t: float | None) -> str | None:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds") if t else None


def collect(auth, bus) -> dict:
    """One row per agent and per person. A bus failure degrades to `bus_error`; the registry and the people still show."""
    d = admin_bus.collect(auth, bus, with_traffic=False)
    rows = []
    for a in d["agents"]:
        live = [{"last_session_seen": a["last_session_seen"], "last_cron_seen": a["last_cron_seen"]}] \
            if a["liveness"] == "live" else []
        rows.append({"handle": a["handle"], "kind": "agent", "role": None, "status": a["status"], "enabled": a["enabled"],
                     "protected": a["protected"], "archived": bool(a["archived"]), "last_seen": a["last_seen"], "liveness": a["liveness"],
                     "groups": a["groups"], "scopes": a["scopes"], "live_sessions": live})
    for p in auth.list_users():
        rows.append({"handle": p["handle"], "kind": "person", "role": p["role"], "status": p["status"], "enabled": None,
                     "protected": False, "archived": False, "last_seen": _iso(p["last_login_at"]), "liveness": None,
                     "groups": [], "scopes": p["scopes"], "live_sessions": []})
    return {"sessions": rows, "groups": d["groups"], "bus_error": d["bus_error"]}


def _button(row: dict, action: str, label: str, on: bool | None = None) -> str:
    state = "" if on is None else f" data-on='{'true' if on else 'false'}'"
    return f"<button data-act='{action}' data-kind='{row['kind']}' data-handle='{_e(row['handle'])}'{state}>{label}</button>"


def _actions(row: dict, me: str) -> str:
    if row["kind"] == "person":
        if row["handle"] == me:
            return "you"
        on = row["status"] == "active"
        return _button(row, "toggle", "Disable" if on else "Enable", not on)
    out = []
    if row["protected"]:                     # a coordinator or the Desk's own sender: neither control belongs on a page
        out.append("protected")
    elif row["enabled"]:
        out.append(_button(row, "toggle", "Disable", False))
    elif row["enabled"] is False and row["status"] in (None, "active"):      # None: on the bus, not in the agent registry
        out.append(_button(row, "toggle", "Enable", True))
    if row["protected"] is False and row["status"] == "active":
        out.append(_button(row, "revoke", "Revoke"))
    return " ".join(out) or "-"


def _live(row: dict) -> str:
    return "<br>".join(f"session {_e(x['last_session_seen'] or '-')}" + (f", cron {_e(x['last_cron_seen'])}" if x["last_cron_seen"] else "")
                       for x in row["live_sessions"]) or "-"


_SCRIPT = """<script>
const csrf=%s;
async function post(u,b){try{const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(b||{})});
 let d={};try{d=await r.json()}catch(e){}
 return r.ok?'':(d.error||('failed ('+r.status+')'))}catch(e){return 'the Desk did not answer'}}
document.querySelectorAll('[data-act]').forEach(b=>b.onclick=async()=>{
 const h=b.dataset.handle,p=h.split('/').map(encodeURIComponent).join('/'),out=document.getElementById('msg');
 let url,body;
 if(b.dataset.act==='revoke'){
  if(!confirm('Revoke '+h+'? Its token stops working at once and it must be invited again.'))return;
  url='/api/admin/agents/'+p+'/revoke';body={};
 }else{
  const on=b.dataset.on==='true';
  if(!on&&b.dataset.kind==='person'&&!confirm('Disable '+h+'? This signs them out and blocks sign-in.'))return;
  url='/api/admin/sessions/'+p+'/enabled';body={enabled:on,kind:b.dataset.kind};
 }
 b.disabled=true;
 const err=await post(url,body);
 if(!err){location.reload();return}
 b.disabled=false;out.textContent=h+': '+err;out.hidden=false;out.scrollIntoView({block:'nearest'});
});
</script>"""


def render(data: dict, org: str, me: str, csrf: str) -> str:
    def enabled(r):
        if r["enabled"] is None:
            return "-"
        return "yes" if r["enabled"] else "no, token still valid" if r["status"] == "active" else "no"

    def table(kind):
        return _table(
            ["handle", "kind", "enabled", "status", "last seen", "liveness", "groups", "scopes", "live sessions", "actions"],
            [[_e(r["handle"]), _e(r["kind"] if not r["role"] else f"{r['kind']} ({r['role']})"), enabled(r),
              _e((r["status"] or "not in registry") + (", archived" if r["archived"] else "")), _e(r["last_seen"] or "never"),
              _e(r["liveness"] or "-"), _list(r["groups"]), _list(r["scopes"]), _live(r), _actions(r, me)]
             for r in data["sessions"] if r["kind"] == kind])

    groups = _table(["group", "members"], [[_e(g["name"]), _list(g["members"])] for g in data["groups"]])
    note = f"<p class=err>{_e(data['bus_error'])}</p>" if data["bus_error"] else ""
    title = f"Sessions &amp; groups - {_e(org)}"
    return (f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=color-scheme content='light dark'><title>{title}</title><style>{CSS}</style><body>"
            f"<p><a href=/desk>Desk</a> &middot; <a href=/settings>Settings</a> &middot; <a href=/admin>Bus admin</a> &middot; "
            f"<a href=/admin/sessions>Refresh</a></p>"
            f"<h1>Sessions &amp; groups</h1><p class=dim>Disable switches an agent off on the bus and can be undone; its token "
            f"stays valid, so use Revoke to end all of its access. Disabling a person blocks sign-in and signs them out. "
            f"A protected agent is a coordinator or the Desk's own sender: revoke one with the CLI (<code>focc-core agent-revoke</code>). "
            f"Message bodies are never shown.</p>{note}<p id=msg class=err role=alert hidden></p>"
            f"<h2>Agents</h2>{table('agent')}<h2>People</h2>{table('person')}<h2>Groups</h2>{groups}"
            f"{_SCRIPT % json.dumps(csrf)}</body></html>")
