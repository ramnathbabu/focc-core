"""HTTP side of the OAuth authorization server: metadata, registration, /authorize with a consent page, /token, /revoke."""
from __future__ import annotations

import html
import time
import urllib.parse

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from focc_core.auth.store import AuthError
from focc_core.oauth import GRANTABLE_SCOPES, OAuthError, OAuthServer

NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
SCOPE_TEXT = {"desk:read": "read the Decision Desk questions and answers", "pub:read": "read published pages",
              "bus:read": "read its own bus inbox", "write:request": "ask the coordinator to create, change or archive things "
              "(nothing is written directly)"}


def _page(org: str, title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(f"<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
                        f"<title>{html.escape(title)} - {html.escape(org)}</title>"
                        f"<body style='font-family:system-ui;max-width:34rem;margin:8vh auto;padding:0 1rem'>"
                        f"<h1 style='font-size:1.3rem'>{html.escape(org)}</h1>{body}</body>", status_code=status, headers=NO_STORE)


def _redirect(uri: str, params: dict) -> RedirectResponse:
    sep = "&" if "?" in uri else "?"
    return RedirectResponse(uri + sep + urllib.parse.urlencode({k: v for k, v in params.items() if v}), status_code=303, headers=NO_STORE)


def install(app: FastAPI, s, auth, oauth: OAuthServer, service, cookie: str, audit, handle_policy=None) -> None:
    """handle_policy (optional): an object with .pattern (a compiled regex) and .default(client) -> str. When given, an admin
    approving a NEW connector names its bus handle on the consent page (validated against the pattern and unused)."""
    org = s.org.name

    def session(request: Request):
        return auth.session(request.cookies.get(cookie))

    def same_origin(request: Request) -> bool:
        origin = request.headers.get("origin")
        host = f"{request.url.scheme}://{request.headers.get('host', '')}"
        base = oauth.issuer
        return origin is None or origin in (base, host)

    @app.get("/.well-known/oauth-authorization-server")
    @app.get("/.well-known/oauth-authorization-server/{rest:path}")
    def as_metadata(rest: str = ""):
        return JSONResponse(oauth.metadata(), headers={"Cache-Control": "public, max-age=300"})

    @app.get("/.well-known/oauth-protected-resource")
    @app.get("/.well-known/oauth-protected-resource/{rest:path}")
    def pr_metadata(rest: str = ""):
        return JSONResponse(oauth.resource_metadata(), headers={"Cache-Control": "public, max-age=300"})

    @app.post("/register")
    async def register(request: Request):
        try:
            body = await request.json()
        except ValueError:
            body = None
        try:
            return JSONResponse(oauth.register(body), status_code=201, headers=NO_STORE)
        except OAuthError as e:
            return JSONResponse({"error": e.code, "error_description": e.desc}, status_code=e.status, headers=NO_STORE)

    @app.get("/authorize")
    def authorize(request: Request):
        q = dict(request.query_params)
        sess = session(request)
        if sess is None:
            nxt = "/authorize?" + urllib.parse.urlencode(q)
            return RedirectResponse("/login?" + urllib.parse.urlencode({"next": nxt}), status_code=303, headers=NO_STORE)
        u = sess.user
        if u.is_viewer:
            return _page(org, "Not allowed", "<p>Your role cannot connect external tools. Ask an admin.</p>", 403)
        try:
            req = oauth.begin(q, u.handle)
        except OAuthError as e:
            if e.code == "show":
                return _page(org, "Cannot connect", f"<p>This connection request is not valid ({html.escape(e.desc)}).</p>", 400)
            ru, state = e.redirect  # type: ignore[attr-defined]
            return _redirect(ru, {"error": e.code, "error_description": e.desc, "state": state, "iss": oauth.issuer})
        cl = oauth.client(req.client_id)
        host = urllib.parse.urlsplit(req.redirect_uri).netloc
        known = cl["agent_handle"] and (auth.agent_get(cl["agent_handle"]) or None)
        active = bool(known and known.status == "active")
        scopes = "".join(f"<li><b>{html.escape(x)}</b>: {html.escape(SCOPE_TEXT.get(x, x))}</li>" for x in req.scopes)
        handle_input = ""
        if active:
            note = "<p>This connector is already approved. Connect it again?</p>"
        elif u.is_admin:
            note = "<p>You are an admin: approving connects it right away.</p>"
            if handle_policy is not None:
                handle_input = (f"<p><label>Bus handle for this connector (which tool and which account, for example "
                                f"<code>connector/example-assistant-work</code>):<br><input name=handle required style='width:100%;padding:.5rem' "
                                f"value=\"{html.escape(handle_policy.default(cl))}\" pattern=\"{html.escape(handle_policy.pattern.pattern)}\"></label></p>")
        else:
            note = "<p>Only an admin can approve a new connector. If you continue it waits, pending, until an admin approves it.</p>"
        return _page(org, "Connect", f"""<h2 style='font-size:1.1rem'>Connect {html.escape(cl['name'])}?</h2>
<p>It will return to <code>{html.escape(host)}</code>. It is asking to:</p><ul>{scopes}</ul>
<p>It cannot change anything directly: anything it wants to change is sent to the coordinator as a request.</p>{note}
<form method=post action=/authorize/decision>{handle_input}
<input type=hidden name=req value="{html.escape(req.id)}"><input type=hidden name=csrf value="{html.escape(sess.csrf)}">
<button name=decision value=approve style='padding:.5rem 1rem'>{'Approve' if u.is_admin or active else 'Request approval'}</button>
<button name=decision value=deny style='padding:.5rem 1rem'>Cancel</button></form>
<p style='color:#666'>Signed in as {html.escape(u.display_name)} ({html.escape(u.role)}).</p>""")

    @app.post("/authorize/decision")
    async def decision(request: Request):
        sess = session(request)
        if sess is None:
            return Response("login required", status_code=401, headers=NO_STORE)
        form = await request.form()
        if not same_origin(request) or form.get("csrf") != sess.csrf:
            return _page(org, "Refused", "<p>The request could not be verified. Go back and try again.</p>", 403)
        u = sess.user
        req = oauth.request(str(form.get("req", "")), u.handle)
        if req is None or u.is_viewer:
            return _page(org, "Expired", "<p>This connection request has expired. Start again from the connector.</p>", 400)
        base = {"state": req.state, "iss": oauth.issuer}
        cl = oauth.client(req.client_id)
        chosen = None
        known = auth.agent_get(cl["agent_handle"]) if cl["agent_handle"] else None
        if form.get("decision") == "approve" and handle_policy is not None and u.is_admin and not (known and known.status == "active"):
            chosen = str(form.get("handle", "")).strip()
            if not handle_policy.pattern.fullmatch(chosen) or len(chosen) > 64:
                return _page(org, "Handle needed", f"<p>The bus handle must match <code>{html.escape(handle_policy.pattern.pattern)}</code>. "
                             "Go back and fix it.</p>", 400)
            if auth.agent_get(chosen) is not None:
                return _page(org, "Handle in use", f"<p><code>{html.escape(chosen)}</code> is already used. Go back and pick another.</p>", 409)
        oauth.consume_request(req.id)
        if form.get("decision") != "approve":
            return _redirect(req.redirect_uri, {"error": "access_denied", "error_description": "cancelled", **base})
        try:
            agent = service.ensure_connector(cl, list(req.scopes), u.is_admin, u.handle, **({"handle": chosen} if chosen else {}))
        except AuthError as e:
            return _page(org, "Cannot connect", f"<p>{html.escape(str(e))}</p>", 409)
        oauth.bind_agent(cl["client_id"], agent.handle)
        audit({"ts": time.time(), "event": "connector-consent", "user": u.handle, "client": cl["name"], "agent": agent.handle, "status": agent.status})
        if agent.status != "active":
            return _redirect(req.redirect_uri, {"error": "access_denied",
                                                "error_description": "waiting for an admin to approve this connector", **base})
        code = oauth.issue_code(req, u.handle, [x for x in req.scopes if x in agent.scopes])
        return _redirect(req.redirect_uri, {"code": code, **base})

    @app.post("/token")
    async def token(request: Request):
        f = {k: str(v) for k, v in (await request.form()).items()}
        try:
            return JSONResponse(oauth.token(f), headers=NO_STORE)
        except OAuthError as e:
            return JSONResponse({"error": e.code, "error_description": e.desc}, status_code=e.status, headers=NO_STORE)

    @app.post("/revoke")
    async def revoke(request: Request):
        f = {k: str(v) for k, v in (await request.form()).items()}
        try:
            oauth.revoke(f)
        except OAuthError as e:
            return JSONResponse({"error": e.code, "error_description": e.desc}, status_code=e.status, headers=NO_STORE)
        return Response(status_code=200, headers=NO_STORE)
