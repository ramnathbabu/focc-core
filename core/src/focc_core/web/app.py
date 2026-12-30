"""Standalone Decision Desk + pub pages app. Binds to loopback; every route needs a principal.

Principals: a logged-in person (server-side session cookie, CSRF on writes) or a read-only API token
(Authorization: Bearer ro_..., GET/HEAD only). Agent bus tokens belong to the bus, not this app.
"""
from __future__ import annotations

import asyncio
import html
import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from starlette.routing import Route
from fastapi.responses import (FileResponse, StreamingResponse, HTMLResponse, JSONResponse, PlainTextResponse,
                               RedirectResponse, Response)

from focc_core import __version__
from focc_core import agent_api
from focc_core.agents import APPROVE, DECLINE, AgentService
from focc_core.auth.store import AuthError, AuthStore, Session
from focc_core.mcp_server import McpHttp
from focc_core.oauth import OAuthServer
from focc_core.web import oauth_routes
from focc_core.web.limits import BodyLimit, Limiter, RateLimit
from focc_core import desk_people
from focc_core.bus import asks as asks_mod
from focc_core.pub_desk import PREVIEW_CSP, PubDesk, PubDeskError
from focc_core.webhooks import WebhookService
from focc_core.config import Settings
from focc_core.web import activity, admin_bus, admin_noise, admin_sessions, pub_index, pub_lib
from focc_core.web.desk_client import BusDesk, DeskError, export_cards
from focc_core.web.push import PushStore

STATIC = Path(__file__).parent / "static"
PUBLIC_PATHS = {"/healthz", "/login", "/authorize", "/authorize/decision", "/token", "/register", "/revoke", "/desk-sw.js", "/desk-manifest.webmanifest",
                "/desk-icon-192.png", "/desk-icon-512.png"}
NO_CACHE = {"Cache-Control": "no-store"}
SECURITY_HEADERS = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
                    "Content-Security-Policy": "frame-ancestors 'none'"}
# Published pages are agent-authored (scripts from allow-listed CDNs and inline script are allowed). They are served inside a
# CSP sandbox WITHOUT allow-same-origin: an opaque origin, so a page can never use the visitor's session on this host.
PUB_CSP = ("sandbox allow-scripts allow-popups; default-src 'self' https: data: 'unsafe-inline'; connect-src 'self'; "
           "form-action 'none'; frame-ancestors 'none'")
PUB_HEADERS = {"Content-Security-Policy": PUB_CSP, "X-Content-Type-Options": "nosniff"}


def _safe_next(n: str | None) -> str:
    return n if n and n.startswith("/") and not n.startswith("//") and "\\" not in n and "\n" not in n else ""


def _login_html(org: str, err: str = "", nxt: str = "") -> str:
    msg = f'<p style="color:#b00020">{html.escape(err)}</p>' if err else ""
    return f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Sign in - {html.escape(org)}</title>
<body style="font-family:system-ui;max-width:22rem;margin:12vh auto;padding:0 1rem">
<h1 style="font-size:1.3rem">{html.escape(org)}</h1>{msg}
<form method=post action=/login>
{f'<input type=hidden name=next value="{html.escape(nxt)}">' if nxt else ""}
<p><label>Username<br><input name=handle autocomplete=username required style="width:100%;padding:.5rem"></label></p>
<p><label>Password<br><input name=password type=password autocomplete=current-password required style="width:100%;padding:.5rem"></label></p>
<button style="padding:.5rem 1rem">Sign in</button></form></body>"""


def create_app(s: Settings, *, desk=None, auth: AuthStore | None = None, push: PushStore | None = None,
               bus_transport=None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app):
        async def dispatch_loop():
            while True:
                try:
                    await asyncio.to_thread(webhooks.run_once)
                except Exception as e:  # noqa: BLE001 - class name only; webhook URLs and tokens are never logged
                    print(f"[focc] webhook pass failed: {type(e).__name__}", flush=True)
                await asyncio.sleep(max(1.0, float(s.agents.webhook_poll_s)))

        async def pub_loop():
            while True:
                try:
                    await asyncio.to_thread(pubdesk.pass_once)
                except Exception as e:  # noqa: BLE001
                    print(f"[focc] pub worker pass failed: {type(e).__name__}", flush=True)
                await asyncio.sleep(5.0)

        tasks = [asyncio.create_task(dispatch_loop())] if s.agents.webhook_dispatch else []
        if s.features.pub_worker:
            tasks.append(asyncio.create_task(pub_loop()))
        try:
            async with mcp_http.run():
                yield
        finally:
            for t in tasks:
                t.cancel()

    app = FastAPI(title=f"{s.org.name} Desk", version=__version__, docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    cookie = f"{s.org.slug}_session"
    auth = auth or AuthStore(Path(s.paths.data_root) / "auth.db", ttl_hours=s.auth.session_ttl_hours,
                             idle_minutes=s.auth.session_idle_minutes, max_failures=s.auth.login_max_failures,
                             lockout_minutes=s.auth.lockout_minutes, min_pw_len=s.auth.password_min_len)
    desk = desk or BusDesk(s)
    push = push or PushStore(s)
    service = AgentService(s, auth)
    webhooks = WebhookService(s, auth)
    pubdesk = PubDesk(s, auth)
    bus = agent_api.BusClient(s, bus_transport)
    oauth = OAuthServer(s, auth)
    mcp_http = McpHttp(s, auth, service, bus, oauth)
    app.router.routes.append(Route("/mcp", endpoint=mcp_http, methods=["GET", "POST", "DELETE"]))
    pub_lib.FLEET_PUB = Path(s.paths.pub_root) / "promoted"
    decisions = Path(s.paths.audit_dir) / "decisions.jsonl"
    base_origin = "{0.scheme}://{0.netloc}".format(urlsplit(s.urls.base_url))
    app.state.auth, app.state.desk, app.state.push, app.state.settings = auth, desk, push, s
    app.state.service, app.state.bus, app.state.webhooks, app.state.pubdesk = service, bus, webhooks, pubdesk
    app.state.oauth = oauth

    def audit(entry: dict) -> None:
        decisions.parent.mkdir(parents=True, exist_ok=True)
        with decisions.open("a") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    pubdesk.audit = audit

    def deny(status: int, msg: str, request: Request) -> Response:
        if request.url.path.startswith("/api/") or request.method != "GET":
            return JSONResponse({"error": msg}, status_code=status, headers=NO_CACHE)
        return RedirectResponse("/login", status_code=303)

    @app.middleware("http")
    async def gate(request: Request, call_next):
        path, method = request.url.path, request.method
        request.state.session = None
        request.state.token = None
        if path in PUBLIC_PATHS or path in ("/mcp", "/api/whoami") or path.startswith(("/api/agent/", "/.well-known/")):
            return await call_next(request)          # agent endpoints authenticate with their own bearer token
        bearer = request.headers.get("authorization", "")
        if bearer.lower().startswith("bearer "):
            tok = auth.check_read_token(bearer[7:].strip())
            if tok is None:
                return JSONResponse({"error": "invalid token"}, status_code=401, headers=NO_CACHE)
            if method not in ("GET", "HEAD"):
                return JSONResponse({"error": "read-only token: GET only"}, status_code=403, headers=NO_CACHE)
            request.state.token = tok
            return await call_next(request)
        sess = auth.session(request.cookies.get(cookie))
        if sess is None:
            return deny(401, "login required", request)
        request.state.session = sess
        if sess.user.is_viewer:
            # A viewer sees only pub pages under his scopes. Everything else (Desk, bus, settings, pages
            # outside the scope, any write except sign-out) answers 404, so nothing about it leaks.
            ok = (method in ("GET", "HEAD") and (path in ("/api/me", "/pub", "/pub/", "/pub/index.json", "/")
                                                  or (path.startswith("/pub/") and sess.user.may_view(path)))) \
                or (method == "POST" and path == "/logout")
            if not ok:
                return JSONResponse({"error": "not found"}, status_code=404, headers=NO_CACHE) \
                    if path.startswith("/api/") else Response("not found", status_code=404, headers=NO_CACHE)
        if method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            host_origin = f"{request.url.scheme}://{request.headers.get('host', '')}"
            if origin and origin not in (base_origin, host_origin):
                return JSONResponse({"error": "bad origin"}, status_code=403, headers=NO_CACHE)
            if path.startswith("/api/") and request.headers.get("x-csrf-token") != sess.csrf:
                return JSONResponse({"error": "csrf token missing or wrong"}, status_code=403, headers=NO_CACHE)
        return await call_next(request)

    hsts = s.urls.base_url.startswith("https://") and bool(s.auth.cookie_secure)

    @app.middleware("http")
    async def secure_headers(request: Request, call_next):
        """Outermost: every response, including the gate's early refusals. Routes that set their own CSP (previews, published
        pages) keep it. frame-ancestors/X-Frame-Options stop the OAuth consent page and the Desk being framed for clickjacking."""
        resp = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        if hsts:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return resp

    def user_of(request: Request):
        sess: Session | None = request.state.session
        return sess.user if sess else None

    # ---- public
    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": __version__}

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request):
        return HTMLResponse(_login_html(s.org.name, "", _safe_next(request.query_params.get("next"))), headers=NO_CACHE)

    @app.post("/login")
    async def login(request: Request):
        form = await request.form()
        res = auth.login(str(form.get("handle", "")).strip().lower(), str(form.get("password", "")))
        if res is None:
            return HTMLResponse(_login_html(s.org.name, "Sign-in failed.", _safe_next(str(form.get("next", "")))),
                                status_code=401, headers=NO_CACHE)
        raw, _ = res
        r = RedirectResponse(_safe_next(str(form.get("next", ""))) or "/desk", status_code=303)
        r.set_cookie(cookie, raw, httponly=True, samesite="lax", secure=bool(s.auth.cookie_secure),
                     max_age=int(s.auth.session_ttl_hours * 3600), domain=s.urls.cookie_domain or None, path="/")
        return r

    @app.post("/logout")
    def logout(request: Request):
        auth.logout(request.cookies.get(cookie))
        r = RedirectResponse("/login", status_code=303)
        r.delete_cookie(cookie, path="/")
        return r

    @app.get("/desk-manifest.webmanifest")
    def manifest():
        m = {"name": f"{s.org.name} Desk", "short_name": "Desk", "start_url": "/desk", "scope": "/",
             "display": "standalone", "background_color": "#f8f9fa", "theme_color": "#5a54e8",
             "icons": [{"src": f"/desk-icon-{n}.png", "sizes": f"{n}x{n}", "type": "image/png",
                        "purpose": "any maskable"} for n in (192, 512)]}
        return JSONResponse(m, media_type="application/manifest+json", headers=NO_CACHE)

    @app.get("/desk-icon-{size}.png")
    def icon(size: int):
        if size not in (192, 512):
            return Response(status_code=404)
        return FileResponse(STATIC / f"desk-icon-{size}.png", media_type="image/png")

    @app.get("/desk-sw.js")
    def sw():
        return PlainTextResponse((STATIC / "desk-sw.js").read_text(encoding="utf-8"),
                                 media_type="application/javascript",
                                 headers={**NO_CACHE, "Service-Worker-Allowed": "/"})

    # ---- authenticated
    @app.get("/")
    def root(request: Request):
        u = user_of(request)
        return RedirectResponse("/pub/" if u and u.is_viewer else "/desk", status_code=303)

    @app.get("/desk", response_class=HTMLResponse)
    def desk_page():
        page = (STATIC / "desk.html").read_text(encoding="utf-8")
        for k, v in {"__APP_VERSION__": __version__, "__ORG__": html.escape(s.org.name),
                     "__COORD__": html.escape(s.org.coordinator_label), "__TZ__": s.org.timezone}.items():
            page = page.replace(k, v)
        return HTMLResponse(page, headers=NO_CACHE)

    @app.get("/api/me")
    def me(request: Request):
        u = user_of(request)
        if u is None:
            return {"token": request.state.token, "role": "read-only"}
        return {"handle": u.handle, "name": u.display_name, "role": u.role, "csrf": request.state.session.csrf,
                "places": list(s.presence.places), "org": s.org.name, "scopes": list(u.scopes)}

    @app.get("/api/desk.json")
    def desk_json(request: Request, include_withdrawn: str = "", q: str = "", format: str = "", view: str = "",
                  state: str = "", venture: str = "", approver: str = "", card: str = ""):
        search = q
        u = user_of(request)
        try:
            q = desk.queue()
        except DeskError as e:
            return JSONResponse({"error": e.detail}, status_code=e.status, headers=NO_CACHE)
        admin = bool(u and u.is_admin)
        q = {**q, **{k: asks_mod.filter_visible(q.get(k, []), is_admin=admin)
                     for k in ("asks", "answered_recent", "withdrawn")}}
        q["count"] = len(q["asks"])
        q["blocking"] = sum(1 for a in q["asks"] if a.get("blocking") == "blocks-me")
        withdrawn = q.pop("withdrawn")
        if format == "json":
            cards = export_cards(q["asks"], q["answered_recent"], withdrawn, me=u.handle if u else "", is_admin=admin,
                                 q=search, view=view, state=state, venture=venture, approver=approver, card=card)
            return JSONResponse(cards, headers=NO_CACHE)
        if include_withdrawn == "1" or search.strip():
            q["asks"] = q["asks"] + withdrawn
        if u is not None and u.can_answer:
            q["people"] = [{"handle": p["handle"], "name": p["name"]} for p in desk_people.users(s)
                           if p["role"] in desk_people.ANSWERING_ROLES]
        return JSONResponse(q, headers=NO_CACHE)

    @app.post("/api/desk/reassign")
    async def desk_reassign(request: Request):
        u = user_of(request)
        if u is None or not u.can_answer:
            audit({"ts": time.time(), "event": "desk-reassign-denied", "user": u.handle if u else None,
                   "role": u.role if u else None})
            return JSONResponse({"error": "your role may not reassign Desk cards"}, status_code=403)
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return JSONResponse({"error": "body must be a JSON object"}, status_code=400)
        try:
            res = desk.reassign(body, u.handle, u.is_admin)
        except DeskError as e:
            audit({"ts": time.time(), "event": "desk-reassign-denied", "user": u.handle, "ask_id": body.get("ask_id"),
                   "why": e.detail})
            return JSONResponse({"error": e.detail}, status_code=e.status)
        audit({"ts": time.time(), "event": "desk-reassign", "user": u.handle, "ask_id": body.get("ask_id"),
               "to": body.get("to"), "reason": body.get("reason")})
        return JSONResponse(res)

    @app.post("/api/desk/act")
    async def desk_act(request: Request):
        u = user_of(request)
        allow = list(s.approval.approvers)
        if u is None or not u.can_answer or (allow and u.handle not in allow):
            audit({"ts": time.time(), "event": "desk-act-denied", "user": u.handle if u else None,
                   "role": u.role if u else None})
            return JSONResponse({"error": "your role may not answer Desk questions"}, status_code=403)
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return JSONResponse({"error": "body must be a JSON object"}, status_code=400)
        review_dir = pubdesk.find_by_ask(str(body.get("ask_id") or ""))
        if review_dir is not None:
            # Publishing pages is an admin decision (plus core users the instance names in approval.approvers).
            if not pubdesk.can_decide(u):
                audit({"ts": time.time(), "event": "pub-decision-denied", "user": u.handle})
                return JSONResponse({"error": "only an admin (or a named approver) may decide on publishing pages"}, status_code=403)
            if body.get("action") == "answer" and body.get("option") in ("A", "B"):
                try:
                    st = await asyncio.to_thread(pubdesk.decide, review_dir, body["option"], u.handle,
                                                 body.get("comment") or body.get("other_text"))
                except PubDeskError as e:
                    return JSONResponse({"error": e.detail}, status_code=e.status)
                audit({"ts": time.time(), "event": "pub-" + ("approved" if body["option"] == "A" else "sent-back"),
                       "user": u.handle, "bundle": st.get("bundle"), "state": st.get("state")})
        enrol = auth.agent_by_ask(str(body.get("ask_id") or ""))
        if enrol is not None:
            # Granting an agent access is an admin decision, never a core one.
            if not u.is_admin:
                audit({"ts": time.time(), "event": "agent-decision-denied", "user": u.handle, "agent": enrol.handle})
                return JSONResponse({"error": "only an admin may decide an agent enrolment"}, status_code=403)
            if body.get("action") == "answer" and body.get("option") in (APPROVE, DECLINE) and enrol.status == "pending":
                try:
                    if body["option"] == APPROVE:
                        service.approve(enrol.handle, u.handle)
                    else:
                        service.decline(enrol.handle, u.handle)
                except AuthError as e:
                    return JSONResponse({"error": str(e)}, status_code=409)
                audit({"ts": time.time(), "event": "agent-" + ("approved" if body["option"] == APPROVE else "declined"),
                       "user": u.handle, "agent": enrol.handle})
                return JSONResponse({"ok": True, "ask_id": enrol.ask_id, "state": "answered", "agent": enrol.handle})
        pub_ok = review_dir is not None and pubdesk.can_decide(u)
        body = {**body, "actor_may_override": bool(u.is_admin or pub_ok)}
        try:
            res = desk.act(body, u.handle)
        except DeskError as e:
            return JSONResponse({"error": e.detail}, status_code=e.status)
        audit({"ts": time.time(), "event": "desk-act", "user": u.handle, "name": u.display_name,
               "role": u.role, "ask_id": body.get("ask_id"), "action": body.get("action"),
               "option": body.get("option"), "comment": body.get("comment") or body.get("other_text"),
               "state": res.get("state")})
        return JSONResponse(res)

    @app.get("/api/presence.json")
    def presence_json():
        try:
            return JSONResponse(desk.presence_get(), headers=NO_CACHE)
        except DeskError as e:
            return JSONResponse({"error": e.detail}, status_code=e.status, headers=NO_CACHE)

    # ---- activity charts: admin and core people (a viewer gets 404 at the gate) and read-only tokens, like /api/desk.json.
    # Only an admin's numbers include admin cards.
    def _activity(request: Request, days: str, venture: str) -> dict | None:
        u = user_of(request)
        n = activity.parse_days(days)
        return None if n is None else activity.collect(bus, n, venture, include_admin=bool(u and u.is_admin))

    @app.get("/api/activity.json")
    def activity_json(request: Request, days: str = str(activity.DAYS[0]), venture: str = ""):
        data = _activity(request, days, venture)
        if data is None:
            return JSONResponse({"error": activity.BAD_DAYS}, status_code=400, headers=NO_CACHE)
        return JSONResponse(data, headers=NO_CACHE)

    @app.get("/activity", response_class=HTMLResponse)
    def activity_page(request: Request, days: str = str(activity.DAYS[0]), venture: str = ""):
        data = _activity(request, days, venture)
        if data is None:
            return HTMLResponse(activity.BAD_DAYS, status_code=400, headers=NO_CACHE)
        return HTMLResponse(activity.render(data, s.org.name, int(days)), headers=NO_CACHE)

    @app.post("/api/presence")
    async def presence_set(request: Request):
        u = user_of(request)
        if u is None:
            return JSONResponse({"error": "login required"}, status_code=403)
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return JSONResponse({"error": "body must be a JSON object"}, status_code=400)
        try:
            return JSONResponse(desk.presence_set(body, u.handle))
        except DeskError as e:
            return JSONResponse({"error": e.detail}, status_code=e.status)

    @app.get("/api/push/vapid-public-key")
    def vapid_key():
        try:
            return JSONResponse({"public_key": push.public_key()}, headers=NO_CACHE)
        except FileNotFoundError as e:
            return JSONResponse({"error": str(e)}, status_code=503)

    @app.post("/api/push/subscribe")
    async def push_subscribe(request: Request):
        u = user_of(request)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if u is None or not push.valid_sub(body):
            return JSONResponse({"error": "invalid subscription"}, status_code=400)
        return {"ok": True, "subscriptions": push.add_sub(body, u.handle)}

    @app.post("/api/push/unsubscribe")
    async def push_unsubscribe(request: Request):
        u = user_of(request)
        try:
            body = await request.json()
        except ValueError:
            body = None
        ep = body.get("endpoint") if isinstance(body, dict) else None
        if u is None or not isinstance(ep, str):
            return JSONResponse({"error": "endpoint required"}, status_code=400)
        return {"ok": True, "subscriptions": push.remove_sub(ep, u.handle)}

    oauth_routes.install(app, s, auth, oauth, service, cookie, audit)

    # ---- agent REST API: the same tools, scopes and tokens as MCP, for bots that do not speak MCP
    def _bearer_raw(request: Request) -> str:
        h = request.headers.get("authorization", "")
        return h[7:].strip() if h.lower().startswith("bearer ") else request.headers.get("x-agent-token", "").strip()

    def _agent_principal(request: Request):
        return agent_api.resolve(auth, _bearer_raw(request))

    def _watch_principal(raw: str):
        ag = auth.watch_agent(raw)
        return agent_api.Principal("agent", handle=ag.handle, status=ag.status, scopes=frozenset(ag.scopes),
                                   token=raw, via="watch") if ag else None

    def _agent_ctx(request: Request):
        p = _agent_principal(request)
        return agent_api.Ctx(s, bus, service, p) if p else None

    @app.get("/api/whoami")
    def whoami(request: Request):
        """Who is this token? Accepts a personal (fp_) token or an agent token, and nothing else; the only route fp_ opens."""
        raw = _bearer_raw(request)
        hit = auth.person_by_token(raw) if raw.startswith("fp_") else None
        if hit:
            u, t = hit
            return JSONResponse({"handle": u.handle, "kind": "person", "role": u.role, "token_label": t["label"],
                                 "expires_at": datetime.fromtimestamp(t["expires_at"], timezone.utc).isoformat(timespec="seconds")},
                                headers=NO_CACHE)
        ag = auth.agent_by_token(raw)
        if ag is None:
            return JSONResponse({"error": "invalid, revoked or expired token"}, status_code=401, headers=NO_CACHE)
        if ag.status != "active":
            return JSONResponse({"error": "agent is not approved yet"}, status_code=403, headers=NO_CACHE)
        return JSONResponse({"handle": ag.handle, "kind": "agent", "role": None, "token_label": None, "expires_at": None},
                            headers=NO_CACHE)

    @app.get("/api/agent/tools")
    def agent_tools(request: Request):
        ctx = _agent_ctx(request)
        if ctx is None:
            return JSONResponse({"error": "invalid, revoked or expired token"}, status_code=401, headers=NO_CACHE)
        return JSONResponse({"handle": ctx.principal.handle, "kind": ctx.principal.kind, "status": ctx.principal.status,
                             "tools": agent_api.describe(ctx.principal)}, headers=NO_CACHE)

    @app.post("/api/agent/tools/{name}")
    async def agent_tool_call(request: Request, name: str):
        ctx = _agent_ctx(request)
        if ctx is None:
            return JSONResponse({"error": "invalid, revoked or expired token"}, status_code=401, headers=NO_CACHE)
        try:
            args = await request.json() if (await request.body()) else {}
        except ValueError:
            return JSONResponse({"error": "body must be a JSON object"}, status_code=400)
        try:
            result = await asyncio.to_thread(agent_api.call, ctx, name, args)
        except agent_api.ToolError as e:
            return JSONResponse({"error": e.detail}, status_code=e.status if 400 <= e.status < 600 else 500)
        except AuthError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        return JSONResponse({"result": result}, headers=NO_CACHE)

    _last_touch: dict[str, float] = {}

    @app.get("/api/agent/events")
    async def agent_events(request: Request, once: bool = False, wait: float = 0, poll: float = 3, since: float | None = None):
        """Server-sent events for an always-on agent: new message / mention for me, answer to a question I filed.
        Only events the token's scopes allow are produced. `once` sends the backlog and closes; `wait` bounds the stream.
        `since` (epoch seconds, server clock, as given in `: connected t=` and in an answer's `at`) also replays answers and
        write requests that changed after it on the first scan, for a watcher that re-arms between runs."""
        raw = _bearer_raw(request)
        types = None
        if raw.startswith("fw_"):           # a watch token: this endpoint only, message/mention/answer only, read straight from the bus db
            p = _watch_principal(raw)
            types = {"message", "mention", "answer"}
        else:
            ctx = _agent_ctx(request)
            p = ctx.principal if ctx else None
        if p is None:
            return JSONResponse({"error": "invalid, revoked or expired token"}, status_code=401, headers=NO_CACHE)
        if p.kind != "agent" or p.status != "active":
            return JSONResponse({"error": "only an approved agent has events"}, status_code=403)
        poll = max(0.2, min(poll, 60))
        from focc_core import agent_events
        if not (agent_events.allowed_types(p.scopes) & (types or set(agent_events.EVENT_TYPES))):
            return JSONResponse({"error": "no scope grants any event (need bus:read or desk:file)"}, status_code=403)

        async def touch(handle: str, connected: bool = False) -> None:
            """Record a watcher sighting. Keep-alive writes are throttled to one a minute per handle; a database error is
            logged and never ends the stream."""
            now = time.monotonic()
            if not connected and now - _last_touch.get(handle, -1e9) < 60:
                return
            _last_touch[handle] = now
            try:
                await asyncio.to_thread(auth.watch_touch, handle, connected)
            except Exception:  # noqa: BLE001
                logging.getLogger("focc_core.web").warning("watch sighting not recorded for %s", handle, exc_info=True)

        def sse(kind: str, eid: str, data: dict) -> str:
            return f"event: {kind}\nid: {eid}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"

        src = agent_events.HttpSource(bus, p, service.writes)

        def scan(state: dict, first: bool) -> list[str]:
            if p.via == "watch":
                conn = service._bus_conn()
                try:
                    evs = agent_events.scan(agent_events.DbSource(conn, p.handle), p.handle, p.scopes, state, first, types)
                finally:
                    conn.close()
            else:
                evs = agent_events.scan(src, p.handle, p.scopes, state, first, types)
            return [sse(e.kind, e.key, e.data) for e in evs]

        async def stream():
            state = {"seen": set(), "asks": {}, "since": since}
            started, first, last_beat = time.monotonic(), True, 0.0
            yield f": connected t={int(time.time())}\n\n"
            if p.via == "watch":
                await touch(p.handle, True)
            while True:
                if await request.is_disconnected():
                    return
                try:
                    for chunk in await asyncio.to_thread(scan, state, first):
                        yield chunk
                except agent_api.ToolError as e:
                    yield sse("error", "err", {"type": "error", "status": e.status, "detail": str(e.detail)})
                except Exception as e:  # noqa: BLE001
                    yield sse("error", "err", {"type": "error", "detail": type(e).__name__})
                first = False
                if once or (wait and time.monotonic() - started >= wait):
                    return
                if (_watch_principal(p.token) if p.via == "watch" else agent_api.resolve(auth, p.token)) is None:       # revoked while connected: end the stream
                    yield sse("error", "revoked", {"type": "error", "detail": "token revoked"})
                    return
                if time.monotonic() - last_beat > 15:
                    last_beat = time.monotonic()
                    if p.via == "watch":
                        await touch(p.handle)
                    yield f": keep-alive t={int(time.time())}\n\n"
                await asyncio.sleep(poll)

        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={**NO_CACHE, "X-Accel-Buffering": "no"})

    # ---- settings and user administration: admin only (core and viewers never reach these)
    def _admin(request: Request):
        u = user_of(request)
        return u if (u is not None and u.is_admin) else None

    @app.get("/api/admin/users")
    def admin_users(request: Request):
        if not _admin(request):
            return JSONResponse({"error": "admin only"}, status_code=403)
        return JSONResponse(auth.list_users(), headers=NO_CACHE)

    @app.post("/api/admin/users/{handle}/status")
    async def admin_user_status(request: Request, handle: str):
        if not _admin(request):
            return JSONResponse({"error": "admin only"}, status_code=403)
        try:
            body = await request.json()
            status = body.get("status") if isinstance(body, dict) else None
            if status not in ("active", "disabled"):
                raise ValueError
            auth.set_status(handle, status)
        except ValueError:
            return JSONResponse({"error": "status must be active or disabled"}, status_code=400)
        except AuthError as e:
            return JSONResponse({"error": str(e)}, status_code=404)
        return {"ok": True}

    @app.get("/api/admin/agents")
    def admin_agents(request: Request):
        u = user_of(request)
        if u is None or not (u.is_admin or u.role == "core"):
            return JSONResponse({"error": "not allowed"}, status_code=403)
        return JSONResponse([service.public(a) for a in auth.agent_list()], headers=NO_CACHE)

    async def _protected(handle: str) -> bool:
        """Does the bus call this handle a coordinator or the Desk's own sender? No when the bus cannot say: cutting off a
        leaked token must also work while the bus is down, and the Sessions page offers no Revoke then."""
        try:
            rows = (await asyncio.to_thread(bus.call, "GET", "/desk/observe/sessions", desk=True))["sessions"]
            return any(x["handle"] == handle and x.get("protected") for x in rows)
        except (agent_api.ToolError, KeyError, TypeError):
            return False

    @app.post("/api/admin/agents/{handle:path}/{action}")
    async def admin_agent_action(request: Request, handle: str, action: str):
        u = _admin(request)
        if u is None:
            return JSONResponse({"error": "admin only"}, status_code=403)
        try:
            body = await request.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        try:
            if action == "approve":
                a = service.approve(handle, u.handle, body.get("scopes"))
            elif action == "decline":
                service.decline(handle, u.handle)
                a = auth.agent_get(handle)
            elif action == "scopes":
                a = service.set_scopes(handle, body.get("scopes") or [], u.handle)
            elif action == "revoke":
                if await _protected(handle):
                    raise AuthError(f"{handle} is a coordinator or the Desk's own sender; revoke it with the CLI: focc-core agent-revoke")
                service.revoke(handle, u.handle)
                a = auth.agent_get(handle)
            else:
                return JSONResponse({"error": "unknown action"}, status_code=404)
        except AuthError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        audit({"ts": time.time(), "event": f"agent-{action}", "user": u.handle, "agent": handle})
        return JSONResponse(service.public(a) if a else {"ok": True})

    @app.get("/api/admin/webhooks")
    def admin_webhooks(request: Request):
        if not _admin(request):
            return JSONResponse({"error": "admin only"}, status_code=403)
        return JSONResponse({"webhooks": webhooks.list(), "dead_letters": webhooks.dead_letters()}, headers=NO_CACHE)

    @app.post("/api/admin/webhooks/dead/{delivery_id}/retry")
    def admin_webhook_retry(request: Request, delivery_id: int):
        if not _admin(request):
            return JSONResponse({"error": "admin only"}, status_code=403)
        try:
            ok, last = webhooks.retry_dead(delivery_id)
        except AuthError as e:
            return JSONResponse({"error": str(e)}, status_code=404)
        return JSONResponse({"ok": ok, "status": last})

    @app.get("/api/admin/bus")
    def admin_bus_json(request: Request):
        if not _admin(request):
            return JSONResponse({"error": "admin only"}, status_code=403, headers=NO_CACHE)
        return JSONResponse(admin_bus.collect(auth, bus), headers=NO_CACHE)

    @app.get("/admin", response_class=HTMLResponse)
    def admin_bus_page(request: Request):
        if not _admin(request):
            return HTMLResponse("admin only", status_code=403, headers=NO_CACHE)
        return HTMLResponse(admin_bus.render(admin_bus.collect(auth, bus), s.org.name), headers=NO_CACHE)

    @app.get("/api/admin/noise")
    def admin_noise_json(request: Request, days: str = str(admin_noise.DEFAULT_DAYS)):
        if not _admin(request):
            return JSONResponse({"error": "admin only"}, status_code=403, headers=NO_CACHE)
        n = admin_noise.parse_days(days)
        if n is None:
            return JSONResponse({"error": admin_noise.BAD_DAYS}, status_code=400, headers=NO_CACHE)
        return JSONResponse(admin_noise.collect(bus, n), headers=NO_CACHE)

    @app.get("/admin/noise", response_class=HTMLResponse)
    def admin_noise_page(request: Request, days: str = str(admin_noise.DEFAULT_DAYS)):
        if not _admin(request):
            return HTMLResponse("admin only", status_code=403, headers=NO_CACHE)
        n = admin_noise.parse_days(days)
        if n is None:
            return HTMLResponse(admin_noise.BAD_DAYS, status_code=400, headers=NO_CACHE)
        return HTMLResponse(admin_noise.render(admin_noise.collect(bus, n), s.org.name, n), headers=NO_CACHE)

    @app.get("/api/admin/sessions")
    def admin_sessions_json(request: Request):
        if not _admin(request):
            return JSONResponse({"error": "admin only"}, status_code=403, headers=NO_CACHE)
        return JSONResponse(admin_sessions.collect(auth, bus), headers=NO_CACHE)

    @app.get("/admin/sessions", response_class=HTMLResponse)
    def admin_sessions_page(request: Request):
        u = _admin(request)
        if u is None:
            return HTMLResponse("admin only", status_code=403, headers=NO_CACHE)
        return HTMLResponse(admin_sessions.render(admin_sessions.collect(auth, bus), s.org.name, u.handle,
                                                  request.state.session.csrf), headers=NO_CACHE)

    @app.post("/api/admin/sessions/{handle:path}/enabled")
    async def admin_session_enabled(request: Request, handle: str):
        """Switch an agent (on the bus) or a person (their sign-in) on or off. `kind` is optional and the page always sends it.
        Without it, a handle that is both a person and an agent means the person."""
        u = _admin(request)
        if u is None:
            return JSONResponse({"error": "admin only"}, status_code=403, headers=NO_CACHE)

        def refuse(status: int, msg: str) -> JSONResponse:
            return JSONResponse({"error": msg}, status_code=status, headers=NO_CACHE)

        try:
            body = await request.json()
        except ValueError:
            body = None
        on = body.get("enabled") if isinstance(body, dict) else None
        if not isinstance(on, bool):
            return refuse(400, "body must be {\"enabled\": true|false}")
        kind = body.get("kind") or ("person" if any(p["handle"] == handle for p in auth.list_users()) else "agent")
        if kind not in ("agent", "person"):
            return refuse(400, "kind must be agent or person")
        if kind == "person":
            if handle == u.handle and not on:
                return refuse(409, "you cannot disable your own account")
            try:
                auth.set_status(handle, "active" if on else "disabled")
            except AuthError as e:
                return refuse(404, str(e))
        else:
            known = auth.agent_get(handle)
            if on and known is not None and known.status != "active":
                return refuse(409, f"{handle} is {known.status}; only an approved agent can be enabled")
            try:
                await asyncio.to_thread(bus.call, "POST", "/desk/session-enabled", desk=True,
                                        body={"handle": handle, "enabled": on})
            except agent_api.ToolError as e:
                return refuse(e.status if e.status in (404, 409) else 502, str(e.detail))
        audit({"ts": time.time(), "event": "session-enable" if on else "session-disable", "user": u.handle, kind: handle})
        return JSONResponse({"ok": True, "handle": handle, "kind": kind, "enabled": on}, headers=NO_CACHE)

    def _ts(t) -> str:
        return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if t else "never"

    @app.post("/api/me/tokens")
    async def me_token_issue(request: Request):
        """The signed-in person mints a personal identity token for themselves. The raw value is in this response only."""
        u = _admin(request)
        if u is None:
            return JSONResponse({"error": "not found"}, status_code=404, headers=NO_CACHE)
        try:
            body = await request.json()
            label, days = str(body.get("label", "")), body.get("days")
            days = None if days in (None, "") else float(days)
            raw, info = auth.person_token_issue(u.handle, label, days, f"self:{u.handle}")
        except (ValueError, AttributeError, TypeError):
            return JSONResponse({"error": "body must be JSON {label, days}"}, status_code=400, headers=NO_CACHE)
        except AuthError as e:
            return JSONResponse({"error": str(e)}, status_code=422, headers=NO_CACHE)
        return JSONResponse({"token": raw, "id": info["id"], "label": info["label"], "expires_at": _ts(info["expires_at"])},
                            headers=NO_CACHE)

    @app.post("/api/me/tokens/{tid}/revoke")
    def me_token_revoke(request: Request, tid: str):
        u = _admin(request)
        if u is None:
            return JSONResponse({"error": "not found"}, status_code=404, headers=NO_CACHE)
        n = auth.person_token_revoke(u.handle, f"self:{u.handle}", token_id=tid)
        return JSONResponse({"revoked": bool(n)}, status_code=200 if n else 404, headers=NO_CACHE)

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request):
        u = _admin(request)
        if u is None:
            return HTMLResponse("not found", status_code=404, headers=NO_CACHE)
        e = html.escape
        trows = "".join(f"<tr><td>{e(t['label'])}<td>{_ts(t['created_at'])}<td>{_ts(t['expires_at'])}<td>{_ts(t['last_used_at'])}"
                        f"<td><button data-revoke='{e(t['id'])}'>Revoke</button></tr>" for t in auth.person_token_list(u.handle))
        users = ""
        if u.is_admin:
            rows = "".join(f"<tr><td>{e(x['handle'])}</td><td>{e(x['role'])}</td>"
                           f"<td>{e(', '.join(x['scopes']))}</td><td>{e(x['status'])}</td></tr>" for x in auth.list_users())
            users = (f"<h2>Users</h2><table><tr><th>handle<th>role<th>pages<th>status</tr>{rows}</table>"
                     "<p>Add users and set passwords with the focc-core CLI.</p>")
        nav = "<a href=/desk>Desk</a> &middot; <a href=/admin>Bus admin</a> &middot; <a href=/admin/sessions>Sessions</a>" if not u.is_viewer else "<a href=/pub/>Pages</a>"
        script = """<script>
const csrf=%s;
async function post(u,b){const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(b||{})});return [r.ok,await r.json()]}
document.getElementById('mk').onsubmit=async ev=>{ev.preventDefault();
 const [ok,d]=await post('/api/me/tokens',{label:ev.target.label.value,days:ev.target.days.value});
 const out=document.getElementById('out');
 if(!ok){out.textContent=d.error;return}
 out.innerHTML='<p>Copy it now; it is shown once and cannot be shown again.</p><input id=tv size=60 readonly> <button id=cp>Copy</button><p>Expires '+d.expires_at+'. <a href=/settings>Reload to list it</a>.</p>';
 document.getElementById('tv').value=d.token;
 document.getElementById('cp').onclick=()=>navigator.clipboard.writeText(d.token)};
document.querySelectorAll('[data-revoke]').forEach(b=>b.onclick=async()=>{const [ok]=await post('/api/me/tokens/'+b.dataset.revoke+'/revoke');if(ok)location.reload()});
</script>""" % admin_bus._js(request.state.session.csrf)
        body = (f"<h2>Personal tokens</h2><p>A personal token proves to a command-line tool who you are. It opens "
                f"<code>/api/whoami</code> and nothing else: it cannot read or answer anything on the Desk.</p>"
                f"<table><tr><th>label<th>created<th>expires<th>last used<th></tr>{trows}</table>"
                f"<form id=mk><h3>Create a personal token</h3><label>Label <input name=label required maxlength=60 placeholder='e.g. my laptop'></label> "
                f"<label>Days <input name=days type=number min=1 max=365 value=90 style='width:5rem'></label> "
                f"<button>Create</button></form><div id=out></div>")
        return HTMLResponse(f"<!doctype html><meta charset=utf-8><title>Settings - {e(s.org.name)}</title>"
                            f"<body style='font-family:system-ui;max-width:48rem;margin:2rem auto'><p>{nav}</p>"
                            f"<h1>Settings</h1>{body}{users}{script}</body>", headers=NO_CACHE)

    # ---- staged-page previews for the review card (admin and core only; viewers never reach this: 404 at the gate)
    @app.get("/preview/{sid}/{rel:path}")
    def pub_preview(request: Request, sid: str, rel: str):
        u = user_of(request)
        if u is None or u.is_viewer:
            return Response("not found", status_code=404, headers=NO_CACHE)
        hit = pubdesk.preview(sid, rel)
        if hit is None:
            return Response("not found", status_code=404, headers=NO_CACHE)
        path, media = hit
        return FileResponse(str(path), media_type=media.split(";")[0],
                            headers={**NO_CACHE, "Content-Security-Policy": PREVIEW_CSP, "X-Content-Type-Options": "nosniff"})

    # ---- pub pages (static serving of promoted bundles)
    def _rows(request: Request, include: str = "") -> list[dict]:
        rows = pub_lib.index_json(include)
        u = user_of(request)
        if u is not None and u.is_viewer:
            rows = [r for r in rows if u.may_view(r["url"])]
        return rows

    def _pub_index_html(request: Request, q: str, archived: bool, scratch: bool) -> str:
        u = user_of(request)
        may_star = u is not None and not u.is_viewer         # a viewer's session cannot write anything (404 at the gate)
        stars = auth.stars(u.handle) if may_star else set()
        q = q.strip()[:200]
        data = pub_index.build(_rows(request, "archived,scratch"), stars=stars, q=q, archived=archived, scratch=scratch)
        return pub_index.render(data, s.org.name, stars=stars, q=q, archived=archived, scratch=scratch,
                                csrf=request.state.session.csrf if may_star else None, desk_link=u is None or not u.is_viewer)

    @app.post("/api/pub/{action}")
    async def pub_star(request: Request, action: str):
        """Star or unstar a page for the signed-in person. A page they cannot see answers like one that does not exist."""
        u = user_of(request)
        if u is None or action not in ("star", "unstar"):
            return JSONResponse({"error": "not found"}, status_code=404, headers=NO_CACHE)
        try:
            body = await request.json()
        except ValueError:
            body = None
        url = body.get("url") if isinstance(body, dict) else None
        if not isinstance(url, str) or not url:
            return JSONResponse({"error": "body must be {\"url\": \"/pub/<agent>/<bundle>/\"}"}, status_code=400, headers=NO_CACHE)
        if action == "star":
            if (u.is_viewer and not u.may_view(url)) or not pub_lib.is_current(url):
                return JSONResponse({"error": "no such page"}, status_code=404, headers=NO_CACHE)
            auth.star(u.handle, url)
        elif url in auth.stars(u.handle):                    # also when the page is gone or archived by now
            auth.unstar(u.handle, url)
        return JSONResponse({"ok": True, "starred": action == "star"}, headers=NO_CACHE)

    @app.get("/pub/index.json")
    def pub_index_json(request: Request, include: str = ""):
        return JSONResponse(_rows(request, include), headers=NO_CACHE)

    @app.get("/pub")
    @app.get("/pub/")
    def pub_index_page(request: Request, q: str = "", archived: str = "", scratch: str = ""):
        return HTMLResponse(_pub_index_html(request, q, archived == "1", scratch == "1"), headers=NO_CACHE)

    def _respond(agent: str, bundle: str, rest: str):
        hit = pub_lib.locate(agent, bundle, rest)
        if hit is None:
            return Response("not found", status_code=404)
        kind, val = hit
        if kind == "redirect":
            return RedirectResponse(val, status_code=307)
        if kind == "history":
            return HTMLResponse(pub_lib.history_html(agent, bundle, val), headers={**NO_CACHE, **PUB_HEADERS})
        path, media, immutable = val
        if media.startswith("text/html"):
            bj = pub_lib.bundle(agent, bundle)
            banner = pub_lib.banner_for(agent, bj) if bj else ""
            if banner:
                try:
                    page = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    return Response("not found", status_code=404)
                return PlainTextResponse(pub_lib.inject_banner(page, banner), media_type=media, headers={**NO_CACHE, **PUB_HEADERS})
        resp = FileResponse(str(path), media_type=media, headers=PUB_HEADERS)
        resp.headers["Cache-Control"] = "private, max-age=86400" if immutable else "no-store"
        return resp

    @app.get("/pub/{agent}/{bundle}/")
    def pub_bundle_root(agent: str, bundle: str):
        return _respond(agent, bundle, "")

    @app.get("/pub/{agent}/{bundle}/{rest:path}")
    def pub_bundle_path(agent: str, bundle: str, rest: str):
        return _respond(agent, bundle, rest)

    @app.get("/pub/{agent}/{bundle}")
    def pub_bundle_bare(agent: str, bundle: str):
        if pub_lib.bundle_exists(agent, bundle):
            return RedirectResponse(f"/pub/{agent}/{bundle}/", status_code=307)
        return Response("not found", status_code=404)

    limiter = Limiter({"login": s.limits.rate_login_per_min, "register": s.limits.rate_register_per_min,
                       "token": s.limits.rate_token_per_min, "decision": s.limits.rate_decision_per_min})
    app.state.limiter = limiter
    app.add_middleware(RateLimit, limiter=limiter)
    app.add_middleware(BodyLimit, default_limit=s.limits.max_body_bytes,
                       upload_limit=max(s.limits.max_upload_bytes, s.limits.max_body_bytes))
    return app
