"""OAuth 2.1 for external MCP connectors: metadata, DCR, PKCE, consent, tokens, rotation, audience, approval."""
import base64
import hashlib
import json
import urllib.parse

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.oauth import s256
from focc_core.web.app import create_app

PW = "correct horse battery"
BASE = "https://ops.example.org"
CB = "https://claude.ai/api/mcp/auth_callback"
HDR = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
VERIFIER = "v" * 43 + "-._~abc"


class FakeBus:
    def __init__(self):
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url))
        if url.endswith("/desk/queue"):
            return 200, {"asks": [{"ask_id": "a1", "title": "Pick", "from_handle": "x/y", "state": "open"}], "answered_recent": []}
        return 200, {}


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}, "urls": {"base_url": BASE}}, env={})
    auth = AuthStore(tmp_path / "auth.db")
    for h, r in (("olive", "admin"), ("ann", "core")):
        auth.add_user(h, h.title(), r, PW)
    auth.add_user("vic", "Vic", "viewer", PW, ["/pub/x/"])
    s.secret("desk-secret").parent.mkdir(parents=True, exist_ok=True)
    s.secret("desk-secret").write_text("test-desk-secret\n")
    app = create_app(s, auth=auth, bus_transport=FakeBus())
    app.state.service.hash_file = tmp_path / "secrets" / "token-hashes.json"
    return type("E", (), {"s": s, "auth": auth, "app": app, "svc": app.state.service, "oauth": app.state.oauth, "tmp": tmp_path})


@pytest.fixture
def client(env):
    with TestClient(env.app, follow_redirects=False, base_url="https://ops.example.org") as c:
        yield c


def login(env, handle):
    c = TestClient(env.app, follow_redirects=False)
    c.post("/login", data={"handle": handle, "password": PW})
    return c


def register(c, **kw):
    r = c.post("/register", json={"client_name": "Example Assistant", "redirect_uris": [CB], **kw})
    assert r.status_code == 201, r.text
    return r.json()


def auth_params(client_id, **kw):
    p = {"response_type": "code", "client_id": client_id, "redirect_uri": CB, "state": "st-1", "scope": "desk:read pub:read write:request",
         "code_challenge": s256(VERIFIER), "code_challenge_method": "S256", "resource": f"{BASE}/mcp"}
    p.update(kw)
    return {k: v for k, v in p.items() if v is not None}


def consent(user_client, params, approve=True):
    """Drive /authorize -> consent -> decision as a logged-in browser; return the Location of the final redirect."""
    r = user_client.get("/authorize", params=params)
    assert r.status_code == 200, (r.status_code, r.text[:200])
    form = dict(__import__("re").findall(r'name=(\w+) value="([^"]+)"', r.text))
    r = user_client.post("/authorize/decision", data={"req": form["req"], "csrf": form["csrf"],
                                                     "decision": "approve" if approve else "deny"})
    assert r.status_code == 303, (r.status_code, r.text[:200])
    return r.headers["location"]


def qs(url):
    return {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}


def exchange(c, cid, code, verifier=VERIFIER, **kw):
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": CB, "client_id": cid, "code_verifier": verifier}
    data.update(kw)
    return c.post("/token", data=data)


def full_flow(env, client):
    cid = register(client)["client_id"]
    loc = consent(login(env, "olive"), auth_params(cid))
    code = qs(loc)["code"]
    r = exchange(client, cid, code)
    assert r.status_code == 200, r.text
    return cid, r.json()


def mcp(client, token, method, params=None):
    return client.post("/mcp", headers={**HDR, "Authorization": f"Bearer {token}"},
                       json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})


def names(client, token):
    return {t["name"] for t in mcp(client, token, "tools/list").json()["result"]["tools"]}


# ---- discovery -----------------------------------------------------------------------------------------------
def test_metadata_documents_and_the_401_challenge(client):
    pr = client.get("/.well-known/oauth-protected-resource/mcp").json()
    assert pr["resource"] == f"{BASE}/mcp" and pr["authorization_servers"] == [BASE]
    assert client.get("/.well-known/oauth-protected-resource").json() == pr
    md = client.get("/.well-known/oauth-authorization-server").json()
    assert md["issuer"] == BASE and md["authorization_endpoint"] == f"{BASE}/authorize" and md["token_endpoint"] == f"{BASE}/token"
    assert md["registration_endpoint"] == f"{BASE}/register" and md["code_challenge_methods_supported"] == ["S256"]
    assert md["response_types_supported"] == ["code"] and "refresh_token" in md["grant_types_supported"]
    assert set(md["scopes_supported"]).isdisjoint({"bus:write", "desk:file", "desk:review", "pub:write", "write:resolve"})
    r = client.post("/mcp", headers=HDR, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401
    assert f'resource_metadata="{BASE}/.well-known/oauth-protected-resource/mcp"' in r.headers["www-authenticate"]
    r = mcp(client, "fo_nonsense", "tools/list")
    assert r.status_code == 401 and 'error="invalid_token"' in r.headers["www-authenticate"]


def test_dynamic_client_registration_rules(client):
    ok = register(client)
    assert ok["client_id"].startswith("fc_") and ok["token_endpoint_auth_method"] == "none" and "client_secret" not in ok
    conf = register(client, token_endpoint_auth_method="client_secret_post")
    assert conf["client_secret"]
    register(client, redirect_uris=["http://localhost:8123/cb", "http://127.0.0.1/cb"])
    for bad in (["http://evil.example/cb"], ["javascript:alert(1)"], ["https://x.example/cb#frag"], [], "https://x.example/cb",
                ["https://u:p@x.example/cb"], ["https://x.example/a"] * 6):
        r = client.post("/register", json={"client_name": "x", "redirect_uris": bad})
        assert r.status_code == 400 and r.json()["error"] == "invalid_redirect_uri", bad
    assert client.post("/register", json={"redirect_uris": [CB], "token_endpoint_auth_method": "private_key_jwt"}).status_code == 400
    assert client.post("/register", content=b"nope").status_code == 400


# ---- the flow ------------------------------------------------------------------------------------------------
def test_full_flow_admin_consent_tokens_mcp_refresh_and_revoke(env, client):
    cid = register(client)["client_id"]
    anon = TestClient(env.app, follow_redirects=False)
    r = anon.get("/authorize", params=auth_params(cid))
    assert r.status_code == 303 and r.headers["location"].startswith("/login?next=%2Fauthorize%3F")
    nxt = qs(r.headers["location"])["next"]
    r = anon.get("/login", params={"next": nxt})
    assert f'name=next value="{nxt.replace("&", "&amp;")}"' in r.text                    # login page carries it
    r = anon.post("/login", data={"handle": "olive", "password": PW, "next": nxt})
    assert r.status_code == 303 and r.headers["location"] == nxt
    page = anon.get(r.headers["location"])
    assert page.status_code == 200 and "Example Assistant" in page.text and "claude.ai" in page.text and "desk:read" in page.text
    assert "bus:write" not in page.text and "write:request" in page.text
    form = dict(__import__("re").findall(r'name=(\w+) value="([^"]+)"', page.text))
    r = anon.post("/authorize/decision", data={"req": form["req"], "csrf": form["csrf"], "decision": "approve"})
    q = qs(r.headers["location"])
    assert r.headers["location"].startswith(CB + "?") and q["state"] == "st-1" and q["iss"] == BASE and q["code"]
    tr = exchange(client, cid, q["code"])
    assert tr.status_code == 200 and tr.headers["cache-control"] == "no-store"
    t = tr.json()
    assert t["token_type"] == "Bearer" and t["expires_in"] == 3600 and t["access_token"].startswith("fo_") and t["refresh_token"].startswith("fr_")
    assert set(t["scope"].split()) == {"desk:read", "pub:read", "write:request"}
    # the connector is an agent principal; /mcp lists exactly its tools
    tools = names(client, t["access_token"])
    assert tools == {"desk_list", "desk_show", "pub_list", "pub_read", "write_request_create", "write_request_update",
                     "write_request_archive", "write_request_status", "agent_status"}
    ag = env.auth.agent_list()[0]
    assert ag.handle.startswith("connector/example-assistant-") and ag.status == "active"
    out = mcp(client, t["access_token"], "tools/call", {"name": "desk_list", "arguments": {}}).json()["result"]
    assert out["isError"] is False and "Pick" in out["content"][0]["text"]
    # refresh rotates; the old refresh token is dead and its reuse kills the family
    rr = client.post("/token", data={"grant_type": "refresh_token", "refresh_token": t["refresh_token"], "client_id": cid})
    assert rr.status_code == 200 and rr.json()["refresh_token"] != t["refresh_token"]
    t2 = rr.json()
    assert names(client, t2["access_token"]) == tools
    reuse = client.post("/token", data={"grant_type": "refresh_token", "refresh_token": t["refresh_token"], "client_id": cid})
    assert reuse.status_code == 400 and reuse.json()["error"] == "invalid_grant"
    assert mcp(client, t2["access_token"], "tools/list").status_code == 401                  # family revoked
    assert client.post("/token", data={"grant_type": "refresh_token", "refresh_token": t2["refresh_token"], "client_id": cid}).status_code == 400


def test_revocation_endpoint_and_admin_revoke_cut_access_at_once(env, client):
    cid, t = full_flow(env, client)
    assert "desk_list" in names(client, t["access_token"])
    assert client.post("/revoke", data={"token": t["refresh_token"], "client_id": cid}).status_code == 200
    assert mcp(client, t["access_token"], "tools/list").status_code == 401
    assert client.post("/revoke", data={"token": "fo_unknown", "client_id": cid}).status_code == 200       # RFC 7009: always 200
    cid2, t2 = full_flow(env, client)
    handle = env.oauth.connectors()[-1]["agent"]
    env.svc.revoke(handle, "olive")                                                                     # same path as agent-revoke
    assert mcp(client, t2["access_token"], "tools/list").status_code == 401
    assert client.post("/token", data={"grant_type": "refresh_token", "refresh_token": t2["refresh_token"], "client_id": cid2}).status_code == 400


def test_scope_changes_apply_immediately_and_direct_write_scopes_are_never_granted(env, client):
    cid = register(client)["client_id"]
    loc = consent(login(env, "olive"), auth_params(cid, scope="bus:write desk:review pub:write desk:file write:resolve desk:read"))
    t = exchange(client, cid, qs(loc)["code"]).json()
    assert set(t["scope"].split()) == {"desk:read"}
    tools = names(client, t["access_token"])
    assert tools.isdisjoint({"bus_send", "bus_done", "desk_file", "desk_review", "pub_stage", "write_request_list"})
    handle = env.oauth.connectors()[0]["agent"]
    env.svc.set_scopes(handle, ["pub:read"], "olive")
    assert names(client, t["access_token"]) == {"pub_list", "pub_read", "agent_status"}


# ---- PKCE and code handling ------------------------------------------------------------------------------------
def test_pkce_is_mandatory_and_s256_only(env):
    c = TestClient(env.app, follow_redirects=False)
    cid = register(c)["client_id"]
    u = login(env, "olive")
    for kw, want in ((dict(code_challenge=None, code_challenge_method=None), "invalid_request"),
                     (dict(code_challenge_method="plain"), "invalid_request"),
                     (dict(code_challenge="short"), "invalid_request"),
                     (dict(response_type="token"), "unsupported_response_type")):
        r = u.get("/authorize", params=auth_params(cid, **kw))
        assert r.status_code == 303, kw
        q = qs(r.headers["location"])
        assert r.headers["location"].startswith(CB) and q["error"] == want and q["state"] == "st-1", kw


def test_wrong_verifier_burns_the_code_and_bad_verifiers_are_refused(env, client):
    cid = register(client)["client_id"]
    u = login(env, "olive")
    code = qs(consent(u, auth_params(cid)))["code"]
    r = exchange(client, cid, code, verifier="w" * 50)
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    assert exchange(client, cid, code).status_code == 400                                              # even the right one is now dead
    code = qs(consent(u, auth_params(cid)))["code"]
    assert exchange(client, cid, code, verifier="short").status_code == 400                           # RFC 7636 length rule


def test_code_reuse_is_refused_and_revokes_what_it_issued(env, client):
    cid = register(client)["client_id"]
    code = qs(consent(login(env, "olive"), auth_params(cid)))["code"]
    first = exchange(client, cid, code)
    assert first.status_code == 200
    assert "desk_list" in names(client, first.json()["access_token"])
    again = exchange(client, cid, code)
    assert again.status_code == 400 and again.json()["error"] == "invalid_grant"
    assert mcp(client, first.json()["access_token"], "tools/list").status_code == 401


def test_expired_code_and_redirect_mismatch_and_foreign_client(env, client):
    cid = register(client)["client_id"]
    other = register(client)["client_id"]
    u = login(env, "olive")
    code = qs(consent(u, auth_params(cid)))["code"]
    assert exchange(client, other, code).status_code == 400                                             # another client's code
    assert exchange(client, cid, code, redirect_uri="https://claude.ai/other").status_code == 400
    code = qs(consent(u, auth_params(cid)))["code"]
    env.auth.now = lambda t=env.auth.now: t() + 301
    r = exchange(client, cid, code)
    assert r.status_code == 400 and "expired" in r.json()["error_description"]


def test_unknown_client_or_unregistered_redirect_never_redirects(env):
    u = login(env, "olive")
    c = TestClient(env.app, follow_redirects=False)
    cid = register(c)["client_id"]
    for p in (auth_params("fc_unknown"), auth_params(cid, redirect_uri="https://evil.example/cb")):
        r = u.get("/authorize", params=p)
        assert r.status_code == 400 and "location" not in r.headers


# ---- audience ------------------------------------------------------------------------------------------------
def test_wrong_audience_is_refused_everywhere(env, client):
    cid = register(client)["client_id"]
    u = login(env, "olive")
    r = u.get("/authorize", params=auth_params(cid, resource="https://evil.example/mcp"))
    assert r.status_code == 303 and qs(r.headers["location"])["error"] == "invalid_target"
    code = qs(consent(u, auth_params(cid)))["code"]
    r = exchange(client, cid, code, resource="https://evil.example/mcp")
    assert r.status_code == 400 and r.json()["error"] == "invalid_target"
    # no resource at all defaults to this server's /mcp
    code = qs(consent(u, auth_params(cid, resource=None)))["code"]
    t = exchange(client, cid, code).json()
    assert "desk_list" in names(client, t["access_token"])
    # a token for another audience (tampered row) is not accepted on /mcp, and no OAuth token works on REST
    with env.auth._c() as c:
        c.execute("UPDATE oauth_tokens SET resource='https://evil.example/mcp' WHERE kind='access'")
    assert mcp(client, t["access_token"], "tools/list").status_code == 401
    cid2, t2 = full_flow(env, client)
    assert client.get("/api/agent/tools", headers={"Authorization": f"Bearer {t2['access_token']}"}).status_code == 401
    assert client.post("/api/agent/tools/desk_list", headers={"Authorization": f"Bearer {t2['access_token']}"}, json={}).status_code == 401


def test_access_tokens_expire(env, client):
    cid, t = full_flow(env, client)
    assert "desk_list" in names(client, t["access_token"])
    env.auth.now = lambda t0=env.auth.now: t0() + 3601
    assert mcp(client, t["access_token"], "tools/list").status_code == 401
    r = client.post("/token", data={"grant_type": "refresh_token", "refresh_token": t["refresh_token"], "client_id": cid})
    assert r.status_code == 200                                                                          # refresh still good


def test_confidential_client_needs_its_secret(env, client):
    reg = register(client, token_endpoint_auth_method="client_secret_post")
    code = qs(consent(login(env, "olive"), auth_params(reg["client_id"])))["code"]
    assert exchange(client, reg["client_id"], code).status_code == 401
    code = qs(consent(login(env, "olive"), auth_params(reg["client_id"])))["code"]
    assert exchange(client, reg["client_id"], code, client_secret="wrong").status_code == 401
    code = qs(consent(login(env, "olive"), auth_params(reg["client_id"])))["code"]
    assert exchange(client, reg["client_id"], code, client_secret=reg["client_secret"]).status_code == 200


# ---- who may approve --------------------------------------------------------------------------------------------
def test_core_user_leaves_the_connector_pending_until_an_admin_approves(env, client):
    cid = register(client)["client_id"]
    core = login(env, "ann")
    loc = consent(core, auth_params(cid))
    q = qs(loc)
    assert loc.startswith(CB) and q["error"] == "access_denied" and "admin" in q["error_description"] and "code" not in q
    (ag,) = env.auth.agent_list()
    assert ag.status == "pending" and ag.ask_id
    from focc_core.bus import asks, db
    conn = db.connect(str(env.s.paths.db))
    assert "connector" in asks.get(conn, ag.ask_id)["title"]
    conn.close()
    env.svc.approve(ag.handle, "olive")                                                                # an admin decides (Desk card or CLI)
    code = qs(consent(core, auth_params(cid)))["code"]
    assert exchange(client, cid, code).status_code == 200


def test_viewers_cannot_connect_anything(env):
    c = TestClient(env.app, follow_redirects=False)
    cid = register(c)["client_id"]
    r = login(env, "vic").get("/authorize", params=auth_params(cid))
    assert r.status_code == 403


def test_consent_is_csrf_protected_and_bound_to_the_user(env):
    c = TestClient(env.app, follow_redirects=False)
    cid = register(c)["client_id"]
    u = login(env, "olive")
    page = u.get("/authorize", params=auth_params(cid)).text
    form = dict(__import__("re").findall(r'name=(\w+) value="([^"]+)"', page))
    assert u.post("/authorize/decision", data={"req": form["req"], "decision": "approve"}).status_code == 403          # no csrf
    assert u.post("/authorize/decision", data={"req": form["req"], "csrf": "bad", "decision": "approve"}).status_code == 403
    assert u.post("/authorize/decision", data={"req": form["req"], "csrf": form["csrf"], "decision": "approve"},
                  headers={"Origin": "https://evil.example"}).status_code == 403
    other = login(env, "ann")
    ocsrf = other.get("/api/me").json()["csrf"]
    assert other.post("/authorize/decision", data={"req": form["req"], "csrf": ocsrf, "decision": "approve"}).status_code == 400
    assert TestClient(env.app, follow_redirects=False).post("/authorize/decision", data={"req": form["req"]}).status_code == 401
    r = u.post("/authorize/decision", data={"req": form["req"], "csrf": form["csrf"], "decision": "approve"})
    assert r.status_code == 303 and "code=" in r.headers["location"]
    assert u.post("/authorize/decision", data={"req": form["req"], "csrf": form["csrf"], "decision": "approve"}).status_code == 400   # one use


def test_deny_returns_access_denied(env):
    c = TestClient(env.app, follow_redirects=False)
    cid = register(c)["client_id"]
    q = qs(consent(login(env, "olive"), auth_params(cid), approve=False))
    assert q["error"] == "access_denied" and "code" not in q


def test_only_hashes_of_codes_and_tokens_are_stored(env, client):
    cid = register(client, token_endpoint_auth_method="client_secret_post")
    code = qs(consent(login(env, "olive"), auth_params(cid["client_id"])))["code"]
    t = exchange(client, cid["client_id"], code, client_secret=cid["client_secret"]).json()
    raw = (env.tmp / "auth.db").read_bytes()
    for secret in (code, t["access_token"], t["refresh_token"], cid["client_secret"]):
        assert secret.encode() not in raw
    assert hashlib.sha256(t["access_token"].encode()).hexdigest().encode() in raw


def test_cli_lists_and_revokes_connectors(env, client):
    import os
    import subprocess
    import sys
    cid, t = full_flow(env, client)
    cfg = env.tmp / "c-os.toml"
    cfg.write_text(f'[paths]\ndata_root = "{env.tmp}"\n')
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("FOCC_", "PYTEST", "BUSD_"))}

    def run(*a):
        return subprocess.run([sys.executable, "-m", "focc_core.cli", "--config", str(cfg), *a], capture_output=True, text=True, env=clean)
    out = run("connector-list")
    assert out.returncode == 0 and "Example Assistant" in out.stdout and "active" in out.stdout and t["access_token"] not in out.stdout
    handle = env.oauth.connectors()[0]["agent"]
    assert run("connector-revoke", handle).returncode == 0
    assert mcp(client, t["access_token"], "tools/list").status_code == 401
    assert "revoked" in run("connector-list").stdout


def test_an_admin_can_name_the_connectors_bus_handle_when_the_deployment_asks_for_it(env, client):
    import re
    from types import SimpleNamespace
    from focc_core.web import oauth_routes
    pol = SimpleNamespace(pattern=re.compile(r"connector/[a-z0-9-]+"), default=lambda cl: "connector/" + cl["name"].lower().replace(" ", "-"))
    real = env.app
    for r in [r for r in real.router.routes if getattr(r, "path", "") in ("/authorize", "/authorize/decision")]:
        real.router.routes.remove(r)                                                        # replace the default consent routes
    oauth_routes.install(real, env.s, env.auth, env.oauth, env.svc, f"{env.s.org.slug}_session", lambda e: None, handle_policy=pol)
    cid = register(client)["client_id"]
    admin = login(env, "olive")
    page = admin.get("/authorize", params=auth_params(cid)).text
    assert 'name=handle' in page and 'value="connector/example-assistant"' in page
    form = dict(re.findall(r'name=(\w+) value="([^"]+)"', page))
    for bad in ("Example Assistant", "connector/UPPER", "other/x", "connector/", "connector/a_b", ""):
        r = admin.post("/authorize/decision", data={"req": form["req"], "csrf": form["csrf"], "decision": "approve", "handle": bad})
        assert r.status_code == 400, bad                                                       # the request is not burnt by a typo
    r = admin.post("/authorize/decision", data={"req": form["req"], "csrf": form["csrf"], "decision": "approve", "handle": "connector/example-assistant-rbtj"})
    assert r.status_code == 303 and "code=" in r.headers["location"]
    assert env.auth.agent_get("connector/example-assistant-rbtj").status == "active"
    # a second connector may not take the same handle
    cid2 = register(client)["client_id"]
    p2 = admin.get("/authorize", params=auth_params(cid2)).text
    f2 = dict(re.findall(r'name=(\w+) value="([^"]+)"', p2))
    r = admin.post("/authorize/decision", data={"req": f2["req"], "csrf": f2["csrf"], "decision": "approve", "handle": "connector/example-assistant-rbtj"})
    assert r.status_code == 409
    # an already approved connector gets no handle field
    p3 = admin.get("/authorize", params=auth_params(cid)).text
    assert "name=handle" not in p3
