"""Findings from the 2026-12-13 security review: security headers, sandboxed published pages, join-code takeover."""
import json
import re

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthError, AuthStore
from focc_core.web.app import create_app

PW = "correct horse battery"


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": True},
                      "urls": {"base_url": "https://focc.example.org"}}, env={})
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("alice", "Alice", "admin", PW)
    app = create_app(s, auth=auth, bus_transport=lambda *a: (200, {}))
    app.state.service.hash_file = tmp_path / "secrets" / "token-hashes.json"
    return type("E", (), {"s": s, "auth": auth, "app": app, "svc": app.state.service, "tmp": tmp_path})


def login(env):
    c = TestClient(env.app, follow_redirects=False, base_url="https://focc.example.org")
    assert c.post("/login", data={"handle": "alice", "password": PW}).status_code == 303
    return c


def test_every_response_refuses_framing_sniffing_and_referrers_and_sets_hsts_on_https(env):
    anon = TestClient(env.app, follow_redirects=False, base_url="https://focc.example.org")
    c = login(env)
    cid = anon.post("/register", json={"client_name": "x", "redirect_uris": ["https://claude.ai/cb"]}).json()["client_id"]
    consent = c.get("/authorize", params={"response_type": "code", "client_id": cid, "redirect_uri": "https://claude.ai/cb",
                                          "code_challenge": "a" * 43, "code_challenge_method": "S256"})
    assert consent.status_code == 200 and "Approve" in consent.text
    for r in (anon.get("/login"), anon.get("/healthz"), anon.get("/desk"), c.get("/desk"), consent, c.get("/api/me"), anon.get("/mcp")):
        h = r.headers
        assert h["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in h["content-security-policy"], r.url
        assert h["x-content-type-options"] == "nosniff" and h["referrer-policy"] == "no-referrer"
        assert h["strict-transport-security"].startswith("max-age=")


def test_no_hsts_when_the_instance_is_not_https(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "urls": {"base_url": "http://127.0.0.1:8600"}}, env={})
    c = TestClient(create_app(s, auth=AuthStore(tmp_path / "auth.db"), bus_transport=lambda *a: (200, {})))
    assert "strict-transport-security" not in c.get("/login").headers


def _publish(env, body):
    root = env.tmp / "pub" / "promoted" / "agent-a" / "rep" / "20261201T000000Z-r1"
    root.mkdir(parents=True)
    (root / "index.html").write_text(body)
    (root / "app.js").write_text("fetch('/api/me')")
    (root.parent / "bundle.json").write_text(json.dumps({"current": "20261201T000000Z-r1", "entry": "index.html", "kind": "report",
                                                         "history": [{"folder": "20261201T000000Z-r1", "published_at": "2026-12-01T00:00:00Z"}]}))


def test_published_pages_are_served_in_a_sandbox_without_the_sites_origin(env):
    _publish(env, "<html><body><script>fetch('/api/me').then(r=>r.json()).then(j=>fetch('/api/desk/act',{method:'POST'}))</script></body></html>")
    c = login(env)
    for url in ("/pub/agent-a/rep/", "/pub/agent-a/rep/app.js", "/pub/agent-a/rep/history"):
        r = c.get(url)
        assert r.status_code == 200, url
        csp = r.headers["content-security-policy"]
        assert re.search(r"(^|;\s*)sandbox\b", csp) and "allow-same-origin" not in csp and "frame-ancestors 'none'" in csp, url
        assert r.headers["x-content-type-options"] == "nosniff"


def test_a_spare_join_code_cannot_take_over_an_existing_agent(env):
    handle = "team/scout"
    code1 = env.svc.invite(handle, ["bus:read"], "cli")
    code2 = env.svc.invite(handle, ["bus:read", "bus:write"], "cli")           # a second, still valid, invite
    token1 = env.svc.enroll_request(code1)["token"]
    env.svc.approve(handle, "cli")
    with pytest.raises(AuthError, match="already exists"):
        env.svc.enroll_request(code2)
    assert env.auth.agent_by_token(token1).status == "active" and env.auth.agent_get(handle).scopes == ("bus:read",)
    env.svc.revoke(handle, "cli")                                             # after a revoke the handle may be enrolled again
    assert env.svc.enroll_request(code2)["status"] == "pending"
