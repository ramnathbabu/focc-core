"""Body size limits and per-client rate limits (findings 4 and 6 of the 2026-12-13 security review)."""
import json

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.web.app import create_app
from focc_core.web.limits import Limiter, client_key

PW = "correct horse battery"


def make(tmp_path, **limits):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False},
                      "limits": {"max_body_bytes": 2000, "max_upload_bytes": 6000, **limits}}, env={})
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("alice", "Alice", "admin", PW)
    return create_app(s, auth=auth, bus_transport=lambda *a: (200, {}))


def test_defaults_are_one_mebibyte_and_a_generous_rate(tmp_path):
    d = config.build({}, env={}).limits
    assert d.max_body_bytes == 1048576 and d.max_upload_bytes == 16777216
    assert d.rate_login_per_min == 20 and d.rate_register_per_min == 20 and d.rate_token_per_min == 60 and d.rate_decision_per_min == 30


def test_bodies_over_the_limit_get_413_declared_or_streamed(tmp_path):
    c = TestClient(make(tmp_path), follow_redirects=False)
    assert c.post("/login", data={"handle": "alice", "password": "x" * 100}).status_code == 401           # small: normal handling
    r = c.post("/login", data={"handle": "alice", "password": "x" * 5000})
    assert r.status_code == 413 and r.json()["limit_bytes"] == 2000 and r.headers["x-frame-options"] == "DENY"
    r = c.post("/register", content=b"x" * 5000, headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    def chunks():                                                                                             # no Content-Length at all
        for _ in range(10):
            yield b"y" * 500
    r = c.post("/token", content=chunks(), headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413
    assert c.get("/healthz").status_code == 200 and c.post("/register", json={"redirect_uris": ["https://a.example/cb"]}).status_code == 201


def test_only_the_agent_upload_paths_may_exceed_the_default_up_to_the_upload_limit(tmp_path):
    c = TestClient(make(tmp_path), follow_redirects=False)
    big = json.dumps({"submission": {"files": "z" * 4000}})                                                  # over 2000, under 6000
    assert c.post("/api/agent/tools/pub_stage", content=big, headers={"Content-Type": "application/json"}).status_code == 401   # reached auth
    assert c.post("/mcp", content=big, headers={"Content-Type": "application/json"}).status_code == 401
    assert c.post("/api/agent/tools/bus_send", content=big, headers={"Content-Type": "application/json"}).status_code == 413       # not an upload path
    assert c.post("/api/desk/act", content=big, headers={"Content-Type": "application/json"}).status_code == 413
    huge = json.dumps({"submission": {"files": "z" * 8000}})
    assert c.post("/api/agent/tools/pub_stage", content=huge, headers={"Content-Type": "application/json"}).status_code == 413
    assert c.post("/mcp", content=huge, headers={"Content-Type": "application/json"}).status_code == 413


def test_the_body_limit_can_be_turned_off(tmp_path):
    c = TestClient(make(tmp_path, max_body_bytes=0), follow_redirects=False)
    assert c.post("/login", data={"handle": "alice", "password": "x" * 50000}).status_code == 401


def test_rate_limit_on_the_four_endpoints_with_retry_after_and_refill(tmp_path):
    app = make(tmp_path, rate_login_per_min=3, rate_register_per_min=2, rate_token_per_min=4, rate_decision_per_min=2)
    now = {"t": 1000.0}
    app.state.limiter.clock = lambda: now["t"]
    c = TestClient(app, follow_redirects=False)
    body = {"redirect_uris": ["https://a.example/cb"]}
    assert [c.post("/register", json=body).status_code for _ in range(3)] == [201, 201, 429]
    r = c.post("/register", json=body)
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1 and r.json()["error"] == "too many requests"
    assert [c.post("/login", data={"handle": "alice", "password": "bad-password-1"}).status_code for _ in range(4)] == [401, 401, 401, 429]
    assert [c.post("/token", data={"grant_type": "x"}).status_code for _ in range(5)] == [401, 401, 401, 401, 429]
    assert [c.post("/authorize/decision", data={"req": "x"}).status_code for _ in range(3)] == [401, 401, 429]
    assert c.get("/login").status_code == 200 and c.get("/healthz").status_code == 200                       # other routes untouched
    now["t"] += 31                                                                                              # one token per 30 s at 2/min
    assert c.post("/register", json=body).status_code == 201 and c.post("/register", json=body).status_code == 429
    now["t"] += 600
    assert [c.post("/register", json=body).status_code for _ in range(3)] == [201, 201, 429]                  # full again, never above capacity


def test_a_correct_login_still_works_until_the_limit_is_hit_and_zero_disables_a_rule(tmp_path):
    app = make(tmp_path, rate_login_per_min=0, rate_register_per_min=1)
    c = TestClient(app, follow_redirects=False)
    assert all(c.post("/login", data={"handle": "alice", "password": PW}).status_code == 303 for _ in range(30))
    assert [c.post("/register", json={"redirect_uris": ["https://a.example/cb"]}).status_code for _ in range(2)] == [201, 429]


def test_clients_behind_a_proxy_are_told_apart_by_the_last_forwarded_address_but_the_header_is_not_trusted_from_the_internet(tmp_path):
    app = make(tmp_path, rate_register_per_min=1)
    body = {"redirect_uris": ["https://a.example/cb"]}
    proxy = TestClient(app, client=("10.0.0.2", 5000), follow_redirects=False)                              # a private peer: a proxy
    assert proxy.post("/register", json=body, headers={"X-Forwarded-For": "198.51.100.1"}).status_code == 201
    assert proxy.post("/register", json=body, headers={"X-Forwarded-For": "198.51.100.2"}).status_code == 201   # another visitor
    assert proxy.post("/register", json=body, headers={"X-Forwarded-For": "6.6.6.6, 198.51.100.1"}).status_code == 429   # spoofed prefix ignored
    direct = TestClient(app, client=("8.8.8.8", 5000), follow_redirects=False)                          # a public peer: header ignored
    assert direct.post("/register", json=body, headers={"X-Forwarded-For": "1.1.1.1"}).status_code == 201
    assert direct.post("/register", json=body, headers={"X-Forwarded-For": "2.2.2.2"}).status_code == 429


def test_limiter_unit_behaviour():
    t = {"now": 0.0}
    lim = Limiter({"a": 6}, clock=lambda: t["now"])
    assert [lim.allow("a", "x")[0] for _ in range(7)] == [True] * 6 + [False]
    assert lim.allow("a", "y")[0] is True and lim.allow("unknown-rule", "x") == (True, 0)
    t["now"] += 10                                                                                              # 6/min = one per 10 s
    assert lim.allow("a", "x")[0] is True and lim.allow("a", "x")[0] is False
    assert client_key({"client": ("testclient", 1), "headers": []}) == "testclient"
