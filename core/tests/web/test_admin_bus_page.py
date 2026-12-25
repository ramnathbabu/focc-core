"""Read-only bus admin page (/admin) and its JSON twin (/api/admin/bus)."""
import json

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.web.app import create_app

PW = "correct horse battery"
BODY = "ZQ-DISTINCT-BODY-4471"
XSS = "<script>alert(1)</script>"


def transport(method, url, headers, body):
    assert "X-Desk-Secret" in headers
    if "/desk/observe/sessions" in url:
        return 200, {"sessions": [
            {"handle": "team/bot", "groups": ["ops"], "enabled": True, "archived": False, "liveness": "live",
             "last_seen": "2026-12-01T00:00:00+00:00", "unread": 3, "sent_24h": 5},
            {"handle": "team/other", "groups": ["ops", "dev"], "enabled": True, "archived": False,
             "liveness": "stale", "last_seen": None, "unread": 0, "sent_24h": 0}]}
    if "/desk/observe/traffic" in url:
        assert "limit=100" in url
        return 200, {"messages": [{"id": "m1", "created": "2026-12-01T00:00:00+00:00", "from": "team/bot",
                                   "to": ["team/other"], "cc": [], "kind": "note", "subject": XSS,
                                   "in_reply_to": None, "body": BODY,
                                   "receipts": [{"handle": "team/other", "role": "to", "state": "unread"}]}]}
    return 200, {}


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    s.secret("desk-secret").parent.mkdir(parents=True, exist_ok=True)
    s.secret("desk-secret").write_text("test-desk-secret\n")
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("olive", "Olive", "admin", PW)
    auth.add_user("ann", "Ann", "core", PW)
    app = create_app(s, auth=auth, bus_transport=transport)
    code = app.state.service.invite("team/bot", ["bus:read"], "olive")
    app.state.service.enroll_request(code)
    app.state.service.approve("team/bot", "olive")
    auth.watch_issue("team/bot", "olive")
    return type("E", (), {"app": app})


def login(env, handle):
    c = TestClient(env.app, follow_redirects=False)
    assert c.post("/login", data={"handle": handle, "password": PW}).status_code in (302, 303)
    return c


def test_anonymous_is_redirected_and_non_admin_refused(env):
    c = TestClient(env.app, follow_redirects=False)
    r = c.get("/admin")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert c.get("/api/admin/bus").status_code == 401
    ann = login(env, "ann")
    assert ann.get("/admin").status_code == 403
    assert ann.get("/api/admin/bus").status_code == 403


def test_admin_sees_every_section(env):
    r = login(env, "olive").get("/admin")
    assert r.status_code == 200
    for h in ("<h2>Agents</h2>", "<h2>Groups</h2>", "<h2>People</h2>", "<h2>Recent traffic"):
        assert h in r.text
    for needle in ("team/bot", "team/other", "bus:read", "olive", "ann", "ops", "dev", "unread"):
        assert needle in r.text
    assert "href=/admin>Refresh" in r.text and "http-equiv" not in r.text.lower()


def test_json_twin(env):
    d = login(env, "olive").get("/api/admin/bus").json()
    bot = next(a for a in d["agents"] if a["handle"] == "team/bot")
    assert bot["status"] == "active" and bot["watch_token"] is True and bot["unread"] == 3 and bot["sent_24h"] == 5
    assert bot["scopes"] == ["bus:read"]
    assert bot["watch_last_seen"] is None                      # token issued, stream never opened
    assert "watcher seen" in login(env, "olive").get("/admin").text
    assert {g["name"]: g["members"] for g in d["groups"]}["ops"] == ["team/bot", "team/other"]
    assert {p["handle"] for p in d["people"]} == {"olive", "ann"}
    assert d["bus_error"] is None and len(d["messages"]) == 1


def test_message_body_never_leaks(env):
    c = login(env, "olive")
    assert BODY not in c.get("/admin").text
    j = c.get("/api/admin/bus")
    assert BODY not in j.text and "body" not in j.json()["messages"][0]


def test_subject_is_html_escaped(env):
    t = login(env, "olive").get("/admin").text
    assert XSS not in t and "&lt;script&gt;alert(1)&lt;/script&gt;" in t


def test_bus_down_degrades(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    s.secret("desk-secret").parent.mkdir(parents=True, exist_ok=True)
    s.secret("desk-secret").write_text("x\n")
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("olive", "Olive", "admin", PW)
    app = create_app(s, auth=auth, bus_transport=lambda *a: (503, {"detail": "down"}))
    r = login(type("E", (), {"app": app}), "olive").get("/admin")
    assert r.status_code == 200 and "bus unavailable" in r.text and "olive" in r.text


def test_settings_links_to_it(env):
    assert "href=/admin" in login(env, "olive").get("/settings").text
