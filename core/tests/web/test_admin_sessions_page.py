"""Sessions page (/admin/sessions), its JSON twin and the enable/disable control."""
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.web.app import create_app

PW = "correct horse battery"
BODY = "ZQ-DISTINCT-BODY-8812"
XSS = "<img src=x onerror=alert(1)>"
QUOTE = "x' data-act='revoke' onclick='alert(1)\"><script>alert(2)</script>"       # tries to leave the data-handle attribute
FIELDS = {"handle", "kind", "role", "status", "enabled", "protected", "archived", "last_seen", "liveness", "groups", "scopes", "live_sessions"}


def _row(handle, **kw):
    return {"handle": handle, "groups": ["ops"], "enabled": True, "archived": False, "liveness": "stale", "last_seen": None,
            "last_session_seen": None, "last_cron_seen": None, "unread": 0, "sent_24h": 0, "body": BODY, **kw}


class Bus:
    """Fake bus: records every call and answers the toggle like the real route."""

    def __init__(self):
        self.calls, self.toggle_reply, self.down, self.off = [], None, False, set()

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, dict(headers), body))
        if self.down:
            return 503, {"detail": "down"}
        if url.endswith("/desk/observe/sessions"):
            t = "2026-12-01T00:00:00+00:00"
            return 200, {"sessions": [_row("team/bot", enabled="team/bot" not in self.off, liveness="live", last_seen=t, last_session_seen=t),
                                      _row("team/off", enabled=False), _row("team/gone", enabled=False), _row(XSS), _row(QUOTE), _row("ann"),
                                      _row("team/lead", protected=True)]}
        if url.endswith("/desk/session-enabled"):
            return self.toggle_reply or (200, {"ok": True, **body})
        return 200, {}

    def toggles(self):
        return [c for c in self.calls if c[1].endswith("/desk/session-enabled")]


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    s.secret("desk-secret").parent.mkdir(parents=True, exist_ok=True)
    s.secret("desk-secret").write_text("test-desk-secret\n")
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("olive", "Olive", "admin", PW)
    auth.add_user("ann", "Ann", "core", PW)
    auth.add_user("vic", "Vic", "viewer", PW, ["/pub/vic/"])
    bus = Bus()
    app = create_app(s, auth=auth, bus_transport=bus)
    sv = app.state.service
    for h in ("team/bot", "team/gone", "team/new", "team/lead"):
        sv.enroll_request(sv.invite(h, ["bus:read"], "olive"))
        if h != "team/new":
            sv.approve(h, "olive")
    sv.revoke("team/gone", "olive")
    from pathlib import Path
    return type("E", (), {"app": app, "auth": auth, "bus": bus, "log": Path(s.paths.audit_dir) / "decisions.jsonl"})


def login(env, handle):
    c = TestClient(env.app, follow_redirects=False)
    assert c.post("/login", data={"handle": handle, "password": PW}).status_code == 303
    c.headers["X-CSRF-Token"] = c.get("/api/me").json()["csrf"]
    return c


def toggle(c, handle, on, **kw):
    return c.post(f"/api/admin/sessions/{handle}/enabled", json={"enabled": on, **kw})


def audit(env):
    return [json.loads(x) for x in env.log.read_text().splitlines()] if env.log.exists() else []


def button(text, handle, act):
    return f"data-act='{act}'" in text and any(f"data-act='{act}'" in b and f"data-handle='{handle}'" in b
                                                for b in text.split("<button ")[1:])


def test_sessions_page_requires_admin(env):
    anon = TestClient(env.app, follow_redirects=False)
    r = anon.get("/admin/sessions")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert anon.get("/api/admin/sessions").status_code == 401
    assert toggle(anon, "team/bot", False).status_code == 401
    # a viewer is stopped at the gate with 404, as on every page outside their scope
    for who, status in (("ann", 403), ("vic", 404)):
        c = login(env, who)
        assert c.get("/admin/sessions").status_code == status and c.get("/api/admin/sessions").status_code == status
        assert toggle(c, "team/bot", False).status_code == status
    assert not env.bus.toggles()
    c = login(env, "olive")
    for path in ("/admin/sessions", "/api/admin/sessions"):
        r = c.get(path)
        assert r.status_code == 200 and "no-store" in r.headers["cache-control"]


def test_read_only_token_is_refused(env):
    h = {"Authorization": "Bearer " + env.auth.issue_read_token("partner")}
    c = TestClient(env.app, follow_redirects=False)
    assert c.get("/api/admin/sessions", headers=h).status_code == 403
    assert c.get("/admin/sessions", headers=h).status_code == 403


def test_sessions_json_shape(env):
    c = login(env, "olive")
    r = c.get("/api/admin/sessions")
    d = r.json()
    rows = {(x["kind"], x["handle"]): x for x in d["sessions"]}
    assert d["bus_error"] is None and all(set(x) == FIELDS for x in d["sessions"])
    bot = rows["agent", "team/bot"]
    assert (bot["status"], bot["enabled"], bot["liveness"], bot["scopes"], bot["groups"]) == ("active", True, "live", ["bus:read"], ["ops"])
    assert bot["live_sessions"] == [{"last_session_seen": "2026-12-01T00:00:00+00:00", "last_cron_seen": None}]
    assert rows["agent", "team/off"]["enabled"] is False and rows["agent", "team/off"]["live_sessions"] == []
    assert rows["agent", "team/new"]["status"] == "pending" and rows["agent", "team/new"]["enabled"] is None
    olive, vic = rows["person", "olive"], rows["person", "vic"]
    assert olive["role"] == "admin" and olive["enabled"] is None and olive["last_seen"].endswith("+00:00")
    assert vic["last_seen"] is None and vic["scopes"] == ["/pub/vic/"]
    page = c.get("/admin/sessions").text
    assert XSS not in page and "&lt;img src=x onerror=alert(1)&gt;" in page
    assert BODY not in page and BODY not in r.text and "pw_hash" not in r.text
    assert "<h2>Groups</h2>" in page and "http://" not in page and "https://" not in page


def test_toggle_agent_calls_bus_and_audits(env):
    c = login(env, "olive")
    r = toggle(c, "team/bot", False)
    assert r.status_code == 200 and r.json() == {"ok": True, "handle": "team/bot", "kind": "agent", "enabled": False}
    (method, _, headers, body), = env.bus.toggles()
    assert method == "POST" and headers["X-Desk-Secret"] == "test-desk-secret" and body == {"handle": "team/bot", "enabled": False}
    assert toggle(c, "team/bot", True).status_code == 200
    got = [(a["event"], a["user"], a["agent"]) for a in audit(env) if a["event"].startswith("session-")]
    assert got == [("session-disable", "olive", "team/bot"), ("session-enable", "olive", "team/bot")]


def test_toggle_needs_the_csrf_token(env):
    c = login(env, "olive")
    for bad in ("", "wrong"):
        c.headers["X-CSRF-Token"] = bad
        assert toggle(c, "team/bot", False).status_code == 403 and toggle(c, "ann", False).status_code == 403
        assert c.post("/api/admin/agents/team/bot/revoke", json={}).status_code == 403
    assert env.auth.agent_get("team/bot").status == "active"
    assert not env.bus.toggles() and env.auth.login("ann", PW)


@pytest.mark.parametrize("body", [{}, {"enabled": "false"}, {"enabled": 0}, {"enabled": None}, [], {"enabled": True, "kind": "group"}])
def test_toggle_body_is_validated(env, body):
    r = login(env, "olive").post("/api/admin/sessions/team/bot/enabled", json=body)
    assert r.status_code == 400 and not env.bus.toggles()


def test_a_refused_toggle_is_passed_on_and_not_audited(env):
    c = login(env, "olive")
    for status, want in ((404, 404), (409, 409), (403, 502), (500, 502)):
        env.bus.toggle_reply = (status, {"detail": "the reason"})
        r = toggle(c, "team/bot", False)
        assert r.status_code == want and r.json()["error"] == "the reason"
    env.bus.down = True
    assert toggle(c, "team/bot", False).status_code == 502
    assert not [a for a in audit(env) if a["event"].startswith("session-")]


def test_only_an_approved_agent_can_be_enabled(env):
    c = login(env, "olive")
    for h in ("team/gone", "team/new"):
        r = toggle(c, h, True)
        assert r.status_code == 409 and "approved" in r.json()["error"]
    assert not env.bus.toggles()
    assert toggle(c, "team/off", True).status_code == 200            # known to the bus only: enabling it is the approval


def test_toggle_person_uses_auth_status(env):
    ann, c = login(env, "ann"), login(env, "olive")
    assert toggle(c, "ann", False).json()["kind"] == "person"
    assert ann.get("/api/me").status_code == 401 and env.auth.login("ann", PW) is None
    assert toggle(c, "ann", True).status_code == 200 and env.auth.login("ann", PW)
    assert toggle(c, "nobody", False, kind="person").status_code == 404
    assert not env.bus.toggles()
    assert [a["person"] for a in audit(env) if a["event"].startswith("session-")] == ["ann", "ann"]


def test_admin_cannot_disable_self(env):
    c = login(env, "olive")
    assert toggle(c, "olive", False).status_code == 409 and toggle(c, "olive", False, kind="person").status_code == 409
    assert c.get("/api/me").status_code == 200
    page = c.get("/admin/sessions").text
    assert not button(page, "olive", "toggle") and button(page, "vic", "toggle")


def test_an_agent_using_a_persons_handle_never_touches_the_person(env):
    c = login(env, "olive")
    assert toggle(c, "ann", False, kind="agent").status_code == 200
    assert len(env.bus.toggles()) == 1 and env.auth.login("ann", PW)
    page = c.get("/admin/sessions").text
    assert "data-kind='agent' data-handle='ann'" in page and "data-kind='person' data-handle='ann'" in page


def test_revoke_button_uses_existing_endpoint(env):
    c = login(env, "olive")
    page = c.get("/admin/sessions").text
    assert button(page, "team/bot", "revoke") and "'/api/admin/agents/'+p+'/revoke'" in page and "confirm('Revoke '" in page
    for h in ("team/off", "team/gone", "team/new", "ann", "olive"):
        assert not button(page, h, "revoke"), h
    assert not button(page, "team/gone", "toggle") and button(page, "team/off", "toggle")
    assert c.post("/api/admin/agents/team/bot/revoke", json={}).status_code == 200
    assert not button(c.get("/admin/sessions").text, "team/bot", "revoke")


def test_protected_agents_have_no_disable_or_revoke(env):
    c = login(env, "olive")
    page, rows = c.get("/admin/sessions").text, c.get("/api/admin/sessions").json()["sessions"]
    assert [r["handle"] for r in rows if r["protected"]] == ["team/lead"]
    assert not button(page, "team/lead", "revoke") and not button(page, "team/lead", "toggle") and "<td>protected</td>" in page
    r = c.post("/api/admin/agents/team/lead/revoke", json={})
    assert r.status_code == 409 and "agent-revoke" in r.json()["error"]
    assert env.auth.agent_get("team/lead").status == "active" and not [a for a in audit(env) if a["event"] == "agent-revoke"]
    env.bus.down = True                                            # nobody can say who is protected: no Revoke at all
    assert "data-act='revoke' data-kind" not in c.get("/admin/sessions").text


def test_a_leaked_token_can_be_revoked_while_the_bus_is_down(env):
    c = login(env, "olive")
    env.bus.down = True
    assert c.post("/api/admin/agents/team/bot/revoke", json={}).status_code == 200
    assert env.auth.agent_get("team/bot").status == "revoked"


@pytest.mark.parametrize("path", ["/admin/sessions", "/settings", "/pub/"])
def test_the_csrf_value_cannot_end_the_inline_script(env, path):
    """Today's token is urlsafe; this holds for any other alphabet too."""
    c, hostile = login(env, "olive"), "</script><b>x\""
    with sqlite3.connect(env.auth.path) as db:
        db.execute("UPDATE sessions SET csrf=?", (hostile,))
    page = c.get(path).text
    literal = page.split("const csrf=", 1)[1].split(";\n", 1)[0]
    assert hostile not in page and "<" not in literal and json.loads(literal) == hostile


def test_hostile_handles_stay_inside_their_attribute(env):
    page = login(env, "olive").get("/admin/sessions").text
    assert QUOTE not in page and "<script>alert(2)" not in page and "onclick='alert" not in page
    assert "data-handle='x&#x27; data-act=&#x27;revoke&#x27; onclick=&#x27;alert(1)&quot;&gt;&lt;script&gt;alert(2)&lt;/script&gt;'" in page


def test_a_disabled_agent_is_marked_as_still_holding_a_token(env):
    c = login(env, "olive")
    assert "token still valid</td>" not in c.get("/admin/sessions").text        # team/off has none, team/gone is revoked
    env.bus.off = {"team/bot"}
    assert c.get("/admin/sessions").text.count("<td>no, token still valid</td>") == 1


def test_bus_down_degrades(env):
    env.bus.down = True
    c = login(env, "olive")
    r = c.get("/api/admin/sessions")
    assert r.status_code == 200 and "bus unavailable" in r.json()["bus_error"]
    assert {x["handle"] for x in r.json()["sessions"]} == {"team/bot", "team/gone", "team/new", "team/lead", "olive", "ann", "vic"}
    page = c.get("/admin/sessions")
    assert page.status_code == 200 and "bus unavailable" in page.text and not button(page.text, "team/bot", "toggle")


def test_linked_from_admin_and_settings(env):
    c = login(env, "olive")
    assert "href=/admin/sessions" in c.get("/admin").text and "href=/admin/sessions" in c.get("/settings").text
