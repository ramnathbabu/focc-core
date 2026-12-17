"""Auth MVP + Desk app: sessions, CSRF, roles, read-only token, identity on answers."""
import json

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.web.app import PUBLIC_PATHS, create_app

PW = "correct horse battery"


class FakeDesk:
    def __init__(self):
        self.acts, self.presence = [], {}

    def queue(self):
        return {"asks": [], "count": 0, "blocking": 0, "hidden_ventures": [], "answered_recent": []}

    def act(self, body, user_handle):
        self.acts.append((body, user_handle))
        return {"ok": True, "ask_id": body.get("ask_id"), "state": "answered"}

    def presence_get(self):
        return {"people": self.presence, "devices": {}, "advice": {}}

    def presence_set(self, body, user_handle):
        self.presence[user_handle] = body
        return self.presence_get()


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    auth = AuthStore(tmp_path / "auth.db", max_failures=3)
    for h, role in (("olive", "admin"), ("ann", "core"), ("mel", "core")):
        auth.add_user(h, h.title(), role, PW)
    auth.add_user("vic", "Vic", "viewer", PW, ["/pub/agent-a/"])
    desk = FakeDesk()
    app = create_app(s, desk=desk, auth=auth)
    return type("E", (), {"s": s, "auth": auth, "desk": desk, "app": app, "tmp": tmp_path})


def login(env, handle, password=PW):
    c = TestClient(env.app, follow_redirects=False)
    r = c.post("/login", data={"handle": handle, "password": password})
    return c, r


def csrf(c):
    return {"X-CSRF-Token": c.get("/api/me").json()["csrf"]}


def test_unauthenticated_request_rejected_on_every_route(env):
    c = TestClient(env.app, follow_redirects=False)
    seen = 0
    for route in env.app.routes:
        path = getattr(route, "path", None)
        if not path or path in PUBLIC_PATHS or path.startswith(("/desk-icon-", "/.well-known/")):      # discovery metadata is public by design
            continue
        url = path.replace("{rest:path}", "x").replace("{size}", "192")
        url = url.replace("{agent}", "a").replace("{bundle}", "b")
        for m in route.methods - {"HEAD", "OPTIONS"}:
            r = c.request(m, url)
            assert r.status_code in (401, 303), (m, path, r.status_code)
            seen += 1
    assert seen >= 15


def test_login_sets_session_cookie_flags_httponly_samesite_secure(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}}, env={})
    assert s.auth.cookie_secure is True
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("olive", "Olive", "admin", PW)
    c = TestClient(create_app(s, desk=FakeDesk(), auth=auth), follow_redirects=False, base_url="https://testserver")
    r = c.post("/login", data={"handle": "olive", "password": PW})
    sc = r.headers["set-cookie"].lower()
    assert r.status_code == 303 and "httponly" in sc and "samesite=lax" in sc and "secure" in sc


def test_bad_login_is_generic_and_unknown_user_looks_the_same(env):
    _, r1 = login(env, "olive", "wrong-password-xx")
    _, r2 = login(env, "nobody", "wrong-password-xx")
    assert r1.status_code == r2.status_code == 401 and r1.text == r2.text


def test_post_without_csrf_token_rejected_403(env):
    c, _ = login(env, "ann")
    r = c.post("/api/desk/act", json={"ask_id": "x", "action": "answer", "option": "A"})
    assert r.status_code == 403 and env.desk.acts == []
    r = c.post("/api/desk/act", json={"ask_id": "x", "action": "answer", "option": "A"}, headers={"X-CSRF-Token": "bad"})
    assert r.status_code == 403
    r = c.post("/api/desk/act", json={"ask_id": "x", "action": "answer", "option": "A"}, headers=csrf(c))
    assert r.status_code == 200


def test_cross_origin_post_rejected(env):
    c, _ = login(env, "ann")
    r = c.post("/api/desk/act", json={"ask_id": "x", "action": "answer", "option": "A"},
               headers={**csrf(c), "Origin": "https://evil.example"})
    assert r.status_code == 403


def test_answer_is_recorded_with_the_users_name(env):
    c, _ = login(env, "ann")
    assert c.post("/api/desk/act", json={"ask_id": "a1", "action": "answer", "option": "B", "comment": "ok"},
                  headers=csrf(c)).status_code == 200
    assert env.desk.acts[-1][1] == "ann"
    rec = json.loads((env.tmp / "audit" / "decisions.jsonl").read_text().splitlines()[-1])
    assert rec["user"] == "ann" and rec["name"] == "Ann" and rec["role"] == "core" and rec["ask_id"] == "a1"


def test_viewer_cannot_answer_desk_ask(env):
    c, _ = login(env, "vic")
    r = c.post("/api/desk/act", json={"ask_id": "a1", "action": "answer", "option": "A"}, headers=csrf(c))
    assert r.status_code == 404 and env.desk.acts == []


def test_approver_allow_list_narrows_who_can_answer(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "approval": {"approvers": ["olive"]},
                      "auth": {"cookie_secure": False}}, env={})
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("ann", "Ann", "core", PW)
    desk = FakeDesk()
    e = type("E", (), {"app": create_app(s, desk=desk, auth=auth)})
    c, _ = login(e, "ann")
    assert c.post("/api/desk/act", json={"ask_id": "a", "action": "drop"}, headers=csrf(c)).status_code == 403


def test_login_lockout_after_failures_and_audit_entry(env):
    for _ in range(3):
        login(env, "ann", "wrong-password-xx")
    _, r = login(env, "ann", PW)                       # correct password, but locked
    assert r.status_code == 401
    with env.auth._c() as c:
        n = c.execute("SELECT count(*) FROM auth_audit WHERE event='login-fail' AND who='ann'").fetchone()[0]
    assert n >= 4
    env.auth.now = lambda t=env.auth.now: t() + 16 * 60
    assert login(env, "ann", PW)[1].status_code == 303


def test_logout_and_idle_expiry_revoke_the_session(env):
    c, _ = login(env, "ann")
    assert c.get("/api/me").status_code == 200
    c.post("/logout")
    assert c.get("/api/me").status_code == 401
    c2, _ = login(env, "ann")
    env.auth.now = lambda t=env.auth.now: t() + 3 * 3600
    assert c2.get("/api/me").status_code == 401


def test_disabling_a_user_kills_their_sessions(env):
    c, _ = login(env, "ann")
    env.auth.set_status("ann", "disabled")
    assert c.get("/api/me").status_code == 401


def test_read_only_token_gets_but_never_writes(env):
    tok = env.auth.issue_read_token("partner-fleet")
    h = {"Authorization": f"Bearer {tok}"}
    c = TestClient(env.app, follow_redirects=False)
    assert c.get("/api/desk.json", headers=h).status_code == 200
    assert c.get("/pub/index.json", headers=h).status_code == 200
    for method, url in (("POST", "/api/desk/act"), ("POST", "/api/presence"), ("POST", "/api/push/subscribe"),
                        ("DELETE", "/api/desk.json"), ("POST", "/logout")):
        assert c.request(method, url, headers=h, json={}).status_code == 403, url
    assert c.get("/api/desk.json", headers={"Authorization": "Bearer ro_nope"}).status_code == 401
    env.auth.revoke_read_token("partner-fleet")
    assert c.get("/api/desk.json", headers=h).status_code == 401


def test_tokens_and_passwords_are_stored_hashed(env):
    tok = env.auth.issue_read_token("t1")
    raw = (env.tmp / "auth.db").read_bytes()
    assert tok.encode() not in raw and PW.encode() not in raw and b"$argon2id$" in raw


def test_presence_is_set_for_the_logged_in_user_only(env):
    c, _ = login(env, "mel")
    assert c.post("/api/presence", json={"place": "home", "person": "ann"}, headers=csrf(c)).status_code == 200
    assert list(env.desk.presence) == ["mel"]


def test_desk_page_is_branded_from_config_and_has_no_placeholders(env):
    c, _ = login(env, "ann")
    html = c.get("/desk").text
    assert "FOCC" in html and "__ORG__" not in html and "__COORD__" not in html and "__TZ__" not in html


def test_pub_pages_served_only_with_a_principal(env):
    root = env.tmp / "pub" / "promoted" / "agent-a" / "rep"
    (root / "20261201T000000Z-r1").mkdir(parents=True)
    (root / "20261201T000000Z-r1" / "index.html").write_text("<html><body>hello pub</body></html>")
    (root / "bundle.json").write_text(json.dumps({
        "current": "20261201T000000Z-r1", "entry": "index.html", "kind": "report", "history": [
            {"folder": "20261201T000000Z-r1", "published_at": "2026-12-01T00:00:00Z"}]}))
    anon = TestClient(env.app, follow_redirects=False)
    assert anon.get("/pub/agent-a/rep/").status_code in (303, 401)
    c, _ = login(env, "mel")
    r = c.get("/pub/agent-a/rep/")
    assert r.status_code == 200 and "hello pub" in r.text
    assert c.get("/pub/agent-a/rep/../../../etc/passwd").status_code in (404, 200) and "root:" not in c.get("/pub/agent-a/rep/%2e%2e/%2e%2e/x").text


# ---- 0.3.0 roles: admin / core / viewer with page scopes ---------------------------------------------------

def _bundle(env, agent, name, text):
    root = env.tmp / "pub" / "promoted" / agent / name
    (root / "20261201T000000Z-r1").mkdir(parents=True)
    (root / "20261201T000000Z-r1" / "index.html").write_text(f"<html><body>{text}</body></html>")
    (root / "bundle.json").write_text(json.dumps({
        "current": "20261201T000000Z-r1", "entry": "index.html", "kind": "report", "title": name,
        "history": [{"folder": "20261201T000000Z-r1", "published_at": "2026-12-01T00:00:00Z"}]}))


@pytest.fixture
def pages(env):
    _bundle(env, "agent-a", "mine", "viewer-visible")
    _bundle(env, "agent-b", "other", "not-for-viewer")
    return env


def test_viewer_gets_his_scope_and_404_everywhere_else(pages):
    c, r = login(pages, "vic")
    assert c.get("/pub/agent-a/mine/").status_code == 200 and "viewer-visible" in c.get("/pub/agent-a/mine/").text
    assert c.get("/pub/agent-b/other/").status_code == 404                  # exists, but not his: 404, never 403
    assert c.get("/pub/agent-b/nothing-here/").status_code == 404           # same answer as a bundle that does not exist
    assert c.get("/pub/agent-a/../agent-b/other/").status_code == 404
    assert c.get("/pub/agent-b/other/history").status_code == 404
    assert c.get("/pub/agent-a/mine/history").status_code == 200


def test_viewer_page_list_shows_only_his_scope(pages):
    c, _ = login(pages, "vic")
    rows = c.get("/pub/index.json").json()
    assert [x["agent_dir"] for x in rows] == ["agent-a"]
    html = c.get("/pub/").text
    assert "agent-a" in html and "agent-b" not in html and "/desk" not in html
    assert c.get("/", follow_redirects=False).headers["location"] == "/pub/"


def test_viewer_cannot_reach_desk_bus_presence_settings_or_write(pages):
    c, _ = login(pages, "vic")
    for url in ("/desk", "/api/desk.json", "/api/presence.json", "/api/admin/users",
                "/api/push/vapid-public-key", "/desk-nothing"):
        assert c.get(url).status_code == 404, url
    for url in ("/api/desk/act", "/api/presence", "/api/push/subscribe", "/api/admin/users/ann/status"):
        assert c.post(url, json={}, headers=csrf(c)).status_code == 404, url
    assert pages.desk.acts == [] and pages.desk.presence == {}
    st = c.get("/settings")                         # a viewer may mint a personal token for herself, and sees no user table
    assert st.status_code == 200 and "Create a personal token" in st.text and "<h2>Users</h2>" not in st.text
    assert c.get("/api/me").json()["scopes"] == ["/pub/agent-a/"]
    assert c.post("/logout").status_code == 303


def test_core_answers_the_desk_and_sees_all_pages_but_not_settings_or_user_admin(pages):
    c, _ = login(pages, "ann")
    assert c.post("/api/desk/act", json={"ask_id": "a", "action": "answer", "option": "A"}, headers=csrf(c)).status_code == 200
    assert c.get("/api/desk.json").status_code == 200
    assert "not-for-viewer" in c.get("/pub/agent-b/other/").text and "viewer-visible" in c.get("/pub/agent-a/mine/").text
    st = c.get("/settings")
    assert st.status_code == 200 and "<h2>Users</h2>" not in st.text and "vic" not in st.text
    assert c.get("/api/admin/users").status_code == 403
    assert c.post("/api/admin/users/vic/status", json={"status": "disabled"}, headers=csrf(c)).status_code == 403
    assert pages.auth.list_users()[-1]["status"] == "active"


def test_admin_can_do_everything(pages):
    c, _ = login(pages, "olive")
    assert c.post("/api/desk/act", json={"ask_id": "a", "action": "answer", "option": "A"}, headers=csrf(c)).status_code == 200
    assert c.get("/pub/agent-b/other/").status_code == 200
    assert c.get("/settings").status_code == 200 and "vic" in c.get("/settings").text
    users = {u["handle"]: u for u in c.get("/api/admin/users").json()}
    assert users["vic"]["role"] == "viewer" and users["vic"]["scopes"] == ["/pub/agent-a/"] and "pw_hash" not in users["vic"]
    assert c.post("/api/admin/users/vic/status", json={"status": "disabled"}, headers=csrf(c)).status_code == 200
    assert login(pages, "vic")[1].status_code == 401


def test_scope_and_role_validation(tmp_path):
    from focc_core.auth.store import AuthError
    a = AuthStore(tmp_path / "a.db")
    for args in (("vv", "V", "viewer", PW, []), ("vv", "V", "viewer", PW, ["/pub/x"]), ("vv", "V", "viewer", PW, ["/pub/../x/"]),
                 ("vv", "V", "viewer", PW, ["/desk/"]), ("cc", "C", "core", PW, ["/pub/x/"]), ("oo", "O", "owner", PW, [])):
        with pytest.raises(AuthError):
            a.add_user(*args)
    a.add_user("vv", "V", "viewer", PW, ["/pub/x/", "/pub/y/z/"])
    assert a.list_users()[0]["scopes"] == ["/pub/x/", "/pub/y/z/"]


def test_scope_matching_is_prefix_on_whole_segments():
    from focc_core.auth.store import User
    u = User("vv", "V", "viewer", ("/pub/carol/",))
    assert u.may_view("/pub/carol/rep/") and u.may_view("/pub/carol") and u.may_view("/pub/carol/a/b.html")
    assert not u.may_view("/pub/carol2/x/") and not u.may_view("/pub/carol-x/") and not u.may_view("/pub/other/")
    assert not u.may_view("/pub/carol/../other/x/") and not u.may_view("/desk")


def test_legacy_roles_are_migrated_on_open(tmp_path):
    import sqlite3
    a = AuthStore(tmp_path / "a.db")
    a.add_user("oo", "O", "admin", PW)
    with sqlite3.connect(tmp_path / "a.db") as c:
        c.execute("UPDATE users SET role='owner'")
    assert AuthStore(tmp_path / "a.db").list_users()[0]["role"] == "admin"
