"""Page review on the Desk: card, previews, approve promotes, send back does not, who may decide."""
import json

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.bus import asks, db, pub_v2
from focc_core.web.app import create_app
from tests.bus.test_pub_v2 import H, body, manifest, page

PW = "correct horse battery"


class FakeDesk:
    def __init__(self):
        self.acts = []

    def queue(self):
        return {"asks": [], "count": 0, "blocking": 0, "hidden_ventures": [], "answered_recent": []}

    def act(self, body, user_handle):
        self.acts.append((body, user_handle))
        return {"ok": True, "state": "answered"}

    def presence_get(self):
        return {}

    def presence_set(self, b, u):
        return {}


def build(tmp_path, monkeypatch, approvers=(), review_via_desk=True, editor=False):
    monkeypatch.setenv("BUSD_PUB_V2", str(tmp_path / "pub-v2"))
    monkeypatch.setenv("BUSD_FLEET_PUB", str(tmp_path / "pub" / "promoted"))
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False},
                      "approval": {"approvers": list(approvers)},
                      "features": {"pub_review_via_desk": review_via_desk}}, env={})
    auth = AuthStore(tmp_path / "auth.db")
    for h, r in (("olive", "admin"), ("ann", "core"), ("cora", "core")):
        auth.add_user(h, h.title(), r, PW)
    auth.add_user("vic", "Vic", "viewer", PW, ["/pub/x/"])
    desk = FakeDesk()
    app = create_app(s, desk=desk, auth=auth, bus_transport=lambda *a: (200, {}))
    app.state.service.hash_file = tmp_path / "secrets" / "token-hashes.json"
    if editor:
        code = app.state.service.invite(s.handles.pub_editor, ["bus:read"], "olive")
        app.state.service.enroll_request(code)
        app.state.service.approve(s.handles.pub_editor, "olive")
    return type("E", (), {"s": s, "auth": auth, "app": app, "desk": desk, "pd": app.state.pubdesk, "tmp": tmp_path})


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build(tmp_path, monkeypatch)


def submit(env, bundle="rep", pages=None):
    files = pages or {"index.html": page("Home", '<a href="two.html">two</a>'), "two.html": page("Two")}
    sid = pub_v2.stage(H, body(manifest(bundle=bundle), files=files))["submission_id"]
    pub_v2.submit(H, sid)
    env.pd.pass_once()
    return sid


def cards(env):
    c = db.connect(str(env.s.paths.db))
    try:
        return [a for a in asks.list_asks(c) if a["title"].startswith("Publish these pages?")]
    finally:
        c.close()


def login(env, handle):
    c = TestClient(env.app, follow_redirects=False)
    c.post("/login", data={"handle": handle, "password": PW})
    return c, {"X-CSRF-Token": c.get("/api/me").json()["csrf"]}


def act(c, h, ask_id, option, comment=None):
    return c.post("/api/desk/act", json={"ask_id": ask_id, "action": "answer", "option": option, **({"comment": comment} if comment else {})}, headers=h)


def test_a_desk_card_is_filed_with_preview_links_once(env):
    sid = submit(env)
    (card,) = cards(env)
    assert card["title"] == f"Publish these pages? rep, 2 pages, by {H}" and card["from_handle"] == H
    assert [o["key"] for o in card["options"]] == ["A", "B"]
    assert [l["url"] for l in card["links"]] == [f"/preview/{sid}/index.html", f"/preview/{sid}/two.html"]
    env.pd.pass_once()
    assert len(cards(env)) == 1                                           # not filed twice


def test_card_is_filed_when_no_editor_is_enrolled_even_if_the_switch_is_off(tmp_path, monkeypatch):
    e = build(tmp_path, monkeypatch, review_via_desk=False)
    submit(e)
    assert len(cards(e)) == 1
    t2 = tmp_path / "second"; t2.mkdir()
    e2 = build(t2, monkeypatch, review_via_desk=False, editor=True)       # an editor agent exists: it reviews, no card
    submit(e2, bundle="rep2")
    assert cards(e2) == []
    t3 = tmp_path / "third"; t3.mkdir()
    e3 = build(t3, monkeypatch, review_via_desk=True, editor=True)        # the switch forces cards regardless
    submit(e3, bundle="rep3")
    assert len(cards(e3)) == 1


def test_previews_open_for_admin_and_core_and_are_404_for_viewers_and_strangers(env):
    sid = submit(env)
    for who in ("olive", "ann"):
        c, _ = login(env, who)
        r = c.get(f"/preview/{sid}/index.html")
        assert r.status_code == 200 and "Home" in r.text
        assert "sandbox" in r.headers["content-security-policy"] and "connect-src 'none'" in r.headers["content-security-policy"]
        assert c.get(f"/preview/{sid}/two.html").status_code == 200
        assert c.get(f"/preview/{sid}/nope.html").status_code == 404
        assert c.get(f"/preview/{sid}/../submission.json").status_code != 200
        assert c.get(f"/preview/{sid}/%2e%2e/submission.json").status_code == 404
        assert c.get("/preview/sub-bad/index.html").status_code == 404
    v, _ = login(env, "vic")
    assert v.get(f"/preview/{sid}/index.html").status_code == 404
    assert TestClient(env.app, follow_redirects=False).get(f"/preview/{sid}/index.html").status_code in (303, 401)


def test_approve_promotes_and_the_bundle_is_live_at_its_path(env):
    sid = submit(env)
    (card,) = cards(env)
    c, h = login(env, "olive")
    assert c.get(f"/pub/{pub_v2.pub.agent_dir(H)}/rep/").status_code == 404           # not yet
    r = act(c, h, card["ask_id"], "A")
    assert r.status_code == 200
    st = pub_v2.status_of(env.pd.root / "subs" / sid)
    assert st["state"] == "promoted" and st["promoted"]["folder"]
    live = c.get(f"/pub/{pub_v2.pub.agent_dir(H)}/rep/")
    assert live.status_code == 200 and "Home" in live.text
    bj = json.loads((env.tmp / "pub" / "promoted" / pub_v2.pub.agent_dir(H) / "rep" / "bundle.json").read_text())
    assert bj["review"]["state"] == "approved" and bj["history"][-1]["reviewer"] == "desk:olive"
    assert env.desk.acts and env.desk.acts[-1][1] == "olive"                          # the Desk answer is recorded too


def test_send_back_needs_a_comment_does_not_publish_and_keeps_it_staged(env):
    sid = submit(env)
    (card,) = cards(env)
    c, h = login(env, "olive")
    assert act(c, h, card["ask_id"], "B").status_code == 422                           # comment required
    assert act(c, h, card["ask_id"], "B", "fix the heading").status_code == 200
    st = pub_v2.status_of(env.pd.root / "subs" / sid)
    assert st["state"] == "changes-requested" and "promoted" not in st
    assert st["review"]["history"][-1]["note"] == "fix the heading" and st["review"]["history"][-1]["by"] == "desk:olive"
    assert c.get(f"/pub/{pub_v2.pub.agent_dir(H)}/rep/").status_code == 404
    assert env.desk.acts[-1][0]["comment"] == "fix the heading"                        # forwarded: the bus mails the publisher
    assert act(c, h, card["ask_id"], "A").status_code == 409                           # decided already


def test_core_cannot_decide_unless_named_in_approvers(tmp_path, monkeypatch):
    e = build(tmp_path, monkeypatch, approvers=["olive"])
    sid = submit(e)
    (card,) = cards(e)
    ann, ah = login(e, "ann")
    assert act(ann, ah, card["ask_id"], "A").status_code == 403
    assert pub_v2.status_of(e.pd.root / "subs" / sid)["state"] == "awaiting-editor" and e.desk.acts == []
    vic, vh = login(e, "vic")
    assert act(vic, vh, card["ask_id"], "A").status_code == 404
    olive, oh = login(e, "olive")
    assert act(olive, oh, card["ask_id"], "A").status_code == 200


def test_core_listed_as_approver_may_decide_and_with_no_approvers_core_may_not(tmp_path, monkeypatch):
    e = build(tmp_path, monkeypatch, approvers=["ann"])
    submit(e)
    (card,) = cards(e)
    cora, ch = login(e, "cora")
    assert act(cora, ch, card["ask_id"], "A").status_code == 403
    ann, ah = login(e, "ann")
    assert act(ann, ah, card["ask_id"], "A").status_code == 200
    t2 = tmp_path / "b"; t2.mkdir()
    e2 = build(t2, monkeypatch, approvers=[])
    submit(e2, bundle="rep2")
    (card2,) = cards(e2)
    ann2, ah2 = login(e2, "ann")
    assert act(ann2, ah2, card2["ask_id"], "A").status_code == 403                      # empty list = admin only


def test_promotion_works_without_a_git_binary(env, monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None if name == "git" else shutil.which.__wrapped__(name) if hasattr(shutil.which, "__wrapped__") else None)
    sid = submit(env)
    (card,) = cards(env)
    c, h = login(env, "olive")
    assert act(c, h, card["ask_id"], "A").status_code == 200
    assert pub_v2.status_of(env.pd.root / "subs" / sid)["state"] == "promoted"


def test_resubmitting_a_bundle_withdraws_the_older_open_card(env):
    sid1 = submit(env, bundle="rep")
    (first,) = cards(env)
    logged = []
    env.pd.audit = logged.append
    submit(env, bundle="rep", pages={"index.html": page("Home v2")})
    by_id = {a["ask_id"]: a for a in cards(env)}
    new = [a for a in by_id.values() if a["state"] == "open"]
    assert len(by_id) == 2 and len(new) == 1 and new[0]["ask_id"] != first["ask_id"]
    old = by_id[first["ask_id"]]
    assert old["state"] == "withdrawn" and old["withdrawn"]["by"] == H
    assert old["withdrawn"]["reason"] == f"superseded by {new[0]['ask_id'][-6:]}"
    assert old["withdrawn"]["superseded_by"] == new[0]["ask_id"]
    assert logged and logged[0]["event"] == "desk-withdraw" and logged[0]["ask_id"] == first["ask_id"]
    assert sid1


def test_a_different_bundle_or_an_answered_card_is_left_alone(env):
    submit(env, bundle="rep")
    submit(env, bundle="other")
    assert [a["state"] for a in cards(env)] == ["open", "open"]
    card = next(a for a in cards(env) if "rep," in a["title"])
    c = db.connect(str(env.s.paths.db))
    try:
        asks.act(c, {"ask_id": card["ask_id"], "action": "answer", "option": "B", "comment": "fix it", "answered_by": "olive"})
    finally:
        c.close()
    submit(env, bundle="rep", pages={"index.html": page("Home v3")})
    states = {a["ask_id"]: a["state"] for a in cards(env)}
    assert states[card["ask_id"]] == "answered" and list(states.values()).count("open") == 2


def test_markdown_and_text_are_served_with_exact_bytes_and_are_not_pages(env):
    md = "# Manual\n\nCafé — step 1\n".encode()
    sid = submit(env, pages={"index.html": page("Home"), "manual.md": md.decode(), "notes.txt": "plain\n"})
    (card,) = cards(env)
    c, h = login(env, "olive")
    assert act(c, h, card["ask_id"], "A").status_code == 200
    assert pub_v2.status_of(env.pd.root / "subs" / sid)["pages"] == 1
    base = f"/pub/{pub_v2.pub.agent_dir(H)}/rep/"
    r = c.get(base + "manual.md")
    assert r.status_code == 200 and r.headers["content-type"] == "text/markdown; charset=utf-8"
    assert r.content == md and r.headers["x-content-type-options"] == "nosniff"
    t = c.get(base + "notes.txt")
    assert t.headers["content-type"] == "text/plain; charset=utf-8" and t.content == b"plain\n"
    from focc_core.web import pub_lib
    folder = pub_v2.status_of(env.pd.root / "subs" / sid)["promoted"]["folder"]
    assert pub_lib.pages_of(pub_v2.pub.agent_dir(H), "rep", folder) == ["index.html"]
