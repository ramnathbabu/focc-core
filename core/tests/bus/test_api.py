import os
import base64
import hashlib
import json
import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("BUSD_DB", str(tmp_path / "bus.db"))
    monkeypatch.setenv("BUSD_ADMIN_SECRET", "test-admin-secret")
    import importlib
    from focc_core.bus import db as dbmod
    importlib.reload(dbmod)
    from focc_core.bus import app as appmod
    importlib.reload(appmod)
    return TestClient(appmod.app, base_url="https://testserver")


def _admin_login(client):
    r = client.post("/admin/login", json={"secret": "test-admin-secret"})
    assert r.status_code == 200


@pytest.fixture
def client_logged_in(client):
    _admin_login(client)
    return client


def _enable(handle):
    """Enable an agent directly (the /admin/toggle endpoint arrives in a later
    task; the gate logic itself is tested here via directory.set_enabled on the
    same env-pointed DB)."""
    from focc_core.bus import db, directory
    c = db.connect(); directory.set_enabled(c, handle, True); c.close()


def _set_groups(handle, groups):
    from focc_core.bus import db, directory
    c = db.connect(); directory.set_groups(c, handle=handle, groups=groups); c.close()


def _reg(client, handle, project, perspective, enable=True, groups=("general",)):
    r = client.post("/register", json={"handle": handle, "project": project,
        "perspective": perspective, "launch_dir": "/x", "machine": "host1", "actor": "a"})
    assert r.status_code == 200
    assert r.json()["enabled"] is False        # registration is disabled by default
    if enable:
        _enable(handle)
    if groups:
        _set_groups(handle, list(groups))     # deny-by-default scope; give a shared group so sends resolve


def test_disabled_agent_is_blocked_until_enabled(client):
    _reg(client, "focc/ops", "focc", "ops")              # enabled
    _reg(client, "beads/new", "beads", "new", enable=False)   # pending approval
    # disabled agent cannot participate
    r = client.get("/inbox", params={"handle": "beads/new"})
    assert r.status_code == 403 and "enable" in r.json()["detail"].lower()
    r = client.post("/send", json={"from": "beads/new", "to": ["focc/ops"],
                                   "cc": [], "subject": "s", "body": "b"})
    assert r.status_code == 403
    # after approval it works
    _enable("beads/new")
    assert client.get("/inbox", params={"handle": "beads/new"}).status_code == 200


def test_enforce_coordinator_exemption_has_authenticated_fail_closed_paths(client, tmp_path, monkeypatch):
    from focc_core.bus import app as appmod, db, directory

    _reg(client, "target/agent", "target", "agent")
    _reg(client, "worker/agent", "worker", "agent")
    _reg(client, "coord/agent", "coord", "agent")
    c = db.connect()
    directory.set_coordinator(c, handle="coord/agent", value=True)
    c.close()

    token_file = tmp_path / "hashes.json"
    token_file.write_text(json.dumps({
        "worker/agent": hashlib.sha256(b"worker-token").hexdigest(),
        "coord/agent": hashlib.sha256(b"coord-token").hexdigest(),
    }))
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce")
    monkeypatch.setattr(appmod, "_TOKEN_HASHES", str(token_file))
    log_file = tmp_path / "auth.log"
    monkeypatch.setattr(appmod, "AGENT_AUTH_LOG", str(log_file))

    # Anonymous cannot borrow another handle.
    assert client.get("/inbox", params={"handle": "target/agent"}).status_code == 403

    def basic(handle, token):
        raw = base64.b64encode(f"{handle}:{token}".encode()).decode()
        return {"Authorization": f"Basic {raw}"}

    # An authenticated non-coordinator is still restricted to its own handle.
    assert client.get("/inbox", params={"handle": "target/agent"},
                      headers=basic("worker/agent", "worker-token")).status_code == 403

    # An authenticated coordinator may act for another handle, and leaves an audit line.
    r = client.get("/inbox", params={"handle": "target/agent"},
                   headers=basic("coord/agent", "coord-token"))
    assert r.status_code == 200
    assert "caller=coord/agent acting_as=target/agent COORDINATOR-EXEMPT" in log_file.read_text()


def test_register_send_inbox_read_flow(client):
    _reg(client, "beads/review", "beads", "review")
    _reg(client, "focc/ops", "focc", "ops")
    r = client.post("/send", json={"from": "focc/ops", "to": ["beads/review"],
                                   "cc": [], "subject": "hi", "body": "b"})
    assert r.status_code == 200
    mid = r.json()["id"]

    r = client.get("/inbox", params={"handle": "beads/review"})
    assert [m["id"] for m in r.json()["messages"]] == [mid]

    r = client.post("/read", json={"handle": "beads/review", "ids": [mid]})
    assert r.json()["marked"] == 1
    assert client.get("/inbox", params={"handle": "beads/review"}).json()["messages"] == []


def test_done_reply_and_directory(client):
    _reg(client, "beads/review", "beads", "review")
    _reg(client, "focc/ops", "focc", "ops")
    mid = client.post("/send", json={"from": "focc/ops", "to": ["beads/review"],
                                     "cc": [], "subject": "q", "body": "?"}).json()["id"]
    r = client.post("/done", json={"handle": "beads/review", "id": mid, "reply": "a"})
    assert r.json()["reply_id"]
    d = client.get("/directory").json()["perspectives"]
    handles = {p["handle"] for p in d}
    assert {"beads/review", "focc/ops"} <= handles


def test_stream_returns_immediately_when_unread_exists(client):
    _reg(client, "beads/review", "beads", "review")
    _reg(client, "focc/ops", "focc", "ops")
    client.post("/send", json={"from": "focc/ops", "to": ["beads/review"],
                               "cc": [], "subject": "s", "body": "b"})
    r = client.get("/inbox/stream", params={"handle": "beads/review", "max_wait": 1})
    assert r.status_code == 200
    assert r.json()["unread"] >= 1


def test_stream_times_out_empty_when_no_mail(client):
    _reg(client, "beads/review", "beads", "review")
    r = client.get("/inbox/stream", params={"handle": "beads/review", "max_wait": 1})
    assert r.status_code == 200
    assert r.json()["unread"] == 0


def test_stream_bumps_last_seen(client):
    _reg(client, "beads/review", "beads", "review")
    client.get("/inbox/stream", params={"handle": "beads/review", "max_wait": 1})
    d = client.get("/directory").json()["perspectives"]
    assert any(p["handle"] == "beads/review" and p["live"] for p in d)


def test_admin_toggle_enables_agent(client):
    _admin_login(client)
    client.post("/register", json={"handle": "beads/new", "project": "beads",
        "perspective": "new", "launch_dir": "/x", "machine": "host1", "actor": "a"})
    assert client.get("/inbox", params={"handle": "beads/new"}).status_code == 403
    r = client.post("/admin/toggle", json={"handle": "beads/new", "enabled": True})
    assert r.status_code == 200 and r.json()["enabled"] is True
    assert client.get("/inbox", params={"handle": "beads/new"}).status_code == 200


def test_admin_interactions_and_page(client):
    _admin_login(client)
    _reg(client, "focc/ops", "focc", "ops")
    _reg(client, "beads/review", "beads", "review")
    client.post("/send", json={"from": "focc/ops", "to": ["beads/review"],
                               "cc": [], "subject": "hello", "body": "b"})
    j = client.get("/admin/interactions").json()["interactions"]
    assert any(r["subject"] == "hello" for r in j)
    # the sessions page renders the agents table (device col, IST, stats, S.No)
    page = client.get("/admin/sessions")
    assert page.status_code == 200 and "text/html" in page.headers["content-type"]
    assert "beads/review" in page.text
    assert "host1" in page.text          # device/machine column rendered
    assert "IST" in page.text            # timestamps converted to IST
    assert "agents · " in page.text and "messages · " in page.text   # stats bar
    assert "<th>#</th>" in page.text                                   # S.No column


def test_profile_update_reflected(client):
    _admin_login(client)
    _reg(client, "beads/review", "beads", "review")
    r = client.post("/profile", json={"handle": "beads/review", "about": "beads reviewer",
                                      "focus": "pre-onboarding audit", "model": "opus"})
    assert r.status_code == 200
    d = {p["handle"]: p for p in client.get("/directory").json()["perspectives"]}
    assert d["beads/review"]["focus"] == "pre-onboarding audit"
    assert d["beads/review"]["about"] == "beads reviewer"
    page = client.get("/admin/sessions")
    assert "pre-onboarding audit" in page.text and "beads reviewer" in page.text


def test_profile_meta_update(client):
    _reg(client, "beads/review", "beads", "review")
    r = client.post("/profile", json={"handle": "beads/review", "meta": "{\"pid\":1234}"})
    assert r.status_code == 200
    d = {p["handle"]: p for p in client.get("/directory").json()["perspectives"]}
    assert d["beads/review"]["meta"] == "{\"pid\":1234}"


def test_admin_requires_login(client):
    # no cookie -> GET /admin redirects to the login page; admin JSON endpoints 401
    r = client.get("/admin", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/admin/login"
    assert client.post("/admin/toggle", json={"handle": "x/y", "enabled": True}).status_code == 401


def _seed_msgs(client):
    _reg(client, "focc/ops", "focc", "ops")
    _reg(client, "beads/review", "beads", "review")
    # two messages focc->beads (both unread), one beads->focc
    client.post("/send", json={"from": "focc/ops", "to": ["beads/review"],
                               "cc": [], "subject": "blocked-a", "body": "b"})
    client.post("/send", json={"from": "focc/ops", "to": ["beads/review"],
                               "cc": [], "subject": "blocked-b", "body": "b"})
    client.post("/send", json={"from": "beads/review", "to": ["focc/ops"],
                               "cc": [], "subject": "reply", "body": "b"})


def test_admin_messages_controls_present(client):
    _admin_login(client)
    _seed_msgs(client)
    page = client.get("/admin/messages")
    assert page.status_code == 200 and "text/html" in page.headers["content-type"]
    # state filter pills + group toggle present
    assert "/admin/messages?state=unread" in page.text
    assert "group=from" in page.text and "group=to" in page.text
    # blocked-sense summary surfaces unacknowledged pile-ups
    assert "Blocked sense" in page.text
    assert "blocked-a" in page.text  # flat default still shows individual rows


def test_admin_messages_state_filter_unread(client):
    _admin_login(client)
    _seed_msgs(client)
    page = client.get("/admin/messages", params={"state": "unread"})
    assert page.status_code == 200
    # unread view: the two focc->beads messages show; mark one read to verify drop
    from focc_core.bus import db, mailbox
    c = db.connect()
    rows = mailbox.list_interactions(c)
    target = next(r for r in rows if r["subject"] == "blocked-a")
    mailbox.mark_read(c, handle="beads/review", ids=[target["id"]])
    c.close()
    page2 = client.get("/admin/messages", params={"state": "unread"})
    assert "blocked-b" in page2.text and "blocked-a" not in page2.text


def test_admin_messages_group_by_sender(client):
    _admin_login(client)
    _seed_msgs(client)
    page = client.get("/admin/messages", params={"group": "from"})
    assert page.status_code == 200
    assert "intergrp" in page.text          # grouped table id
    assert "focc/ops" in page.text and "beads/review" in page.text


def test_admin_messages_invalid_params_fall_back(client):
    _admin_login(client)
    _seed_msgs(client)
    # bogus state/group must not 500; treated as default
    page = client.get("/admin/messages", params={"state": "garbage", "group": "xyz"})
    assert page.status_code == 200 and "Messages" in page.text


def test_admin_login_wrong_secret(client):
    assert client.post("/admin/login", json={"secret": "nope"}).status_code == 401


def test_admin_login_then_access(client):
    _admin_login(client)
    assert client.get("/admin").status_code == 200          # cookie now present
    # logout clears it
    client.get("/admin/logout", follow_redirects=False)
    assert client.get("/admin", follow_redirects=False).status_code == 302


def test_register_claim_conflict_and_whoami(client):
    r = client.post("/register", json={"handle": "p/a", "project": "p", "perspective": "a",
        "launch_dir": "/x", "machine": "host1", "actor": "a", "claim": "uuid-A"})
    assert r.status_code == 200
    # same handle, different claim -> 409
    r = client.post("/register", json={"handle": "p/a", "project": "p", "perspective": "a",
        "launch_dir": "/y", "machine": "host1", "actor": "a", "claim": "uuid-B"})
    assert r.status_code == 409 and "claimed" in r.json()["detail"].lower()
    # whoami resolves the owning handle (agent realm, not admin-gated)
    r = client.get("/whoami", params={"claim": "uuid-A"})
    assert r.status_code == 200 and r.json()["handle"] == "p/a"
    assert client.get("/whoami", params={"claim": "nope"}).json()["handle"] is None


def test_admin_reassign_then_register_with_new_claim(client):
    _admin_login(client)
    client.post("/register", json={"handle": "p/a", "project": "p", "perspective": "a",
        "launch_dir": "/x", "machine": "host1", "actor": "a", "claim": "uuid-A"})
    r = client.post("/admin/reassign", json={"handle": "p/a", "claim": "uuid-B"})
    assert r.status_code == 200 and r.json()["ok"] is True
    # the new claim can now (re-)register the handle
    r = client.post("/register", json={"handle": "p/a", "project": "p", "perspective": "a",
        "launch_dir": "/y", "machine": "host1", "actor": "a", "claim": "uuid-B"})
    assert r.status_code == 200


def test_admin_reassign_requires_login(client):
    assert client.post("/admin/reassign", json={"handle": "p/a", "claim": "x"}).status_code == 401


def test_admin_groups_requires_login(client):
    # no cookie -> 401
    assert client.post("/admin/groups",
                       json={"handle": "a/x", "groups": ["g"]}).status_code == 401


def test_admin_groups_set_and_scoped_send(client):
    _admin_login(client)
    # register two enabled handles WITHOUT groups (deny-by-default)
    _reg(client, "a/x", "a", "x", groups=())
    _reg(client, "b/y", "b", "y", groups=())
    # group-less: a send resolves to no recipient -> empty inbox
    client.post("/send", json={"from": "a/x", "to": ["b/y"], "cc": [],
                               "subject": "s1", "body": "b"})
    assert client.get("/inbox", params={"handle": "b/y"}).json()["messages"] == []
    # admin assigns a shared group to both
    r = client.post("/admin/groups", json={"handle": "a/x", "groups": ["Team", "team"]})
    assert r.status_code == 200 and r.json()["groups"] == ["team"]   # normalized + deduped
    client.post("/admin/groups", json={"handle": "b/y", "groups": ["team"]})
    # now the send resolves
    mid = client.post("/send", json={"from": "a/x", "to": ["b/y"], "cc": [],
                                     "subject": "s2", "body": "b"}).json()["id"]
    assert [m["id"] for m in client.get("/inbox", params={"handle": "b/y"}).json()["messages"]] == [mid]
    # directory exposes each session's groups
    d = {p["handle"]: p for p in client.get("/directory").json()["perspectives"]}
    assert d["a/x"]["groups"] == ["team"] and d["b/y"]["groups"] == ["team"]


def test_admin_coordinator_requires_login(client):
    assert client.post("/admin/coordinator",
                       json={"handle": "a/x", "value": True}).status_code == 401


def test_admin_coordinator_set_and_bypass(client):
    _admin_login(client)
    _reg(client, "a/x", "a", "x", groups=("red",))
    _reg(client, "b/y", "b", "y", groups=("blue",))
    # disjoint groups -> blocked
    client.post("/send", json={"from": "a/x", "to": ["b/y"], "cc": [], "subject": "s1", "body": "b"})
    assert client.get("/inbox", params={"handle": "b/y"}).json()["messages"] == []
    # make a/x a coordinator -> bypass
    r = client.post("/admin/coordinator", json={"handle": "a/x", "value": True})
    assert r.status_code == 200 and r.json()["is_coordinator"] is True
    mid = client.post("/send", json={"from": "a/x", "to": ["b/y"], "cc": [],
                                     "subject": "s2", "body": "b"}).json()["id"]
    assert [m["id"] for m in client.get("/inbox", params={"handle": "b/y"}).json()["messages"]] == [mid]
    # directory exposes the flag
    d = {p["handle"]: p for p in client.get("/directory").json()["perspectives"]}
    assert d["a/x"]["is_coordinator"] is True and d["b/y"]["is_coordinator"] is False


def test_admin_group_crud_requires_login(client):
    assert client.post("/admin/groups/create", json={"name": "g"}).status_code == 401
    assert client.post("/admin/groups/delete", json={"name": "g"}).status_code == 401
    assert client.post("/admin/groups/rename", json={"old": "a", "new": "b"}).status_code == 401


def test_admin_group_crud_after_login(client):
    _admin_login(client)
    assert client.post("/admin/groups/create",
                       json={"name": "  Ops ", "description": "ops"}).json()["name"] == "ops"
    _reg(client, "a/x", "a", "x", groups=("ops",))
    # rename rewrites the membership
    r = client.post("/admin/groups/rename", json={"old": "ops", "new": "platform"})
    assert r.status_code == 200 and r.json()["new"] == "platform"
    d = {p["handle"]: p for p in client.get("/directory").json()["perspectives"]}
    assert d["a/x"]["groups"] == ["platform"]
    # delete strips it from the member
    assert client.post("/admin/groups/delete", json={"name": "platform"}).status_code == 200
    d = {p["handle"]: p for p in client.get("/directory").json()["perspectives"]}
    assert d["a/x"]["groups"] == []


def test_admin_groups_page_requires_login_and_returns_html(client):
    # the auth guard now lives on the canonical GET /admin/groups route
    r = client.get("/admin/groups", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/admin/login"
    _admin_login(client)
    _reg(client, "a/x", "a", "x", groups=("team",))
    page = client.get("/admin/groups")
    assert page.status_code == 200 and "text/html" in page.headers["content-type"]
    assert "team" in page.text and "a/x" in page.text
    # nav link to the agents page present
    assert "/admin" in page.text


def test_admin_page_has_groups_nav_and_coordinator_column(client):
    _admin_login(client)
    _reg(client, "a/x", "a", "x", groups=("team",))
    page = client.get("/admin/sessions")
    assert "/admin/groups" in page.text            # nav link to groups
    assert "coordinator" in page.text              # column header


def test_admin_archive_requires_login(client):
    assert client.post("/admin/archive",
                       json={"handle": "a/x", "archived": True}).status_code == 401


def test_admin_archive_hides_and_blocks_then_reversible(client):
    _admin_login(client)
    _reg(client, "a/x", "a", "x", groups=("team",))
    _reg(client, "b/y", "b", "y", groups=("team",))
    # archive b/y
    r = client.post("/admin/archive", json={"handle": "b/y", "archived": True, "note": "stale"})
    assert r.status_code == 200 and r.json()["archived"] is True
    # hidden from default /directory, present with include_archived
    d = {p["handle"]: p for p in client.get("/directory").json()["perspectives"]}
    assert "b/y" not in d
    d = {p["handle"]: p for p in
         client.get("/directory", params={"include_archived": 1}).json()["perspectives"]}
    assert d["b/y"]["archived"] is True and d["b/y"]["live"] is False and d["b/y"]["archived_at"]
    # archived row receives no mail even from a same-group sender
    client.post("/send", json={"from": "a/x", "to": ["b/y"], "cc": [], "subject": "s", "body": "b"})
    # un-archive restores delivery (reversible)
    r = client.post("/admin/archive", json={"handle": "b/y", "archived": False})
    assert r.status_code == 200 and r.json()["archived"] is False
    assert client.get("/inbox", params={"handle": "b/y"}).json()["messages"] == []   # prior send didn't land
    mid = client.post("/send", json={"from": "a/x", "to": ["b/y"], "cc": [],
                                     "subject": "s2", "body": "b"}).json()["id"]
    assert [m["id"] for m in client.get("/inbox", params={"handle": "b/y"}).json()["messages"]] == [mid]


def test_admin_archive_then_hidden_from_active(client):
    # the archived perspective leaves the active sessions view (its dedicated page
    # arrives in Task 8); kept here as the archive-round-trip smoke at the page level.
    _admin_login(client)
    _reg(client, "a/x", "a", "x", groups=("team",))
    client.post("/admin/archive", json={"handle": "a/x", "archived": True, "note": "retired"})
    page = client.get("/admin/sessions")
    assert page.status_code == 200
    assert "a/x" not in page.text          # archived rows are not in the active sessions list


def test_ist_helper_converts_utc():
    from focc_core.bus.app import _ist
    assert _ist("2026-06-03T12:00:00+00:00") == "2026-06-03 17:30:00 IST"
    assert _ist("") == ""


@pytest.fixture
def seed_sessions(client):
    _reg(client, "p/a", "p", "a", groups=("general",))
    _reg(client, "gdrive/sync", "gdrive", "sync", groups=("general",))
    _reg(client, "fleet-os/beads-review", "fleet-os", "beads-review", groups=("general",))
    return ("p/a", "gdrive/sync", "fleet-os/beads-review")


# ---- Task 5: /admin/sessions ----

def test_sessions_requires_login(client):
    assert client.get("/admin/sessions", follow_redirects=False).status_code in (401, 403, 302)


def test_sessions_filters(client_logged_in, seed_sessions):
    r = client_logged_in.get("/admin/sessions?q=gdrive")
    assert r.status_code == 200
    assert "gdrive" in r.text and "fleet-os/beads-review" not in r.text


def test_sessions_lists_all_with_controls(client_logged_in, seed_sessions):
    r = client_logged_in.get("/admin/sessions")
    assert r.status_code == 200
    for h in seed_sessions:
        assert h in r.text
    assert "Archive" in r.text and "coordinator" in r.text
    assert "/admin/sessions/p%2Fa" in r.text          # handle is a drill-down link


# ---- Task 6: /admin/sessions/{handle} drill-down ----

def test_drilldown_requires_login(client):
    assert client.get("/admin/sessions/p%2Fa", follow_redirects=False).status_code in (401, 403, 302)


def test_drilldown_shows_session_and_404(client_logged_in, seed_sessions):
    r = client_logged_in.get("/admin/sessions/p%2Fa")
    assert r.status_code == 200 and "p/a" in r.text and "about" in r.text.lower()
    assert client_logged_in.get("/admin/sessions/nope%2Fx").status_code == 404


# ---- Task 7: /admin Health landing ----

@pytest.fixture
def seed_half_onboarded(client):
    # enabled + live, but no about/focus and no groups -> half_onboarded + group_less
    client.post("/register", json={"handle": "h/a", "project": "h", "perspective": "a",
        "launch_dir": "/x", "machine": "host1", "actor": "a"})
    _enable("h/a")
    return "h/a"


def test_health_landing(client_logged_in, seed_half_onboarded):
    r = client_logged_in.get("/admin")
    assert r.status_code == 200
    assert "half_onboarded" in r.text or "half-onboarded" in r.text.lower()
    assert seed_half_onboarded in r.text


# ---- Task 8: /admin/archived ----

@pytest.fixture
def seed_archived(client):
    _admin_login(client)
    _reg(client, "a/x", "a", "x", groups=("team",))
    client.post("/admin/archive", json={"handle": "a/x", "archived": True, "note": "retired"})
    return "a/x"


def test_archived_requires_login(client):
    assert client.get("/admin/archived", follow_redirects=False).status_code in (401, 403, 302)


def test_archived_page(client_logged_in, seed_archived):
    r = client_logged_in.get("/admin/archived")
    assert r.status_code == 200 and "Unarchive" in r.text and seed_archived in r.text
    assert "retired" in r.text          # the archive note is shown


# ---- Task 9: /admin/messages ----

@pytest.fixture
def seed_messages(client):
    _reg(client, "p/a", "p", "a", groups=("general",))
    _reg(client, "q/b", "q", "b", groups=("general",))
    client.post("/send", json={"from": "q/b", "to": ["p/a"], "cc": [],
                               "subject": "hello-pa", "body": "b"})
    return "p/a"


def test_messages_requires_login(client):
    assert client.get("/admin/messages", follow_redirects=False).status_code in (401, 403, 302)


def test_messages_page_and_filter(client_logged_in, seed_messages):
    r = client_logged_in.get("/admin/messages?handle=p%2Fa")
    assert r.status_code == 200 and "p/a" in r.text and "hello-pa" in r.text


def test_messages_table_shows_rowid_as_sno(client_logged_in, seed_messages):
    # the # column displays the message's SQLite rowid (monotonic auto-increment)
    import focc_core.bus.mailbox as mailbox, focc_core.bus.db as db
    c = db.connect()
    rows = mailbox.list_interactions(c)
    c.close()
    rowid = rows[0]["rowid"]
    r = client_logged_in.get("/admin/messages")
    assert r.status_code == 200
    assert f"<td>{rowid}</td>" in r.text


def test_messages_table_is_datatable(client_logged_in, seed_messages):
    r = client_logged_in.get("/admin/messages")
    assert r.status_code == 200
    assert 'id=inter class=dt' in r.text          # dt-enabled table
    assert "_dtReinit" in r.text                  # datatable script injected


def test_sessions_table_is_datatable(client_logged_in, seed_sessions):
    r = client_logged_in.get("/admin/sessions")
    assert r.status_code == 200
    assert 'id=agents class=dt' in r.text
    assert "_dtReinit" in r.text


def test_admin_pages_have_logout_link(client_logged_in):
    for path in ("/admin", "/admin/sessions", "/admin/messages", "/admin/groups"):
        r = client_logged_in.get(path)
        assert r.status_code == 200
        assert '/admin/logout' in r.text and "Logout" in r.text


def test_logout_clears_cookie_and_redirects(client_logged_in):
    r = client_logged_in.get("/admin/logout", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/admin/login"
    # cookie cleared -> a subsequent admin GET redirects back to login
    assert client_logged_in.get("/admin", follow_redirects=False).status_code == 302


def test_sessions_table_shows_rowid_as_sno(client_logged_in, seed_sessions):
    import focc_core.bus.directory as directory, focc_core.bus.db as db
    c = db.connect()
    rows = directory.list_directory(c)
    c.close()
    rowid = rows[0]["rowid"]
    r = client_logged_in.get("/admin/sessions")
    assert r.status_code == 200
    assert f"<td>{rowid}</td>" in r.text


def test_messages_renders_compose_form(client_logged_in, seed_messages):
    r = client_logged_in.get("/admin/messages")
    assert r.status_code == 200
    assert "/admin/compose" in r.text          # compose form posts here
    assert 'name="to"' in r.text and 'name="body"' in r.text


# ---- Task 10: compose — console/admin sender + POST /admin/compose ----

def test_compose_requires_login(client):
    assert client.post("/admin/compose",
                       data={"to": "all", "body": "hi"}).status_code in (401, 403, 302)


def test_compose_sends_as_console(client_logged_in, seed_sessions):
    r = client_logged_in.post("/admin/compose",
                              data={"to": "p/a", "subject": "s", "body": "b"},
                              follow_redirects=False)
    assert r.status_code in (200, 303)
    import focc_core.bus.mailbox as mailbox, focc_core.bus.db as db
    c = db.connect()
    inbox = mailbox.get_inbox(c, "p/a")
    c.close()
    assert any(m["from_handle"] == "console/admin" for m in inbox)


# ---- Task 11: /admin/stats ----

def test_stats_requires_login(client):
    assert client.get("/admin/stats", follow_redirects=False).status_code in (401, 403, 302)


def test_stats_page(client_logged_in, seed_sessions):
    r = client_logged_in.get("/admin/stats")
    assert r.status_code == 200 and "live" in r.text.lower()


# ---- Task 12: GET /admin/groups page + /admin/groups-page redirect ----

def test_groups_page_route(client_logged_in):
    assert client_logged_in.get("/admin/groups").status_code == 200   # GET = page
    assert client_logged_in.get("/admin/groups-page",
                                follow_redirects=False).status_code in (200, 307, 308)


def test_stream_max_wait_is_clamped(client, monkeypatch):
    import time
    from focc_core.bus import app as appmod
    _reg(client, "beads/review", "beads", "review")
    monkeypatch.setattr(appmod, "STREAM_MAX_WAIT", 1)
    t = time.monotonic()
    r = client.get("/inbox/stream", params={"handle": "beads/review", "max_wait": 300, "poll": 0.2})
    assert r.status_code == 200 and r.json()["unread"] == 0
    assert time.monotonic() - t < 5


def test_stream_default_clamp_under_proxy_limit():
    from focc_core.bus import app as appmod
    assert appmod.STREAM_MAX_WAIT <= 25
    assert float(os.environ.get("BUSD_SSE_HEARTBEAT_S", "15")) <= 20


def test_register_refused_from_blocked_machine(client, tmp_path, monkeypatch):
    from focc_core.bus import app as appmod
    f = tmp_path / "blocked.json"; f.write_text('["blockedhost"]')
    monkeypatch.setattr(appmod, "_BLOCKED_MACHINES", str(f))
    r = client.post("/register", json={"handle": "bf/office", "project": "bf", "perspective": "office",
        "launch_dir": "/x", "machine": "BLOCKEDHOST", "actor": "a"})
    assert r.status_code == 403
    r = client.post("/register", json={"handle": "bf/ok", "project": "bf", "perspective": "ok",
        "launch_dir": "/x", "machine": "host1", "actor": "a"})
    assert r.status_code == 200


def test_healthz_is_public(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["ok"] is True


def test_mark_done_endpoint_is_own_inbox_only_and_sends_nothing(client):
    _reg(client, "focc/ro", "focc", "ro"); _reg(client, "focc/other", "focc", "other"); _reg(client, "focc/src", "focc", "src")
    ids = [client.post("/send", json={"from": "focc/src", "to": ["focc/ro", "focc/other"], "subject": w, "body": w * 3}).json()["id"]
           for w in ("alpha", "bravo", "charlie")]
    assert client.post("/mark_done", json={"handle": "focc/ro"}).status_code == 422
    assert client.post("/mark_done", json={"handle": "focc/ro", "before": "nope"}).status_code == 422
    r = client.post("/mark_done", json={"handle": "focc/ro", "ids": ids[:2]})
    assert r.status_code == 200 and r.json() == {"marked": 2, "ids": ids[:2]}
    assert client.get("/inbox", params={"handle": "focc/ro", "view": "count"}).json()["total"] == 1
    assert client.get("/inbox", params={"handle": "focc/other", "view": "count"}).json()["total"] == 3   # untouched
    r = client.post("/mark_done", json={"handle": "focc/ro", "before": "9999-01-01", "sender": "focc/nobody"})
    assert r.json()["marked"] == 0
    assert client.post("/mark_done", json={"handle": "focc/ro", "before": "9999-01-01"}).json()["marked"] == 1
    assert client.get("/inbox", params={"handle": "focc/other"}).json()["messages"] != []
