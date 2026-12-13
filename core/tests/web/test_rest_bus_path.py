"""The exact REST path a cloud bot takes (invite, REST enrol, approve, REST bus call) against the REAL bus identity gate."""
import json

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.web.app import create_app

SCOPES = ["desk:read", "pub:read", "bus:read", "write:request"]


@pytest.fixture
def world(tmp_path, monkeypatch):
    from focc_core.bus import app as busapp, db
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    hashes = tmp_path / "secrets" / "token-hashes.json"
    monkeypatch.setattr(db, "DEFAULT_DB", str(s.paths.db))
    monkeypatch.setattr(busapp, "_TOKEN_HASHES", str(hashes))
    monkeypatch.setattr(busapp, "AGENT_AUTH", "enforce")
    monkeypatch.setattr(busapp, "AGENT_AUTH_LOG", str(tmp_path / "auth.log"))
    bus = TestClient(busapp.app, base_url="http://bus")

    def to_bus(method, url, headers, body):
        r = bus.request(method, url.split("://", 1)[1].split("/", 1)[1].join(["/", ""]), headers=headers, json=body)
        return r.status_code, (r.json() if r.content else {})
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("olive", "Olive", "admin", "correct horse battery")
    app = create_app(s, auth=auth, bus_transport=to_bus)
    app.state.service.hash_file = hashes
    return type("W", (), {"s": s, "auth": auth, "app": app, "svc": app.state.service, "bus": bus, "hashes": hashes})


def rest(c, token, tool, args=None):
    return c.post(f"/api/agent/tools/{tool}", headers={"Authorization": f"Bearer {token}"}, json=args or {})


@pytest.mark.parametrize("handle", ["connector/grok-bot-acme", "acme/website", "grok/bot"])
def test_an_agent_enrolled_over_rest_can_use_the_bus_through_its_token_whatever_its_namespace(world, handle):
    with TestClient(world.app) as c:
        code = world.svc.invite(handle, SCOPES, "cli")
        r = rest(c, code, "agent_enroll_request", {"note": "grok bot"})
        assert r.status_code == 200, r.text
        token = r.json()["result"]["token"]
        assert rest(c, token, "bus_inbox", {"view": "count"}).status_code == 403          # pending: inert, as intended
        world.svc.approve(handle, "cli")
        assert handle in json.loads(world.hashes.read_text())                               # the bus now knows this token
        r = rest(c, token, "bus_inbox", {"view": "count"})
        assert r.status_code == 200, r.text
        assert r.json()["result"]["total"] == 0
        assert rest(c, token, "presence").status_code == 200
        world.svc.revoke(handle, "cli")
        assert rest(c, token, "bus_inbox", {"view": "count"}).status_code == 401           # revoke still cuts it at once
        assert handle not in json.loads(world.hashes.read_text())


def test_a_real_oauth_connector_still_gets_no_bus_token(world):
    """OAuth connectors authenticate with OAuth tokens: installing a hash for them would be a useless, forgeable-looking entry."""
    from focc_core.oauth import OAuthServer
    oauth = OAuthServer(world.s, world.auth)
    cl = oauth.client(oauth.register({"client_name": "Example Assistant", "redirect_uris": ["https://claude.ai/cb"]})["client_id"])
    agent = world.svc.ensure_connector(cl, ["desk:read"], True, "olive", handle="connector/example-assistant-test")
    oauth.bind_agent(cl["client_id"], agent.handle)
    assert agent.status == "active"
    assert not world.hashes.exists() or "connector/example-assistant-test" not in json.loads(world.hashes.read_text())


def test_migrate_repairs_agents_approved_by_the_buggy_releases(world):
    """0.8.0-0.8.2 approved connector/... agents without installing their bus token; the container's start-up migrate fixes them."""
    with TestClient(world.app) as c:
        handle = "connector/grok-bot-acme"
        token = rest(c, world.svc.invite(handle, SCOPES, "cli"), "agent_enroll_request").json()["result"]["token"]
        world.svc.approve(handle, "cli", oauth_connector=True)                      # what the old code effectively did
        assert not world.hashes.exists() or handle not in json.loads(world.hashes.read_text())
        assert rest(c, token, "bus_inbox", {"view": "count"}).status_code == 403
        assert world.svc.repair_identities() == [handle]
        assert rest(c, token, "bus_inbox", {"view": "count"}).status_code == 200
        assert world.svc.repair_identities() == []                                   # idempotent


def test_write_request_status_is_a_quick_local_read_with_no_bus_call(world):
    """A bot saw connection errors on this tool through a tunnel. The tool is a small sqlite read: no bus call, no streaming."""
    import time
    calls = []
    inner = world.app.state.bus.transport
    world.app.state.bus.transport = lambda *a: (calls.append(a), inner(*a))[1]
    with TestClient(world.app) as c:
        handle = "connector/grok-bot-acme"
        token = rest(c, world.svc.invite(handle, SCOPES, "cli"), "agent_enroll_request").json()["result"]["token"]
        world.svc.approve(handle, "cli")
        made = rest(c, token, "write_request_create", {"target_kind": "page", "payload": {"a": 1}}).json()["result"]["id"]
        n = len(calls)
        t0 = time.monotonic()
        r = rest(c, token, "write_request_status", {"id": made})
        assert time.monotonic() - t0 < 1.0 and r.status_code == 200 and r.headers["content-type"].startswith("application/json")
        assert "content-length" in r.headers and len(r.content) < 2000 and r.json()["result"][0]["id"] == made
        assert len(calls) == n                                                       # nothing went to the bus


def test_the_container_keeps_connections_alive_longer_than_a_typical_proxy_idle_timeout():
    from pathlib import Path
    entry = (Path(__file__).resolve().parents[2] / "docker-entrypoint.sh").read_text()
    assert entry.count("--timeout-keep-alive 75") == 2
