"""Agents over MCP: enrolment, scopes, hidden tools, revoke. The bus is faked at the HTTP transport."""
import json
import time

import pytest
from fastapi.testclient import TestClient

from focc_core import agent_api, config
from focc_core.agents import AgentService
from focc_core.auth.store import AGENT_SCOPES, AuthError, AuthStore
from focc_core.web.app import create_app

PW = "correct horse battery"
HDR = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


class FakeBus:
    """Records every bus call; answers with canned data."""

    def __init__(self):
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, dict(headers), body))
        if "/inbox" in url:
            return 200, ({"total": 2, "by_sender": {"x/y": 2}} if "view=count" in url else
                         {"messages": [{"id": "m1", "subject": "hi"}]})
        if url.endswith("/send"):
            return 200, {"id": "m2", "delivered_to": body["to"]}
        if url.endswith("/desk/queue"):
            return 200, {"asks": [{"ask_id": "a1", "title": "Pick", "from_handle": "team/bot", "state": "open"}],
                         "answered_recent": []}
        if url.endswith("/ask"):
            return 200, {"ask_id": "a9", "state": "open"}
        if "/desk/observe/sessions" in url:
            return 200, {"sessions": [{"handle": "team/x", "groups": [], "enabled": True, "unread": 0, "sent_24h": 0}]}
        if "/desk/observe/traffic" in url:
            return 200, {"messages": [{"id": "m1", "from": "team/x", "to": ["team/y"], "subject": "s"}]}
        if url.endswith("/presence"):
            return 200, {"people": {}}
        return 200, {"ok": True}


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    auth = AuthStore(tmp_path / "auth.db", max_failures=3)
    auth.add_user("olive", "Olive", "admin", PW)
    auth.add_user("ann", "Ann", "core", PW)
    auth.add_user("vic", "Vic", "viewer", PW, ["/pub/x/"])
    fake = FakeBus()
    app = create_app(s, auth=auth, bus_transport=fake)
    service = app.state.service
    service.hash_file = tmp_path / "secrets" / "token-hashes.json"
    return type("E", (), {"s": s, "auth": auth, "app": app, "bus": fake, "service": service, "tmp": tmp_path})


@pytest.fixture
def client(env):
    with TestClient(env.app, follow_redirects=False) as c:
        yield c


def enroll(env, handle, scopes, approve=True, approve_scopes=None):
    code = env.service.invite(handle, scopes, "olive")
    r = env.service.enroll_request(code, "test agent")
    if approve:
        env.service.approve(handle, "olive", approve_scopes)
    return r["token"], code


def rpc(client, token, method, params=None, id_=1):
    r = client.post("/mcp", headers={**HDR, "Authorization": f"Bearer {token}"},
                    json={"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}})
    return r


def tools(client, token):
    r = rpc(client, token, "tools/list")
    assert r.status_code == 200, r.text
    return {t["name"] for t in r.json()["result"]["tools"]}


def call(client, token, name, args=None):
    r = rpc(client, token, "tools/call", {"name": name, "arguments": args or {}})
    assert r.status_code == 200, r.text
    return r.json()


def test_unlisted_tools_are_hidden_and_listing_matches_the_grant(env, client):
    tok, _ = enroll(env, "team/reader", ["bus:read", "pub:read"])
    assert tools(client, tok) == {"bus_inbox", "bus_mark_done", "presence", "pub_list", "pub_read", "agent_status"}
    tok2, _ = enroll(env, "team/filer", ["desk:read", "desk:file", "bus:write"])
    assert tools(client, tok2) == {"desk_list", "desk_show", "desk_file", "desk_withdraw", "desk_ack", "desk_propose_approver", "bus_send", "bus_done", "agent_status"}
    tok3, _ = enroll(env, "team/all", list(__import__("focc_core.auth.store", fromlist=["x"]).AGENT_SCOPES))
    assert {"desk_review", "pub_stage", "pub_submit", "bus_send", "bus_inbox"} <= tools(client, tok3)


def test_a_write_is_refused_without_bus_write_even_if_called_directly(env, client):
    tok, _ = enroll(env, "team/reader", ["bus:read"])
    out = call(client, tok, "bus_send", {"to": ["x/y"], "subject": "s", "body": "b"})
    assert out["result"]["isError"] is True and "not available" in out["result"]["content"][0]["text"]
    assert not any(c[1].endswith("/send") for c in env.bus.calls)
    ok = call(client, tok, "bus_inbox", {"view": "count"})
    assert ok["result"]["isError"] is False and json.loads(ok["result"]["content"][0]["text"])["total"] == 2


def test_tools_act_as_the_agent_itself_with_its_own_bus_identity(env, client):
    tok, _ = enroll(env, "team/w", ["bus:write", "desk:file"])
    call(client, tok, "bus_send", {"to": ["x/y"], "subject": "s", "body": "b"})
    m, url, headers, body = next(c for c in env.bus.calls if c[1].endswith("/send"))
    assert headers["X-Bus-Auth"] == f"team/w:{tok}" and body["from"] == "team/w"
    r = rpc(client, tok, "tools/call", {"name": "bus_send", "arguments": {"to": ["x/y"], "from": "someone/else"}})
    assert r.json()["result"]["isError"] is True                           # no way to name another sender


def test_join_code_is_single_use_and_expires(env, client):
    code = env.service.invite("team/once", ["bus:read"], "olive")
    assert tools(client, code) == {"agent_enroll_request"}
    out = call(client, code, "agent_enroll_request", {"note": "hello"})
    assert out["result"]["isError"] is False
    data = json.loads(out["result"]["content"][0]["text"])
    assert data["status"] == "pending" and data["token"].startswith("fa_")
    assert rpc(client, code, "tools/list").status_code == 401              # code is spent
    with pytest.raises(AuthError):
        env.auth.agent_enroll(code)
    short = env.service.invite("team/short", ["bus:read"], "olive", ttl_minutes=1)
    env.auth.now = lambda t=env.auth.now: t() + 120
    assert rpc(client, short, "tools/list").status_code == 401
    with pytest.raises(AuthError):
        env.auth.agent_enroll(short)


def test_enrolment_cannot_ask_for_more_than_the_invite_offers(env):
    code = env.service.invite("team/greedy", ["bus:read"], "olive")
    with pytest.raises(AuthError):
        env.service.enroll_request(code, None, ["bus:read", "bus:write"])


def test_pending_agent_can_do_nothing_until_approved(env, client):
    tok, _ = enroll(env, "team/p", ["bus:read", "bus:write", "desk:file"], approve=False)
    assert tools(client, tok) == {"agent_status"}
    assert json.loads(call(client, tok, "agent_status")["result"]["content"][0]["text"])["status"] == "pending"
    for name in ("bus_inbox", "bus_send", "desk_file"):
        assert call(client, tok, name, {"to": ["x/y"]} if name == "bus_send" else {})["result"]["isError"] is True
    assert env.bus.calls == []
    assert "team/p" not in json.loads((env.tmp / "secrets" / "token-hashes.json").read_text() or "{}") if (env.tmp / "secrets" / "token-hashes.json").exists() else True
    env.service.approve("team/p", "olive")
    assert "bus_inbox" in tools(client, tok)


def test_approval_grants_exactly_the_approved_scopes(env, client):
    tok, _ = enroll(env, "team/narrow", ["bus:read", "bus:write"], approve_scopes=["bus:read"])
    assert tools(client, tok) == {"bus_inbox", "bus_mark_done", "presence", "agent_status"}
    env.service.set_scopes("team/narrow", ["bus:write"], "olive")
    assert tools(client, tok) == {"bus_send", "bus_done", "agent_status"}          # takes effect on the next call


def test_revoke_cuts_access_immediately_and_removes_the_bus_identity(env, client):
    tok, _ = enroll(env, "team/r", ["bus:read"])
    assert "bus_inbox" in tools(client, tok)
    hashes = json.loads((env.tmp / "secrets" / "token-hashes.json").read_text())
    assert "team/r" in hashes
    env.service.revoke("team/r", "olive")
    assert rpc(client, tok, "tools/list").status_code == 401
    assert "team/r" not in json.loads((env.tmp / "secrets" / "token-hashes.json").read_text())


def test_enrolment_files_a_desk_card_and_only_admin_decision_executes(env, client):
    code = env.service.invite("team/card", ["bus:read"], "olive")
    out = json.loads(call(client, code, "agent_enroll_request", {})["result"]["content"][0]["text"])
    ag = env.auth.agent_get("team/card")
    assert ag.ask_id and ag.status == "pending"
    from focc_core.bus import asks, db
    c = db.connect(str(env.s.paths.db))
    assert "team/card" in asks.get(c, ag.ask_id)["title"] and asks.get(c, ag.ask_id)["state"] == "open"
    c.close()
    # a core user answering the card is refused and nothing is granted
    core = TestClient(env.app, follow_redirects=False)
    core.post("/login", data={"handle": "ann", "password": PW})
    csrf = core.get("/api/me").json()["csrf"]
    r = core.post("/api/desk/act", json={"ask_id": ag.ask_id, "action": "answer", "option": "A"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 403 and env.auth.agent_get("team/card").status == "pending"
    admin = TestClient(env.app, follow_redirects=False)
    admin.post("/login", data={"handle": "olive", "password": PW})
    csrf = admin.get("/api/me").json()["csrf"]
    r = admin.post("/api/desk/act", json={"ask_id": ag.ask_id, "action": "answer", "option": "A"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and env.auth.agent_get("team/card").status == "active"
    assert "bus_inbox" in tools(client, out["token"])
    c = db.connect(str(env.s.paths.db))
    assert asks.get(c, ag.ask_id)["state"] == "answered"
    c.close()


def test_only_admin_changes_scopes_core_can_list_viewer_cannot(env, client):
    enroll(env, "team/z", ["bus:read"])
    def login(h):
        c = TestClient(env.app, follow_redirects=False)
        c.post("/login", data={"handle": h, "password": PW})
        return c, {"X-CSRF-Token": c.get("/api/me").json()["csrf"]}
    ann, ah = login("ann"); vic, vh = login("vic"); olive, oh = login("olive")
    assert [a["handle"] for a in ann.get("/api/admin/agents").json()] == ["team/z"]
    assert vic.get("/api/admin/agents").status_code == 404
    assert ann.post("/api/admin/agents/team/z/scopes", json={"scopes": ["bus:write"]}, headers=ah).status_code == 403
    assert vic.post("/api/admin/agents/team/z/scopes", json={"scopes": ["bus:write"]}, headers=vh).status_code == 404
    assert olive.post("/api/admin/agents/team/z/scopes", json={"scopes": ["bus:write"]}, headers=oh).json()["scopes"] == ["bus:write"]
    assert olive.post("/api/admin/agents/team/z/revoke", json={}, headers=oh).json()["status"] == "revoked"


def test_bad_tokens_and_unknown_scopes(env, client):
    assert rpc(client, "fa_nope", "tools/list").status_code == 401
    assert client.post("/mcp", headers=HDR, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401
    with pytest.raises(AuthError):
        env.service.invite("team/q", ["bus:everything"], "olive")
    with pytest.raises(AuthError):
        env.service.invite("not-a-handle", ["bus:read"], "olive")


def test_agent_tokens_are_stored_hashed(env):
    tok, code = enroll(env, "team/h", ["bus:read"])
    raw = (env.tmp / "auth.db").read_bytes()
    assert tok.encode() not in raw and code.encode() not in raw


def test_cli_agent_lifecycle_and_stdio_mcp(env, tmp_path):
    import asyncio
    import os
    import subprocess
    import sys
    cfg = tmp_path / "c-os.toml"
    cfg.write_text(f'[paths]\ndata_root = "{tmp_path}"\n')
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("FOCC_", "PYTEST", "BUSD_"))}

    def run(*a, extra=None):
        return subprocess.run([sys.executable, "-m", "focc_core.cli", "--config", str(cfg), *a], capture_output=True,
                              text=True, env={**clean, **(extra or {})})
    r = run("agent-invite", "team/cli", "--scopes", "bus:read,pub:read")
    code = r.stdout.strip()
    assert r.returncode == 0 and code.startswith("fj_")
    assert run("agent-invite", "team/bad", "--scopes", "root:all").returncode == 2
    token = env.service.enroll_request(code, "cli test")["token"]
    assert "pending" in run("agent-list").stdout
    assert run("agent-approve", "team/cli", "--scopes", "bus:read").returncode == 0
    assert "bus:read" in run("agent-list").stdout and "pub:read" not in run("agent-list").stdout

    async def listed(tok):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        params = StdioServerParameters(command=sys.executable, args=["-m", "focc_core.cli", "--config", str(cfg), "mcp-serve"],
                                       env={**clean, "FOCC_AGENT_TOKEN": tok})
        async with stdio_client(params) as (rd, wr):
            async with ClientSession(rd, wr) as sess:
                await sess.initialize()
                return {t.name for t in (await sess.list_tools()).tools}
    assert asyncio.run(listed(token)) == {"bus_inbox", "bus_mark_done", "presence", "agent_status"}
    assert run("agent-scopes", "team/cli", "--set", "pub:read").returncode == 0
    assert asyncio.run(listed(token)) == {"pub_list", "pub_read", "agent_status"}
    assert run("agent-revoke", "team/cli").returncode == 0
    assert asyncio.run(listed(token)) == set()                                  # revoked: nothing listed
    assert "revoked" in run("agent-list").stdout


def test_bus_observe_scope_lists_only_the_two_read_only_tools_and_leaks_no_body(env, client):
    assert "bus:observe" in AGENT_SCOPES
    env.s.secret("desk-secret").parent.mkdir(parents=True, exist_ok=True)
    env.s.secret("desk-secret").write_text("test-desk-secret\n")
    tok, _ = enroll(env, "team/watcher", ["bus:observe"])
    assert tools(client, tok) == {"bus_sessions", "bus_traffic", "agent_status"}
    plain, _ = enroll(env, "team/plain", ["bus:read"])
    assert not {"bus_sessions", "bus_traffic"} & tools(client, plain)
    denied = call(client, plain, "bus_traffic", {})
    assert denied["result"]["isError"] is True
    out = call(client, tok, "bus_traffic", {"limit": 5, "handle": "team/x"})
    assert out["result"].get("isError") is not True
    assert any(c[1].split("?")[0].endswith("/desk/observe/traffic") and "limit=5" in c[1] for c in env.bus.calls)
    assert call(client, tok, "bus_sessions")["result"].get("isError") is not True
    assert "body" not in json.dumps(out)



def test_bus_mark_done_is_bus_read_own_inbox_and_cannot_send(env, client):
    tok, _ = enroll(env, "team/ro", ["bus:read"])
    assert "bus_mark_done" in tools(client, tok) and not {"bus_send", "bus_done"} & tools(client, tok)
    out = call(client, tok, "bus_mark_done", {"ids": ["m1"], "sender": "x/y"})
    assert out["result"].get("isError") is not True
    m, url, headers, body = next(c for c in env.bus.calls if c[1].endswith("/mark_done"))
    assert m == "POST" and body == {"handle": "team/ro", "ids": ["m1"], "before": None, "sender": "x/y"}
    assert headers["X-Bus-Auth"] == f"team/ro:{tok}"
    assert call(client, tok, "bus_mark_done", {})["result"]["isError"] is True            # needs ids or before
    assert call(client, tok, "bus_mark_done", {"before": "yesterday"})["result"]["isError"] is True
    assert call(client, tok, "bus_mark_done", {"ids": ["m1"], "handle": "other/x"})["result"]["isError"] is True
    assert not any(c[1].endswith("/send") or c[1].endswith("/done") for c in env.bus.calls)
    w, _ = enroll(env, "team/wo", ["bus:write"])
    assert call(client, w, "bus_mark_done", {"ids": ["m1"]})["result"]["isError"] is True  # scope is bus:read
