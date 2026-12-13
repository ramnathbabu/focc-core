"""Write requests: external agents never write directly; the coordinator ingests, resolves and replies. No delete."""
import json
import os
import subprocess
import sys

import pytest

from focc_core.bus import db, mailbox
from tests.web.test_oauth import env, client, full_flow, mcp, names  # noqa: F401  (fixtures + helpers)

COORD = "focc/coordinator"
BEARER = lambda t: {"Authorization": f"Bearer {t}"}   # noqa: E731


def agent(env, handle, scopes):
    code = env.svc.invite(handle, scopes, "olive")
    tok = env.svc.enroll_request(code)["token"]
    env.svc.approve(handle, "olive")
    return tok


def call(client, tok, name, args=None):
    return client.post(f"/api/agent/tools/{name}", headers=BEARER(tok), json=args or {})


def inbox(env, handle):
    c = db.connect(str(env.s.paths.db))
    try:
        return mailbox.get_inbox(c, handle, state="all")
    finally:
        c.close()


def test_connector_and_token_agent_use_the_same_request_path(env, client):
    cid, t = full_flow(env, client)
    tools = names(client, t["access_token"])
    assert {"write_request_create", "write_request_update", "write_request_archive", "write_request_status"} <= tools
    assert tools.isdisjoint({"write_request_list", "write_request_resolve", "write_request_reply"})
    out = mcp(client, t["access_token"], "tools/call", {"name": "write_request_create", "arguments": {
        "target_kind": "page", "payload": {"title": "Pricing", "html": "<p>x</p>"}, "reason": "needs a new page"}}).json()["result"]
    assert out["isError"] is False
    made = json.loads(out["content"][0]["text"])
    assert made["status"] == "pending" and "Nothing was changed" in made["note"]
    bot = agent(env, "grok/bot", ["write:request"])
    r = call(client, bot, "write_request_update", {"target_kind": "page", "target_id": "pricing", "payload": {"title": "Pricing v2"}, "reason": "typo"})
    assert r.status_code == 200 and r.json()["result"]["status"] == "pending"
    rows = env.svc.writes.list()
    assert {(x["requester"].split("/")[0], x["via"], x["op"]) for x in rows} == {("connector", "oauth", "create"), ("grok", "token", "update")}


def test_the_coordinator_is_notified_on_the_bus_and_nothing_is_written(env, client):
    bot = agent(env, "grok/bot", ["write:request"])
    rid = call(client, bot, "write_request_create", {"target_kind": "task", "payload": {"title": "call supplier"}, "reason": "r"}).json()["result"]["id"]
    (msg,) = [m for m in inbox(env, COORD) if rid in m["subject"]]
    assert msg["from_handle"] == "grok/bot" and "create" in msg["subject"] and "untrusted" in msg["body"] and "call supplier" in msg["body"]
    assert env.svc.writes.get(rid)["status"] == "pending"


def test_requesters_only_see_their_own_requests_with_the_coordinators_reply(env, client):
    a = agent(env, "grok/bot", ["write:request"])
    b = agent(env, "other/bot", ["write:request"])
    boss = agent(env, COORD, ["write:resolve", "write:request"])
    ra = call(client, a, "write_request_create", {"target_kind": "page", "payload": {"t": 1}}).json()["result"]["id"]
    rb = call(client, b, "write_request_create", {"target_kind": "page", "payload": {"t": 2}}).json()["result"]["id"]
    assert [x["id"] for x in call(client, a, "write_request_status").json()["result"]] == [ra]
    assert [x["id"] for x in call(client, b, "write_request_status", {"id": ra}).json()["result"]] == []          # not yours
    listed = call(client, boss, "write_request_list", {"status": "pending"}).json()["result"]
    assert {x["id"] for x in listed} == {ra, rb} and listed[0]["payload"]
    r = call(client, boss, "write_request_resolve", {"id": ra, "status": "accepted", "reply": "page created at /pub/x/pricing/"})
    assert r.status_code == 200 and r.json()["result"]["status"] == "accepted" and r.json()["result"]["resolved_by"] == COORD
    mine = call(client, a, "write_request_status", {"id": ra}).json()["result"][0]
    assert mine["status"] == "accepted" and mine["reply"] == "page created at /pub/x/pricing/"
    told = [m for m in inbox(env, "grok/bot") if ra in m["subject"]]
    assert told and told[0]["from_handle"] == COORD and "page created" in told[0]["body"]
    r = call(client, boss, "write_request_reply", {"id": rb, "reply": "which page do you mean?"})
    assert r.status_code == 200 and env.svc.writes.get(rb)["status"] == "pending" and env.svc.writes.get(rb)["reply"] == "which page do you mean?"
    assert any("which page" in m["body"] for m in inbox(env, "other/bot"))
    call(client, boss, "write_request_resolve", {"id": ra, "status": "done"})
    assert env.svc.writes.get(ra)["status"] == "done" and env.svc.writes.get(ra)["reply"]                         # reply kept


def test_resolution_rules(env, client):
    a = agent(env, "grok/bot", ["write:request"])
    boss = agent(env, COORD, ["write:resolve"])
    rid = call(client, a, "write_request_create", {"target_kind": "page", "payload": {}}).json()["result"]["id"]
    assert call(client, boss, "write_request_resolve", {"id": rid, "status": "rejected"}).status_code == 422          # say why
    assert call(client, boss, "write_request_resolve", {"id": rid, "status": "pending"}).status_code == 422
    assert call(client, boss, "write_request_resolve", {"id": "wr-nope", "status": "done"}).status_code == 422
    assert call(client, boss, "write_request_resolve", {"id": rid, "status": "rejected", "reply": "not now"}).status_code == 200
    assert call(client, boss, "write_request_resolve", {"id": rid, "status": "accepted"}).status_code == 422          # final
    assert call(client, boss, "write_request_list", {"status": "bogus"}).status_code == 422


def test_without_write_resolve_the_coordinator_tools_are_hidden_and_refused(env, client):
    a = agent(env, "grok/bot", ["write:request", "bus:read"])
    listing = {t["name"] for t in client.get("/api/agent/tools", headers=BEARER(a)).json()["tools"]}
    assert "write_request_list" not in listing and "write_request_create" in listing
    assert call(client, a, "write_request_list").status_code == 403
    assert call(client, a, "write_request_resolve", {"id": "x", "status": "done"}).status_code == 403
    nowrite = agent(env, "grok/ro", ["pub:read"])
    assert call(client, nowrite, "write_request_create", {"target_kind": "page", "payload": {}}).status_code == 403


def test_there_is_no_delete_only_archive(env, client):
    a = agent(env, "grok/bot", ["write:request"])
    listing = {t["name"] for t in client.get("/api/agent/tools", headers=BEARER(a)).json()["tools"]}
    assert not any("delete" in n or "remove" in n or "purge" in n for n in listing) and "write_request_archive" in listing
    assert call(client, a, "write_request_delete", {"target_kind": "page", "target_id": "x"}).status_code in (403, 404)
    r = call(client, a, "write_request_archive", {"target_kind": "page", "target_id": "old-page", "reason": "obsolete"})
    assert r.status_code == 200
    row = env.svc.writes.get(r.json()["result"]["id"])
    assert row["op"] == "archive" and row["target_id"] == "old-page"
    for payload in ({"delete": True}, {"hard_delete": 1}, {"op": "delete"}, {"purge": True}):
        r = call(client, a, "write_request_update", {"target_kind": "page", "target_id": "p", "payload": payload})
        assert r.status_code == 422 and "archive" in r.json()["error"], payload
    from focc_core.writereq import WriteRequestError
    with pytest.raises(WriteRequestError):
        env.svc.writes.create("grok/bot", "token", "delete", "page", {}, target_id="p")


def test_input_validation(env, client):
    a = agent(env, "grok/bot", ["write:request"])
    assert call(client, a, "write_request_create", {"target_kind": "Bad Kind!", "payload": {}}).status_code == 422
    assert call(client, a, "write_request_create", {"target_kind": "page"}).status_code == 422                       # payload required
    assert call(client, a, "write_request_create", {"target_kind": "page", "payload": "text"}).status_code == 422
    assert call(client, a, "write_request_update", {"target_kind": "page", "payload": {}}).status_code == 422        # needs target_id
    assert call(client, a, "write_request_create", {"target_kind": "page", "payload": {"x": "y" * 40000}}).status_code == 422


def test_direct_write_scopes_for_internal_agents_are_unchanged(env, client):
    a = agent(env, "team/internal", ["bus:write", "desk:file", "write:request"])
    listing = {t["name"] for t in client.get("/api/agent/tools", headers=BEARER(a)).json()["tools"]}
    assert {"bus_send", "bus_done", "desk_file", "write_request_create"} <= listing
    r = call(client, a, "bus_send", {"to": ["x/y"], "subject": "s"})
    assert r.status_code == 200                                                    # still goes straight to the bus
    assert call(client, a, "write_request_create", {"target_kind": "page", "payload": {}}).status_code == 200


def test_a_connector_reads_its_own_inbox_when_granted_bus_read(env, client):
    cid, t = full_flow(env, client)
    handle = env.oauth.connectors()[0]["agent"]
    env.svc.set_scopes(handle, ["desk:read", "pub:read", "write:request", "bus:read"], "olive")
    rid = json.loads(mcp(client, t["access_token"], "tools/call", {"name": "write_request_create", "arguments": {
        "target_kind": "page", "payload": {"a": 1}}}).json()["result"]["content"][0]["text"])["id"]
    env.svc.writes.reply(rid, "please add detail", COORD)
    out = mcp(client, t["access_token"], "tools/call", {"name": "bus_inbox", "arguments": {"view": "summary"}}).json()["result"]
    assert out["isError"] is False and rid in out["content"][0]["text"]
    out = mcp(client, t["access_token"], "tools/call", {"name": "bus_send", "arguments": {"to": [COORD]}}).json()["result"]
    assert out["isError"] is True                                                  # reading yes, writing never


def test_cli_lists_and_resolves(env, client):
    a = agent(env, "grok/bot", ["write:request"])
    rid = call(client, a, "write_request_create", {"target_kind": "page", "payload": {"k": "v"}, "reason": "because"}).json()["result"]["id"]
    cfg = env.tmp / "c-os.toml"
    cfg.write_text(f'[paths]\ndata_root = "{env.tmp}"\n')
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("FOCC_", "PYTEST", "BUSD_"))}

    def run(*x):
        return subprocess.run([sys.executable, "-m", "focc_core.cli", "--config", str(cfg), *x], capture_output=True, text=True, env=clean)
    out = run("write-requests", "--status", "pending", "--full")
    assert out.returncode == 0 and rid in out.stdout and "because" in out.stdout and '"k": "v"' in out.stdout
    assert run("write-request-resolve", rid, "--status", "done", "--reply", "handled by hand").returncode == 0
    assert env.svc.writes.get(rid)["status"] == "done"
    assert run("write-request-resolve", rid, "--status", "rejected").returncode == 2


def test_a_custom_notifier_replaces_the_bus_notice_and_unsent_notices_can_be_flushed(env):
    from focc_core.writereq import WriteRequests
    sent, up = [], {"ok": False}

    def notifier(event, row):
        sent.append((event, row["id"]))
        return up["ok"]
    wr = WriteRequests(env.s, env.auth, notifier=notifier)
    r = wr.create("connector/x", "oauth", "create", "page", {"a": 1}, "why")
    assert sent == [("created", r["id"])] and [x["id"] for x in wr.unnotified()] == [r["id"]]
    wr.resolve(r["id"], "accepted", "ok", "coordinator")                      # no bus notice goes out when a notifier is set
    assert wr.unnotified() == []                                               # only pending requests are flushed
    r2 = wr.create("connector/x", "oauth", "update", "page", {"a": 2}, "why", target_id="p")
    assert [x["id"] for x in wr.unnotified()] == [r2["id"]]
    wr.mark_notified(r2["id"])
    assert wr.unnotified() == []


def test_a_registry_with_its_own_tools_shares_the_scope_rules():
    from focc_core.agent_api import Ctx, Principal, Registry, Tool, ToolError, _s
    reg = Registry({"hello": Tool("hello", "x:read", "agent", "hi", {"name": _s("n")}, ("name",), lambda c, a: {"hi": a["name"]})})
    ok = Principal("agent", "a/b", "active", frozenset({"x:read"}))
    assert [t.name for t in reg.visible(ok)] == ["hello"] and reg.call(Ctx(None, None, None, ok), "hello", {"name": "z"}) == {"hi": "z"}
    for p in (Principal("agent", "a/b", "active", frozenset()), Principal("agent", "a/b", "pending", frozenset({"x:read"}))):
        assert reg.visible(p) == []
        with pytest.raises(ToolError):
            reg.call(Ctx(None, None, None, p), "hello", {"name": "z"})
    with pytest.raises(ToolError):
        reg.call(Ctx(None, None, None, ok), "hello", {"name": 1})
