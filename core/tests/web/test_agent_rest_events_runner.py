"""REST parity with MCP, the SSE event stream, and the reference runner (with a FAKE CLI; no model is ever called)."""
import json
import socket
import sys
import threading
import time

import pytest
import uvicorn
from fastapi.testclient import TestClient

from focc_core import agent_runner, config
from focc_core.auth.store import AGENT_SCOPES, AuthStore
from focc_core.web.app import create_app

PW = "correct horse battery"
HDR = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


class FakeBus:
    def __init__(self):
        self.calls = []
        self.inbox = [{"id": "m1", "from_handle": "x/y", "subject": "hello", "created": "2026-12-01T00:00:00+00:00"},
                      {"id": "m2", "from_handle": "x/z", "subject": "ping @team/bot", "created": "2026-12-01T00:01:00+00:00"}]
        self.ask_state = "open"

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, dict(headers), body))
        if "/inbox" in url:
            if "view=count" in url:
                return 200, {"total": len(self.inbox), "by_sender": {}}
            if "q=%40" in url:
                return 200, {"messages": [m for m in self.inbox if "@" in m["subject"]]}
            return 200, {"messages": list(self.inbox)}
        if url.endswith("/asks"):
            return 200, {"asks": [{"ask_id": "a1", "title": "Pick", "state": self.ask_state,
                                   "answer": {"option": "A"} if self.ask_state == "answered" else None}]}
        if url.endswith("/desk/queue"):
            return 200, {"asks": [], "answered_recent": []}
        if url.endswith("/send"):
            return 200, {"id": "new"}
        return 200, {"ok": True}


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("olive", "Olive", "admin", PW)
    fake = FakeBus()
    app = create_app(s, auth=auth, bus_transport=fake)
    app.state.service.hash_file = tmp_path / "secrets" / "token-hashes.json"
    return type("E", (), {"s": s, "auth": auth, "app": app, "bus": fake, "service": app.state.service, "tmp": tmp_path})


def agent(env, handle, scopes, approve=True):
    code = env.service.invite(handle, scopes, "olive")
    tok = env.service.enroll_request(code)["token"]
    if approve:
        env.service.approve(handle, "olive")
    return tok


def bearer(t):
    return {"Authorization": f"Bearer {t}"}


def mcp_names(c, tok):
    r = c.post("/mcp", headers={**HDR, **bearer(tok)}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    return {t["name"] for t in r.json()["result"]["tools"]}


def rest_names(c, tok):
    return {t["name"] for t in c.get("/api/agent/tools", headers=bearer(tok)).json()["tools"]}


SCOPE_SETS = [["bus:read"], ["bus:write"], ["desk:read", "desk:file"], ["pub:read"], ["bus:read", "bus:write", "desk:read"], list(AGENT_SCOPES), []]


def test_rest_and_mcp_list_exactly_the_same_tools_for_every_grant(env):
    with TestClient(env.app, follow_redirects=False) as c:
        for i, scopes in enumerate(SCOPE_SETS):
            tok = agent(env, f"team/a{i}", scopes)
            assert rest_names(c, tok) == mcp_names(c, tok), scopes
        pending = agent(env, "team/pend", ["bus:read"], approve=False)
        assert rest_names(c, pending) == mcp_names(c, pending) == {"agent_status"}
        code = env.service.invite("team/j", ["bus:read"], "olive")
        assert rest_names(c, code) == mcp_names(c, code) == {"agent_enroll_request"}


def test_rest_and_mcp_refuse_and_return_the_same(env):
    with TestClient(env.app, follow_redirects=False) as c:
        tok = agent(env, "team/rw", ["bus:read"])
        # refused: no bus:write
        r = c.post("/api/agent/tools/bus_send", headers=bearer(tok), json={"to": ["x/y"]})
        assert r.status_code == 403
        m = c.post("/mcp", headers={**HDR, **bearer(tok)}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "bus_send", "arguments": {"to": ["x/y"]}}}).json()
        assert m["result"]["isError"] is True
        assert not any(x[1].endswith("/send") for x in env.bus.calls)
        # allowed: identical result through both doors
        rest = c.post("/api/agent/tools/bus_inbox", headers=bearer(tok), json={"view": "count"}).json()["result"]
        m = c.post("/mcp", headers={**HDR, **bearer(tok)}, json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                   "params": {"name": "bus_inbox", "arguments": {"view": "count"}}}).json()
        assert json.loads(m["result"]["content"][0]["text"]) == rest == {"total": 2, "by_sender": {}}
        # unknown tool, bad arguments, bad token
        assert c.post("/api/agent/tools/nope", headers=bearer(tok), json={}).status_code == 404
        assert c.post("/api/agent/tools/bus_inbox", headers=bearer(tok), json={"view": 5}).status_code == 422
        assert c.post("/api/agent/tools/bus_inbox", headers=bearer(tok), json={"handle": "other/agent"}).status_code == 422
        assert c.post("/api/agent/tools/bus_inbox", headers=bearer("fa_wrong"), json={}).status_code == 401
        assert c.get("/api/agent/tools").status_code == 401


def test_rest_acts_with_the_agents_own_bus_identity_and_revoke_is_immediate(env):
    with TestClient(env.app, follow_redirects=False) as c:
        tok = agent(env, "team/w", ["bus:write"])
        assert c.post("/api/agent/tools/bus_send", headers=bearer(tok), json={"to": ["x/y"], "subject": "s"}).status_code == 200
        _, _, headers, body = next(x for x in env.bus.calls if x[1].endswith("/send"))
        assert headers["X-Bus-Auth"] == f"team/w:{tok}" and body["from"] == "team/w"
        env.service.revoke("team/w", "olive")
        assert c.post("/api/agent/tools/bus_send", headers=bearer(tok), json={"to": ["x/y"]}).status_code == 401


def events(c, tok, query="once=1"):
    r = c.get(f"/api/agent/events?{query}", headers=bearer(tok))
    assert r.status_code == 200, r.text
    out, kind = [], None
    for line in r.text.splitlines():
        if line.startswith("event:"):
            kind = line[6:].strip()
        elif line.startswith("data:"):
            out.append((kind, json.loads(line[5:])))
    return out


def test_sse_delivers_messages_and_mentions_the_token_may_see(env):
    with TestClient(env.app, follow_redirects=False) as c:
        tok = agent(env, "team/bot", ["bus:read"])
        ev = events(c, tok)
        assert [(k, d["id"]) for k, d in ev] == [("message", "m1"), ("mention", "m2")]
        assert ev[0][1]["from"] == "x/y" and ev[0][1]["subject"] == "hello" and "body" not in ev[0][1]


def test_sse_only_events_the_scopes_allow(env):
    with TestClient(env.app, follow_redirects=False) as c:
        filer = agent(env, "team/filer", ["desk:file"])
        env.bus.ask_state = "answered"
        # backlog at connect never replays old answers, and a filer without bus:read never sees messages
        assert events(c, filer) == []
        reader = agent(env, "team/reader", ["bus:read"])
        assert all(k in ("message", "mention") for k, _ in events(c, reader))
        none = agent(env, "team/none", ["pub:read"])
        assert c.get("/api/agent/events?once=1", headers=bearer(none)).status_code == 403
        pending = agent(env, "team/pend", ["bus:read"], approve=False)
        assert c.get("/api/agent/events?once=1", headers=bearer(pending)).status_code == 403
        assert c.get("/api/agent/events?once=1").status_code == 401


def test_sse_answer_event_when_my_ask_changes_state(env):
    with TestClient(env.app, follow_redirects=False) as c:
        filer = agent(env, "team/filer", ["desk:file"])
        threading.Timer(0.5, lambda: setattr(env.bus, "ask_state", "answered")).start()
        ev = events(c, filer, "wait=2&poll=0.2")
        assert [(k, d["id"], d["state"]) for k, d in ev] == [("answer", "a1", "answered")]


def test_sse_stops_when_the_token_is_revoked(env):
    with TestClient(env.app, follow_redirects=False) as c:
        tok = agent(env, "team/bot", ["bus:read"])
        threading.Timer(0.5, lambda: env.service.revoke("team/bot", "olive")).start()
        ev = events(c, tok, "wait=5&poll=0.2")
        assert ev[-1][0] == "error" and ev[-1][1]["detail"] == "token revoked"


# ---- the runner -------------------------------------------------------------------------------------------
FAKE_CLI = '''
import json, os, sys
out = sys.argv[1]
mode = open(out + ".mode").read().strip() if os.path.exists(out + ".mode") else "ok"
with open(out, "a") as fh:
    fh.write(json.dumps({"prompt": sys.argv[2], "token_env": bool(os.environ.get("FOCC_AGENT_TOKEN")),
                         "handle_env": os.environ.get("FOCC_HANDLE")}) + "\\n")
sys.exit(1 if mode == "fail" else 0)
'''


@pytest.fixture
def server(env):
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
    srv = uvicorn.Server(uvicorn.Config(env.app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    env.url = f"http://127.0.0.1:{port}"
    yield env
    srv.should_exit = True
    t.join(5)


def cli_template(env):
    script = env.tmp / "fake_cli.py"
    script.write_text(FAKE_CLI)
    out = env.tmp / "cli_calls.jsonl"
    return f"{sys.executable} {script} {out} {{prompt}}", out


class Sink:
    def __init__(self): self.lines = []
    def write(self, x): self.lines.append(x)
    def flush(self): pass
    def records(self): return [json.loads(l) for l in "".join(self.lines).splitlines() if l.strip()]


def test_runner_runs_the_cli_once_per_event_with_a_prompt_and_no_message_bodies(server):
    env = server
    tok = agent(env, "team/bot", ["bus:read", "bus:write"])
    tpl, out = cli_template(env)
    log = Sink()
    rc = agent_runner.run_agent(base_url=env.url, token=tok, handle="team/bot", template=tpl, org="Acme", once=True,
                                poll=0.2, log=log, sleep=lambda s: None)
    assert rc == 0
    calls = [json.loads(l) for l in out.read_text().splitlines()]
    assert len(calls) == 2
    assert all("team/bot" in c["prompt"] and "Acme" in c["prompt"] and c["token_env"] and c["handle_env"] == "team/bot" for c in calls)
    assert '"id": "m1"' in calls[0]["prompt"] and '"subject": "hello"' in calls[0]["prompt"]
    assert "mention" in calls[1]["prompt"]
    assert [r["rc"] for r in log.records() if r["event"] == "ran"] == [0, 0]


def test_runner_backs_off_on_failure_retries_then_gives_up(server):
    env = server
    tok = agent(env, "team/bot", ["bus:read"])
    env.bus.inbox = env.bus.inbox[:1]
    tpl, out = cli_template(env)
    (env.tmp / "cli_calls.jsonl.mode").write_text("fail")
    sleeps, log = [], Sink()
    agent_runner.run_agent(base_url=env.url, token=tok, handle="team/bot", template=tpl, max_attempts=3, poll=0.2,
                           stream_wait=0.6, backoff=(1.0, 4.0), max_events=4, log=log, sleep=sleeps.append)
    recs = log.records()
    assert [r["rc"] for r in recs if r["event"] == "ran"] == [1, 1, 1]            # tried 3 times, never more
    assert any(r["event"] == "gave-up" for r in recs)
    assert [r["seconds"] for r in recs if r["event"] == "backoff"] == [1.0, 2.0, 4.0]       # exponential, capped
    assert len(out.read_text().splitlines()) == 3


def test_runner_remembers_handled_events_in_its_state_file(server):
    env = server
    tok = agent(env, "team/bot", ["bus:read"])
    tpl, out = cli_template(env)
    kw = dict(base_url=env.url, token=tok, handle="team/bot", template=tpl, once=True, poll=0.2, sleep=lambda s: None,
              state_file=str(env.tmp / "state.json"), log=Sink())
    agent_runner.run_agent(**kw)
    agent_runner.run_agent(**kw)
    assert len(out.read_text().splitlines()) == 2                                 # second run: nothing new to do


def test_runner_stops_without_running_anything_when_the_token_is_not_valid(server):
    env = server
    tok = agent(env, "team/bot", ["bus:read"])
    env.service.revoke("team/bot", "olive")
    tpl, out = cli_template(env)
    assert agent_runner.run_agent(base_url=env.url, token=tok, handle="team/bot", template=tpl, once=True,
                                  log=Sink(), sleep=lambda s: None) == 3
    assert not out.exists()


def test_template_is_argv_not_a_shell_and_prompt_stays_one_argument():
    nasty = 'hello"; rm -rf / #\n$(whoami) `id`'
    argv, pf = agent_runner.build_argv("grok -p {prompt} --output-format json", nasty, "team/bot", {"type": "message", "id": "m1"})
    assert argv == ["grok", "-p", nasty, "--output-format", "json"] and pf is None
    argv, pf = agent_runner.build_argv("tool --file {prompt_file} --id {event_id}", "text", "team/bot", {"id": "m9"})
    assert argv[2] != "{prompt_file}" and argv[-1] == "m9" and open(pf).read() == "text"
    import os
    os.unlink(pf)
    for name, tpl in agent_runner.PRESETS.items():
        assert "{prompt}" in tpl, name


def test_cli_refuses_a_template_without_a_prompt_placeholder(tmp_path):
    import subprocess
    r = subprocess.run([sys.executable, "-m", "focc_core.cli", "agent-run", "--handle", "a/b", "--cli", "echo hi", "--once",
                        "--url", "http://127.0.0.1:1"], capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin", "FOCC_AGENT_TOKEN": "fa_x", "HOME": str(tmp_path)})
    assert r.returncode == 2 and "{prompt}" in r.stderr


def test_sse_pushes_write_request_results_to_the_requester_only(env):
    with TestClient(env.app, follow_redirects=False) as c:
        tok = agent(env, "grok/bot", ["write:request"])
        mine = env.service.writes.create("grok/bot", "token", "create", "page", {"a": 1}, "r")
        other = env.service.writes.create("else/bot", "token", "create", "page", {"a": 1}, "r")
        threading.Timer(0.5, lambda: (env.service.writes.resolve(mine["id"], "accepted", "yes", "coord"),
                                      env.service.writes.resolve(other["id"], "rejected", "no", "coord"))).start()
        ev = events(c, tok, "wait=2&poll=0.2")
        assert [(k, d["request_id"], d["status"]) for k, d in ev] == [("write_request", mine["id"], "accepted")]
        assert "yes" not in json.dumps(ev)
