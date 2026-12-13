"""Outbound webhooks to cloud bots, against a local fake receiver. No external service is contacted."""
import hashlib
import hmac
import json
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.web.app import create_app

PW = "correct horse battery"
BEARER = "bot-secret-bearer-ABC123"
HMAC = "hmac-shared-secret-XYZ789"
BODY_TEXT = "TOP-SECRET-MESSAGE-BODY-4711"


class Receiver:
    def __init__(self):
        self.requests, self.script = [], []          # script: status codes to answer with, then 200
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                outer.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                       "body": self.rfile.read(n)})
                code = outer.script.pop(0) if outer.script else 200
                self.send_response(code); self.end_headers(); self.wfile.write(b"{}")

            def log_message(self, *a):
                pass
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/hooks/routine-SECRETPATH-9f3a"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def bodies(self):
        return [json.loads(r["body"]) for r in self.requests]


@pytest.fixture
def rx():
    r = Receiver()
    yield r
    r.srv.shutdown()


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False},
                      "urls": {"base_url": "https://ops.example.org"}, "agents": {"webhook_rate_per_hour": 30}}, env={})
    auth = AuthStore(tmp_path / "auth.db")
    for h, r in (("olive", "admin"), ("ann", "core")):
        auth.add_user(h, h.title(), r, PW)
    auth.add_user("vic", "Vic", "viewer", PW, ["/pub/x/"])
    app = create_app(s, auth=auth, bus_transport=lambda *a: (200, {}))
    svc = app.state.service
    svc.hash_file = tmp_path / "secrets" / "token-hashes.json"
    wh = app.state.webhooks
    wh.sleep = lambda s_: None
    from focc_core.bus import db
    conn = db.connect(str(s.paths.db)); db.init_db(conn)
    e = type("E", (), {"s": s, "auth": auth, "app": app, "svc": svc, "wh": wh, "conn": conn, "tmp": tmp_path})
    yield e
    conn.close()


def agent(env, handle, scopes):
    code = env.svc.invite(handle, scopes, "olive")
    tok = env.svc.enroll_request(code)["token"]
    env.svc.approve(handle, "olive")
    return tok


def hook(env, rx, handle, events="message,mention,answer", hmac_secret=None, backlog=False):
    env.wh.configure(handle, rx.url, BEARER, events.split(","), "olive", hmac_secret, backlog=backlog, allow_insecure=True)


def send(env, to, subject="hello", body=BODY_TEXT, frm="team/sender"):
    from focc_core.bus import directory, mailbox
    directory.register(env.conn, handle=frm, project="team", perspective="sender", launch_dir="-", work_dir="-", machine="t", actor="t", claim=None)
    directory.set_enabled(env.conn, frm, True)
    directory.set_coordinator(env.conn, handle=frm, value=True)
    return mailbox.send(env.conn, frm=frm, to=[to], cc=[], subject=subject, body=body, kind="ask")


def settle(env, handle):
    """First pass only records the starting point (no backlog)."""
    env.wh.run_once(handle)


def test_pushes_a_message_with_bearer_and_no_body_and_links(env, rx):
    agent(env, "team/bot", ["bus:read"])
    hook(env, rx, "team/bot")
    settle(env, "team/bot")
    mid = send(env, "team/bot", subject="please look")
    assert env.wh.run_once("team/bot") == {"sent": 1, "dead": 0, "limited": 0}
    req = rx.requests[0]
    assert req["headers"]["authorization"] == f"Bearer {BEARER}" and req["headers"]["content-type"].startswith("application/json")
    body = rx.bodies()[0]
    assert body == {"event": "message", "id": mid, "from": "team/sender", "subject": "please look",
                    "created": body["created"], "instance": "focc", "agent": "team/bot",
                    "links": {"rest_tool_url": "https://ops.example.org/api/agent/tools", "mcp_url": "https://ops.example.org/mcp"}}
    assert BODY_TEXT.encode() not in req["body"]
    assert env.wh.run_once("team/bot")["sent"] == 0                                  # delivered once only


def test_no_backlog_by_default_but_backlog_flag_sends_what_is_unread(env, rx):
    agent(env, "team/bot", ["bus:read"])
    send(env, "team/bot", subject="old")
    hook(env, rx, "team/bot")
    assert env.wh.run_once("team/bot")["sent"] == 0 and rx.requests == []
    agent(env, "team/bot2", ["bus:read"])
    hook(env, rx, "team/bot2", backlog=True)
    send(env, "team/bot2", subject="old2")
    env.wh.run_once("team/bot2")
    assert [b["subject"] for b in rx.bodies()] == ["old2"]


def test_event_scope_filtering_matches_the_sse_rules(env, rx):
    agent(env, "team/desk", ["desk:file"])                 # no bus:read: never gets message events
    agent(env, "team/reader", ["bus:read"])                # no desk:file: never gets answers
    hook(env, rx, "team/desk"); hook(env, rx, "team/reader")
    settle(env, None)
    send(env, "team/desk"); send(env, "team/reader", subject="for reader")
    from focc_core.bus import asks
    rec, _ = asks.create(env.conn, "team/reader", {
        "title": "q", "venture": "default", "problem": "p", "problem_eist": "p", "options": [
            {"key": "A", "label": "a", "eist": "a", "tradeoff": "t"}, {"key": "B", "label": "b", "eist": "b", "tradeoff": "t"}],
        "recommended": "A", "recommended_why": "w", "blocking": "not-blocking", "reversible": True})
    asks.act(env.conn, {"ask_id": rec["ask_id"], "action": "answer", "option": "A", "answered_by": "olive"})
    env.wh.run_once()
    got = [(b["agent"], b["event"]) for b in rx.bodies()]
    assert got == [("team/reader", "message")]
    # the desk-only agent files and gets an answer event; subscription list narrows further
    rec2, _ = asks.create(env.conn, "team/desk", {
        "title": "q2", "venture": "default", "problem": "p", "problem_eist": "p", "options": [
            {"key": "A", "label": "a", "eist": "a", "tradeoff": "t"}, {"key": "B", "label": "b", "eist": "b", "tradeoff": "t"}],
        "recommended": "A", "recommended_why": "w", "blocking": "not-blocking", "reversible": True})
    env.wh.run_once("team/desk")
    asks.act(env.conn, {"ask_id": rec2["ask_id"], "action": "answer", "option": "B", "answered_by": "olive"})
    env.wh.run_once("team/desk")
    assert [(b["agent"], b["event"], b["id"]) for b in rx.bodies()][-1] == ("team/desk", "answer", rec2["ask_id"])
    env.wh.run_once("team/desk")
    assert len(rx.bodies()) == 2                                                     # no replay


def test_mentions_and_event_subscription_filter(env, rx):
    agent(env, "team/bot", ["bus:read"])
    hook(env, rx, "team/bot", events="mention")
    settle(env, "team/bot")
    send(env, "team/bot", subject="plain"); send(env, "team/bot", subject="hey @team/bot look")
    env.wh.run_once("team/bot")
    assert [(b["event"], b["subject"]) for b in rx.bodies()] == [("mention", "hey @team/bot look")]


def test_hmac_signature_present_and_verifiable(env, rx):
    agent(env, "team/bot", ["bus:read"])
    hook(env, rx, "team/bot", hmac_secret=HMAC)
    settle(env, "team/bot")
    send(env, "team/bot")
    env.wh.run_once("team/bot")
    r = rx.requests[0]
    ts, sig = r["headers"]["x-focc-timestamp"], r["headers"]["x-focc-signature"]
    want = "sha256=" + hmac.new(HMAC.encode(), ts.encode() + b"." + r["body"], hashlib.sha256).hexdigest()
    assert hmac.compare_digest(sig, want)
    agent(env, "team/plain", ["bus:read"]); hook(env, rx, "team/plain"); settle(env, "team/plain")
    send(env, "team/plain"); env.wh.run_once("team/plain")
    assert "x-focc-signature" not in rx.requests[-1]["headers"]


def test_retries_with_backoff_then_succeeds(env, rx):
    agent(env, "team/bot", ["bus:read"]); hook(env, rx, "team/bot"); settle(env, "team/bot")
    rx.script = [500, 503]
    sleeps = []
    env.wh.sleep = sleeps.append
    send(env, "team/bot")
    assert env.wh.run_once("team/bot") == {"sent": 1, "dead": 0, "limited": 0}
    assert len(rx.requests) == 3 and sleeps == [2.0, 8.0]
    assert env.wh.dead_letters() == []


def test_three_failures_go_to_the_dead_letter_list_and_can_be_retried(env, rx):
    agent(env, "team/bot", ["bus:read"]); hook(env, rx, "team/bot"); settle(env, "team/bot")
    rx.script = [500, 500, 500]
    send(env, "team/bot", subject="will fail")
    assert env.wh.run_once("team/bot")["dead"] == 1 and len(rx.requests) == 3
    dead = env.wh.dead_letters()
    assert len(dead) == 1 and dead[0]["payload"]["subject"] == "will fail" and dead[0]["attempts"] == 3
    assert env.wh.run_once("team/bot")["sent"] == 0                                  # not re-sent automatically
    ok, _ = env.wh.retry_dead(dead[0]["id"])
    assert ok and env.wh.dead_letters() == []


def test_a_client_error_is_not_retried(env, rx):
    agent(env, "team/bot", ["bus:read"]); hook(env, rx, "team/bot"); settle(env, "team/bot")
    rx.script = [401]
    send(env, "team/bot")
    assert env.wh.run_once("team/bot")["dead"] == 1 and len(rx.requests) == 1


def test_rate_limit_caps_pushes_per_hour_and_defers_the_rest(env, rx):
    env.s.agents._d["webhook_rate_per_hour"] = 2
    agent(env, "team/bot", ["bus:read"]); hook(env, rx, "team/bot"); settle(env, "team/bot")
    for i in range(5):
        send(env, "team/bot", subject=f"m{i}")
    r = env.wh.run_once("team/bot")
    assert r["sent"] == 2 and r["limited"] == 3 and len(rx.requests) == 2
    assert env.wh.run_once("team/bot")["sent"] == 0 and len(rx.requests) == 2        # still capped
    env.auth.now = lambda t=env.auth.now: t() + 3700                                 # the hour passes
    assert env.wh.run_once("team/bot")["sent"] == 2 and len(rx.requests) == 4        # deferred events are not lost
    assert [w for w in env.wh.list() if w["handle"] == "team/bot"]


def test_url_and_bearer_never_in_logs_api_responses_audit_or_storage(env, rx, capsys, caplog):
    agent(env, "team/bot", ["bus:read"]); hook(env, rx, "team/bot", hmac_secret=HMAC); settle(env, "team/bot")
    rx.script = [500, 500, 500]
    send(env, "team/bot")
    send(env, "team/bot", subject="second")
    with caplog.at_level("DEBUG"):
        env.wh.run_once("team/bot")
        env.wh.opener = lambda *a: (_ for _ in ()).throw(OSError(f"cannot reach {rx.url} bearer {BEARER}"))
        send(env, "team/bot", subject="third")
        env.wh.run_once("team/bot")
    secrets_ = (rx.url, "SECRETPATH", BEARER, HMAC)
    out = capsys.readouterr()
    text = out.out + out.err + caplog.text
    cli_list = subprocess.run([sys.executable, "-m", "focc_core.cli", "--config", str(env.tmp / "x.toml"), "agent-webhook-list"],
                              capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}).stdout
    api = []
    with TestClient(env.app, follow_redirects=False) as c:
        c.post("/login", data={"handle": "olive", "password": PW})
        api.append(c.get("/api/admin/webhooks").text)
        api.append(c.get("/settings").text)
        api.append(c.get("/api/admin/agents").text)
    with env.auth._c() as c:
        audit = json.dumps([dict(r) for r in c.execute("SELECT * FROM auth_audit")])
        deliveries = json.dumps([dict(r) for r in c.execute("SELECT * FROM webhook_deliveries")])
    raw_db = (env.tmp / "auth.db").read_bytes()
    for needle in secrets_:
        for name, blob in (("logs", text), ("cli", cli_list), ("api", "".join(api)), ("audit", audit), ("deliveries", deliveries)):
            assert needle not in blob, (needle, name)
        assert needle.encode() not in raw_db, needle                                 # encrypted at rest
    assert "error OSError" in deliveries                                             # only the class name is kept


def test_admin_only_configuration_and_inspection(env, rx):
    agent(env, "team/bot", ["bus:read"]); hook(env, rx, "team/bot")
    def login(h):
        c = TestClient(env.app, follow_redirects=False); c.post("/login", data={"handle": h, "password": PW})
        return c, {"X-CSRF-Token": c.get("/api/me").json()["csrf"]}
    with TestClient(env.app):
        admin, ah = login("olive"); core, ch = login("ann"); viewer, vh = login("vic")
        j = admin.get("/api/admin/webhooks").json()
        assert [w["handle"] for w in j["webhooks"]] == ["team/bot"] and j["webhooks"][0]["configured"] is True
        assert set(j["webhooks"][0]) == {"handle", "events", "active", "configured", "dead_letters", "last_delivery", "created_by"}
        assert core.get("/api/admin/webhooks").status_code == 403
        assert viewer.get("/api/admin/webhooks").status_code == 404
        assert core.post("/api/admin/webhooks/dead/1/retry", json={}, headers=ch).status_code == 403
        assert admin.post("/api/admin/webhooks/dead/999/retry", json={}, headers=ah).status_code == 404


def test_configuration_rules(env, rx):
    from focc_core.auth.store import AuthError
    agent(env, "team/bot", ["bus:read"])
    with pytest.raises(AuthError):                                                     # unknown / not active
        env.wh.configure("team/ghost", "https://x.example/h", BEARER, ["message"], "olive")
    code = env.svc.invite("team/pend", ["bus:read"], "olive"); env.svc.enroll_request(code)
    with pytest.raises(AuthError):
        env.wh.configure("team/pend", "https://x.example/h", BEARER, ["message"], "olive")
    for url in ("http://x.example/h", "https://user:pw@x.example/h", "ftp://x.example/h", "https:///nohost"):
        with pytest.raises(AuthError):
            env.wh.configure("team/bot", url, BEARER, ["message"], "olive")
    with pytest.raises(AuthError):
        env.wh.configure("team/bot", "https://x.example/h", "short", ["message"], "olive")
    with pytest.raises(AuthError):
        env.wh.configure("team/bot", "https://x.example/h", BEARER, ["telepathy"], "olive")


def test_revoked_agent_gets_nothing_more(env, rx):
    agent(env, "team/bot", ["bus:read"]); hook(env, rx, "team/bot"); settle(env, "team/bot")
    env.svc.revoke("team/bot", "olive")
    send(env, "team/bot")
    assert env.wh.run_once("team/bot")["sent"] == 0 and rx.requests == []


def test_cli_configures_from_environment_variables_without_echoing_them(env, rx):
    import os
    agent(env, "team/bot", ["bus:read"])
    cfg = env.tmp / "c-os.toml"
    cfg.write_text(f'[paths]\ndata_root = "{env.tmp}"\n')
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("FOCC_", "PYTEST", "BUSD_"))}
    r = subprocess.run([sys.executable, "-m", "focc_core.cli", "--config", str(cfg), "agent-webhook", "team/bot",
                        "--url", rx.url, "--bearer-from-env", "HOOK_BEARER", "--hmac-secret-from-env", "HOOK_HMAC",
                        "--events", "message,mention", "--allow-insecure-http"],
                       capture_output=True, text=True, env={**clean, "HOOK_BEARER": BEARER, "HOOK_HMAC": HMAC})
    assert r.returncode == 0, r.stderr
    for needle in (rx.url, "SECRETPATH", BEARER, HMAC):
        assert needle not in r.stdout + r.stderr
    assert env.wh.list()[0]["events"] == ["mention", "message"]
    r = subprocess.run([sys.executable, "-m", "focc_core.cli", "--config", str(cfg), "agent-webhook", "team/bot", "--url", rx.url,
                        "--bearer-from-env", "NOT_SET", "--allow-insecure-http"], capture_output=True, text=True, env=clean)
    assert r.returncode == 2 and "NOT_SET" in r.stderr


# ---- write-request results (0.8.3) ----------------------------------------------------------------------------
def test_a_resolved_write_request_pushes_its_id_so_a_bot_without_bus_access_can_fetch_the_result(env, rx):
    agent(env, "grok/bot", ["write:request"])                       # no bus:read: it could never read a bus message
    hook(env, rx, "grok/bot", events="write_request")
    settle(env, "grok/bot")
    made = env.svc.writes.create("grok/bot", "token", "create", "page", {"t": 1}, "r")
    assert env.wh.run_once("grok/bot")["sent"] == 0                 # pending and unanswered: nothing to say yet
    env.svc.writes.resolve(made["id"], "accepted", "SECRET-RESULT-TEXT created at /pub/x/", "coordinator")
    assert env.wh.run_once("grok/bot") == {"sent": 1, "dead": 0, "limited": 0}
    body = rx.bodies()[0]
    assert body["event"] == "write_request" and body["request_id"] == made["id"] == body["id"] and body["status"] == "accepted"
    assert body["links"]["write_request_status"] == {"tool": "write_request_status", "arguments": {"id": made["id"]},
                                                     "url": "https://ops.example.org/api/agent/tools/write_request_status"}
    assert "SECRET-RESULT-TEXT" not in json.dumps(body) and "SECRET-RESULT-TEXT" not in rx.requests[0]["body"].decode()
    assert env.wh.run_once("grok/bot")["sent"] == 0                 # not repeated
    other = env.svc.writes.create("grok/bot", "token", "archive", "page", {}, "r", target_id="old")
    env.svc.writes.reply(other["id"], "which one?", "coordinator")  # a question keeps the status, still worth a push
    env.wh.run_once("grok/bot")
    assert [(b["request_id"], b["status"]) for b in rx.bodies()][-1] == (other["id"], "pending")


def test_other_peoples_requests_and_agents_without_write_request_scope_get_nothing(env, rx):
    agent(env, "grok/bot", ["write:request"]); agent(env, "grok/nowrite", ["bus:read"])
    hook(env, rx, "grok/bot", events="write_request"); hook(env, rx, "grok/nowrite", events="write_request")
    settle(env, None)
    made = env.svc.writes.create("someone/else", "token", "create", "page", {}, "r")
    env.svc.writes.resolve(made["id"], "done", "ok", "coordinator")
    mine = env.svc.writes.create("grok/nowrite", "token", "create", "page", {}, "r")
    env.svc.writes.resolve(mine["id"], "done", "ok", "coordinator")
    env.wh.run_once()
    assert [b for b in rx.bodies() if b["event"] == "write_request"] == []


def test_a_message_about_a_write_request_carries_the_request_id_too(env, rx):
    agent(env, "grok/bot", ["bus:read", "write:request"])
    hook(env, rx, "grok/bot", events="message,mention")
    settle(env, "grok/bot")
    made = env.svc.writes.create("grok/bot", "token", "create", "page", {"t": 1}, "r")
    env.svc.writes.resolve(made["id"], "accepted", "done it", "focc/coordinator")      # also tells the requester on the bus
    env.wh.run_once("grok/bot")
    msgs = [b for b in rx.bodies() if b["event"] in ("message", "mention")]
    assert msgs and msgs[0]["request_id"] == made["id"] and "done it" not in json.dumps(msgs[0])


def test_events_can_be_changed_without_seeing_or_re_entering_the_secrets(env, rx):
    agent(env, "grok/bot", ["bus:read", "write:request"])
    hook(env, rx, "grok/bot", events="message", hmac_secret=HMAC)
    env.wh.set_events("grok/bot", ["message", "write_request"], "olive")
    assert env.wh.list()[0]["events"] == ["message", "write_request"]
    settle(env, "grok/bot")
    made = env.svc.writes.create("grok/bot", "token", "create", "page", {}, "r")
    env.svc.writes.resolve(made["id"], "done", "ok", "coordinator")
    env.wh.run_once("grok/bot")
    wr = [r for r in rx.requests if json.loads(r["body"])["event"] == "write_request"]
    assert wr and wr[0]["headers"]["authorization"] == f"Bearer {BEARER}" and "x-focc-signature" in wr[0]["headers"]
    from focc_core.auth.store import AuthError
    with pytest.raises(AuthError):
        env.wh.set_events("grok/bot", ["telepathy"], "olive")
    with pytest.raises(AuthError):
        env.wh.set_events("nobody/here", ["message"], "olive")
