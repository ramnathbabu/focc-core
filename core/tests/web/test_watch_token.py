"""Watch tokens: a second credential for one active agent, good for GET /api/agent/events and nothing else."""
import json
import os
import stat
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from focc_core.auth.store import AuthError

from .test_agent_rest_events_runner import HDR, agent, bearer, env, events  # noqa: F401


def watch(env, handle):
    return env.auth.watch_issue(handle, "test")


def test_watch_token_streams_message_events_for_its_parent(env):
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/w", ["bus:read", "bus:write", "desk:file"])
        fw = watch(env, "team/w")
        assert fw.startswith("fw_")
        from focc_core.bus import directory, mailbox
        conn = env.service._bus_conn()
        try:
            directory.register(conn, handle=env.s.handles.coordinator, project="ops", perspective="coordinator",
                               launch_dir="-", work_dir="-", machine="t", actor="t", claim=None)
            directory.set_coordinator(conn, handle=env.s.handles.coordinator, value=True)
            sent = {mailbox.send(conn, frm=env.s.handles.coordinator, to=["team/w"], cc=[], subject="hello", body="SECRET BODY"),
                    mailbox.send(conn, frm=env.s.handles.coordinator, to=["team/w"], cc=[], subject="ping @team/w", body="b")}
        finally:
            conn.close()
        ev = events(c, fw)
        assert {d["id"] for k, d in ev if k in ("message", "mention")} == sent
        assert {k for k, _ in ev} == {"message", "mention"}
        assert "SECRET BODY" not in json.dumps(ev)
        assert all(d["handle"] == "team/w" and d["backlog"] is True for _, d in ev)
        assert all("body" not in d for _, d in ev)
        # it reads the bus db directly; it never sends the parent's bus token
        assert not any("X-Bus-Auth" in h for _, _, h, _ in env.bus.calls)


def test_watch_events_are_parent_scopes_intersected_with_wake_kinds(env):
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/rq", ["write:request", "bus:read"])
        assert {k for k, _ in events(c, watch(env, "team/rq"))} <= {"message", "mention"}
        agent(env, "team/none", ["pub:read"])
        fw = watch(env, "team/none")
        assert c.get("/api/agent/events?once=1", headers=bearer(fw)).status_code == 403


def test_watch_token_refused_everywhere_else(env):
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/all", ["bus:read", "bus:write", "desk:read", "desk:file", "pub:read", "pub:write"])
        h = bearer(watch(env, "team/all"))
        assert c.get("/api/agent/tools", headers=h).status_code == 401
        for tool in ("bus_inbox", "bus_send", "desk_queue", "agent_status", "pub_list"):
            assert c.post(f"/api/agent/tools/{tool}", headers=h, json={}).status_code == 401, tool
        r = c.post("/mcp", headers={**HDR, **h}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r.status_code in (401, 403)
        for path in ("/api/desk.json", "/api/me", "/pub/", "/api/admin/users", "/desk"):
            assert c.get(path, headers=h).status_code in (401, 403), path
        assert c.post("/api/desk/act", headers=h, json={}).status_code in (401, 403)
        assert not any(x[1].endswith("/send") for x in env.bus.calls)


def test_revoking_the_parent_kills_the_watch_token(env):
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/p", ["bus:read"])
        fw = watch(env, "team/p")
        assert c.get("/api/agent/events?once=1", headers=bearer(fw)).status_code == 200
        env.service.revoke("team/p", "olive")
        assert c.get("/api/agent/events?once=1", headers=bearer(fw)).status_code == 401
        assert not env.auth.watch_exists("team/p")
        # a re-provisioned agent does not resurrect the old token
        agent(env, "team/p", ["bus:read"])
        assert c.get("/api/agent/events?once=1", headers=bearer(fw)).status_code == 401
        assert watch(env, "team/p") != fw


def test_revoking_the_watch_token_leaves_the_parent_working(env):
    with TestClient(env.app, follow_redirects=False) as c:
        tok = agent(env, "team/q", ["bus:read"])
        fw = watch(env, "team/q")
        assert env.auth.watch_revoke("team/q", "olive") is True
        assert c.get("/api/agent/events?once=1", headers=bearer(fw)).status_code == 401
        assert c.get("/api/agent/events?once=1", headers=bearer(tok)).status_code == 200
        assert c.post("/api/agent/tools/bus_inbox", headers=bearer(tok), json={"view": "count"}).status_code == 200


def test_open_stream_ends_with_revoked_error(env):
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/s", ["bus:read"])
        fw = watch(env, "team/s")
        real = env.auth.watch_agent
        calls = {"n": 0}

        def flaky(raw):
            calls["n"] += 1
            return real(raw) if calls["n"] == 1 else None      # valid at connect, revoked by the first re-check
        env.auth.watch_agent = flaky
        r = c.get("/api/agent/events?wait=5&poll=0.2", headers=bearer(fw))
        assert "token revoked" in r.text


def test_one_live_watch_token_per_handle_and_only_for_active_agents(env):
    agent(env, "team/o", ["bus:read"])
    watch(env, "team/o")
    with pytest.raises(AuthError):
        watch(env, "team/o")
    env.auth.watch_revoke("team/o", "olive")
    watch(env, "team/o")
    agent(env, "team/pend", ["bus:read"], approve=False)
    with pytest.raises(AuthError):
        watch(env, "team/pend")
    with pytest.raises(AuthError):
        watch(env, "team/nobody")


def test_only_a_hash_is_stored_and_audited(env):
    agent(env, "team/h", ["bus:read"])
    fw = watch(env, "team/h")
    with env.auth._c() as c:
        dump = json.dumps([tuple(r) for r in c.execute("SELECT * FROM watch_tokens")]
                          + [tuple(r) for r in c.execute("SELECT * FROM auth_audit")])
        events_ = [r["event"] for r in c.execute("SELECT event FROM auth_audit")]
    assert fw not in dump and fw[3:] not in dump
    assert "watch-issue" in events_
    env.auth.watch_revoke("team/h", "olive")
    with env.auth._c() as c:
        assert "watch-revoke" in [r["event"] for r in c.execute("SELECT event FROM auth_audit")]


# ---- CLI ------------------------------------------------------------------------------------------------
def cli(cfg, *args):
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("FOCC_", "PYTEST"))}
    return subprocess.run([sys.executable, "-m", "focc_core.cli", "--config", str(cfg), *args],
                          capture_output=True, text=True, env=clean)


def test_cli_issues_to_a_private_file_and_never_prints_the_token(tmp_path):
    cfg = tmp_path / "t-os.toml"
    cfg.write_text(f'[paths]\ndata_root = "{tmp_path / "data"}"\n')
    assert cli(cfg, "init").returncode == 0
    r = cli(cfg, "agent-provision", "team/c", "--scopes", "bus:read", "--token-file", str(tmp_path / "agent.tok"))
    assert r.returncode == 0, r.stderr
    tf = tmp_path / "w" / "watch.tok"
    r = cli(cfg, "agent-watch-token", "team/c", "--token-file", str(tf))
    assert r.returncode == 0, r.stderr
    tok = tf.read_text().strip()
    assert tok.startswith("fw_") and stat.S_IMODE(tf.stat().st_mode) == 0o600
    assert tok not in r.stdout + r.stderr
    again = cli(cfg, "agent-watch-token", "team/c", "--token-file", str(tmp_path / "w2.tok"))
    assert again.returncode == 2 and "revoke it first" in again.stderr and not (tmp_path / "w2.tok").exists()
    assert cli(cfg, "agent-watch-token", "team/c", "--token-file", str(tf)).returncode == 2       # no overwrite
    ls = cli(cfg, "agent-list")
    assert "watch-token" in ls.stdout and tok not in ls.stdout + ls.stderr
    assert cli(cfg, "agent-watch-revoke", "team/c").stdout.strip() == "revoked"
    assert "watch-token" not in cli(cfg, "agent-list").stdout
    assert cli(cfg, "agent-watch-token", "team/none", "--token-file", str(tmp_path / "x.tok")).returncode == 2
