"""Server-side watcher staleness: what the server itself observed on each watch token's event stream."""
import json

from fastapi.testclient import TestClient

from focc_core import cli

from .test_agent_rest_events_runner import agent, bearer, env, events, server  # noqa: F401
from .test_watch_token import watch


def test_event_stream_connect_marks_the_watcher_seen_and_fresh(env):
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/a", ["bus:read"])
        fw = watch(env, "team/a")
        assert env.auth.watch_seen("team/a") is None
        events(c, fw)
        assert env.auth.watch_seen("team/a") is not None
        assert env.auth.watch_stale(900) == []


def test_agent_token_streams_do_not_count_as_a_watcher(env):
    with TestClient(env.app, follow_redirects=False) as c:
        tok = agent(env, "team/a", ["bus:read"])
        watch(env, "team/a")
        events(c, tok)
        assert env.auth.watch_seen("team/a") is None


def test_stale_lists_silent_and_never_connected_watchers_oldest_first(env):
    with TestClient(env.app, follow_redirects=False) as c:
        for h in ("team/fresh", "team/old", "team/never", "team/nowatch", "team/revoked"):
            agent(env, h, ["bus:read"])
        t0 = env.auth.now()
        env.auth.now = lambda: t0 - 4 * 3600               # the tokens are four hours old
        toks = {h: watch(env, h) for h in ("team/fresh", "team/old", "team/never", "team/revoked")}
        env.auth.now = lambda: t0 - 3 * 3600
        events(c, toks["team/old"])
        env.auth.now = lambda: t0 + 19 * 60
        events(c, toks["team/fresh"])
        env.auth.now = lambda: t0 + 20 * 60              # twenty minutes on; "never" has had a token that long too
        stale = env.auth.watch_stale(15 * 60)
        assert {r["handle"] for r in stale} == {"team/old", "team/never", "team/revoked"}
        assert stale[0]["handle"] == "team/never"                  # the longest silence first
        assert {r["handle"]: r["never"] for r in stale}["team/old"] is False
        assert {r["handle"]: r["never"] for r in stale}["team/never"] is True
        env.auth.watch_revoke("team/revoked", "t")
        env.service.revoke("team/never", "olive")
        assert {r["handle"] for r in env.auth.watch_stale(15 * 60)} == {"team/old"}
        assert env.auth.watch_stale(6 * 3600) == []


def test_a_brand_new_token_is_not_stale_yet(env):
    agent(env, "team/a", ["bus:read"])
    watch(env, "team/a")
    assert env.auth.watch_stale(900) == []


def test_fyi_kind_is_carried_on_the_event(env):
    from focc_core.bus import directory, mailbox
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/w", ["bus:read"])
        fw = watch(env, "team/w")
        conn = env.service._bus_conn()
        try:
            directory.register(conn, handle=env.s.handles.coordinator, project="ops", perspective="coordinator",
                               launch_dir="-", work_dir="-", machine="t", actor="t", claim=None)
            directory.set_coordinator(conn, handle=env.s.handles.coordinator, value=True)
            fyi = mailbox.send(conn, frm=env.s.handles.coordinator, to=["team/w"], cc=[], subject="just so you know", body="b", kind="fyi")
            ask = mailbox.send(conn, frm=env.s.handles.coordinator, to=["team/w"], cc=[], subject="please", body="b")
        finally:
            conn.close()
        kinds = {d["id"]: d.get("kind") for _, d in events(c, fw)}
        assert kinds[fyi] == "fyi" and kinds[ask] == "ask"


def test_cli_watch_stale_lists_and_sets_exit_code(tmp_path, capsys):
    cfg = tmp_path / "t-os.toml"
    cfg.write_text(f'[paths]\ndata_root = "{tmp_path / "data"}"\n')
    assert cli.main(["--config", str(cfg), "init"]) == 0
    assert cli.main(["--config", str(cfg), "watch-stale", "--max-age", "15m"]) == 0
    assert "within 15m" in capsys.readouterr().out
    assert cli.main(["--config", str(cfg), "watch-stale", "--max-age", "bogus"]) == 2


def test_parse_age():
    assert cli.parse_age("90s") == 90 and cli.parse_age("15m") == 900 and cli.parse_age("2h") == 7200 and cli.parse_age("1d") == 86400


def test_cli_watch_stale_exit_1_and_json_when_a_watcher_is_silent(env, monkeypatch, capsys):
    agent(env, "team/a", ["bus:read"])
    watch(env, "team/a")
    t0 = env.auth.now()
    env.auth.now = lambda: t0 + 3600
    monkeypatch.setattr(cli, "_auth", lambda s: env.auth)
    ns = type("A", (), {"max_age": "15m", "json": False})
    assert cli.cmd_watch_stale(env.s, ns) == 1
    out = capsys.readouterr().out
    assert "team/a" in out and "never connected" in out
    ns.json = True
    assert cli.cmd_watch_stale(env.s, ns) == 1
    assert json.loads(capsys.readouterr().out)[0]["handle"] == "team/a"


def test_rotating_the_watch_token_forgets_the_old_sighting(env):
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/a", ["bus:read"])
        events(c, watch(env, "team/a"))
        assert env.auth.watch_seen("team/a") is not None
        env.auth.watch_revoke("team/a", "t")
        assert env.auth.watch_seen("team/a") is None
        t0 = env.auth.now()
        watch(env, "team/a")
        env.auth.now = lambda: t0 + 3600
        assert [r["handle"] for r in env.auth.watch_stale(900)] == ["team/a"]
        assert env.auth.watch_stale(900)[0]["never"] is True


def test_a_sighting_older_than_the_token_counts_as_never(env):
    agent(env, "team/a", ["bus:read"])
    watch(env, "team/a")
    with env.auth._c() as c:                                    # a leftover row from before the token existed
        c.execute("INSERT INTO watch_seen(handle,connected_at,beat_at) VALUES ('team/a',1,1)")
    t0 = env.auth.now()
    env.auth.now = lambda: t0 + 3600
    assert env.auth.watch_stale(900)[0]["never"] is True


def test_a_locked_database_does_not_end_the_stream(env, monkeypatch):
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/a", ["bus:read"])
        fw = watch(env, "team/a")

        def boom(*a, **k):
            raise __import__("sqlite3").OperationalError("database is locked")
        monkeypatch.setattr(env.auth, "watch_touch", boom)
        assert c.get("/api/agent/events?once=1", headers=bearer(fw)).status_code == 200


def test_keepalive_sightings_are_throttled(env, monkeypatch):
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/a", ["bus:read"])
        fw = watch(env, "team/a")
        calls = []
        real = env.auth.watch_touch
        monkeypatch.setattr(env.auth, "watch_touch", lambda h, connected=False: (calls.append(connected), real(h, connected)))
        r = c.get("/api/agent/events?wait=3&poll=0.2", headers=bearer(fw))
        assert r.status_code == 200
        assert calls == [True]                                  # the connect counts; the keep-alives inside a minute write nothing


# ---- resume point: answers and write requests that changed between two --once runs are not lost

def _set_asks(env, monkeypatch, rows):
    from focc_core import agent_events
    monkeypatch.setattr(agent_events.DbSource, "asks", lambda self: rows)


def test_answer_between_runs_is_replayed_from_the_resume_point(env, monkeypatch):
    with TestClient(env.app, follow_redirects=False) as c:
        agent(env, "team/w", ["bus:read", "desk:file"])
        fw = watch(env, "team/w")
        row = {"ask_id": "a1", "title": "Pick", "state": "answered", "answer": {"option": "A"}, "updated_at": "2026-12-25T10:00:30+00:00"}
        _set_asks(env, monkeypatch, [row])
        base = int(__import__("datetime").datetime.fromisoformat(row["updated_at"]).timestamp())
        assert [k for k, _ in events(c, fw)] == []                       # no resume point: old answers are not replayed
        got = events(c, fw, f"once=1&since={base - 5}")
        assert [(k, d["id"], d["at"]) for k, d in got] == [("answer", "a1", str(base))]
        assert events(c, fw, f"once=1&since={base}") == []               # already past it
        row["state"] = "open"
        assert events(c, fw, f"once=1&since={base - 5}") == []           # an open card is not an answer


def test_write_request_between_runs_is_replayed_from_the_resume_point(env, monkeypatch):
    with TestClient(env.app, follow_redirects=False) as c:
        tok = agent(env, "team/w", ["bus:read", "write:request"])
        from focc_core import agent_events
        rows = [{"id": "r1", "status": "approved", "updated_at": 5000.4, "op": "x", "target_kind": "k", "target_id": "t", "reply": None}]
        monkeypatch.setattr(agent_events.HttpSource, "requests", lambda self: rows)
        assert [k for k, _ in events(c, tok) if k == "write_request"] == []
        got = [d for k, d in events(c, tok, "once=1&since=4000") if k == "write_request"]
        assert len(got) == 1 and got[0]["request_id"] == "r1" and got[0]["at"] == "5001"
        assert [k for k, _ in events(c, tok, "once=1&since=5001") if k == "write_request"] == []


def test_script_against_a_real_server_an_answer_between_two_runs_wakes_the_second(server, monkeypatch, tmp_path):
    """End to end: run 1 wakes on a message, an answer lands while the agent is busy, run 2 must exit 0 at once."""
    import subprocess, shutil, time as _t
    from pathlib import Path
    from focc_core import agent_events
    from focc_core.bus import directory, mailbox
    if not shutil.which("curl"):
        import pytest; pytest.skip("needs curl")
    env = server
    agent(env, "team/w", ["bus:read", "desk:file"])
    fw = watch(env, "team/w")
    tf = tmp_path / "w.tok"; tf.write_text(fw + "\n")
    script = Path(__file__).resolve().parents[2] / "scripts" / "focc-watch"
    hb = tmp_path / "st" / "hb"
    rows = []
    monkeypatch.setattr(agent_events.DbSource, "asks", lambda self: rows)
    conn = env.service._bus_conn()
    try:
        directory.register(conn, handle=env.s.handles.coordinator, project="ops", perspective="coordinator",
                           launch_dir="-", work_dir="-", machine="t", actor="t", claim=None)
        directory.set_coordinator(conn, handle=env.s.handles.coordinator, value=True)
        mid = mailbox.send(conn, frm=env.s.handles.coordinator, to=["team/w"], cc=[], subject="work", body="b")
    finally:
        conn.close()

    def run_once(timeout=20):
        t0 = _t.monotonic()
        r = subprocess.run(["sh", str(script), "--once", "--url", env.url, "--token-file", str(tf), "--heartbeat-file", str(hb)],
                           capture_output=True, text=True, timeout=timeout)
        return r, _t.monotonic() - t0

    r1, _ = run_once()
    assert r1.returncode == 0 and f"id={mid}" in r1.stdout
    conn = env.service._bus_conn()
    try:
        conn.execute("UPDATE receipts SET state='done' WHERE msg_id=?", (mid,)); conn.commit()      # the agent handled it
    finally:
        conn.close()
    _t.sleep(1.2)
    rows.append({"ask_id": "a1", "title": "Pick", "state": "answered", "answer": {"option": "A"},
                 "updated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(timespec="seconds")})
    r2, took = run_once()
    assert r2.returncode == 0 and r2.stdout.splitlines() == ["FOCC answer from=desk subject=Pick id=a1"] and took < 8
