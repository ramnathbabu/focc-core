"""Server-side watcher staleness: what the server itself observed on each watch token's event stream."""
import json

from fastapi.testclient import TestClient

from focc_core import cli

from .test_agent_rest_events_runner import agent, bearer, env, events  # noqa: F401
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
        toks = {h: watch(env, h) for h in ("team/fresh", "team/old", "team/never", "team/revoked")}
        t0 = env.auth.now()
        env.auth.now = lambda: t0 - 3 * 3600
        events(c, toks["team/old"])
        env.auth.now = lambda: t0 + 19 * 60
        events(c, toks["team/fresh"])
        env.auth.now = lambda: t0 + 20 * 60              # twenty minutes on; "never" has had a token that long too
        stale = env.auth.watch_stale(15 * 60)
        assert {r["handle"] for r in stale} == {"team/old", "team/never", "team/revoked"}
        assert stale[0]["handle"] == "team/old" and stale[0]["never"] is False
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
