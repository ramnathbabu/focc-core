from datetime import datetime, timedelta, timezone

from tests.bus.test_api import client, _reg  # noqa: F401
from tests.bus.test_xbusauth import auth, _xba  # noqa: F401


def _row(client, handle):
    rows = client.get("/directory").json()["perspectives"]
    return next(r for r in rows if r["handle"] == handle)


def _age(handle, col, minutes):
    from focc_core.bus import db
    c = db.connect()
    ts = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    c.execute(f"UPDATE perspectives SET {col}=? WHERE handle=?", (ts, handle))
    c.commit(); c.close()


def test_new_row_is_stale_without_session(client):
    _reg(client, "p/a", "p", "a")
    r = _row(client, "p/a")
    assert r["liveness"] == "stale"
    assert r["last_session_seen"] is None and r["last_cron_seen"] is None


def test_heartbeat_default_is_session(client):
    _reg(client, "p/a", "p", "a")
    assert client.post("/heartbeat", json={"handle": "p/a"}).status_code == 200
    r = _row(client, "p/a")
    assert r["liveness"] == "live" and r["last_session_seen"]


def test_cron_heartbeat_is_cron_only_and_not_live_only(client):
    _reg(client, "p/a", "p", "a")
    client.post("/heartbeat", json={"handle": "p/a", "source": "cron"})
    r = _row(client, "p/a")
    assert r["liveness"] == "cron-only" and r["last_cron_seen"] and r["last_session_seen"] is None
    assert r["live"] is True  # last_seen still bumped (delivery unchanged)
    live = client.get("/directory", params={"live_only": True}).json()["perspectives"]
    assert [x["handle"] for x in live] == []


def test_session_outside_window_goes_stale_or_cron_only(client):
    _reg(client, "p/a", "p", "a")
    client.post("/heartbeat", json={"handle": "p/a"})
    _age("p/a", "last_session_seen", 120)
    assert _row(client, "p/a")["liveness"] == "stale"
    client.post("/heartbeat", json={"handle": "p/a", "source": "cron"})
    assert _row(client, "p/a")["liveness"] == "cron-only"


def test_unknown_source_422(client):
    _reg(client, "p/a", "p", "a")
    assert client.post("/heartbeat", json={"handle": "p/a", "source": "bogus"}).status_code == 422


def test_signed_reads_count_as_session(auth, client):
    appmod, _ = auth
    me = _xba("hashed/agent", "h-token")
    calls = [
        ("get", "/inbox", {"params": {"handle": "hashed/agent"}}),
        ("get", "/inbox/stream", {"params": {"handle": "hashed/agent", "max_wait": 0, "poll": 0.01}}),
        ("post", "/read", {"json": {"handle": "hashed/agent", "ids": []}}),
        ("post", "/send", {"json": {"from": "hashed/agent", "to": ["hashed/agent"], "subject": "s", "body": "b"}}),
    ]
    for method, path, kw in calls:
        _age("hashed/agent", "last_session_seen", 600)
        assert getattr(client, method)(path, headers=me, **kw).status_code == 200, path
        assert _row(client, "hashed/agent")["liveness"] == "live", path


def test_unsigned_read_does_not_count_as_session(auth, client):
    client.get("/inbox", params={"handle": "plain/agent"})
    client.get("/inbox/stream", params={"handle": "plain/agent", "max_wait": 0, "poll": 0.01})
    r = _row(client, "plain/agent")
    assert r["last_session_seen"] is None and r["liveness"] == "stale"


def test_migration_idempotent_adds_columns(tmp_path):
    from focc_core.bus import db
    c = db.connect(str(tmp_path / "m.db"))
    c.executescript("CREATE TABLE perspectives (handle TEXT PRIMARY KEY, project TEXT, perspective TEXT, "
                    "registered_at TEXT, last_seen TEXT);")
    db.init_db(c); db.init_db(c)
    cols = {r["name"] for r in c.execute("PRAGMA table_info(perspectives)")}
    assert {"last_session_seen", "last_cron_seen"} <= cols
