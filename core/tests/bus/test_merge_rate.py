import sqlite3
import pytest

from tests.bus.test_api import client, _reg  # noqa: F401


@pytest.fixture
def pair(client):
    _reg(client, "pf/cron", "pf", "cron")
    _reg(client, "cos/x", "cos", "x")
    _reg(client, "other/y", "other", "y")
    from focc_core.bus import app as appmod
    appmod._SEND_TIMES.clear()
    return client


def _send(c, subject="PF night heartbeat 12", body="b", frm="pf/cron", to=("cos/x",), **kw):
    return c.post("/send", json={"from": frm, "to": list(to), "subject": subject, "body": body, **kw})


def _unread(c, h="cos/x"):
    return len(c.get("/inbox", params={"handle": h}).json()["messages"])


def test_merge_happens_and_unread_not_raised(pair):
    a = _send(pair, "PF night heartbeat 12", "ok at 01:02").json()
    assert "merged" not in a
    r = _send(pair, "pf  NIGHT heartbeat 99", "OK  at 03:04")
    assert r.status_code == 200
    j = r.json()
    assert j == {"id": a["id"], "merged": True, "repeat_count": 2}
    assert _unread(pair) == 1
    m = pair.get("/inbox", params={"handle": "cos/x"}).json()["messages"][0]
    assert m["body"].startswith("[merged x2; latest at ") and m["body"].endswith("\nOK  at 03:04")
    assert _send(pair, "PF night heartbeat 5", "ok at 5:6").json()["repeat_count"] == 3


def test_no_merge_after_read(pair):
    a = _send(pair).json()
    pair.post("/read", json={"handle": "cos/x", "ids": [a["id"]]})
    b = _send(pair).json()
    assert b["id"] != a["id"] and "merged" not in b


def test_no_merge_different_subject_recipients_or_empty(pair):
    a = _send(pair, "alpha").json()
    assert _send(pair, "beta").json()["id"] != a["id"]
    assert _send(pair, "alpha", to=("cos/x", "other/y")).json()["id"] != a["id"]
    e1 = _send(pair, "", "x").json()
    e2 = _send(pair, "", "y").json()
    assert e1["id"] != e2["id"]


def test_no_merge_outside_window(pair, monkeypatch):
    a = _send(pair).json()
    from focc_core.bus import db
    c = db.connect()
    c.execute("UPDATE messages SET created='2000-01-01T00:00:00+00:00' WHERE id=?", (a["id"],))
    c.commit(); c.close()
    assert _send(pair).json()["id"] != a["id"]


def test_coordinator_exempt_from_merge_and_rate(pair, monkeypatch):
    from focc_core.bus import db, directory
    c = db.connect(); directory.set_coordinator(c, handle="pf/cron", value=True); c.close()
    monkeypatch.setenv("BUSD_SEND_RATE_PER_HOUR", "2")
    ids = {_send(pair, "same").json()["id"] for _ in range(4)}
    assert len(ids) == 4


def test_rate_limit_429_and_log(pair, monkeypatch, tmp_path):
    from focc_core.bus import app as appmod
    log = tmp_path / "a.log"
    monkeypatch.setattr(appmod, "AGENT_AUTH_LOG", str(log))
    monkeypatch.setenv("BUSD_SEND_RATE_PER_HOUR", "3")
    for i in range(3):
        assert _send(pair, f"s{i}x{'a'*i}").status_code == 200
    # merges do not count: still allowed
    assert _send(pair, "s0x").status_code == 200
    r = _send(pair, "brand new")
    assert r.status_code == 429
    j = r.json()
    assert j["detail"] == "rate limited" and j["retry_after"] > 0
    assert "RATE-LIMITED" in log.read_text()
    assert _send(pair, "brand new", frm="cos/x", to=("pf/cron",)).status_code == 200


def test_migration_idempotent(tmp_path):
    from focc_core.bus import db
    c = db.connect(str(tmp_path / "m.db"))
    db.init_db(c); db.init_db(c)
    cols = [r["name"] for r in c.execute("PRAGMA table_info(messages)")]
    assert cols.count("repeat_count") == 1 and cols.count("last_repeat_at") == 1


def test_kind_validation_and_inbox_filter(pair):
    assert _send(pair, "x", kind="bogus").status_code == 422
    a = _send(pair, "ask one").json()["id"]
    f = _send(pair, "fyi one", kind="fyi").json()["id"]
    b = _send(pair, "bc one", kind="broadcast").json()["id"]
    msgs = pair.get("/inbox", params={"handle": "cos/x"}).json()["messages"]
    assert {m["id"]: m["kind"] for m in msgs} == {a: "ask", f: "fyi", b: "broadcast"}
    only = pair.get("/inbox", params={"handle": "cos/x", "kind": "fyi"}).json()["messages"]
    assert [m["id"] for m in only] == [f]
    assert pair.get("/inbox", params={"handle": "cos/x", "kind": "zzz"}).status_code == 422


def test_kind_default_is_ask_and_no_cross_kind_merge(pair):
    a = _send(pair, "same").json()["id"]
    f = _send(pair, "same", kind="fyi").json()
    assert f["id"] != a and "merged" not in f


def test_fyi_excluded_from_wake_count(pair):
    import anyio
    _send(pair, "just fyi", kind="fyi")
    r = pair.get("/inbox/stream", params={"handle": "cos/x", "max_wait": 0, "poll": 0.1})
    assert r.json() == {"unread": 0}
    _send(pair, "real ask")
    assert pair.get("/inbox/stream", params={"handle": "cos/x", "max_wait": 0}).json() == {"unread": 1}
    _send(pair, "bc", kind="broadcast")
    assert pair.get("/inbox/stream", params={"handle": "cos/x", "max_wait": 0}).json() == {"unread": 2}


def test_kind_migration_idempotent_on_legacy_table(tmp_path):
    from focc_core.bus import db
    c = db.connect(str(tmp_path / "old.db"))
    c.execute("CREATE TABLE messages (id TEXT PRIMARY KEY, created TEXT NOT NULL, from_handle TEXT NOT NULL,"
              " to_handles TEXT NOT NULL, cc_handles TEXT NOT NULL DEFAULT '[]', subject TEXT, body TEXT,"
              " in_reply_to TEXT, project TEXT, perspective TEXT)")
    c.execute("INSERT INTO messages (id,created,from_handle,to_handles) VALUES ('a','t','f','[]')")
    c.commit()
    db.init_db(c); db.init_db(c)
    r = c.execute("SELECT kind, repeat_count, to_all FROM messages").fetchall()
    assert [tuple(x) for x in r] == [("ask", 1, 0)]


def test_same_subject_different_body_not_merged(pair):
    a = _send(pair, "round E3 result", "E3 passed with 12 cases").json()
    b = _send(pair, "round E4 result", "E4 failed: timeout").json()
    assert "merged" not in b and b["id"] != a["id"]
    assert _unread(pair) == 2
    bodies = {m["body"] for m in pair.get("/inbox", params={"handle": "cos/x"}).json()["messages"]}
    assert bodies == {"E3 passed with 12 cases", "E4 failed: timeout"}
