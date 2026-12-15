"""bus:observe: metadata only. No message body may ever appear in either view."""
import json
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from focc_core.bus import directory, mailbox, observe
from tests.bus.test_api import client, _reg  # noqa: F401

SECRET = "observe-secret"
BODY = "TOP-SECRET-BODY-TEXT-9f3a"
A, B = "acme/alpha", "acme/beta"


def _world(conn):
    for h in (A, B):
        ns, _, nm = h.partition("/")
        directory.register(conn, handle=h, project=ns, perspective=nm)
        directory.set_enabled(conn, handle=h, enabled=True)
    for h in (A, B):
        directory.set_groups(conn, handle=h, groups=["ops"])
    mid = mailbox.send(conn, frm=A, to=[B], cc=[], subject="status please", body=BODY, kind="ask")
    mailbox.send(conn, frm=B, to=[A], cc=[], subject="re: status", body=BODY + " reply", in_reply_to=mid, kind="fyi")
    return mid


def test_sessions_reports_activity_without_content(conn):
    _world(conn)
    rows = {r["handle"]: r for r in observe.sessions(conn)}
    assert rows[A]["groups"] == ["ops"] and rows[A]["enabled"] is True
    assert rows[A]["sent_24h"] == 1 and rows[A]["unread"] == 1 and rows[B]["unread"] == 1
    assert rows[A]["last_seen"]
    assert BODY not in json.dumps(rows)


def test_sent_24h_ignores_older_messages(conn):
    _world(conn)
    later = datetime.now(timezone.utc) + timedelta(hours=25)
    assert {r["handle"]: r["sent_24h"] for r in observe.sessions(conn, now=later)} == {A: 0, B: 0}


def test_traffic_is_metadata_only_and_filterable(conn):
    mid = _world(conn)
    msgs = observe.traffic(conn)
    assert len(msgs) == 2 and BODY not in json.dumps(msgs)
    assert all("body" not in m for m in msgs)
    first = next(m for m in msgs if m["id"] == mid)
    assert first["from"] == A and first["to"] == [B] and first["kind"] == "ask" and first["subject"] == "status please"
    assert first["receipts"] == [{"handle": B, "role": "to", "state": "unread"}]
    assert next(m for m in msgs if m["in_reply_to"] == mid)["from"] == B
    assert len(observe.traffic(conn, handle=A)) == 2
    assert observe.traffic(conn, handle="acme/nobody") == []
    assert observe.traffic(conn, since="2999-01-01T00:00:00+00:00") == []
    assert len(observe.traffic(conn, limit=1)) == 1
    assert len(observe.traffic(conn, limit=10_000)) == 2          # clamped to the max, not an error


def test_http_routes_need_the_desk_secret_and_leak_no_body(client, tmp_path, monkeypatch):
    from focc_core.bus import app as appmod
    sf = tmp_path / "desk-secret"
    sf.write_text(SECRET + "\n")
    monkeypatch.setenv("BUSD_DESK_SECRET", str(sf))
    conn = appmod._conn()
    _world(conn)
    conn.close()
    loop = TestClient(appmod.app, base_url="http://testserver", client=("127.0.0.1", 5000))
    for path in ("/desk/observe/sessions", "/desk/observe/traffic"):
        assert loop.get(path).status_code == 403
        assert client.get(path, headers={"X-Desk-Secret": SECRET}).status_code == 403     # not loopback
        r = loop.get(path, headers={"X-Desk-Secret": SECRET})
        assert r.status_code == 200 and BODY not in r.text
