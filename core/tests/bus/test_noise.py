"""observe.noise and GET /desk/observe/noise: who sends, who gets woken. Metadata only."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from focc_core.bus import asks, directory, mailbox, observe
from tests.bus.test_api import client  # noqa: F401
from tests.bus.test_asks import GOOD

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
SECRET, BODY = "noise-secret", "TOP-SECRET-BODY-7c1d"
A, B, C = "acme/alpha", "acme/beta", "acme/gamma"


def _reg(conn, *handles):
    for h in handles:
        directory.register(conn, handle=h, project="acme", perspective=h.split("/")[1])
        directory.set_enabled(conn, h, True)
        directory.set_groups(conn, handle=h, groups=["ops"])


def _send(conn, frm, to, kind="ask", ago=0, subject="s", cc=()):
    return mailbox.send(conn, frm=frm, to=list(to), cc=list(cc), subject=subject, body=BODY, kind=kind, now=NOW - timedelta(days=ago))


def _card(conn, frm, ago=0):
    rec, _ = asks.create(conn, frm, GOOD)
    conn.execute("UPDATE asks SET created_at=? WHERE ask_id=?", ((NOW - timedelta(days=ago)).isoformat(timespec="seconds"), rec["ask_id"]))
    conn.commit()


def _cell(d, handle, ago=0):
    a = next(x for x in d["agents"] if x["handle"] == handle)
    c = next(x for x in a["days"] if x["date"] == (NOW - timedelta(days=ago)).date().isoformat())
    return c["sent"], c["woken"], c["cards_filed"]


@pytest.fixture
def world(conn):
    _reg(conn, A, B, C)
    _send(conn, A, [B], cc=[C])                      # an ask wakes To and Cc alike
    _send(conn, A, [B, C], kind="broadcast")
    _send(conn, A, [B], kind="fyi")
    _send(conn, B, [A], ago=2)
    _send(conn, C, [A], ago=7)                       # just outside a 7-day window
    _card(conn, B)
    _card(conn, B, ago=2)
    _card(conn, C, ago=7)
    return conn


def test_noise_counts_sent_woken_cards_per_day(world):
    d = observe.noise(world, now=NOW)
    assert d["days"] == [(NOW - timedelta(days=i)).date().isoformat() for i in range(6, -1, -1)]
    assert all([x["date"] for x in a["days"]] == d["days"] for a in d["agents"])
    assert _cell(d, A) == (3, 0, 0) and _cell(d, A, 2) == (0, 1, 0)
    assert _cell(d, B) == (0, 2, 1) and _cell(d, B, 2) == (1, 0, 1)
    assert _cell(d, C) == (0, 2, 0)
    assert next(a for a in d["agents"] if a["handle"] == B)["totals"] == {"sent": 1, "repeats": 0, "woken": 2, "cards_filed": 2}
    assert _cell(observe.noise(world, 8, now=NOW), C, 7) == (1, 0, 1)
    assert {a["handle"] for a in observe.noise(world, 1, now=NOW)["agents"]} == {A, B, C}


def test_day_buckets_are_utc_and_the_future_is_left_out(conn):
    _reg(conn, A, B)
    for ts in ("2026-12-19T23:59:59+00:00", "2026-12-20T00:00:00+00:00", "2026-12-21T00:00:00+00:00"):
        mailbox.send(conn, frm=A, to=[B], cc=[], subject="s", body="b", now=datetime.fromisoformat(ts))
    d = observe.noise(conn, 2, now=NOW)
    assert _cell(d, A) == (1, 0, 0) and _cell(d, A, 1) == (1, 0, 0)


def test_fyi_does_not_count_as_woken(world):
    d = observe.noise(world, 30, now=NOW)
    for a in d["agents"]:
        assert a["totals"]["woken"] == len(mailbox.get_inbox(world, a["handle"], state="all", wake_only=True))
    assert len(mailbox.get_inbox(world, B, state="all")) == 3 and _cell(d, B)[1] == 2
    s = next(x for x in d["noisy_senders"] if x["handle"] == A)
    assert (s["recipients"], s["wakes_caused"]) == (5, 4)


def test_top_noisy_senders_ranked_and_flagged_over_threshold(conn, monkeypatch):
    monkeypatch.setattr(observe, "NOISY_SENT_PER_DAY", 4)
    handles = [f"acme/a{i:02d}" for i in range(12)]
    _reg(conn, *handles)
    for i, h in enumerate(handles):
        for n in range(i):
            _send(conn, h, [handles[0]], ago=n % 2)          # spread over two days
    top = observe.noise(conn, now=NOW)["noisy_senders"]
    assert [x["handle"] for x in top] == handles[:1:-1]      # ten of the eleven that sent, most first
    first = top[0]
    assert (first["total"], first["active_days"], first["avg_per_active_day"], first["busiest_day"], first["recipients"]) == (11, 2, 5.5, 6, 11)
    assert {x["handle"] for x in top if x["flagged"]} == set(handles[7:])      # 7 sent = 4 on the busiest day
    monkeypatch.setattr(observe, "NOISY_SENT_PER_DAY", 50)
    calm = observe.noise(conn, now=NOW)["noisy_senders"]
    assert len(calm) == 10 and not any(x["flagged"] for x in calm)


def test_merged_repeats_are_counted_apart_and_wake_nobody(conn):
    _reg(conn, A, B)
    _send(conn, A, [B], subject="heartbeat")
    for _ in range(59):
        assert mailbox.try_merge(conn, frm=A, to=[B], cc=[], subject="heartbeat", body=BODY, now=NOW)
    d = observe.noise(conn, now=NOW)
    s, = d["noisy_senders"]
    assert (s["sent"], s["repeats"], s["total"], s["recipients"], s["wakes_caused"]) == (1, 59, 60, 1, 1)
    assert s["flagged"] is True                              # one stored message, but sixty sends
    assert _cell(d, A) == (1, 0, 0) and _cell(d, B) == (0, 1, 0)


def test_wide_broadcasts_ranked_by_recipient_count(conn, monkeypatch):
    monkeypatch.setattr(observe, "WIDE_BROADCAST_RECIPIENTS", 3)
    hs = [f"acme/r{i}" for i in range(5)]
    _reg(conn, A, *hs)
    ids = {n: _send(conn, A, hs[:n], kind="broadcast", subject="x" * 500) for n in (1, 4, 2, 3)}
    _send(conn, A, hs, kind="ask")
    _send(conn, A, hs, kind="broadcast", ago=9)
    wide = observe.noise(conn, now=NOW)["wide_broadcasts"]
    assert [(w["id"], w["recipients"], w["flagged"]) for w in wide] == [(ids[4], 4, True), (ids[3], 3, True), (ids[2], 2, False), (ids[1], 1, False)]
    assert set(wide[0]) == {"id", "created", "from", "kind", "recipients", "subject", "flagged"} and wide[0]["subject"] == "x" * 120
    for _ in range(12):
        _send(conn, A, hs[:1], kind="broadcast")
    assert len(observe.noise(conn, now=NOW)["wide_broadcasts"]) == 10


def test_asks_to_all_are_listed_with_the_broadcasts(conn):
    hs = [f"acme/r{i}" for i in range(3)]
    _reg(conn, A, *hs)
    for h in hs:
        directory.heartbeat(conn, h, now=NOW)
    to_all, cc_all = _send(conn, A, ["all"]), _send(conn, A, hs[:1], cc=["all"])
    cast = _send(conn, A, hs[:2], kind="broadcast")
    _send(conn, A, ["all"], kind="fyi")                      # wakes nobody
    _send(conn, A, hs, subject="ASK-BY-NAME")                # the same reach, but the sender chose the names
    wide = observe.noise(conn, now=NOW)["wide_broadcasts"]
    assert {(w["id"], w["kind"], w["recipients"]) for w in wide} == {(to_all, "ask", 3), (cc_all, "ask", 3), (cast, "broadcast", 2)}
    assert wide[-1]["id"] == cast


def test_the_window_is_read_through_the_index(world):
    seen = []
    world.set_trace_callback(seen.append)
    observe.noise(world, now=NOW)
    world.set_trace_callback(None)
    on_messages = [q for q in seen if "messages" in q]
    assert len(on_messages) == 4
    for q in on_messages:
        plan = " | ".join(r["detail"] for r in world.execute("EXPLAIN QUERY PLAN " + q))
        assert "SEARCH m" in plan and "idx_messages_created" in plan and "SCAN" not in plan, plan


def test_noise_never_returns_bodies(world):
    _send(world, A, [B], subject="ASK-SUBJECT-IS-PRIVATE")
    out = json.dumps(observe.noise(world, now=NOW))
    assert BODY not in out and "ASK-SUBJECT-IS-PRIVATE" not in out and GOOD["title"] not in out


def test_an_empty_bus_gives_empty_lists(conn):
    d = observe.noise(conn, now=NOW)
    assert len(d["days"]) == 7 and d["agents"] == d["noisy_senders"] == d["wide_broadcasts"] == []


@pytest.mark.parametrize("days", [0, -1, 31, True, "7", None, 1.5])
def test_noise_days_validation(conn, days):
    with pytest.raises(ValueError):
        observe.noise(conn, days, now=NOW)


def test_route_needs_the_desk_secret_and_validates_days(client, tmp_path, monkeypatch):  # noqa: F811
    from focc_core.bus import app as appmod
    sf = tmp_path / "desk-secret"
    sf.write_text(SECRET + "\n")
    monkeypatch.setenv("BUSD_DESK_SECRET", str(sf))
    conn = appmod._conn()
    _reg(conn, A, B)
    mailbox.send(conn, frm=A, to=[B], cc=[], subject="s", body=BODY)
    conn.close()
    loop, h, path = TestClient(appmod.app, client=("127.0.0.1", 5000)), {"X-Desk-Secret": SECRET}, "/desk/observe/noise"
    assert loop.get(path).status_code == 403 and client.get(path, headers=h).status_code == 403
    r = loop.get(path, headers=h)
    assert r.status_code == 200 and len(r.json()["days"]) == 7 and BODY not in r.text
    assert len(loop.get(path, headers=h, params={"days": 30}).json()["days"]) == 30
    for bad in (0, 31):
        assert loop.get(path, headers=h, params={"days": bad}).status_code == 400
