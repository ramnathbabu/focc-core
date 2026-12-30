"""observe.activity and GET /desk/observe/activity: counts per day, people against agents."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from focc_core.bus import asks, directory, mailbox, observe
from tests.bus.test_api import client  # noqa: F401
from tests.bus.test_asks import GOOD

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
SECRET, BODY = "activity-secret", "TOP-SECRET-BODY-51aa"
A, B, PEOPLE = "acme/alpha", "acme/beta", {"ada", "bo"}


def _msg(conn, frm, ago=0):
    mailbox.send(conn, frm=frm, to=[B if frm != B else A], cc=[], subject=BODY, body=BODY, now=NOW - timedelta(days=ago))


def _card(conn, frm, ago=0, by=None, answered=0, state="answered", **kw):
    rec, _ = asks.create(conn, frm, {**GOOD, "problem": BODY + " needs an answer", **kw})
    if by:
        rec["answer"] = {"option": "A", "comment": BODY, "answered_at": (NOW - timedelta(days=answered)).isoformat(timespec="seconds"), "actor": by}
    filed, touched = ((NOW - timedelta(days=d)).isoformat(timespec="seconds") for d in (ago, answered if by else ago))
    conn.execute("UPDATE asks SET created_at=?, updated_at=?, state=?, data=? WHERE ask_id=?",
                 (filed, touched, state if by else "open", json.dumps(rec), rec["ask_id"]))
    conn.commit()


@pytest.fixture
def world(conn):
    for h in (A, B):
        directory.register(conn, handle=h, project="acme", perspective=h[-1])
        directory.set_enabled(conn, h, True)
        directory.set_groups(conn, handle=h, groups=["ops"])
    _msg(conn, A); _msg(conn, A); _msg(conn, B, 29); _msg(conn, A, 30); _msg(conn, "ada", 1)
    _card(conn, A, ago=5, by="ada", answered=2)
    _card(conn, "ada", ago=5, by=B, answered=2, venture="team-b")
    _card(conn, A, ago=40, by="bo", answered=0)
    _card(conn, B)
    _card(conn, B, ago=1, by="ada", answered=1, state="dropped")
    _card(conn, A, ago=3, by="ada", answered=3, venture="secret-deal", **{"class": "admin"})
    return conn


def act(conn, *a, **kw):
    return observe.activity(conn, *a, now=NOW, people=PEOPLE, **kw)


def day(d, name, ago):
    x = next(x for x in d["series"][name] if x["date"] == (NOW - timedelta(days=ago)).date().isoformat())
    return x["human"], x["agent"]


def both(d, name):
    return d["totals"][name]["human"], d["totals"][name]["agent"]


@pytest.mark.parametrize("days", [30, 90])
def test_activity_buckets_zero_filled_and_ordered(world, days):
    d = act(world, days)
    assert d["days"] == [(NOW - timedelta(days=i)).date().isoformat() for i in range(days - 1, -1, -1)]
    assert set(d["series"]) == set(observe.ACTIVITY_SERIES)
    for name, points in d["series"].items():
        assert [p["date"] for p in points] == d["days"] and {"human": 0, "agent": 0, "date": d["days"][5]} in points, name
        assert {c: sum(p[c] for p in points) for c in ("human", "agent")} == d["totals"][name]
    assert both(d, "messages") == ((1, 3) if days == 30 else (1, 4))
    assert day(d, "messages", 0) == (0, 2) and day(d, "messages", 29) == (0, 1)


def test_activity_splits_human_vs_agent(world):
    d = act(world)
    assert day(d, "messages", 1) == (1, 0)
    assert day(d, "cards_filed", 5) == (1, 1) and both(d, "cards_filed") == (1, 3)     # the 40-day-old card is outside, its answer inside
    assert day(d, "cards_answered", 2) == (1, 1) and day(d, "cards_answered", 0) == (0, 1)      # by who filed the card
    assert day(d, "decisions", 2) == (1, 1) and day(d, "decisions", 0) == (1, 0)                # by who answered it
    assert sum(both(d, "decisions")) == sum(both(d, "cards_answered")) == 3                     # the dropped card is no decision
    assert d["decisions_counted"] == "answered"


def test_activity_venture_filter(world):
    d = act(world, venture=" Team-B ")
    assert d["venture"] == "team-b" and d["ventures"] == ["team-a", "team-b"]
    assert both(d, "cards_filed") == (1, 0) and both(d, "decisions") == (0, 1)
    assert d["messages_filtered"] is False and d["totals"]["messages"] == act(world)["totals"]["messages"]
    none = act(world, venture="no-such")
    assert both(none, "cards_filed") == (0, 0) and none["ventures"] == ["team-a", "team-b"]


def test_admin_cards_and_their_venture_are_for_admins_only(world):
    d, a = act(world), act(world, include_admin=True)
    assert "secret-deal" not in json.dumps(d) and "secret-deal" in a["ventures"]
    assert both(a, "cards_filed") == (1, 4) and day(a, "decisions", 3) == (1, 0) and day(d, "decisions", 3) == (0, 0)
    asked = act(world, venture="secret-deal")
    assert both(asked, "cards_filed") == (0, 0) and "secret-deal" not in asked["ventures"]       # same answer as an unknown venture


def test_counts_are_read_through_the_indexes(world):
    seen = []
    world.set_trace_callback(seen.append)
    act(world)
    world.set_trace_callback(None)
    plans = [" | ".join(r["detail"] for r in world.execute("EXPLAIN QUERY PLAN " + q)) for q in seen if "COUNT(*)" in q]
    want = ["idx_messages_created", "idx_asks_created", "idx_asks_state_updated", "idx_asks_state_updated"]
    assert len(plans) == 4 and all(i in p and "SCAN" not in p for i, p in zip(want, plans)), plans


def test_a_card_touched_after_its_answer_still_counts_on_the_day_of_the_answer(world):
    before = act(world)
    world.execute("UPDATE asks SET updated_at=? WHERE state='answered'", (NOW.isoformat(timespec="seconds"),))
    assert act(world) == before


def test_activity_never_returns_bodies(world):
    out = json.dumps(act(world, include_admin=True))
    assert BODY not in out and GOOD["title"] not in out and A not in out and "ada" not in out


def test_people_default_to_the_users_of_the_instance_disabled_ones_included(conn, tmp_path, monkeypatch):
    from focc_core import config, desk_people
    from focc_core.auth.store import AuthStore
    s = config.build({"paths": {"data_root": str(tmp_path)}}, env={})
    auth = AuthStore(tmp_path / "auth.db")
    for h in ("ada", "bo"):
        auth.add_user(h, h, "core", "correct horse battery")
    auth.set_status("bo", "disabled")
    assert desk_people.person_handles(s) == {"ada", "bo"} and [u["handle"] for u in desk_people.users(s)] == ["ada"]
    monkeypatch.setattr(desk_people, "get_settings", lambda: s)
    _msg(conn, "bo")
    assert observe.activity(conn, now=NOW)["totals"]["messages"] == {"human": 1, "agent": 0}


@pytest.mark.parametrize("days", [0, 7, 31, -30, True, "30", None])
def test_activity_days_validation(conn, days):
    with pytest.raises(ValueError):
        act(conn, days)


def test_route_needs_the_desk_secret_and_hides_admin_cards_by_default(client, tmp_path, monkeypatch):  # noqa: F811
    from focc_core.bus import app as appmod
    sf = tmp_path / "desk-secret"
    sf.write_text(SECRET + "\n")
    monkeypatch.setenv("BUSD_DESK_SECRET", str(sf))
    conn = appmod._conn()
    asks.create(conn, A, {**GOOD, "venture": "secret-deal", "class": "admin"})
    conn.close()
    loop, h, path = TestClient(appmod.app, client=("127.0.0.1", 5000)), {"X-Desk-Secret": SECRET}, "/desk/observe/activity"
    assert loop.get(path).status_code == 403 and client.get(path, headers=h).status_code == 403
    r = loop.get(path, headers=h)
    assert r.status_code == 200 and len(r.json()["days"]) == 30 and "secret-deal" not in r.text
    assert loop.get(path, headers=h, params={"include_admin": 1, "days": 90}).json()["ventures"] == ["secret-deal"]
    assert loop.get(path, headers=h, params={"days": 7}).status_code == 400
