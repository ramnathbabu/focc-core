"""Presence: per-person store, both auth paths, staleness, devices, advice. Tmp DB only."""
from datetime import datetime, timedelta, timezone

import pytest

from focc_core.bus import presence
from tests.bus.test_api import client  # noqa: F401
from tests.bus.test_asks import A, COS, SECRET, hdr, desk  # noqa: F401

P1, P2 = "alice", "bob"


@pytest.fixture
def pres(desk, tmp_path, monkeypatch):  # noqa: F811
    from focc_core.bus import app as appmod
    monkeypatch.setattr(appmod, "_PRESENCE_AUDIT", str(tmp_path / "presence_audit.jsonl"))
    desk.paudit = tmp_path / "presence_audit.jsonl"
    desk.set = lambda body, secret=SECRET, c=None: (c or desk.loop).post(
        "/desk/presence", json=body, headers={"X-Desk-Secret": secret})
    return desk


def _read(pres, path="/presence"):
    return pres.c.get(path, headers=hdr(A)).json()


def _age(table, col, hours):
    from focc_core.bus import app as appmod
    c = appmod._conn()
    old = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")
    c.execute(f"UPDATE {table} SET set_at=?", (old,))
    c.commit(); c.close()


def test_unset_reads_empty(pres):
    j = _read(pres)
    assert j["people"] == {} and j["advice"]["surface_decisions_now"] is False


def test_set_then_read_and_audit(pres):
    assert pres.set({"person": P1, "place": "office", "attention": "at-screen"}).status_code == 200
    j = _read(pres)
    p = j["people"][P1]
    assert (p["place"], p["attention"], p["stale"]) == ("office", "at-screen", False)
    assert p["age_min"] == 0 and p["set_at"]
    assert "office" in pres.paudit.read_text()


def test_multiple_people_and_devices(pres):
    pres.set({"person": P1, "place": "home", "attention": "away"})
    pres.set({"person": P2, "place": "office", "attention": "at-screen"})
    pres.set({"device": "laptop-1", "device_place": "office"})
    j = _read(pres)
    assert set(j["people"]) == {P1, P2}
    assert j["advice"]["ping"] == {P1: False, P2: True} and j["advice"]["surface_decisions_now"] is True
    assert j["devices"]["laptop-1"]["place"] == "office"
    assert set(j["devices"]["laptop-1"]) == {"place", "set_at", "age_min", "stale"}


def test_partial_set_keeps_other_field(pres):
    pres.set({"person": P1, "place": "home", "attention": "away"})
    pres.set({"person": P1, "attention": "at-screen"})
    p = _read(pres)["people"][P1]
    assert (p["place"], p["attention"]) == ("home", "at-screen")


@pytest.mark.parametrize("body", [{}, {"person": P1, "place": "mars"}, {"person": P1, "attention": "asleep"},
                                  {"place": "home"}, {"device": "d1"}, {"device_place": "home"},
                                  {"device": "d1", "device_place": "mars"},
                                  {"device": "Bad Name", "device_place": "home"}])
def test_bad_values_rejected(pres, body):
    assert pres.set(body).status_code == 422


def test_agent_cannot_set(pres):
    assert pres.c.post("/desk/presence", json={"person": P1, "place": "home"}, headers=hdr(A)).status_code == 403
    assert pres.c.post("/desk/presence", json={"person": P1, "place": "home"},
                       headers={**hdr(A), "X-Desk-Secret": SECRET}).status_code == 403  # not loopback
    assert pres.set({"person": P1, "place": "home"}, secret="wrong").status_code == 403
    assert _read(pres)["people"] == {}


def test_unsigned_or_bad_token_cannot_get(pres):
    assert pres.c.get("/presence").status_code == 403
    assert pres.c.get("/presence", headers={"X-Bus-Auth": f"{A}:wrong"}).status_code == 403
    assert pres.c.get("/presence/advice").status_code == 403


def test_non_enabled_cannot_get(pres):
    from focc_core.bus import app as appmod
    c = appmod._conn()
    c.execute("UPDATE perspectives SET enabled=0 WHERE handle=?", (A,))
    c.commit(); c.close()
    assert pres.c.get("/presence", headers=hdr(A)).status_code in (401, 403)


def test_stale_reads_unknown(pres):
    pres.set({"person": P1, "place": "home", "attention": "at-screen"})
    _age("presence_people", "set_at", 13)
    p = _read(pres)["people"][P1]
    assert p["stale"] is True and p["place"] == "unknown" and p["attention"] == "unknown" and p["age_min"] >= 780


def test_stale_boundary(pres):
    from focc_core.bus import app as appmod
    pres.set({"person": P1, "place": "home", "attention": "away"})
    c = appmod._conn()
    now = datetime.now(timezone.utc)
    j = presence.get(c, now + timedelta(hours=11, minutes=59))["people"][P1]
    k = presence.get(c, now + timedelta(hours=12, minutes=2))["people"][P1]
    c.close()
    assert j["stale"] is False and k["stale"] is True


def test_at_screen_decays_after_3h_but_place_holds(pres):
    from focc_core.bus import app as appmod
    pres.set({"person": P1, "place": "office", "attention": "at-screen"})
    c = appmod._conn()
    now = datetime.now(timezone.utc)
    j = presence.get(c, now + timedelta(hours=2, minutes=50))
    k = presence.get(c, now + timedelta(hours=3, minutes=10))
    c.close()
    assert j["people"][P1]["attention"] == "at-screen" and j["advice"]["ping"][P1] is True
    assert k["people"][P1]["attention"] == "unknown" and k["people"][P1]["place"] == "office"
    assert k["advice"]["ping"][P1] is False


def test_set_by_recorded_in_audit_not_in_agent_read(pres):
    pres.set({"person": P1, "place": "office", "attention": "at-screen", "set_by": "alice via console"})
    assert "alice via console" in pres.paudit.read_text()
    assert "set_by" not in pres.c.get("/presence", headers=hdr(A)).text


def test_device_set_does_not_touch_person(pres):
    pres.set({"person": P1, "place": "other", "attention": "away"})
    before = _read(pres)["people"][P1]
    pres.set({"device": "d1", "device_place": "home"})
    assert _read(pres)["people"][P1] == before


def test_device_stale(pres):
    pres.set({"device": "d1", "device_place": "home"})
    _age("presence_devices", "set_at", 13)
    assert _read(pres)["devices"]["d1"]["stale"] is True
