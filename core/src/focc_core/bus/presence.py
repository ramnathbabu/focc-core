"""Presence: a manual "where is <person>" switch per person, plus per-device places.

People (one row each, keyed by handle): place + attention. Devices (one row each): place only.
Never infers: no value, or a value older than STALE_HOURS, reads as unknown.

Advice (deterministic, conservative; unknown/stale -> False):
  ping[handle]            = that person is not stale and attention == at-screen
  surface_decisions_now   = any person is pingable
"""
from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timezone

from focc_core.config import get_settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS presence_people (
  person    TEXT PRIMARY KEY,
  place     TEXT NOT NULL,
  attention TEXT NOT NULL,
  set_at    TEXT NOT NULL,
  set_by    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS presence_devices (
  device TEXT PRIMARY KEY,
  place  TEXT NOT NULL,
  set_at TEXT NOT NULL,
  set_by TEXT NOT NULL
);
"""

PLACES = tuple(get_settings().presence.places) + ("unknown",)
ATTENTIONS = ("at-screen", "away", "unknown")
STALE_HOURS = 12
AT_SCREEN_STALE_HOURS = 3   # 'at-screen' decays fast: a morning 'at screen' must not still mean 'ping' hours later


class PresenceError(Exception):
    def __init__(self, status: int, detail):
        super().__init__(str(detail))
        self.status, self.detail = status, detail


def _now() -> datetime:
    return datetime.now(timezone.utc)


_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_./-]{0,63}$")


def set_presence(conn: sqlite3.Connection, body: dict, set_by: str | None = None) -> dict:
    """Set place/attention for body['person'], and/or device + device_place. Omitted fields keep their value."""
    person = body.get("person")
    place, att = body.get("place"), body.get("attention")
    dev, dplace = body.get("device"), body.get("device_place")
    if place is None and att is None and dev is None and dplace is None:
        raise PresenceError(422, "give place, attention and/or device + device_place")
    if (place is not None or att is not None) and (not isinstance(person, str) or not _NAME_RE.match(person)):
        raise PresenceError(422, "person: the handle the presence belongs to")
    if place is not None and place not in PLACES:
        raise PresenceError(422, f"place must be one of {list(PLACES)}")
    if att is not None and att not in ATTENTIONS:
        raise PresenceError(422, f"attention must be one of {list(ATTENTIONS)}")
    if (dev is None) != (dplace is None):
        raise PresenceError(422, "device and device_place go together")
    if dev is not None:
        if not isinstance(dev, str) or not _NAME_RE.match(dev):
            raise PresenceError(422, "device must be a short lowercase name")
        if dplace not in PLACES:
            raise PresenceError(422, f"device_place must be one of {list(PLACES)}")
    by = body.get("set_by") or set_by or person or "desk"
    by = " ".join(str(by).split())[:80]
    at = _now().isoformat(timespec="seconds")
    if place is not None or att is not None:
        cur = get_raw(conn, person)
        conn.execute("INSERT INTO presence_people(person,place,attention,set_at,set_by) VALUES(?,?,?,?,?) "
                     "ON CONFLICT(person) DO UPDATE SET place=excluded.place, attention=excluded.attention, "
                     "set_at=excluded.set_at, set_by=excluded.set_by",
                     (person, place if place is not None else cur["place"],
                      att if att is not None else cur["attention"], at, by))
    if dev is not None:
        conn.execute("INSERT INTO presence_devices(device,place,set_at,set_by) VALUES(?,?,?,?) "
                     "ON CONFLICT(device) DO UPDATE SET place=excluded.place, set_at=excluded.set_at, "
                     "set_by=excluded.set_by", (dev, dplace, at, by))
    conn.commit()
    return get(conn)


def get_raw(conn: sqlite3.Connection, person: str) -> dict:
    r = conn.execute("SELECT place, attention, set_at, set_by FROM presence_people WHERE person=?",
                     (person,)).fetchone()
    if r is None:
        return {"place": "unknown", "attention": "unknown", "set_at": None, "set_by": None}
    return dict(r)


def _age(set_at: str | None, now: datetime) -> tuple[int | None, bool]:
    if set_at is None:
        return None, True
    age = max(0, int((now - datetime.fromisoformat(set_at)).total_seconds() // 60))
    return age, age > STALE_HOURS * 60


def _person_view(raw: dict, now: datetime) -> dict:
    age, stale = _age(raw["set_at"], now)
    attention = "unknown" if stale else raw["attention"]
    if attention == "at-screen" and age is not None and age > AT_SCREEN_STALE_HOURS * 60:
        attention = "unknown"
    return {"place": "unknown" if stale else raw["place"], "attention": attention,
            "set_at": raw["set_at"], "age_min": age, "stale": stale}


def people(conn: sqlite3.Connection, now: datetime | None = None) -> dict:
    now = now or _now()
    out: dict = {}
    for r in conn.execute("SELECT person, place, attention, set_at, set_by FROM presence_people ORDER BY person"):
        out[r["person"]] = _person_view(dict(r), now)
    return out


def devices(conn: sqlite3.Connection, now: datetime | None = None) -> dict:
    now = now or _now()
    out = {d: {"place": "unknown", "set_at": None, "age_min": None, "stale": True}
           for d in get_settings().presence.devices}
    for r in conn.execute("SELECT device, place, set_at FROM presence_devices ORDER BY device"):
        age, stale = _age(r["set_at"], now)
        out[r["device"]] = {"place": "unknown" if stale else r["place"], "set_at": r["set_at"],
                            "age_min": age, "stale": stale}
    return out


def advice(ppl: dict) -> dict:
    ping = {h: (p["attention"] == "at-screen" and not p["stale"]) for h, p in ppl.items()}
    now_ok = any(ping.values())
    reason = ("someone is at screen: decision-ready items may surface" if now_ok
              else "nobody is known to be at screen: batch questions to the Decision Desk, no pings")
    return {"ping": ping, "surface_decisions_now": now_ok, "reason": reason}


def get(conn: sqlite3.Connection, now: datetime | None = None) -> dict:
    now = now or _now()
    p, d = people(conn, now), devices(conn, now)
    return {"people": p, "devices": d, "advice": advice(p)}
