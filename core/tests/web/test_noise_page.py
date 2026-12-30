"""Noise page (/admin/noise) and its JSON twin (/api/admin/noise)."""
import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.web.app import create_app

PW = "correct horse battery"
BODY = "ZQ-DISTINCT-BODY-3390"
XSS = "<script>alert(1)</script>"
PATHS = ("/admin/noise", "/api/admin/noise")


def _day(date, sent=0, woken=0, cards=0):
    return {"date": date, "sent": sent, "repeats": 0, "woken": woken, "cards_filed": cards}


def _sender(handle, flagged, sent):
    return {"handle": handle, "sent": sent, "repeats": 4, "total": sent + 4, "active_days": 1, "avg_per_active_day": 7.5,
            "busiest_day": sent + 4, "recipients": 77, "wakes_caused": 66, "flagged": flagged}


def noise(**extra):
    d = ["2026-12-19", "2026-12-20"]
    return {"days": d, "agents": [
                {"handle": "team/loud", "days": [_day(d[0]), _day(d[1], 91, 2, 3)], "totals": _day("", 91, 2, 3)},
                {"handle": XSS, "days": [_day(d[0], 5), _day(d[1])], "totals": _day("", 5)}],
            "noisy_senders": [_sender("team/loud", True, 91), _sender(XSS, False, 5)],
            "wide_broadcasts": [{"id": "m1", "created": "2026-12-20T00:00:00+00:00", "from": "team/loud", "kind": "broadcast",
                                 "recipients": 23, "subject": XSS, "flagged": True},
                                {"id": "m2", "created": "2026-12-20T00:00:00+00:00", "from": "team/loud", "kind": "ask",
                                 "recipients": 9, "subject": "hello", "flagged": False}],
            "thresholds": {"sent_per_day": 50, "broadcast_recipients": 10}, "body": BODY, **extra}


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    s.secret("desk-secret").parent.mkdir(parents=True, exist_ok=True)
    s.secret("desk-secret").write_text("test-desk-secret\n")
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("olive", "Olive", "admin", PW)
    auth.add_user("ann", "Ann", "core", PW)
    auth.add_user("vic", "Vic", "viewer", PW, ["/pub/vic/"])
    e = type("E", (), {"calls": [], "reply": (200, noise())})()

    def transport(method, url, headers, body):
        if "/desk/observe/noise" not in url:
            return 200, {}
        e.calls.append((method, url, headers.get("X-Desk-Secret")))
        return e.reply
    e.app = create_app(s, auth=auth, bus_transport=transport)
    return e


def login(env, handle):
    c = TestClient(env.app, follow_redirects=False)
    assert c.post("/login", data={"handle": handle, "password": PW}).status_code == 303
    return c


def test_noise_routes_admin_only(env):
    anon = TestClient(env.app, follow_redirects=False)
    r = anon.get("/admin/noise")
    assert r.status_code == 303 and r.headers["location"] == "/login" and anon.get("/api/admin/noise").status_code == 401
    # a viewer is stopped at the gate with 404, as on every page outside their scope
    for who, status in (("ann", 403), ("vic", 404)):
        c = login(env, who)
        assert [c.get(p).status_code for p in PATHS] == [status, status]
    assert not env.calls
    c = login(env, "olive")
    for p in PATHS:
        r = c.get(p)
        assert r.status_code == 200 and "no-store" in r.headers["cache-control"]
    assert all(m == "GET" and url.endswith("?days=7") and secret == "test-desk-secret" for m, url, secret in env.calls)


def test_page_shows_the_three_tables_with_text_flags(env):
    t = login(env, "olive").get("/admin/noise").text
    senders, wide, grid = (t.split(f"<h2>{h}</h2>")[1].split("<h2>")[0] for h in ("Noisiest senders", "Widest broadcasts", "Per agent and day"))
    assert "team/loud" in senders and "77" in senders and "66" in senders and senders.count("! flagged") == 1
    assert "23" in wide and wide.count("! flagged") == 1
    assert "<td>broadcast</td>" in wide and "<td>ask to all</td>" in wide
    assert "91 / 2 / 3" in grid and grid.count("! flagged") == 1
    assert grid.index("12-20") < grid.index("12-19")                 # newest day first
    assert "50 or more messages" in t and "10 or more recipients" in t
    assert "<button" not in t and "<form" not in t and "<script" not in t


def test_values_are_escaped_and_no_body_or_extra_key_passes_through(env):
    c = login(env, "olive")
    t, j = c.get("/admin/noise").text, c.get("/api/admin/noise")
    assert XSS not in t and "&lt;script&gt;alert(1)&lt;/script&gt;" in t
    assert BODY not in t and BODY not in j.text
    assert set(j.json()) == {"days", "agents", "noisy_senders", "wide_broadcasts", "thresholds", "bus_error"} and j.json()["bus_error"] is None


@pytest.mark.parametrize("days", ["0", "31", "-1", "x", "", "1.5", "\u0667", "9999"])
def test_noise_days_validation(env, days):
    c = login(env, "olive")
    for p in PATHS:
        r = c.get(p, params={"days": days})
        assert r.status_code == 400 and "1 to 30" in r.text
    assert not env.calls


def test_days_reaches_the_bus_and_the_range_links(env):
    t = login(env, "olive").get("/admin/noise?days=30").text
    assert env.calls[0][1].endswith("?days=30")
    assert "<b>30 d</b>" in t and "<a href='/admin/noise?days=7'>7 d</a>" in t and "Last 30 days" in t


@pytest.mark.parametrize("reply", [(503, {"detail": "down"}), (404, {"detail": "Not Found"}), (200, {}), (200, [])])
def test_noise_page_degrades_when_bus_unreachable(env, reply):
    env.reply = reply
    c = login(env, "olive")
    page, j = c.get("/admin/noise"), c.get("/api/admin/noise")
    assert page.status_code == 200 and "bus unavailable" in page.text and "Noisiest senders" in page.text
    assert j.status_code == 200 and "bus unavailable" in j.json()["bus_error"] and j.json()["agents"] == []


def test_linked_from_admin(env):
    assert "href=/admin/noise" in login(env, "olive").get("/admin").text
