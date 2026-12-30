"""Activity page (/activity) and its JSON twin (/api/activity.json)."""
import re
from datetime import date, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.web import activity
from focc_core.web.app import create_app

PW = "correct horse battery"
BODY = "ZQ-DISTINCT-BODY-6604"
XSS = "\"><script>alert(1)</script>"
PATHS = ("/activity", "/api/activity.json")


def reply(days=30, venture=None, human=3, agent=1200):
    dates = [(date(2026, 12, 20) - timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]
    points = [{"date": d, "human": human if i == days - 1 else 0, "agent": agent if i == days - 1 else 0} for i, d in enumerate(dates)]
    return {"days": dates, "venture": venture, "ventures": ["team-a", XSS], "messages_filtered": False, "decisions_counted": "answered",
            "series": {k: points for k, _, _ in activity.SERIES}, "totals": {k: {"human": human, "agent": agent} for k, _, _ in activity.SERIES},
            "body": BODY}


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    s.secret("desk-secret").parent.mkdir(parents=True, exist_ok=True)
    s.secret("desk-secret").write_text("test-desk-secret\n")
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("olive", "Olive", "admin", PW)
    auth.add_user("ann", "Ann", "core", PW)
    auth.add_user("vic", "Vic", "viewer", PW, ["/pub/vic/"])
    e = type("E", (), {"calls": [], "reply": None, "auth": auth})()

    def transport(method, url, headers, body):
        if "/desk/observe/activity" not in url:
            return 200, {}
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        e.calls.append((method, q, headers.get("X-Desk-Secret")))
        return e.reply or (200, reply(int(q["days"]), q.get("venture")))
    e.app = create_app(s, auth=auth, bus_transport=transport)
    return e


def login(env, handle):
    c = TestClient(env.app, follow_redirects=False)
    assert c.post("/login", data={"handle": handle, "password": PW}).status_code == 303
    return c


def test_activity_json_requires_login(env):
    anon = TestClient(env.app, follow_redirects=False)
    assert anon.get("/api/activity.json").status_code == 401 and anon.get("/activity").headers["location"] == "/login"
    vic = login(env, "vic")
    assert [vic.get(p).status_code for p in PATHS] == [404, 404] == [vic.get("/desk").status_code, vic.get("/api/desk.json").status_code]
    assert not env.calls


def test_activity_any_logged_in_person_ok(env):
    for who in ("olive", "ann"):
        c = login(env, who)
        for p in PATHS:
            r = c.get(p)
            assert r.status_code == 200 and "no-store" in r.headers["cache-control"]
    assert all(m == "GET" and q["days"] == "30" and secret == "test-desk-secret" for m, q, secret in env.calls)


def test_only_an_admins_numbers_include_admin_cards(env):
    login(env, "olive").get("/activity")
    login(env, "ann").get("/activity?include_admin=1")
    h = {"Authorization": "Bearer " + env.auth.issue_read_token("partner")}
    assert TestClient(env.app).get("/api/activity.json?include_admin=1", headers=h).status_code == 200
    assert ["include_admin" in q for _, q, _ in env.calls] == [True, False, False]


def test_a_core_users_totals_exclude_admin_cards_end_to_end(tmp_path, monkeypatch):
    """Real Desk, real bus route, real database: only the network between them is replaced."""
    from focc_core.bus import app as busapp, asks, db, mailbox
    from tests.bus.test_asks import GOOD
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    secret = s.secret("desk-secret")
    secret.parent.mkdir(parents=True, exist_ok=True)
    secret.write_text("test-desk-secret\n")
    monkeypatch.setenv("BUSD_DESK_SECRET", str(secret))
    monkeypatch.setattr(db, "DEFAULT_DB", str(s.paths.db))
    bus = TestClient(busapp.app, client=("127.0.0.1", 5000))

    def to_bus(method, url, headers, body):
        u = urlsplit(url)
        r = bus.request(method, u.path + (f"?{u.query}" if u.query else ""), headers=headers, json=body)
        return r.status_code, r.json()
    auth = AuthStore(tmp_path / "auth.db")
    for h, role in (("olive", "admin"), ("ann", "core")):
        auth.add_user(h, h, role, PW)
    conn = busapp._conn()
    for venture, klass in (("team-b", "team"), ("secret-deal", "admin"), ("secret-deal", "admin")):
        rec, _ = asks.create(conn, "acme/alpha", {**GOOD, "venture": venture, "class": klass})
        asks.act(conn, {"ask_id": rec["ask_id"], "action": "answer", "option": "A", "answered_by": "olive"})
    mailbox.send(conn, frm="acme/alpha", to=["acme/beta"], cc=[], subject="s", body=BODY)
    conn.close()
    e = type("E", (), {"app": create_app(s, auth=auth, bus_transport=to_bus)})
    admin, core = login(e, "olive"), login(e, "ann")
    a, c = (x.get("/api/activity.json").json() for x in (admin, core))
    assert a["bus_error"] is None and c["bus_error"] is None

    def both(d, k):
        return sum(d["totals"][k].values())
    cards = ("cards_filed", "cards_answered", "decisions")
    assert [both(a, k) for k in cards] == [3, 3, 3] and [both(c, k) for k in cards] == [1, 1, 1]
    assert both(a, "messages") == both(c, "messages") == 1                          # messages are counted for the whole instance
    assert a["ventures"] == ["secret-deal", "team-b"] and c["ventures"] == ["team-b"]
    assert "secret-deal" in admin.get("/activity").text and "secret-deal" not in core.get("/activity").text
    asked = core.get("/api/activity.json", params={"venture": "secret-deal", "include_admin": "1"}).json()
    assert [both(asked, k) for k in cards] == [0, 0, 0]
    assert "all traffic, by sender" in core.get("/activity").text


def test_activity_page_has_inline_svg_and_no_external_urls(env):
    c = login(env, "ann")
    r = c.get("/activity")
    assert r.text.count("<svg") == 4 and "http://" not in r.text and "https://" not in r.text and "<script" not in r.text
    assert r.headers["content-security-policy"] == c.get("/desk").headers["content-security-policy"]
    assert "<title>2026-12-20: people 3, agents 1,200</title>" in r.text and "<title>2026-12-19: people 0, agents 0</title>" in r.text
    assert r.text.count("</i>People 3</span>") == 4 and r.text.count("</i>Agents 1,200</span>") == 4
    assert "<td>1,203</td>" in r.text.split("<h2>Totals</h2>")[1]
    assert r.text.split("Numbers per day")[1].index("2026-12-20") < r.text.split("Numbers per day")[1].index("2026-12-19")


def test_values_are_escaped_and_no_body_passes_through(env):
    c = login(env, "ann")
    for v in ("", XSS):
        t = c.get("/activity", params={"venture": v}).text
        assert "<script" not in t and "&lt;script&gt;" in t and BODY not in t
    assert BODY not in c.get("/api/activity.json").text
    assert set(c.get("/api/activity.json").json()) == {"days", "venture", "ventures", "messages_filtered", "decisions_counted", "series", "totals", "bus_error"}


def test_range_and_venture_keep_each_other(env):
    t = login(env, "ann").get("/activity?days=90&venture=team-a").text
    assert env.calls[0][1] == {"days": "90", "venture": "team-a"}
    assert "<b>90 days</b>" in t and '<a href="/activity?days=30&amp;venture=team-a">30 days</a>' in t
    assert "<input type=hidden name=days value=90>" in t and '<option value="team-a" selected>' in t
    assert "Messages carry no venture" in t and "Messages carry no venture" not in login(env, "ann").get("/activity").text


@pytest.mark.parametrize("days", ["7", "0", "x", "", "30.0", "-30", "\u0663\u0660"])
def test_activity_days_validation(env, days):
    c = login(env, "ann")
    for p in PATHS:
        r = c.get(p, params={"days": days})
        assert r.status_code == 400 and "30 or 90" in r.text
    assert not env.calls


@pytest.mark.parametrize("answer", [(503, {"detail": "down"}), (404, {"detail": "Not Found"}), (200, {}), (200, [])])
def test_bus_down_degrades(env, answer):
    env.reply = answer
    c = login(env, "ann")
    page, j = c.get("/activity"), c.get("/api/activity.json")
    assert page.status_code == 200 and "bus unavailable" in page.text and "<svg" not in page.text
    assert j.status_code == 200 and "bus unavailable" in j.json()["bus_error"] and j.json()["days"] == []



def test_chart_geometry_stays_inside_the_plot():
    for human, agent in ((0, 0), (1, 0), (0, 1), (1, 999), (7, 3), (12345, 67890)):
        for days in (30, 90):
            svg = activity.chart(reply(days, human=human, agent=agent)["series"]["messages"], "x")
            ys = [float(y) for y in re.findall(r"d='M[\d.]+ ([\d.]+)V", svg)]
            tops = [float(y) for y in re.findall(r"d='M[\d.]+ [\d.]+V([\d.]+)q", svg)]
            assert len(ys) == bool(human) + bool(agent)              # a zero draws nothing, a small count stays visible
            assert all(activity.TOP - 2 <= y <= activity.TOP + activity.PLOT_H for y in ys + tops)
            assert "nan" not in svg and "d='M-" not in svg and svg.count("<title>") == days
    assert activity.chart([], "x").count("<g>") == 0


@pytest.mark.parametrize("peak, top", [(0, 2), (1, 2), (3, 4), (5, 10), (11, 20), (41, 100), (4001, 10000)])
def test_axis_has_whole_ticks(peak, top):
    assert activity._axis_max(peak) == top


def test_linked_from_the_desk_and_admin(env):
    c = login(env, "olive")
    assert 'href="/activity"' in c.get("/desk").text and "href=/activity" in c.get("/admin").text
