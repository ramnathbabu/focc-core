"""Desk deep links, Clear filters, Copy JSON, /api/desk.json?format=json and the bottom presence box."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from focc_core.bus import asks, db
from tests.web.test_desk_approvers import GOOD, env, file_card, login  # noqa: F401  (fixtures and helpers)

HTML = Path(__file__).resolve().parents[2] / "src/focc_core/web/static/desk.html"
SRC = HTML.read_text()
HARNESS = Path(__file__).with_name("desk_harness.js")
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


def card(i, **kw):
    n = f"{i:06x}"
    return {"ask_id": f"ask-20261215T14000{i}Z-{n}", "short_id": n, "title": f"Card {i}", "class": "team", "venture": "alpha",
            "approver": "olive", "from_handle": "acme/agent", "created_at": "2026-12-15T14:00:00Z", "state": "open",
            "blocking": "not-blocking", "reversible": True, "problem": "p", "problem_eist": "pe", "recommended": "A",
            "recommended_why": "w", "options": [{"key": "A", "label": "a", "eist": "e", "tradeoff": "t"}], "links": [],
            "priority": 1} | kw


ADMIN = card(3, **{"class": "admin", "title": "Admin only"})
DESK = {"asks": [card(1), card(2, venture="beta", approver="ann"), ADMIN], "hidden_ventures": [],
        "answered_recent": [card(4, state="answered", title="Done one", answer={"option": "A", "comment": "ok", "actor": "olive", "answered_at": "2026-12-16T01:00:00Z"})],
        "cos_last_checked": None, "people": []}
ME_ADMIN = {"handle": "olive", "name": "Olive", "role": "admin", "csrf": "t", "places": ["office", "home"]}
ME_CORE = {"handle": "ann", "name": "Ann", "role": "core", "csrf": "t", "places": ["office"]}


def run(url="/desk", me=ME_ADMIN, desk=DESK, steps=(), store=None):
    p = subprocess.run(["node", str(HARNESS)], input=json.dumps({"html": SRC, "url": url, "me": me, "desk": desk, "steps": list(steps)}),
                       capture_output=True, text=True, check=True)
    return json.loads(p.stdout)


# ---- pure helpers ---------------------------------------------------------------------------------------
@needs_node
def test_url_params_parse_and_build_round_trip():
    o = run(steps=["JSON.stringify(parseDeskUrl('?card=abc&q=%20hi%20&view=admin&state=all&venture=v&approver=ann&view2=x'))",
                   "JSON.stringify(parseDeskUrl('?view=bogus&state=nope'))",
                   "buildDeskSearch({q:'a b',view:'team',state:'answered',venture:'v',approver:'ann'})",
                   "buildDeskSearch({view:'me',state:'open'})"])
    assert json.loads(o["results"][0]) == {"view": "admin", "state": "all", "card": "abc", "q": "hi", "venture": "v", "approver": "ann"}
    assert json.loads(o["results"][1]) == {}
    assert o["results"][2] == "?q=a+b&view=team&state=answered&venture=v&approver=ann" and o["results"][3] == ""


@needs_node
def test_urls_apply_and_win_over_remembered_choices():
    o = run("/desk?view=all&state=all&venture=beta&approver=ann", steps=["JSON.stringify([S.scope,S.state,S.f.venture,S.f.approver,S.view])"])
    assert json.loads(o["results"][0]) == ["all", "all", "beta", "ann", "list"]
    assert o["url"] == "/desk?view=all&state=all&venture=beta&approver=ann"  # round-trips after render
    assert "Card 2" in o["stage"] and "Card 1" not in o["stage"]
    # a remembered 'team' scope loses to ?view=me on this load
    o = run("/desk?view=me", steps=["localStorage.setItem(SKEY,'team'),0", "S.scope"])
    assert o["results"][1] == "me"


@needs_node
def test_changing_a_filter_updates_the_url_without_reload():
    o = run(steps=["setScope('team')", "setState('answered')", "setQ('done')", "S.f.venture='alpha'; render(); 0"])
    assert o["url"] == "/desk?q=done&view=team&state=answered&venture=alpha"


@needs_node
def test_card_param_opens_the_card_by_short_or_full_id():
    for ref in ("000002", DESK["asks"][1]["ask_id"]):
        o = run(f"/desk?card={ref}")
        assert "Card 2" in o["stage"] and 'data-copylink' in o["stage"] and o["backShown"] == "show"
        assert o["url"] == "/desk?card=000002"
    o = run("/desk?card=000004")  # an answered card opens too
    assert "Done one" in o["stage"] and "Your answer" in o["stage"]


@needs_node
def test_card_param_not_visible_shows_message():
    o = run("/desk?card=deadbf")
    assert "card not found or not visible to you" in o["stage"]
    adm_less = {**DESK, "asks": [a for a in DESK["asks"] if a["class"] != "admin"]}  # what the API returns to a non-admin
    o = run("/desk?card=000003", me=ME_CORE, desk=adm_less)
    assert "card not found or not visible to you" in o["stage"]


@needs_node
def test_single_match_opens_detail_and_back_returns_to_the_filtered_list():
    o = run("/desk?q=000002", steps=["S.view"])
    assert "Card 2" in o["stage"] and 'data-copyjson' in o["stage"] and o["backShown"] == "show" and o["results"][0] == "card"
    o = run("/desk?q=000002", steps=["backToList()", "S.view"])
    assert o["results"][1] == "list" and "button class=\"row\"" in o["stage"] and o["url"] == "/desk?q=000002&view=all" and o["backShown"] == ""
    # ?card= alone: back goes to plain /desk
    o = run("/desk?card=000001", steps=["backToList()", "S.view"])
    assert o["results"][1] == "card" and o["url"] == "/desk" and o["backShown"] == ""
    # ?card= with other filters: back goes to the filtered list
    o = run("/desk?card=000004&state=answered", steps=["backToList()", "S.view"])
    assert o["results"][1] == "list" and o["url"] == "/desk?state=answered"


@needs_node
def test_search_with_several_matches_keeps_the_filtered_list():
    o = run("/desk?q=card&view=all")
    assert o["backShown"] == "" and o["stage"].count('class="row"') >= 2 and o["url"] == "/desk?q=card&view=all"


# ---- Clear filters (the bug) ------------------------------------------------------------------------------
@needs_node
def test_clear_filters_resets_everything_and_removes_every_param():
    o = run("/desk?q=card&view=team&state=all&venture=alpha&approver=olive",
            steps=["localStorage.setItem(SKEY,'team'),0", "clearF()", "JSON.stringify([S.q,S.scope,S.state,S.f,S.one,S.view])"])
    assert o["url"] == "/desk", "Clear filters must drop ?q= and every other filter param"
    q, scope, state, f, one, view = json.loads(o["results"][2])
    assert (q, scope, state, one, view) == ("", "me", "open", None, "card")
    assert not any(f.values()) and o["q"] == ""
    assert "foccv2.desk.scope" not in o["store"] and "foccv2.desk.filters" not in o["store"]


def test_clear_source_resets_search_and_goes_to_plain_desk():
    old = re.search(r"function clearF\(\)\{.*?\n\}", SRC, re.S).group(0)
    assert "S.q=''" in old and "replaceState(null,'','/desk')" in old


# ---- Copy JSON ---------------------------------------------------------------------------------------------
@needs_node
def test_copy_one_card_json_has_every_field():
    full = card(5, answer={"option": "A", "comment": "ok", "actor": "olive", "answered_at": "t"}, cos_ack={"by": "x", "at": "t", "note": "n"},
                cos_ack_history=[{"by": "x", "at": "t", "note": "n"}], cos_review={"verdict": "agree"}, reassignments=[{"from": "a", "to": "b"}],
                informed=["dana"], function="website", withdrawn={"by": "q"}, **{"class": "team"})
    o = run(steps=[f"cardJson({json.dumps(full)})"])
    j = o["results"][0]
    for k in ("id", "short_id", "title", "class", "venture", "function", "approver", "informed", "from_handle", "created_at", "state", "blocking",
              "reversible", "problem", "problem_eist", "options", "recommended", "recommended_why", "links", "answer", "cos_review", "cos_ack",
              "cos_ack_history", "withdrawn", "reassign_history"):
        assert k in j, k
    assert j["answer"] == {"option": "A", "other_text": None, "comment": "ok", "actor": "olive", "time": "t"} and j["reassign_history"] == [{"from": "a", "to": "b"}]
    o = run("/desk?card=000001")
    assert 'data-copyjson="ask-' in o["stage"] and 'data-copylink="ask-' in o["stage"]


@needs_node
def test_copy_visible_as_json_respects_the_current_view():
    o = run("/desk?view=admin&state=open", steps=["document.getElementById('copyall').onclick(); 0"])
    assert o["copyall"] == "Copy 1 visible as JSON"
    got = json.loads(o["copied"][0])
    assert [c["title"] for c in got] == ["Admin only"]
    o = run("/desk?view=team&state=all", steps=["document.getElementById('copyall').onclick(); 0"])
    assert sorted(c["title"] for c in json.loads(o["copied"][0])) == ["Card 1", "Card 2", "Done one"]


@needs_node
def test_non_admin_never_gets_admin_cards_in_the_copy():
    visible = {**DESK, "asks": [a for a in DESK["asks"] if a["class"] != "admin"]}  # the API already strips them
    o = run("/desk?view=admin&state=all", me=ME_CORE, desk=visible, steps=["document.getElementById('copyall').onclick(); 0"])
    assert "Admin only" not in json.dumps(o["copied"]) and "Admin only" not in o["stage"]


# ---- API ---------------------------------------------------------------------------------------------------
def titles(r):
    assert r.status_code == 200, r.text
    return sorted(c["title"] for c in r.json())


def test_api_desk_json_format_json_with_filters(env):  # noqa: F811
    team = file_card(env, title="Team one")
    adm = file_card(env, title="Admin one", **{"class": "admin"})
    beta = file_card(env, title="Beta one", venture="beta")
    olive, _ = login(env, "olive")
    ann, _ = login(env, "ann")
    assert titles(olive.get("/api/desk.json?format=json&view=admin")) == ["Admin one"]
    assert titles(olive.get("/api/desk.json?format=json&view=all")) == ["Admin one", "Beta one", "Team one"]
    assert titles(olive.get("/api/desk.json?format=json&view=team")) == ["Beta one", "Team one"]
    assert titles(olive.get("/api/desk.json?format=json&view=all&venture=beta")) == ["Beta one"]
    assert titles(olive.get("/api/desk.json?format=json&view=all&q=" + team["ask_id"][-6:])) == ["Team one"]
    assert titles(olive.get("/api/desk.json?format=json&view=all&card=" + adm["ask_id"])) == ["Admin one"]
    assert titles(olive.get("/api/desk.json?format=json&view=all&state=answered")) == []
    j = olive.get("/api/desk.json?format=json&view=all&card=" + beta["ask_id"][-6:]).json()[0]
    assert j["id"] == beta["ask_id"] and j["short_id"] == beta["ask_id"][-6:] and "reassign_history" in j and j["answer"] is None
    for view in ("admin", "all"):  # non-admin: no admin cards, whatever they ask for
        assert "Admin one" not in json.dumps(ann.get(f"/api/desk.json?format=json&view={view}&state=all").json())
    assert ann.get("/api/desk.json?format=json&card=" + adm["ask_id"]).json() == []
    assert "asks" in olive.get("/api/desk.json").json()  # default response unchanged


# ---- layout --------------------------------------------------------------------------------------------------
def test_presence_box_moves_below_the_cards_and_collapses():
    assert SRC.index('id="stage"') < SRC.index('id="presbar"') < SRC.index('id="presence"')
    assert 'id="presence" class="collapsed"' in SRC and 'id="prestoggle"' in SRC and 'aria-expanded="false"' in SRC
    for needle in ('id="placebtns"', 'data-k="attention"', 'id="pwhen"', 'id="pwhen2"', "/api/presence"):
        assert needle in SRC


def test_page_is_served_with_the_presence_box(env):  # noqa: F811
    body = login(env, "olive")[0].get("/desk").text
    assert 'id="presence"' in body and 'id="placebtns"' in body and 'id="copyall"' in body


@needs_node
def test_presence_toggle_and_summary():
    o = run(steps=["document.getElementById('prestoggle').onclick(); document.getElementById('presence').classList.contains('collapsed')"])
    assert o["results"][0] is False
    o = run()
    assert o["presenceCollapsed"] is True
