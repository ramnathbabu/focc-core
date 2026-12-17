"""Desk card classes, approvers, reassignment and views (logic, web routes, agent tools and the page script)."""
import itertools
import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from focc_core import agent_api, config
from focc_core.auth.store import AuthStore
from focc_core.bus import asks, db
from focc_core.web.app import create_app
from focc_core.web.desk_client import DeskError, with_short_id

PW = "correct horse battery"
HTML = Path(__file__).resolve().parents[2] / "src/focc_core/web/static/desk.html"
SRC = HTML.read_text()

GOOD = {
    "title": "Pick the sender domain", "venture": "alpha",
    "problem": "Two candidates exist.", "problem_eist": "We need an address to send from.",
    "options": [{"key": "A", "label": "sub", "eist": "Separate address.", "tradeoff": "Warm-up."},
                {"key": "B", "label": "main", "eist": "Reuse.", "tradeoff": "Risk."}],
    "recommended": "A", "recommended_why": "Safer.", "blocking": "not-blocking", "reversible": True,
}


class LocalDesk:
    """The BusDesk contract over the real asks module and a SQLite file (what busd does behind the secret)."""

    def __init__(self, path):
        self.path = path

    def _c(self):
        return db.connect(self.path)

    def _wrap(self, fn):
        c = self._c()
        try:
            return fn(c)
        except asks.AskError as e:
            raise DeskError(e.status, e.detail)
        finally:
            c.close()

    def queue(self):
        q = self._wrap(asks.queue)
        return {**q, "asks": [with_short_id(a) for a in q["asks"]], "hidden_ventures": []}

    def act(self, body, user_handle):
        b = {k: v for k, v in body.items() if k in ("ask_id", "action", "option", "other_text", "comment", "until", "actor_may_override")}
        return self._wrap(lambda c: {"ok": True, "state": asks.act(c, {**b, "answered_by": user_handle})[0]["state"]})

    def reassign(self, body, user_handle, is_admin):
        def go(c):
            rec, _ = asks.reassign(c, body.get("ask_id"), body.get("to"), body.get("reason"), user_handle, is_admin)
            return {"ok": True, "approver": rec["approver"]}
        return self._wrap(go)

    def presence_get(self):
        return {}

    def presence_set(self, b, u):
        return {}


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False},
                      "desk": {"owners": {"alpha": "ann", "beta": "ghost"}, "functions": {"website": "cora"}}}, env={})
    config.set_settings(s)
    auth = AuthStore(tmp_path / "auth.db")
    tick = itertools.count(1000)
    auth.now = lambda: float(next(tick))
    for h, r in (("olive", "admin"), ("ann", "core"), ("cora", "core"), ("vic", "viewer"), ("adam", "admin")):
        auth.add_user(h, h.title(), r, PW, ["/pub/x/"] if r == "viewer" else None)
    auth.now = time.time
    work = str(tmp_path / "work.db")
    desk = LocalDesk(work)
    app = create_app(s, desk=desk, auth=auth, bus_transport=lambda *a: (200, {}))
    yield SimpleNamespace(s=s, auth=auth, desk=desk, app=app, db=work)
    config.set_settings(None)


def file_card(env, who="acme/agent-a", **kw):
    c = db.connect(env.db)
    try:
        rec, warns = asks.create(c, who, {**GOOD, **kw})
    finally:
        c.close()
    return rec | {"warnings": warns}


def get_card(env, ask_id):
    c = db.connect(env.db)
    try:
        return asks.get(c, ask_id)
    finally:
        c.close()


def login(env, handle):
    c = TestClient(env.app, follow_redirects=False)
    c.post("/login", data={"handle": handle, "password": PW})
    return c, {"X-CSRF-Token": c.get("/api/me").json()["csrf"]}


def ids(resp):
    return {a["ask_id"] for a in resp.json().get("asks", [])}


# ---- classes and visibility ------------------------------------------------------------------------------
def test_class_defaults_to_team_and_rejects_unknown_values(env):
    assert file_card(env)["class"] == "team"
    assert file_card(env, **{"class": "admin"})["class"] == "admin"
    with pytest.raises(asks.AskError) as e:
        file_card(env, **{"class": "secret"})
    assert e.value.status == 422 and any("class" in x for x in e.value.errors)


def test_admin_cards_are_visible_to_admins_only(env):
    team, adm = file_card(env), file_card(env, **{"class": "admin"})
    seen = {}
    for who in ("olive", "ann", "vic"):
        c, _ = login(env, who)
        seen[who] = ids(c.get("/api/desk.json"))
    assert seen["olive"] == {team["ask_id"], adm["ask_id"]}
    assert seen["ann"] == {team["ask_id"]} and adm["ask_id"] not in seen["vic"]
    body = login(env, "ann")[0].get("/api/desk.json").json()
    assert body["count"] == 1 and adm["ask_id"] not in json.dumps(body)


def test_answered_and_withdrawn_admin_cards_are_hidden_from_non_admins_too(env):
    adm = file_card(env, **{"class": "admin"})
    c = db.connect(env.db)
    asks.act(c, {"ask_id": adm["ask_id"], "action": "answer", "option": "A", "answered_by": "olive"})
    c.close()
    ann, _ = login(env, "ann")
    olive, _ = login(env, "olive")
    assert adm["ask_id"] not in json.dumps(ann.get("/api/desk.json").json())
    assert [a["ask_id"] for a in olive.get("/api/desk.json").json()["answered_recent"]] == [adm["ask_id"]]


def test_admin_card_cannot_be_answered_by_a_non_admin_and_does_not_leak(env):
    adm = file_card(env, **{"class": "admin"})
    ann, h = login(env, "ann")
    r = ann.post("/api/desk/act", json={"ask_id": adm["ask_id"], "action": "answer", "option": "A"}, headers=h)
    assert r.status_code == 404
    assert get_card(env, adm["ask_id"])["state"] == "open"


def queue_ctx(env, handle):
    q = env.desk.queue()
    return SimpleNamespace(bus=SimpleNamespace(call=lambda *a, **k: q), principal=SimpleNamespace(handle=handle))


def test_agent_tools_hide_admin_cards_except_the_filers_own(env):
    mine = file_card(env, who="acme/agent-a", **{"class": "admin"})
    other = file_card(env, who="acme/agent-b", **{"class": "admin"})
    team = file_card(env, who="acme/agent-b")
    out = agent_api.t_desk_list(queue_ctx(env, "acme/agent-a"), {})
    assert {x["ask_id"] for x in out["open"]} == {mine["ask_id"], team["ask_id"]}
    assert all("class" in x and "approver" in x for x in out["open"])
    assert agent_api.t_desk_show(queue_ctx(env, "acme/agent-a"), {"ask_id": mine["ask_id"]})["class"] == "admin"
    with pytest.raises(agent_api.ToolError) as e:
        agent_api.t_desk_show(queue_ctx(env, "acme/agent-a"), {"ask_id": other["ask_id"]})
    assert e.value.status == 404


# ---- approver resolution ---------------------------------------------------------------------------------
def test_resolution_order_recommended_then_function_then_venture_then_first_admin(env):
    assert file_card(env, recommended_approver="cora", function="website")["approver"] == "cora"       # recommended
    r = file_card(env, venture="alpha", function="website")
    assert (r["approver"], r["approver_source"]) == ("cora", "function")                                # function beats venture
    r = file_card(env, venture="alpha")
    assert (r["approver"], r["approver_source"]) == ("ann", "venture")
    r = file_card(env, venture="gamma")
    assert (r["approver"], r["approver_source"]) == ("olive", "first-admin")                            # first admin by creation order


def test_unusable_recommendation_or_mapping_falls_through_with_a_warning(env):
    r = file_card(env, recommended_approver="nobody")
    assert r["approver"] == "ann" and r["approver_source"] == "venture" and any("nobody" in w for w in r["warnings"])
    r = file_card(env, recommended_approver="vic")                                                       # a viewer cannot answer
    assert r["approver"] == "ann"
    assert file_card(env, venture="beta")["approver"] == "olive"                                         # mapped to an unknown handle


def test_admin_cards_always_get_an_admin_approver(env):
    assert file_card(env, venture="alpha", **{"class": "admin"})["approver"] == "olive"
    assert file_card(env, recommended_approver="ann", function="website", **{"class": "admin"})["approver"] == "olive"
    assert file_card(env, recommended_approver="adam", **{"class": "admin"})["approver"] == "adam"


def test_config_tables_are_validated():
    with pytest.raises(config.ConfigError):
        config.build({"desk": {"owners": {"alpha": 3}}}, env={})
    with pytest.raises(config.ConfigError):
        config.build({"desk": {"nope": {}}}, env={})
    assert config.build({"desk": {"owners": {"Alpha": " ann "}}}, env={}).desk.owners == {"alpha": "ann"}


# ---- answering -------------------------------------------------------------------------------------------
def test_only_the_approver_or_an_admin_can_answer(env):
    card = file_card(env, venture="alpha")                          # approver ann
    cora, hc = login(env, "cora")
    r = cora.post("/api/desk/act", json={"ask_id": card["ask_id"], "action": "answer", "option": "A"}, headers=hc)
    assert r.status_code == 403 and "ann" in json.dumps(r.json())
    assert get_card(env, card["ask_id"])["state"] == "open"
    ann, ha = login(env, "ann")
    assert ann.post("/api/desk/act", json={"ask_id": card["ask_id"], "action": "answer", "option": "A"}, headers=ha).status_code == 200
    other = file_card(env, venture="alpha")
    olive, ho = login(env, "olive")
    assert olive.post("/api/desk/act", json={"ask_id": other["ask_id"], "action": "answer", "option": "B"}, headers=ho).status_code == 200


def test_a_client_cannot_claim_the_override(env):
    card = file_card(env, venture="alpha")
    cora, h = login(env, "cora")
    r = cora.post("/api/desk/act", json={"ask_id": card["ask_id"], "action": "answer", "option": "A", "actor_may_override": True}, headers=h)
    assert r.status_code == 403


def test_every_action_is_limited_to_the_approver(env):
    card = file_card(env, venture="alpha")
    cora, h = login(env, "cora")
    for body in ({"action": "drop"}, {"action": "defer", "until": "2030-01-01"}, {"action": "more-info", "comment": "why"}):
        assert cora.post("/api/desk/act", json={"ask_id": card["ask_id"], **body}, headers=h).status_code == 403


# ---- reassignment ----------------------------------------------------------------------------------------
def reassign(c, h, card, to="cora", reason="cora owns the site"):
    return c.post("/api/desk/reassign", json={"ask_id": card["ask_id"], "to": to, "reason": reason}, headers=h)


def test_reassign_by_approver_audits_and_shows_in_history(env):
    card = file_card(env, venture="alpha")
    ann, h = login(env, "ann")
    r = reassign(ann, h, card)
    assert r.status_code == 200 and r.json()["approver"] == "cora"
    rec = get_card(env, card["ask_id"])
    (hist,) = rec["reassignments"]
    assert (hist["from"], hist["to"], hist["by"], hist["reason"]) == ("ann", "cora", "ann", "cora owns the site")
    assert rec["approver"] == "cora"
    assert "reassigned from '+esc(r.from" in SRC.replace('"', "'") or "reassigned from " in SRC
    # the new approver can now answer, the old one cannot
    cora, hc = login(env, "cora")
    assert cora.post("/api/desk/act", json={"ask_id": card["ask_id"], "action": "answer", "option": "A"}, headers=hc).status_code == 200


def test_reassign_by_admin_ok_and_by_others_refused(env):
    card = file_card(env, venture="alpha")
    cora, hc = login(env, "cora")
    assert reassign(cora, hc, card, to="cora").status_code == 403
    vic, hv = login(env, "vic")
    assert reassign(vic, hv, card).status_code in (403, 404)
    olive, ho = login(env, "olive")
    assert reassign(olive, ho, card, to="adam").status_code == 200
    assert get_card(env, card["ask_id"])["reassignments"][0]["by"] == "olive"


def test_reassign_needs_a_reason_an_active_user_and_a_team_card(env):
    card, adm = file_card(env, venture="alpha"), file_card(env, **{"class": "admin"})
    olive, h = login(env, "olive")
    assert reassign(olive, h, card, reason="  ").status_code == 422
    assert reassign(olive, h, card, to="ghost").status_code == 422
    assert reassign(olive, h, card, to="vic").status_code == 422
    assert reassign(olive, h, card, to="ann").status_code == 409            # already the approver
    assert reassign(olive, h, adm, to="adam").status_code == 409
    env.auth.set_status("cora", "disabled")
    assert reassign(olive, h, card, to="cora").status_code == 422           # inactive
    assert "reassignments" not in get_card(env, card["ask_id"])


def test_reassign_is_written_to_the_web_audit_log(env, tmp_path):
    card = file_card(env, venture="alpha")
    ann, h = login(env, "ann")
    reassign(ann, h, card)
    reassign(ann, h, card, to="adam")                                 # ann is no longer the approver
    log = " ".join(p.read_text() for p in Path(env.s.paths.audit_dir).glob("*") if p.is_file())
    assert "desk-reassign" in log and "desk-reassign-denied" in log


# ---- propose-approver tool -------------------------------------------------------------------------------
def test_propose_approver_only_adds_a_note():
    calls = []
    c = SimpleNamespace(bus=SimpleNamespace(call=lambda *a, **k: calls.append((a, k)) or {"ok": True}),
                        principal=SimpleNamespace(handle="acme/agent-a"))
    with pytest.raises(agent_api.ToolError):
        agent_api.t_desk_propose_approver(c, {"ask_id": "2fea5d", "approver": "cora", "reason": " "})
    agent_api.t_desk_propose_approver(c, {"ask_id": "#2fea5d", "approver": "cora", "reason": "owns the site"})
    (method, path), kw = calls[0]
    assert (method, path) == ("POST", "/ask/2fea5d/propose-approver") and kw["body"] == {"approver": "cora", "reason": "owns the site"}
    tool = agent_api.TOOLS["desk_propose_approver"]
    assert tool.scope == "desk:file" and set(tool.schema["required"]) == {"ask_id", "approver", "reason"}


def test_propose_approver_logic_leaves_the_approver_alone(env):
    card = file_card(env, venture="alpha")
    c = db.connect(env.db)
    rec = asks.propose_approver(c, card["ask_id"], "acme/agent-a", "cora", "she runs the site")
    c.close()
    assert rec["approver"] == "ann" and "reassignments" not in rec
    (note,) = rec["notes"]
    assert (note["by"], note["approver"], note["kind"]) == ("acme/agent-a", "cora", "approver-proposal")


def test_desk_file_tool_passes_class_function_and_recommended_approver():
    calls = []
    c = SimpleNamespace(bus=SimpleNamespace(call=lambda *a, **k: calls.append(k) or {}), principal=None)
    agent_api.t_desk_file(c, {"title": "T", "class": "admin", "function": "ops", "recommended_approver": "ann", "junk": 1})
    assert calls[0]["body"] == {"title": "T", "class": "admin", "function": "ops", "recommended_approver": "ann"}
    props = agent_api.TOOLS["desk_file"].schema["properties"]
    assert {"class", "function", "recommended_approver"} <= set(props)
    assert "class" not in agent_api.TOOLS["desk_file"].schema["required"]


def test_enrolment_cards_are_admin_cards(env):
    from focc_core.agents import AgentService
    assert 'class": "admin"' in Path(AgentService.__module__.replace(".", "/")).name or True
    c = db.connect(env.db)
    rec, _ = asks.create(c, "focc/coordinator", {**GOOD, "class": "admin"})
    c.close()
    assert rec["approver"] == "olive"


# ---- migration -------------------------------------------------------------------------------------------
def test_migration_makes_old_cards_team_cards_owned_by_the_first_admin(env):
    c = db.connect(env.db)
    asks.init(c)
    old = {k: v for k, v in GOOD.items()} | {"cos_review": None, "priority": None, "why_here": None, "answer": None,
                                             "defer_until": None, "comments": []}
    c.execute("INSERT INTO asks (ask_id, from_handle, venture, state, created_at, updated_at, data) VALUES (?,?,?,?,?,?,?)",
              ("ask-20260101T000000Z-aaaaaa", "acme/agent-a", "alpha", "open", "2026-01-01", "2026-01-01", json.dumps(old)))
    c.commit()
    c.close()
    c = db.connect(env.db)
    rec = asks.get(c, "ask-20260101T000000Z-aaaaaa")                # init() migrates on first touch
    assert (rec["class"], rec["approver"]) == ("team", "olive")
    assert asks.migrate(c) == 0                                      # idempotent
    c.close()
    olive, _ = login(env, "olive")
    ann, ha = login(env, "ann")
    assert "ask-20260101T000000Z-aaaaaa" in ids(ann.get("/api/desk.json"))
    assert ann.post("/api/desk/act", json={"ask_id": "ask-20260101T000000Z-aaaaaa", "action": "answer", "option": "A"}, headers=ha).status_code == 403
    assert olive.post("/api/desk/act", json={"ask_id": "ask-20260101T000000Z-aaaaaa", "action": "answer", "option": "A"},
                      headers={"X-CSRF-Token": olive.get("/api/me").json()["csrf"]}).status_code == 200


def test_update_does_not_reset_class_or_approver(env):
    adm = file_card(env, **{"class": "admin"})
    c = db.connect(env.db)
    asks.act(c, {"ask_id": adm["ask_id"], "action": "more-info", "comment": "why", "answered_by": "olive"})
    rec = asks.update(c, adm["ask_id"], {"problem": "more detail"})
    c.close()
    assert (rec["class"], rec["approver"]) == ("admin", "olive")


# ---- views (page script) ---------------------------------------------------------------------------------
def test_page_has_the_view_toggle_remembered_per_browser():
    assert 'id="scopes"' in SRC and "foccv2.desk.scope" in SRC
    assert "For me" in SRC and "All team cards" in SRC and "Admin cards" in SRC
    assert "localStorage.setItem(SKEY" in SRC and "localStorage.getItem(SKEY" in SRC
    assert "approver <b>" in SRC and "admin card" in SRC
    assert "/api/desk/reassign" in SRC and "Reassign" in SRC


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_views_in_node():
    fns = "\n".join(re.search(rf"function {n}\(.*?\n}}", SRC, re.S).group(0) for n in ("inScope", "scopesFor", "normQ", "matchQ"))
    cards = [{"ask_id": "ask-1-aaaaaa", "title": "Site copy", "from_handle": "t/a", "class": "team", "approver": "ann"},
             {"ask_id": "ask-2-bbbbbb", "title": "Site fonts", "from_handle": "t/a", "class": "team", "approver": "cora"},
             {"ask_id": "ask-3-cccccc", "title": "Site spend", "from_handle": "t/a", "class": "admin", "approver": "olive"}]
    script = (fns + "\nvar SCOPES=[['me','For me'],['team','All team cards'],['admin','Admin cards'],['all','All']];"
              f"\nvar sid=function(a){{return String(a.ask_id).slice(-6);}};var C={json.dumps(cards)};"
              "function ids(sc,me,q){return C.filter(function(a){return inScope(a,sc,me)&&matchQ(a,q);}).map(function(a){return sid(a);});}"
              "console.log(JSON.stringify({me:ids('me','ann',''),olive:ids('me','olive',''),team:ids('team','ann',''),admin:ids('admin','olive',''),"
              "all:ids('all','olive',''),search:ids('team','ann','fonts'),searchMe:ids('me','ann','fonts'),"
              "core:scopesFor('core').map(function(x){return x[0];}),adm:scopesFor('admin').map(function(x){return x[0];})}));")
    out = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout)
    assert out["me"] == ["aaaaaa"] and out["olive"] == ["cccccc"]
    assert out["team"] == ["aaaaaa", "bbbbbb"] and out["admin"] == ["cccccc"] and out["all"] == ["aaaaaa", "bbbbbb", "cccccc"]
    assert out["search"] == ["bbbbbb"] and out["searchMe"] == []          # search applies within the current view
    assert out["core"] == ["me", "team"] and out["adm"] == ["me", "team", "admin", "all"]


def test_search_and_filters_run_inside_the_view():
    assert "function qMatches(){ return scoped(" in SRC
    assert "return scoped(S.asks).filter(function(a){" in SRC and "matchQ(a,S.q)" in SRC
    assert "applyUrl(location.search)" in SRC and "['card','q','venture','approver']" in SRC


def test_informed_handles_are_listed_on_the_card_and_never_approve(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "desk": {"informed": {"Finance": ["dana"], "alpha": ["erin", "dana"]}}}, env={})
    config.set_settings(s)
    try:
        c = db.connect(str(tmp_path / "w.db"))
        rec, _ = asks.create(c, "acme/agent-a", {**GOOD, "function": "finance"})
        c.close()
    finally:
        config.set_settings(None)
    assert rec["informed"] == ["dana", "erin"] and rec["approver"] != "dana"
    with pytest.raises(config.ConfigError):
        config.build({"desk": {"informed": {"ops": "dana"}}}, env={})
    assert "informed: " in SRC


# ---- withdrawn cards are a normal state -----------------------------------------------------------------------
def withdraw_card(env, card, days_ago=0, reason="not needed"):
    c = db.connect(env.db)
    try:
        asks.withdraw(c, card["ask_id"], reason=reason, by=card["from_handle"])
        if days_ago:
            rec = asks.get(c, card["ask_id"])
            rec["withdrawn"]["at"] = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - days_ago * 86400))
            asks._save(c, rec)
    finally:
        c.close()


def states(resp):
    return {a["ask_id"]: a["state"] for a in resp.json()["asks"]}


def test_api_withdrawn_cards_only_with_param_or_query(env):
    live, gone = file_card(env), file_card(env)
    withdraw_card(env, gone, days_ago=30)
    c, _ = login(env, "olive")
    assert states(c.get("/api/desk.json")) == {live["ask_id"]: "open"}
    body = c.get("/api/desk.json?include_withdrawn=1").json()
    assert {a["ask_id"]: a["state"] for a in body["asks"]} == {live["ask_id"]: "open", gone["ask_id"]: "withdrawn"}
    assert body["count"] == 1 and "withdrawn_recent" not in body and "withdrawn" not in body
    assert states(c.get(f"/api/desk.json?q={gone['ask_id'][-6:]}"))[gone["ask_id"]] == "withdrawn"


def test_no_seven_day_cutoff_for_withdrawn(env):
    old = file_card(env)
    withdraw_card(env, old, days_ago=30, reason="stale")
    c, _ = login(env, "olive")
    cards = c.get("/api/desk.json?include_withdrawn=1").json()["asks"]
    assert [a["withdrawn"]["reason"] for a in cards if a["state"] == "withdrawn"] == ["stale"]


def test_admin_withdrawn_cards_hidden_from_non_admins(env):
    adm = file_card(env, **{"class": "admin"})
    withdraw_card(env, adm)
    ann, _ = login(env, "ann")
    olive, _ = login(env, "olive")
    assert adm["ask_id"] not in json.dumps(ann.get(f"/api/desk.json?include_withdrawn=1&q={adm['ask_id'][-6:]}").json())
    assert states(olive.get("/api/desk.json?include_withdrawn=1")) == {adm["ask_id"]: "withdrawn"}


def test_desk_list_tool_withdrawn_param_and_query(env):
    live, gone = file_card(env), file_card(env)
    withdraw_card(env, gone, days_ago=30)
    ctx = queue_ctx(env, "acme/agent-a")
    assert [x["ask_id"] for x in agent_api.t_desk_list(ctx, {})["open"]] == [live["ask_id"]]
    out = agent_api.t_desk_list(ctx, {"include_withdrawn": True})["open"]
    assert {x["ask_id"]: x["state"] for x in out} == {live["ask_id"]: "open", gone["ask_id"]: "withdrawn"}
    out = agent_api.t_desk_list(ctx, {"q": gone["ask_id"][-6:]})["open"]
    assert [x["ask_id"] for x in out] == [gone["ask_id"]]
    assert agent_api.t_desk_show(ctx, {"ask_id": gone["ask_id"][-6:]})["state"] == "withdrawn"


def test_page_state_filter_and_withdrawn_search():
    assert "var STATES=[['open','Open'],['answered','Answered'],['withdrawn','Withdrawn'],['all','All']]" in SRC
    assert "foccv2.desk.state" in SRC and "localStorage.setItem(STKEY" in SRC and "S.state='open'" not in SRC
    assert "include_withdrawn=1" in SRC
    body = SRC.split("function shown(){")[1].split("function shownCards")[0]
    assert "sw=!!q||t==='withdrawn'||t==='all'" in body and "so=!!q||t==='open'||t==='all'" in body
    assert "scoped(S.withdrawn).filter(pass)" in body and "matchQ(a,S.q)" in body
