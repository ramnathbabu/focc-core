"""Decision Desk: validation, auth, state machine, delivery."""
import copy
import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from tests.bus.test_api import client, _reg  # noqa: F401

A = "acme/agent-a"
B = "acme/agent-b"
COS = "focc/coordinator"
TOK = {A: "a-token", B: "b-token", COS: "c-token"}
SECRET = "desk-test-secret"


def hdr(h):
    return {"X-Bus-Auth": f"{h}:{TOK[h]}"}


GOOD = {
    "title": "Pick the sender domain", "venture": "team-a",
    "problem": "Outreach needs a sending identity; two candidates exist.",
    "problem_eist": "We need an address to send emails from. Two choices are on the table.",
    "options": [
        {"key": "A", "label": "outreach subdomain", "eist": "Use a separate address for mass mail.", "tradeoff": "Costs a day to warm up."},
        {"key": "B", "label": "main domain", "eist": "Reuse the main address.", "tradeoff": "Risks the main reputation."},
    ],
    "recommended": "A", "recommended_why": "Keeps the main address safe.",
    "blocking": "not-blocking", "reversible": True,
}


@pytest.fixture
def desk(client, tmp_path, monkeypatch):
    from focc_core.bus import app as appmod
    for h in (A, B, COS):
        ns, _, nm = h.partition("/")
        _reg(client, h, ns, nm)
    tf = tmp_path / "hashes.json"
    tf.write_text(json.dumps({h: hashlib.sha256(t.encode()).hexdigest() for h, t in TOK.items()}))
    sf = tmp_path / "desk-secret"
    sf.write_text(SECRET + "\n")
    monkeypatch.setattr(appmod, "_TOKEN_HASHES", str(tf))
    monkeypatch.setattr(appmod, "AGENT_AUTH_LOG", str(tmp_path / "auth.log"))
    monkeypatch.setattr(appmod, "_ASKS_AUDIT", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("BUSD_DESK_SECRET", str(sf))

    class D:
        pass
    d = D()
    d.c = client
    d.loop = TestClient(appmod.app, base_url="http://testserver", client=("127.0.0.1", 5000))
    d.audit = tmp_path / "audit.jsonl"
    d.ask = lambda body=GOOD, who=A: client.post("/ask", json=body, headers=hdr(who))
    d.act = lambda body, secret=SECRET, c=None: (c or d.loop).post(
        "/desk/act", json={"answered_by": "alice", **body}, headers={"X-Desk-Secret": secret})
    return d


def errs(r):
    return r.json()["detail"]["errors"]


def mut(**kw):
    b = copy.deepcopy(GOOD)
    b.update(kw)
    return b


# ---- validation
@pytest.mark.parametrize("field", ["title", "venture", "problem", "problem_eist", "recommended_why",
                                    "recommended", "blocking", "reversible", "options"])
def test_required_fields(desk, field):
    b = copy.deepcopy(GOOD)
    del b[field]
    r = desk.ask(b)
    assert r.status_code == 422 and any(e.startswith(field) for e in errs(r))


def test_all_missing_listed_at_once(desk):
    r = desk.ask({})
    assert r.status_code == 422 and len(errs(r)) >= 8


def test_title_length(desk):
    assert desk.ask(mut(title="x" * 101)).status_code == 422
    assert desk.ask(mut(title="x" * 100)).status_code == 200


def test_options_rules(desk):
    o = GOOD["options"]
    assert desk.ask(mut(options=o[:1])).status_code == 422
    seven = [{**o[0], "key": k} for k in "ABCDEFG"]
    assert desk.ask(mut(options=seven)).status_code == 422
    assert desk.ask(mut(options=[o[0], {**o[1], "key": "A"}])).status_code == 422
    for f in ("label", "eist", "tradeoff"):
        bad = {k: v for k, v in o[1].items() if k != f}
        assert desk.ask(mut(options=[o[0], bad])).status_code == 422
    assert desk.ask(mut(options=[o[0], {**o[1], "eist": "x" * 401}])).status_code == 422


def test_recommended_must_be_a_key(desk):
    assert desk.ask(mut(recommended="Z")).status_code == 422


def test_by_date_needs_needed_by(desk):
    assert desk.ask(mut(blocking="by-date")).status_code == 422
    assert desk.ask(mut(blocking="by-date", needed_by="2026-12-01")).status_code == 200
    assert desk.ask(mut(blocking="by-date", needed_by="soon")).status_code == 422


def test_default_refused_when_irreversible(desk):
    d = {"option": "A", "after_date": "2026-12-01"}
    assert desk.ask(mut(reversible=False, default_if_unanswered=d)).status_code == 422
    assert desk.ask(mut(reversible=True, default_if_unanswered=d)).status_code == 200
    assert desk.ask(mut(default_if_unanswered={"option": "Q", "after_date": "2026-12-01"})).status_code == 422


@pytest.mark.parametrize("secret", ["password=hunter22", "the token: abcdef123", "-----BEGIN RSA PRIVATE" + " KEY-----",
                                     "a" * 41 + "1" * 2, "Abcdefghij0123456789ABCDEFGHIJ0123456789abcdef"])
def test_secret_guard(desk, secret):
    r = desk.ask(mut(problem="see " + secret))
    assert r.status_code == 422 and any("secret guard" in e for e in errs(r))


def test_secret_guard_in_option_and_link(desk):
    o = copy.deepcopy(GOOD["options"])
    o[0]["tradeoff"] = "api_key=sk12345"
    assert desk.ask(mut(options=o)).status_code == 422


def test_pathish_is_only_a_warning(desk):
    r = desk.ask(mut(problem_eist="see /a/b /c/d /e/f 10.0.0.1 and `x`"))
    assert r.status_code == 200 and r.json()["warnings"]


def test_hidden_venture_allowed(desk):
    assert desk.ask(mut(venture="secret-venture")).status_code == 200


def test_handle_from_body_ignored(desk):
    r = desk.ask(mut(from_handle=B))
    rec = desk.c.get(f"/ask/{r.json()['ask_id']}", headers=hdr(A)).json()
    assert rec["from_handle"] == A


# ---- auth
def test_no_auth_refused(desk):
    assert desk.c.post("/ask", json=GOOD).status_code == 403
    assert desk.c.post("/ask", json=GOOD, headers={"X-Bus-Auth": f"{A}:wrong"}).status_code == 403


def test_agent_cannot_review_or_read_others(desk):
    aid = desk.ask().json()["ask_id"]
    rv = {"verdict": "agree", "note": "ok"}
    assert desk.c.post(f"/ask/{aid}/review", json=rv, headers=hdr(A)).status_code == 403
    assert desk.c.get(f"/ask/{aid}", headers=hdr(B)).status_code == 404
    assert desk.c.get("/asks", headers=hdr(B)).json()["asks"] == []
    assert len(desk.c.get("/asks", headers=hdr(A)).json()["asks"]) == 1
    assert len(desk.c.get("/asks", headers=hdr(COS)).json()["asks"]) == 1
    assert desk.c.get(f"/ask/{aid}", headers=hdr(COS)).status_code == 200
    assert desk.c.post(f"/ask/{aid}/withdraw", headers=hdr(B)).status_code == 404
    assert desk.c.post(f"/ask/{aid}/update", json={"title": "x"}, headers=hdr(B)).status_code == 404


def test_list_filters(desk):
    desk.ask(); desk.ask(mut(venture="acme"), B)
    assert len(desk.c.get("/asks?venture=acme", headers=hdr(COS)).json()["asks"]) == 1
    assert len(desk.c.get(f"/asks?from={A}", headers=hdr(COS)).json()["asks"]) == 1


def test_desk_act_guards(desk):
    aid = desk.ask().json()["ask_id"]
    body = {"ask_id": aid, "action": "drop"}
    assert desk.act(body, c=desk.c).status_code == 403                  # not loopback
    assert desk.act(body, secret="nope").status_code == 403             # wrong secret
    assert desk.loop.post("/desk/act", json=body).status_code == 403    # no secret
    assert desk.c.post("/desk/act", json=body, headers=hdr(COS)).status_code == 403   # even the CoS
    r = desk.loop.post("/desk/act", json=body, headers={"X-Desk-Secret": SECRET, "X-Forwarded-For": "1.2.3.4"})
    assert r.status_code == 403                                         # proxied
    assert desk.loop.get("/desk/queue").status_code == 403
    assert desk.act(body).status_code == 200


# ---- review + state machine
def test_review_and_queue(desk):
    aid = desk.ask().json()["ask_id"]
    r = desk.c.post(f"/ask/{aid}/review", headers=hdr(COS), json={
        "verdict": "caveat", "note": "fine", "prefers": "B", "checks": ["c"], "rulings": ["r"],
        "priority": 5, "why_here": "blocks launch"})
    assert r.status_code == 200 and r.json()["cos_review"]["prefers"] == "B" and r.json()["priority"] == 5
    assert desk.c.post(f"/ask/{aid}/review", headers=hdr(COS), json={"verdict": "meh", "note": "x"}).status_code == 422
    q = desk.loop.get("/desk/queue", headers={"X-Desk-Secret": SECRET}).json()
    assert [a["ask_id"] for a in q["asks"]] == [aid]


def test_cos_is_notified_on_ask(desk):
    aid = desk.ask().json()["ask_id"]
    inbox = desk.c.get("/inbox", params={"handle": COS}, headers=hdr(COS)).json()
    msgs = inbox if isinstance(inbox, list) else inbox.get("messages", inbox.get("inbox", []))
    assert any(m["subject"].startswith(f"desk: new ask {aid}") for m in msgs)


def test_answer_delivers_to_asker(desk):
    aid = desk.ask().json()["ask_id"]
    r = desk.act({"ask_id": aid, "action": "answer", "option": "B", "comment": "go with main"})
    assert r.status_code == 200 and r.json()["state"] == "answered" and r.json()["message_id"]
    import focc_core.bus.mailbox as mb, focc_core.bus.db as dbm
    c = dbm.connect()
    inbox = mb.get_inbox(c, A)
    c.close()
    m = [x for x in inbox if x["from_handle"] == "console/desk"][0]
    assert m["subject"] == f"desk: answer on {aid} — Pick the sender domain"
    assert "B: main domain" in m["body"] and "go with main" in m["body"] and m["kind"] == "fyi"
    assert desk.audit.read_text().count(aid) == 1
    assert desk.c.get(f"/ask/{aid}", headers=hdr(A)).json()["answer"]["actor"] == "alice"
    assert desk.act({"ask_id": aid, "action": "drop"}).status_code == 409   # terminal


def test_answer_other_and_bad_option(desk):
    aid = desk.ask().json()["ask_id"]
    assert desk.act({"ask_id": aid, "action": "answer", "option": "Z"}).status_code == 422
    assert desk.act({"ask_id": aid, "action": "answer", "option": "other"}).status_code == 422
    r = desk.act({"ask_id": aid, "action": "answer", "option": "other", "other_text": "neither"})
    assert r.status_code == 200


def test_defer_hidden_until_due(desk):
    aid = desk.ask().json()["ask_id"]
    assert desk.act({"ask_id": aid, "action": "defer", "until": "2999-01-01"}).json()["state"] == "deferred"
    q = lambda: desk.loop.get("/desk/queue", headers={"X-Desk-Secret": SECRET}).json()["asks"]
    assert q() == []
    assert desk.act({"ask_id": aid, "action": "defer", "until": "2020-01-01"}).status_code == 200
    assert [a["ask_id"] for a in q()] == [aid]
    assert desk.act({"ask_id": aid, "action": "defer", "until": "tomorrow"}).status_code == 422


def test_more_info_roundtrip(desk):
    aid = desk.ask().json()["ask_id"]
    assert desk.act({"ask_id": aid, "action": "more-info"}).status_code == 422     # comment required
    r = desk.act({"ask_id": aid, "action": "more-info", "comment": "what does B cost?"})
    assert r.json()["state"] == "more-info"
    import focc_core.bus.mailbox as mb, focc_core.bus.db as dbm
    c = dbm.connect()
    m = [x for x in mb.get_inbox(c, A) if x["from_handle"] == "console/desk"][0]
    c.close()
    assert m["kind"] == "ask" and f"POST /ask/{aid}/update" in m["body"] and "what does B cost?" in m["body"]
    desk.c.post(f"/ask/{aid}/review", headers=hdr(COS), json={"verdict": "agree", "note": "x"})
    r = desk.c.post(f"/ask/{aid}/update", headers=hdr(A), json={"problem_eist": "B costs 5 rupees."})
    assert r.status_code == 200 and r.json()["state"] == "open" and r.json()["cos_review"] is None
    assert r.json()["problem_eist"] == "B costs 5 rupees."
    assert desk.c.post(f"/ask/{aid}/update", headers=hdr(A), json={"title": ""}).status_code == 422


def test_withdraw_and_terminal(desk):
    aid = desk.ask().json()["ask_id"]
    assert desk.c.post(f"/ask/{aid}/withdraw", headers=hdr(A)).json()["state"] == "withdrawn"
    assert desk.c.post(f"/ask/{aid}/withdraw", headers=hdr(A)).status_code == 409
    assert desk.act({"ask_id": aid, "action": "drop"}).status_code == 409
    assert desk.c.post(f"/ask/{aid}/update", headers=hdr(A), json={"title": "x"}).status_code == 409
    assert desk.loop.get("/desk/queue", headers={"X-Desk-Secret": SECRET}).json()["asks"] == []


def test_default_due_flag(desk):
    aid = desk.ask(mut(default_if_unanswered={"option": "A", "after_date": "2020-01-01"})).json()["ask_id"]
    q = desk.loop.get("/desk/queue", headers={"X-Desk-Secret": SECRET}).json()["asks"]
    assert q[0]["default_due"] is True and q[0]["state"] == "open"   # flagged, never auto-actioned


# ---- 1.19.0: CoS ack + last-checked
def _q(desk):
    return desk.loop.get("/desk/queue", headers={"X-Desk-Secret": SECRET}).json()


def test_ack_cos_only_and_state_unchanged(desk):
    aid = desk.ask().json()["ask_id"]
    assert desk.c.post(f"/ask/{aid}/ack", headers=hdr(COS), json={"note": "x"}).status_code == 409  # still open
    desk.act({"ask_id": aid, "action": "answer", "option": "A"})
    assert desk.c.post(f"/ask/{aid}/ack", headers=hdr(B), json={"note": "x"}).status_code == 403
    assert desk.c.post(f"/ask/{aid}/ack", headers=hdr(COS), json={}).status_code == 422
    r = desk.c.post(f"/ask/{aid}/ack", headers=hdr(COS), json={"note": "domain set up"})
    assert r.status_code == 200 and r.json()["state"] == "answered" and r.json()["cos_ack"]["note"] == "domain set up"
    r2 = desk.c.post(f"/ask/{aid}/ack", headers=hdr(COS), json={"note": "second"})
    assert r2.json()["cos_ack"]["note"] == "second"
    lines = [json.loads(x) for x in desk.audit.read_text().splitlines()]
    acks = [x for x in lines if x["action"] == "cos-ack"]
    assert len(acks) == 2 and acks[1]["previous"]["note"] == "domain set up"
    assert desk.c.post("/ask/ask-nope/ack", headers=hdr(COS), json={"note": "x"}).status_code == 404


def test_last_checked_moves_only_on_cos_calls(desk):
    aid = desk.ask().json()["ask_id"]
    assert _q(desk)["cos_last_checked"] is None
    desk.c.get("/asks", headers=hdr(A))
    desk.c.get(f"/ask/{aid}", headers=hdr(A))
    assert _q(desk)["cos_last_checked"] is None            # an agent reading does not count
    for call in (lambda: desk.c.get("/asks", headers=hdr(COS)),
                 lambda: desk.c.get(f"/ask/{aid}", headers=hdr(COS)),
                 lambda: desk.c.post(f"/ask/{aid}/review", headers=hdr(COS), json={"verdict": "agree", "note": "ok"})):
        import focc_core.bus.db as dbm
        c = dbm.connect(); c.execute("DELETE FROM desk_kv"); c.commit(); c.close()
        call()
        assert _q(desk)["cos_last_checked"] is not None
    import focc_core.bus.db as dbm
    c = dbm.connect(); c.execute("DELETE FROM desk_kv"); c.commit(); c.close()
    desk.act({"ask_id": aid, "action": "answer", "option": "A"})
    desk.c.post(f"/ask/{aid}/ack", headers=hdr(COS), json={"note": "x"})
    assert _q(desk)["cos_last_checked"] is not None


def test_queue_has_recent_answered_with_ack(desk):
    a1 = desk.ask().json()["ask_id"]
    a2 = desk.ask().json()["ask_id"]
    desk.act({"ask_id": a1, "action": "answer", "option": "B", "comment": "ok"})
    desk.c.post(f"/ask/{a1}/ack", headers=hdr(COS), json={"note": "done"})
    q = _q(desk)
    assert [a["ask_id"] for a in q["asks"]] == [a2]
    assert [a["ask_id"] for a in q["answered_recent"]] == [a1]
    assert q["answered_recent"][0]["cos_ack"]["note"] == "done"
    # older than 7 days drops out
    import focc_core.bus.db as dbm, focc_core.bus.asks as am
    c = dbm.connect()
    rec = am.get(c, a1); rec["answer"]["answered_at"] = "2020-01-01T00:00:00+00:00"; am._save(c, rec); c.close()
    assert _q(desk)["answered_recent"] == []


def test_answer_requires_authenticated_identity_not_literal(desk):
    aid = desk.ask().json()["ask_id"]
    r = desk.loop.post("/desk/act", json={"ask_id": aid, "action": "answer", "option": "A"},
                       headers={"X-Desk-Secret": SECRET})
    assert r.status_code == 422
    r = desk.loop.post("/desk/act", json={"ask_id": aid, "action": "answer", "option": "A", "answered_by": "carol"},
                       headers={"X-Desk-Secret": SECRET})
    assert r.status_code == 200
    assert desk.c.get(f"/ask/{aid}", headers=hdr(A)).json()["answer"]["actor"] == "carol"


def test_comment_actor_is_the_given_user(desk):
    aid = desk.ask().json()["ask_id"]
    assert desk.act({"ask_id": aid, "action": "more-info", "comment": "which one?"}).status_code == 200
    rec = desk.c.get(f"/ask/{aid}", headers=hdr(A)).json()
    assert rec["comments"][-1]["actor"] == "alice"


def test_desk_guard_private_scope_admits_internal_network_but_still_needs_secret(desk, monkeypatch):
    internal = TestClient(__import__("focc_core.bus.app", fromlist=["app"]).app, client=("172.20.0.5", 4000))
    aid = desk.ask().json()["ask_id"]
    body = {"ask_id": aid, "action": "drop", "answered_by": "alice"}
    h = {"X-Desk-Secret": SECRET}
    assert internal.post("/desk/act", json=body, headers=h).status_code == 403          # default: loopback only
    monkeypatch.setenv("BUSD_DESK_CLIENT_SCOPE", "private")
    assert internal.post("/desk/act", json=body, headers={"X-Desk-Secret": "wrong"}).status_code == 403
    pub = TestClient(__import__("focc_core.bus.app", fromlist=["app"]).app, client=("8.8.8.8", 4000))
    assert pub.post("/desk/act", json=body, headers=h).status_code == 403               # public address never
    assert internal.post("/desk/act", json=body, headers=h).status_code == 200


# ---- publisher-only withdraw and supersede -------------------------------------------------------------------

def _wd(desk, aid, who=A, **body):
    return desk.c.post(f"/ask/{aid}/withdraw", headers=hdr(who), json={"reason": "no longer needed", "open_only": True, **body})


def test_withdraw_records_reason_and_audit(desk):
    aid = desk.ask().json()["ask_id"]
    r = _wd(desk, aid[-6:])                                   # short id works
    assert r.status_code == 200 and r.json()["state"] == "withdrawn"
    assert r.json()["withdrawn"]["by"] == A and r.json()["withdrawn"]["reason"] == "no longer needed"
    q = desk.loop.get("/desk/queue", headers={"X-Desk-Secret": SECRET}).json()
    assert [x["ask_id"] for x in q["asks"]] == [] and [x["ask_id"] for x in q["withdrawn"]] == [aid]
    line = json.loads(desk.audit.read_text().splitlines()[-1])
    assert line["action"] == "withdraw" and line["ask_id"] == aid and line["by"] == A


def test_withdraw_is_publisher_only_even_for_the_coordinator(desk):
    aid = desk.ask().json()["ask_id"]
    assert _wd(desk, aid, who=B).status_code == 404
    assert _wd(desk, aid, who=COS).status_code == 404
    assert desk.c.get("/asks", headers=hdr(A)).json()["asks"][0]["state"] == "open"


def test_withdraw_open_only_and_needs_reason(desk):
    aid = desk.ask().json()["ask_id"]
    assert desk.c.post(f"/ask/{aid}/withdraw", headers=hdr(A), json={"open_only": True}).status_code == 422
    desk.act({"ask_id": aid, "action": "defer", "until": "2999-01-01"})
    assert _wd(desk, aid).status_code == 409                 # deferred is not open
    other = desk.ask().json()["ask_id"]
    desk.act({"ask_id": other, "action": "answer", "option": "A"})
    assert _wd(desk, other).status_code == 409


def test_supersede_chain_withdraws_each_old_card(desk):
    a1 = desk.ask().json()["ask_id"]
    a2 = desk.ask({**GOOD, "supersedes": a1}).json()["ask_id"]
    a3 = desk.ask({**GOOD, "supersedes": a2[-6:]}).json()["ask_id"]
    rec = {x["ask_id"]: x for x in desk.c.get("/asks", headers=hdr(A)).json()["asks"]}
    assert [k for k, v in rec.items() if v["state"] == "open"] == [a3]
    assert rec[a1]["withdrawn"]["reason"] == f"superseded by {a2[-6:]}" and rec[a1]["withdrawn"]["superseded_by"] == a2
    assert rec[a2]["withdrawn"]["reason"] == f"superseded by {a3[-6:]}"
    assert [json.loads(x)["ask_id"] for x in desk.audit.read_text().splitlines() if '"withdraw"' in x] == [a1, a2]


def test_failed_filing_withdraws_nothing(desk):
    mine = desk.ask().json()["ask_id"]
    theirs = desk.ask(who=B).json()["ask_id"]
    bad = {**GOOD, "options": []}
    assert desk.ask({**bad, "supersedes": mine}).status_code == 422                 # invalid new card
    assert desk.ask({**GOOD, "supersedes": theirs}).status_code == 403              # not their card
    assert desk.ask({**GOOD, "supersedes": "ask-nope-000000"}).status_code == 403    # unknown
    _wd(desk, mine)
    assert desk.ask({**GOOD, "supersedes": mine}).status_code == 409                 # no longer open
    states = {x["ask_id"]: x["state"] for x in desk.c.get("/asks", headers=hdr(COS)).json()["asks"]}
    assert states[theirs] == "open" and list(states.values()).count("open") == 1 and len(states) == 2


# ---- desk_ack: the filer and the coordinator both record what they did
def test_filer_and_coordinator_ack_with_history_and_short_id(desk):
    aid = desk.ask().json()["ask_id"]
    body = {"note": "x", "answered_only": True}
    assert desk.c.post(f"/ask/{aid}/ack", headers=hdr(A), json=body).status_code == 409   # open card refused
    desk.act({"ask_id": aid, "action": "answer", "option": "A"})
    assert desk.c.post(f"/ask/{aid}/ack", headers=hdr(B), json=body).status_code == 403   # another agent
    assert desk.c.post(f"/ask/{aid}/ack", headers=hdr(A), json={"answered_only": True}).status_code == 422
    r = desk.c.post(f"/ask/{aid[-6:]}/ack", headers=hdr(A), json={"note": "filed ticket", "answered_only": True})
    assert r.status_code == 200 and r.json()["cos_ack"]["by"] == A and r.json()["state"] == "answered"
    r = desk.c.post(f"/ask/{aid[-6:]}/ack", headers=hdr(COS), json={"note": "deployed", "answered_only": True})
    rec = r.json()
    assert rec["cos_ack"]["by"] == COS and rec["cos_ack"]["note"] == "deployed" and rec["cos_ack"]["at"]
    assert [(h["by"], h["note"]) for h in rec["cos_ack_history"]] == [(A, "filed ticket"), (COS, "deployed")]
    q = _q(desk)["answered_recent"][0]
    assert q["cos_ack"]["by"] == COS and len(q["cos_ack_history"]) == 2


def test_desk_ack_tool_and_page_markup():
    from types import SimpleNamespace
    from pathlib import Path
    from focc_core import agent_api
    calls = []
    c = SimpleNamespace(bus=SimpleNamespace(call=lambda *a, **k: calls.append((a, k)) or {}), principal=SimpleNamespace(handle=A))
    with pytest.raises(agent_api.ToolError):
        agent_api.t_desk_ack(c, {"ask_id": "abc123", "note": " "})
    agent_api.t_desk_ack(c, {"ask_id": "#abc123", "note": "done"})
    (m, path), kw = calls[0]
    assert (m, path) == ("POST", "/ask/abc123/ack") and kw["body"] == {"note": "done", "answered_only": True}
    t = agent_api.TOOLS["desk_ack"]
    assert t.scope == "desk:file" and set(t.schema["required"]) == {"ask_id", "note"}
    import focc_core.web as w
    page = (Path(w.__file__).parent / "static" / "desk.html").read_text()
    assert "acted by " in page and "not picked up yet" in page and "cos_ack_history" in page


def test_desk_notify_off_suppresses_answer_but_not_more_info(desk):
    import focc_core.bus.mailbox as mb, focc_core.bus.db as dbm
    c = dbm.connect(); c.execute("INSERT INTO agent_prefs (handle, desk_notify) VALUES (?,0)", (A,)); c.commit(); c.close()
    aid = desk.ask().json()["ask_id"]
    r = desk.act({"ask_id": aid, "action": "answer", "option": "B"})
    assert r.status_code == 200 and r.json()["state"] == "answered" and r.json()["message_id"] is None
    aid2 = desk.ask().json()["ask_id"]
    r2 = desk.act({"ask_id": aid2, "action": "more-info", "comment": "which one?"})
    assert r2.json()["message_id"]
    c = dbm.connect(); subj = [m["subject"] for m in mb.get_inbox(c, A)]; c.close()
    assert not any(s.startswith(f"desk: answer on {aid}") for s in subj)
    assert any(s.startswith(f"desk: more-info on {aid2}") for s in subj)


def test_desk_notify_cli_toggles_flag(tmp_path, monkeypatch):
    from focc_core import cli, config
    s = config.build({"paths": {"data_root": str(tmp_path)}}, env={})
    ns = type("A", (), {"handle": "acme/agent-a", "desk": "off"})
    assert cli.cmd_agent_notify(s, ns) == 0
    from focc_core.bus import db
    c = db.connect(str(s.paths.db))
    assert c.execute("SELECT desk_notify FROM agent_prefs WHERE handle='acme/agent-a'").fetchone()[0] == 0
    c.close()
    ns.desk = "on"; cli.cmd_agent_notify(s, ns)
    c = db.connect(str(s.paths.db))
    assert c.execute("SELECT desk_notify FROM agent_prefs WHERE handle='acme/agent-a'").fetchone()[0] == 1
    c.close()
