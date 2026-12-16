"""Short card ids: the last 6 characters of an ask id, in the Desk JSON, the agent tools and the Desk page."""
from types import SimpleNamespace

import pytest

from focc_core import agent_api
from focc_core.web import desk_client
from focc_core.web.desk_client import BusDesk, short_id

A1, A2 = "ask-20261215T143624Z-2fea5d", "ask-20261215T150000Z-9b01c4"
QUEUE = {"asks": [{"ask_id": A1, "title": "One", "from_handle": "t/a", "state": "open"},
                  {"ask_id": A2, "title": "Two", "from_handle": "t/b", "state": "open"}],
         "answered_recent": [{"ask_id": "ask-20261210T000000Z-77ab01", "title": "Old", "state": "answered"}]}


def ctx(queue=QUEUE):
    bus = SimpleNamespace(call=lambda *a, **k: queue)
    return SimpleNamespace(bus=bus, principal=SimpleNamespace(handle="t/a"))


def test_short_id_is_last_six():
    assert short_id(A1) == "2fea5d" and short_id(None) == ""


def test_desk_json_queue_carries_short_id():
    d = BusDesk.__new__(BusDesk)
    d.hidden = []
    d._call = lambda method, path, body=None: QUEUE
    q = d.queue()
    assert {a["ask_id"]: a["short_id"] for a in q["asks"]} == {A1: "2fea5d", A2: "9b01c4"}
    assert q["answered_recent"][0]["short_id"] == "77ab01"


def test_desk_list_and_show_carry_short_id():
    out = agent_api.t_desk_list(ctx(), {})
    assert [x["short_id"] for x in out["open"]] == ["2fea5d", "9b01c4"] and out["answered_recent"][0]["short_id"] == "77ab01"
    assert agent_api.t_desk_show(ctx(), {"ask_id": A1})["short_id"] == "2fea5d"


def test_desk_show_accepts_unique_suffix():
    assert agent_api.t_desk_show(ctx(), {"ask_id": "2fea5d"})["ask_id"] == A1
    assert agent_api.t_desk_show(ctx(), {"ask_id": "#9b01c4"})["ask_id"] == A2
    assert agent_api.t_desk_show(ctx(), {"ask_id": "ab01"})["ask_id"] == "ask-20261210T000000Z-77ab01"


def test_desk_show_ambiguous_and_missing():
    q = {"asks": [{"ask_id": "ask-1-xx2fea5d"}, {"ask_id": "ask-2-yy2fea5d"}], "answered_recent": []}
    with pytest.raises(agent_api.ToolError) as e:
        agent_api.t_desk_show(ctx(q), {"ask_id": "2fea5d"})
    assert e.value.status == 409 and "ask-1-xx2fea5d" in str(e.value.detail)
    with pytest.raises(agent_api.ToolError) as e:
        agent_api.t_desk_show(ctx(), {"ask_id": "ffffff"})
    assert e.value.status == 404


def test_desk_page_shows_the_short_id():
    page = (__import__("pathlib").Path(desk_client.__file__).parent / "static" / "desk.html").read_text()
    assert page.count('class="sid"') >= 4 and "a.short_id||" in page and "user-select:text" in page


def test_desk_withdraw_tool_sends_the_publisher_call_and_needs_a_reason():
    calls = []
    c = SimpleNamespace(bus=SimpleNamespace(call=lambda *a, **k: calls.append((a, k)) or {"state": "withdrawn"}),
                        principal=SimpleNamespace(handle="t/a"))
    with pytest.raises(agent_api.ToolError) as e:
        agent_api.t_desk_withdraw(c, {"ask_id": "2fea5d", "reason": "  "})
    assert e.value.status == 422 and not calls
    agent_api.t_desk_withdraw(c, {"ask_id": "#2fea5d", "reason": "dup", "superseded_by": "#9b01c4"})
    (method, path), kw = calls[0]
    assert (method, path) == ("POST", "/ask/2fea5d/withdraw") and kw["agent"] is c.principal
    assert kw["body"] == {"reason": "dup", "open_only": True, "superseded_by": "9b01c4"}
    tool = agent_api.TOOLS["desk_withdraw"]
    assert tool.scope == "desk:file" and set(tool.schema["required"]) == {"ask_id", "reason"}
    assert "supersedes" in agent_api.TOOLS["desk_file"].schema["properties"]


def test_desk_file_passes_supersedes_through():
    calls = []
    c = SimpleNamespace(bus=SimpleNamespace(call=lambda *a, **k: calls.append(k) or {}), principal=None)
    agent_api.t_desk_file(c, {"title": "T", "supersedes": "2fea5d"})
    assert calls[0]["body"] == {"title": "T", "supersedes": "2fea5d"}
