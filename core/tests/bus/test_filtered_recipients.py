"""A recipient that exists but shares no group with a non-coordinator sender is reported, not hidden."""
from tests.bus.test_api import client, _reg  # noqa: F401


def _send(client, frm, to):
    return client.post("/send", json={"from": frm, "to": to, "subject": "s", "body": "b"})


def test_group_filtered_recipient_is_reported(client):
    _reg(client, "alpha/one", "alpha", "one", groups=("ga",))
    _reg(client, "beta/two", "beta", "two", groups=("gb",))
    r = _send(client, "alpha/one", ["beta/two"])
    if r.status_code in (401, 403):
        import pytest
        pytest.skip("auth mode in this fixture blocks the unsigned send; covered live")
    j = r.json()
    assert "beta/two" not in j.get("delivered_to", [])
    assert j.get("filtered_recipients") == ["beta/two"]
    assert "share no bus group" in j.get("warning", "")
