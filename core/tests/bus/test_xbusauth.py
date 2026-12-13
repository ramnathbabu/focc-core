import base64
import hashlib
import json
import pytest
from starlette.requests import Request

from tests.bus.test_api import client, _reg  # noqa: F401  (fixture + helper reuse)


def _basic(handle, token):
    raw = base64.b64encode(f"{handle}:{token}".encode()).decode()
    return {"Authorization": f"Basic {raw}"}


def _xba(handle, token):
    return {"X-Bus-Auth": f"{handle}:{token}"}


def _req(headers):
    return Request({"type": "http", "headers": [(k.lower().encode(), v.encode())
                                                 for k, v in headers.items()]})


@pytest.fixture
def auth(client, tmp_path, monkeypatch):
    from focc_core.bus import app as appmod, db, directory
    _reg(client, "hashed/agent", "hashed", "agent")
    _reg(client, "plain/agent", "plain", "agent")
    _reg(client, "coord/agent", "coord", "agent")
    c = db.connect(); directory.set_coordinator(c, handle="coord/agent", value=True); c.close()
    tf = tmp_path / "hashes.json"
    tf.write_text(json.dumps({
        "hashed/agent": hashlib.sha256(b"h-token").hexdigest(),
        "coord/agent": hashlib.sha256(b"c-token").hexdigest(),
    }))
    log = tmp_path / "auth.log"
    monkeypatch.setattr(appmod, "_TOKEN_HASHES", str(tf))
    monkeypatch.setattr(appmod, "AGENT_AUTH_LOG", str(log))
    return appmod, log


def test_xbusauth_valid_returns_handle(auth):
    appmod, _ = auth
    assert appmod._caller(_req(_xba("hashed/agent", "h-token"))) == "hashed/agent"


def test_xbusauth_invalid_not_laundered_by_valid_basic(auth):
    appmod, _ = auth
    hdrs = {**_basic("hashed/agent", "h-token"), **_xba("hashed/agent", "wrong")}
    assert appmod._caller(_req(hdrs)) is None


def test_no_xbusauth_basic_path_still_works(auth):
    appmod, _ = auth
    assert appmod._caller(_req(_basic("hashed/agent", "h-token"))) == "hashed/agent"


def test_xbusauth_token_may_contain_colon(auth, tmp_path):
    appmod, _ = auth
    tf = tmp_path / "hashes.json"
    d = json.loads(tf.read_text()); d["hashed/agent"] = hashlib.sha256(b"a:b").hexdigest()
    tf.write_text(json.dumps(d))
    assert appmod._caller(_req(_xba("hashed/agent", "a:b"))) == "hashed/agent"


def test_xbusauth_malformed_or_unknown_is_none(auth):
    appmod, _ = auth
    assert appmod._caller(_req({"X-Bus-Auth": "nocolon"})) is None
    assert appmod._caller(_req(_xba("ghost/agent", "x"))) is None
    assert appmod._caller(_req(_xba("hashed/agent", ""))) is None


def test_enforce_hashed_anonymous_hashed_handle_denied(auth, client, monkeypatch):
    appmod, log = auth
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce-hashed")
    r = client.get("/inbox", params={"handle": "hashed/agent"})
    assert r.status_code == 403
    assert r.json()["detail"] == "caller identity does not match this handle"
    assert log.read_text().rstrip().endswith("DENIED(enforce-hashed)")


def test_enforce_hashed_correct_xbusauth_allowed_even_with_proxy_basic(auth, client, monkeypatch):
    appmod, _ = auth
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce-hashed")
    hdrs = {**_basic("machine", "proxy-secret"), **_xba("hashed/agent", "h-token")}
    assert client.get("/inbox", params={"handle": "hashed/agent"}, headers=hdrs).status_code == 200


def test_enforce_hashed_unhashed_handle_anonymous_allowed_with_audit_line(auth, client, monkeypatch):
    appmod, log = auth
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce-hashed")
    assert client.get("/inbox", params={"handle": "plain/agent"}).status_code == 200
    assert log.read_text().rstrip().endswith("ALLOWED(audit)")


def test_enforce_hashed_unregistered_handle_anonymous_denied(auth, client, monkeypatch):
    appmod, log = auth
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce-hashed")
    assert client.get("/inbox", params={"handle": "totally/made-up-agent"}).status_code == 403
    assert log.read_text().rstrip().endswith("DENIED(unregistered)")
    r = client.post("/send", json={"from": "totally/made-up-agent", "to": ["plain/agent"], "body": "x"})
    assert r.status_code == 403


def test_enforce_hashed_coordinator_exempt(auth, client, monkeypatch):
    appmod, log = auth
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce-hashed")
    r = client.get("/inbox", params={"handle": "hashed/agent"}, headers=_xba("coord/agent", "c-token"))
    assert r.status_code == 200
    assert "COORDINATOR-EXEMPT" in log.read_text()


def test_plain_enforce_log_line_unchanged(auth, client, monkeypatch):
    appmod, log = auth
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce")
    assert client.get("/inbox", params={"handle": "plain/agent"}).status_code == 403
    assert log.read_text().rstrip().endswith("acting_as=plain/agent")


def test_newly_guarded_endpoints_deny_anonymous_and_allow_owner(auth, client, monkeypatch):
    appmod, _ = auth
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce")
    me = _xba("hashed/agent", "h-token")
    calls = [
        ("post", "/read", {"json": {"handle": "hashed/agent", "ids": []}}),
        ("post", "/profile", {"json": {"handle": "hashed/agent", "about": "x"}}),
        ("get", "/inbox/stream", {"params": {"handle": "hashed/agent", "max_wait": 0, "poll": 0.01}}),
    ]
    for method, path, kw in calls:
        assert getattr(client, method)(path, **kw).status_code == 403, path
        assert getattr(client, method)(path, headers=me, **kw).status_code == 200, path


def test_done_guarded(auth, client, monkeypatch):
    appmod, _ = auth
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce")
    r = client.post("/done", json={"handle": "hashed/agent", "id": "1"})
    assert r.status_code == 403


def test_sse_guarded_anonymous_denied(auth, client, monkeypatch):
    appmod, _ = auth
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce")
    assert client.get("/inbox/sse", params={"handle": "hashed/agent"}).status_code == 403


# --- per-handle enforce list (works in any mode except off) -------------------------------

@pytest.fixture
def elist(auth, tmp_path, monkeypatch):
    appmod, log = auth
    f = tmp_path / "enforce.json"
    monkeypatch.setattr(appmod, "_ENFORCE_HANDLES", str(f))
    monkeypatch.setattr(appmod, "_enforce_cache", {"mtime": None, "handles": frozenset()})
    return appmod, log, f


def test_enforce_list_valid_xbusauth_allowed(elist, client, monkeypatch):
    appmod, _, f = elist
    monkeypatch.setattr(appmod, "AGENT_AUTH", "audit")
    f.write_text('["hashed/agent"]')
    r = client.get("/inbox", params={"handle": "hashed/agent"}, headers=_xba("hashed/agent", "h-token"))
    assert r.status_code == 200


def test_enforce_list_anonymous_basic_denied(elist, client, monkeypatch):
    appmod, log, f = elist
    monkeypatch.setattr(appmod, "AGENT_AUTH", "audit")
    f.write_text('["hashed/agent"]')
    r = client.get("/inbox", params={"handle": "hashed/agent"}, headers=_basic("machine", "proxy"))
    assert r.status_code == 403
    assert log.read_text().rstrip().endswith("DENIED(enforce-list)")


def test_enforce_list_wrong_token_denied(elist, client, monkeypatch):
    appmod, _, f = elist
    monkeypatch.setattr(appmod, "AGENT_AUTH", "audit")
    f.write_text('["hashed/agent"]')
    r = client.get("/inbox", params={"handle": "hashed/agent"}, headers=_xba("hashed/agent", "nope"))
    assert r.status_code == 403


def test_enforce_list_handle_not_listed_stays_audit(elist, client, monkeypatch):
    appmod, log, f = elist
    monkeypatch.setattr(appmod, "AGENT_AUTH", "audit")
    f.write_text('["hashed/agent"]')
    assert client.get("/inbox", params={"handle": "plain/agent"}).status_code == 200
    assert log.read_text().rstrip().endswith("ALLOWED(audit)")


def test_enforce_list_coordinator_exempt(elist, client, monkeypatch):
    appmod, log, f = elist
    monkeypatch.setattr(appmod, "AGENT_AUTH", "audit")
    f.write_text('["hashed/agent"]')
    r = client.get("/inbox", params={"handle": "hashed/agent"}, headers=_xba("coord/agent", "c-token"))
    assert r.status_code == 200
    assert "COORDINATOR-EXEMPT" in log.read_text()


def test_enforce_list_reloads_on_mtime_change(elist, client, monkeypatch):
    import os
    appmod, _, f = elist
    monkeypatch.setattr(appmod, "AGENT_AUTH", "audit")
    assert client.get("/inbox", params={"handle": "plain/agent"}).status_code == 200  # no file
    f.write_text('["plain/agent"]')
    assert client.get("/inbox", params={"handle": "plain/agent"}).status_code == 403
    f.write_text('[]')
    os.utime(f, ns=(1, 1))  # force a distinct mtime regardless of fs granularity
    assert client.get("/inbox", params={"handle": "plain/agent"}).status_code == 200


def test_enforce_list_malformed_is_empty(elist, client, monkeypatch):
    appmod, _, f = elist
    monkeypatch.setattr(appmod, "AGENT_AUTH", "audit")
    for bad in ("{not json", '{"a": 1}'):
        f.write_text(bad)
        assert appmod._enforce_handles() == frozenset()
    assert client.get("/inbox", params={"handle": "plain/agent"}).status_code == 200


def test_enforce_list_ignored_when_mode_off(elist, client, monkeypatch):
    appmod, _, f = elist
    monkeypatch.setattr(appmod, "AGENT_AUTH", "off")
    f.write_text('["plain/agent"]')
    assert client.get("/inbox", params={"handle": "plain/agent"}).status_code == 200
