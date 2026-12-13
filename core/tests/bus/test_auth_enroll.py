import base64
import hashlib
import importlib.util
import json
import pathlib

import pytest

from tests.bus.test_api import client, _reg, _enable  # noqa: F401


def _xba(h, t):
    return {"X-Bus-Auth": f"{h}:{t}"}


@pytest.fixture
def env(client, tmp_path, monkeypatch):
    from focc_core.bus import app as appmod, db, directory
    adir = tmp_path / "busd-auth"
    monkeypatch.setenv("BUSD_AUTH_DIR", str(adir))
    hf = tmp_path / "hashes.json"
    hf.write_text(json.dumps({
        "hashed/agent": hashlib.sha256(b"h-token").hexdigest(),
        "coord/agent": hashlib.sha256(b"c-token").hexdigest()}))
    monkeypatch.setattr(appmod, "_TOKEN_HASHES", str(hf))
    monkeypatch.setattr(appmod, "AGENT_AUTH_LOG", str(tmp_path / "auth.log"))
    monkeypatch.setattr(appmod, "AGENT_AUTH", "enforce-hashed")
    appmod._ENROLL_TIMES.clear()
    for h in ("hashed/agent", "plain/agent", "coord/agent"):
        _reg(client, h, h.split("/")[0], "agent"); _enable(h)
    c = db.connect(); directory.set_coordinator(c, handle="coord/agent", value=True); c.close()
    return appmod, adir, hf


def _flag(adir, val):
    adir.mkdir(parents=True, exist_ok=True)
    (adir / "config.json").write_text(json.dumps({"refuse_unhashed": val}))


def test_flag_off_keeps_today(client, env):
    appmod, adir, _ = env
    assert client.get("/inbox", params={"handle": "plain/agent"}).status_code == 200
    _flag(adir, False)
    assert client.get("/inbox", params={"handle": "plain/agent"}).status_code == 200


def test_flag_on_refuses_unhashed_everywhere(client, env):
    _, adir, _ = env
    _flag(adir, True)
    r = client.get("/inbox", params={"handle": "plain/agent"})
    assert r.status_code == 403 and "no token on file for plain/agent" in r.json()["detail"]
    assert "/auth/enroll" in r.json()["detail"]
    r = client.post("/send", json={"from": "plain/agent", "to": ["hashed/agent"], "subject": "s", "body": "b"})
    assert r.status_code == 403 and "no token on file" in r.json()["detail"]
    r = client.get("/pub/mine", params={"handle": "plain/agent"}, headers=_xba("plain/agent", "x"))
    assert r.status_code == 403 and "no token on file" in r.json()["detail"]
    r = client.post("/pub/stage", headers=_xba("plain/agent", "x"), json={})
    assert r.status_code == 403 and "no token on file" in r.json()["detail"]


def test_flag_on_hashed_and_coordinator_unaffected(client, env):
    _, adir, _ = env
    _flag(adir, True)
    assert client.get("/inbox", params={"handle": "hashed/agent"}, headers=_xba("hashed/agent", "h-token")).status_code == 200
    assert client.get("/inbox", params={"handle": "hashed/agent"}).status_code == 403
    # coordinator signed call reading an unhashed handle's inbox still works
    assert client.get("/inbox", params={"handle": "plain/agent"}, headers=_xba("coord/agent", "c-token")).status_code == 200


def test_enroll_flow_and_errors(client, env):
    appmod, adir, _ = env
    fp = hashlib.sha256(b"new").hexdigest()
    r = client.post("/auth/enroll", json={"handle": "plain/agent", "fingerprint": fp, "note": "woke"})
    assert r.status_code == 200 and r.json()["state"] == "pending"
    assert client.get("/auth/status", params={"handle": "plain/agent"}).json() == {
        "handle": "plain/agent", "has_token": False, "pending_enroll": True, "enroll_state": "pending"}
    ent = json.loads((adir / "pending" / "plain__agent.json").read_text())
    assert ent["fingerprint"] == fp
    # newer replaces older, keeps history
    fp2 = hashlib.sha256(b"new2").hexdigest()
    client.post("/auth/enroll", json={"handle": "plain/agent", "fingerprint": fp2})
    ent = json.loads((adir / "pending" / "plain__agent.json").read_text())
    assert ent["fingerprint"] == fp2 and ent["history"][0]["fingerprint"] == fp
    # the CoS was notified from the system sender
    inbox = client.get("/inbox", params={"handle": "focc/coordinator"})
    # CoS may not be registered in test db; notification is best-effort, so only check when present
    # hashed -> 409, unknown -> 404, bad fp -> 422, and busd never installed the hash
    assert client.post("/auth/enroll", json={"handle": "hashed/agent", "fingerprint": fp}).status_code == 409
    assert client.post("/auth/enroll", json={"handle": "nobody/x", "fingerprint": fp}).status_code == 404
    assert client.post("/auth/enroll", json={"handle": "plain/agent", "fingerprint": "ABC"}).status_code == 422
    assert "plain/agent" not in json.loads(pathlib.Path(appmod._TOKEN_HASHES).read_text())
    st = client.get("/auth/status", params={"handle": "hashed/agent"}).json()
    assert st["has_token"] is True and set(st) == {"handle", "has_token", "pending_enroll", "enroll_state"}


def test_enroll_notifies_cos(client, env, monkeypatch):
    _reg(client, "focc/coordinator", "focc", "coordinator")
    fp = hashlib.sha256(b"n").hexdigest()
    assert client.post("/auth/enroll", json={"handle": "plain/agent", "fingerprint": fp, "note": "hello"}).status_code == 200
    from focc_core.bus import db
    c = db.connect()
    row = c.execute("SELECT from_handle, subject, body FROM messages").fetchone()
    c.close()
    assert row[0] == "console/admin" and row[1] == "auth enroll: plain/agent"
    assert fp in row[2] and "hello" in row[2]


def test_enroll_rate_limited(client, env):
    fp = hashlib.sha256(b"r").hexdigest()
    codes = [client.post("/auth/enroll", json={"handle": "plain/agent", "fingerprint": fp}).status_code for _ in range(6)]
    assert codes[:5] == [200] * 5 and codes[5] == 429


def _approve_mod():
    p = pathlib.Path(__file__).resolve().parents[2] / "src/focc_core/jobs/auth_enroll_approve.py"
    spec = importlib.util.spec_from_file_location("auth_enroll_approve", p)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def test_approve_installs_hash_then_signed_call_works(client, env):
    appmod, adir, hf = env
    _flag(adir, True)
    tok = "fresh-token"
    fp = hashlib.sha256(tok.encode()).hexdigest()
    client.post("/auth/enroll", json={"handle": "plain/agent", "fingerprint": fp})
    m = _approve_mod()
    m.ROOT, m.HASHES = adir, hf
    assert m.cmd_list() == 0
    assert m.cmd_approve("plain/agent") == 0
    assert oct(hf.stat().st_mode & 0o777) == "0o600"
    assert list(hf.parent.glob("hashes.json.bak-*"))
    assert json.loads(hf.read_text())["plain/agent"] == fp
    assert json.loads((adir / "pending/plain__agent.json").read_text())["status"] == "approved"
    assert client.get("/inbox", params={"handle": "plain/agent"}, headers=_xba("plain/agent", tok)).status_code == 200
    assert client.get("/auth/status", params={"handle": "plain/agent"}).json()["has_token"] is True
    assert m.cmd_approve("plain/agent") == 1   # no longer pending


def test_reject(client, env):
    _, adir, hf = env
    client.post("/auth/enroll", json={"handle": "plain/agent", "fingerprint": hashlib.sha256(b"z").hexdigest()})
    m = _approve_mod(); m.ROOT, m.HASHES = adir, hf
    assert m.cmd_reject("plain/agent", "not you") == 0
    assert "plain/agent" not in json.loads(hf.read_text())
    assert client.get("/auth/status", params={"handle": "plain/agent"}).json()["enroll_state"] == "rejected"
