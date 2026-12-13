import hashlib
import json
import pytest
from fastapi.testclient import TestClient

from tests.bus.test_api import client, _admin_login  # noqa: F401


@pytest.fixture
def adm(client, tmp_path, monkeypatch):
    from focc_core.bus import app as appmod
    tf = tmp_path / "hashes.json"
    tf.write_text(json.dumps({"agent/one": hashlib.sha256(b"agent-tok").hexdigest()}))
    monkeypatch.setattr(appmod, "_TOKEN_HASHES", str(tf))
    _admin_login(client)
    return client


@pytest.fixture
def loop(adm):
    from focc_core.bus import app as appmod
    return TestClient(appmod.app, base_url="https://testserver", client=("127.0.0.1", 5000), cookies=adm.cookies)


def test_admin_guard_on_all(client):
    assert client.get("/admin/readers").status_code == 401
    for p, b in [("grant", {"handle": "x"}), ("add", {"name": "x"}), ("revoke", {"name": "x"}),
                 ("tenants", {"name": "x", "tenants": []})]:
        assert client.post(f"/admin/readers/{p}", json=b).status_code == 401


def test_add_returns_token_once_and_list_hides_secrets(adm):
    r = adm.post("/admin/readers/add", json={"name": "openclaw"})
    tok = r.json()["token"]
    assert len(tok) >= 40
    lst = adm.get("/admin/readers")
    assert tok not in lst.text and "token_sha256" not in lst.text
    assert lst.json()["readers"][0]["tenants"] == ["*"]
    assert adm.post("/admin/readers/add", json={"name": "openclaw"}).status_code == 409


def test_verify_external_agent_revoked(adm, loop):
    tok = adm.post("/admin/readers/add", json={"name": "ext", "tenants": ["acme"]}).json()["token"]
    v = loop.post("/internal/verify-reader", json={"name": "ext", "token": tok}).json()
    assert v == {"ok": True, "tenants": ["acme"]}
    assert loop.post("/internal/verify-reader", json={"name": "ext", "token": "bad"}).json() == {"ok": False}
    assert adm.get("/admin/readers").json()["readers"][0]["last_used_at"]
    # agent kind
    assert adm.post("/admin/readers/grant", json={"handle": "agent/one"}).json()["ok"]
    assert loop.post("/internal/verify-reader", json={"name": "agent/one", "token": "agent-tok"}).json()["ok"]
    assert not loop.post("/internal/verify-reader", json={"name": "agent/one", "token": "nope"}).json()["ok"]
    # tenants update then revoke
    adm.post("/admin/readers/tenants", json={"name": "ext", "tenants": ["team-a"]})
    assert loop.post("/internal/verify-reader", json={"name": "ext", "token": tok}).json()["tenants"] == ["team-a"]
    assert adm.post("/admin/readers/revoke", json={"name": "ext"}).status_code == 200
    assert loop.post("/internal/verify-reader", json={"name": "ext", "token": tok}).json() == {"ok": False}


def test_grant_requires_bus_token(adm):
    assert adm.post("/admin/readers/grant", json={"handle": "ghost/none"}).status_code == 422


def test_verify_reader_non_loopback_403(adm):
    assert adm.post("/internal/verify-reader", json={"name": "a", "token": "b"}).status_code == 403


def test_reader_token_never_authenticates_bus(adm):
    from focc_core.bus import app as appmod
    from tests.bus.test_xbusauth import _req, _xba
    tok = adm.post("/admin/readers/add", json={"name": "ext2"}).json()["token"]
    assert appmod._caller(_req(_xba("ext2", tok))) is None


def test_page_escapes_and_has_sections(adm):
    adm.post("/admin/readers/add", json={"name": "a<b", "tenants": ["<script>"]}) 
    adm.post("/admin/readers/add", json={"name": "ok", "tenants": ["<script>x"]})
    h = adm.get("/admin/foccreaders").text
    assert "FOCC readers" in h and "<script>x" not in h.split("<h4>")[0] and "&lt;script&gt;x" in h
    assert "will NOT be shown again" in h
