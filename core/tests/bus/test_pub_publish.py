import base64
import hashlib
import json
import os

import pytest

from tests.bus.test_api import client, _reg  # noqa: F401

PAGE = "<!doctype html><html><head><title>Hello</title></head><body>hi</body></html>"


def _xba(handle, token):
    return {"X-Bus-Auth": f"{handle}:{token}"}


@pytest.fixture
def pub(client, tmp_path, monkeypatch):
    from focc_core.bus import app as appmod
    _reg(client, "acme/vault-box1", "acme", "vault-box1")
    _reg(client, "other/agent", "other", "agent")
    _reg(client, "nohash/agent", "nohash", "agent")
    tf = tmp_path / "hashes.json"
    tf.write_text(json.dumps({
        "acme/vault-box1": hashlib.sha256(b"v-token").hexdigest(),
        "other/agent": hashlib.sha256(b"o-token").hexdigest(),
    }))
    root = tmp_path / "agent_pub"
    root.mkdir()
    monkeypatch.setattr(appmod, "_TOKEN_HASHES", str(tf))
    monkeypatch.setattr(appmod, "AGENT_AUTH_LOG", str(tmp_path / "auth.log"))
    monkeypatch.setenv("BUSD_PUB_ROOT", str(root))
    monkeypatch.setenv("BUSD_PUB_SPOOL", str(tmp_path / "spool"))
    monkeypatch.setenv("BUSD_PUB_LOG", str(tmp_path / "pub.log"))
    appmod._PUB_TIMES.clear()
    return root, tmp_path / "pub.log"


H = "acme/vault-box1"
SIGNED = _xba(H, "v-token")


def _post(client, body, headers=SIGNED):
    return client.post("/pub/publish", json=body, headers=headers)


def test_signed_publish_ok(client, pub):
    root, log = pub
    r = _post(client, {"handle": H, "slug": "weekly-readout", "html": PAGE})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["ok"] is True and j["delivery"] == "direct"
    assert j["deprecated"] is True and j["use_instead"] == "/pub/stage" and "Pub v2" in j["deprecation"]
    assert j["url"] == "https://focc.example.invalid/pub/acme-vault-box1/weekly-readout"
    f = root / "acme-vault-box1" / "weekly-readout.html"
    assert f.read_text() == PAGE
    assert oct(f.stat().st_mode & 0o777) == "0o664"
    assert "PUBLISHED" in log.read_text() and "hi</body>" not in log.read_text()


def test_agent_dir_mapping():
    from focc_core.bus import pub as p
    assert p.agent_dir("acme/vault-box1") == "acme-vault-box1"
    assert p.agent_dir("focc/coordinator") == "focc-coordinator"
    assert p.agent_dir("a b/c$d") == "a-b-c-d"
    with pytest.raises(p.PubError):
        p.agent_dir("../..")


def test_unsigned_403(client, pub):
    r = _post(client, {"handle": H, "slug": "x", "html": PAGE}, headers={})
    assert r.status_code == 403


def test_basic_only_is_not_enough(client, pub):
    raw = base64.b64encode(f"{H}:v-token".encode()).decode()
    r = _post(client, {"handle": H, "slug": "x", "html": PAGE},
              headers={"Authorization": f"Basic {raw}"})
    assert r.status_code == 403


def test_wrong_token_403(client, pub):
    r = _post(client, {"handle": H, "slug": "x", "html": PAGE}, headers=_xba(H, "nope"))
    assert r.status_code == 403


def test_handle_without_hash_403(client, pub):
    r = _post(client, {"handle": "nohash/agent", "slug": "x", "html": PAGE},
              headers=_xba("nohash/agent", "anything"))
    assert r.status_code == 403


def test_cross_handle_403(client, pub):
    root, _ = pub
    r = _post(client, {"handle": H, "slug": "x", "html": PAGE}, headers=_xba("other/agent", "o-token"))
    assert r.status_code == 403
    assert not (root / "acme-vault-box1").exists()


def test_coordinator_gets_no_exemption(client, pub):
    from focc_core.bus import db, directory
    c = db.connect(); directory.set_coordinator(c, handle="other/agent", value=True); c.close()
    r = _post(client, {"handle": H, "slug": "x", "html": PAGE}, headers=_xba("other/agent", "o-token"))
    assert r.status_code == 403


def test_disabled_agent_403(client, pub):
    from focc_core.bus import db, directory
    c = db.connect(); directory.set_enabled(c, H, False); c.close()
    assert _post(client, {"handle": H, "slug": "x", "html": PAGE}).status_code == 403


@pytest.mark.parametrize("slug", ["Bad", "-x", "a" * 82, "", "x y", "x/y"])
def test_bad_slug_422(client, pub, slug):
    assert _post(client, {"handle": H, "slug": slug, "html": PAGE}).status_code == 422


@pytest.mark.parametrize("slug", ["../escape", "/etc/passwd", "%2e%2e%2fescape", "..", "a..b",
                                  "..%2f..%2fx", "a\\..\\b"])
def test_traversal_422(client, pub, slug):
    root, _ = pub
    assert _post(client, {"handle": H, "slug": slug, "html": PAGE}).status_code == 422
    assert not any(p.suffix == ".html" for p in root.parent.rglob("*.html"))


def test_traversal_asset_name_422(client, pub):
    a = [{"name": "../x.png", "b64": base64.b64encode(b"x").decode()}]
    assert _post(client, {"handle": H, "slug": "ok", "html": PAGE, "assets": a}).status_code == 422


def test_symlinked_target_refused(client, pub, tmp_path):
    root, _ = pub
    d = root / "acme-vault-box1"; d.mkdir()
    victim = tmp_path / "victim.txt"; victim.write_text("keep")
    os.symlink(victim, d / "page.html")
    assert _post(client, {"handle": H, "slug": "page", "html": PAGE}).status_code == 422
    assert victim.read_text() == "keep"


def test_symlinked_agent_dir_refused(client, pub, tmp_path):
    root, _ = pub
    elsewhere = tmp_path / "elsewhere"; elsewhere.mkdir()
    os.symlink(elsewhere, root / "acme-vault-box1")
    assert _post(client, {"handle": H, "slug": "page", "html": PAGE}).status_code == 422
    assert list(elsewhere.iterdir()) == []


def test_size_cap_413(client, pub):
    big = PAGE.replace("hi", "x" * (2 * 1024 * 1024 + 1))
    assert _post(client, {"handle": H, "slug": "big", "html": big}).status_code == 413


def test_asset_size_and_count_caps_413(client, pub):
    big = [{"name": "a.png", "b64": base64.b64encode(b"x" * (2 * 1024 * 1024 + 1)).decode()}]
    assert _post(client, {"handle": H, "slug": "a", "html": PAGE, "assets": big}).status_code == 413
    many = [{"name": f"a{i}.png", "b64": "eA=="} for i in range(11)]
    assert _post(client, {"handle": H, "slug": "a", "html": PAGE, "assets": many}).status_code == 413


def test_missing_title_422(client, pub):
    html = "<html><body>no title</body></html>"
    assert _post(client, {"handle": H, "slug": "t", "html": html}).status_code == 422
    assert _post(client, {"handle": H, "slug": "t", "html": "<title> </title>"}).status_code == 422


@pytest.mark.parametrize("secret", [
    "PrivateKey = " + "A" * 43 + "=",
    "X-Bus-Auth: some/agent:abcdefghijklmnopqrstuvwxyz",
    "api_" + "key=" + "a" * 20,
    "password" + ": 'Sup3rS3cretValue1234'",
    "-----BEGIN OPENSSH PRIVATE" + " KEY-----",
    "sk-abcdefghijklmnopqrstuvwxyz123",
])
def test_secret_422(client, pub, secret):
    root, log = pub
    html = PAGE.replace("hi", secret)
    r = _post(client, {"handle": H, "slug": "s", "html": html})
    assert r.status_code == 422
    assert "secret" in r.json()["detail"]
    assert secret not in log.read_text()


def test_secret_in_text_asset_422(client, pub):
    a = [{"name": "app.js", "b64": base64.b64encode(b"const tok" + b"en='abcdefghijklmnop1234'").decode()}]
    assert _post(client, {"handle": H, "slug": "s", "html": PAGE, "assets": a}).status_code == 422


def test_embedded_data_uri_image_is_not_a_secret(client, pub):
    blob = base64.b64encode(os.urandom(301)).decode()
    assert blob.endswith("=")
    html = PAGE.replace("hi", f'<img src="data:image/png;base64,{blob}">')
    assert _post(client, {"handle": H, "slug": "img", "html": html}).status_code == 200


def test_public_ip_422(client, pub):
    r = _post(client, {"handle": H, "slug": "ip", "html": PAGE.replace("hi", "host 8.8.8.8")})
    assert r.status_code == 422
    ok = _post(client, {"handle": H, "slug": "ip", "html": PAGE.replace("hi", "lan 192.168.1.5")})
    assert ok.status_code == 200


def test_rate_limit_429(client, pub, monkeypatch):
    monkeypatch.setenv("BUSD_PUB_RATE_PER_HOUR", "3")
    for i in range(3):
        assert _post(client, {"handle": H, "slug": f"p{i}", "html": PAGE}).status_code == 200
    r = _post(client, {"handle": H, "slug": "p9", "html": PAGE})
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) > 0
    # separate from the message limit: other handles are unaffected
    assert _post(client, {"handle": "other/agent", "slug": "p", "html": PAGE},
                 headers=_xba("other/agent", "o-token")).status_code == 200


def test_assets_written(client, pub):
    root, _ = pub
    png = b"\x89PNG\r\n\x1a\nfake"
    a = [{"name": "chart.png", "b64": base64.b64encode(png).decode()},
         {"name": "style.css", "b64": base64.b64encode(b"body{color:red}").decode()}]
    r = _post(client, {"handle": H, "slug": "with-assets", "html": PAGE, "assets": a})
    assert r.status_code == 200, r.text
    d = root / "acme-vault-box1"
    assert (d / "chart.png").read_bytes() == png
    assert (d / "style.css").read_text() == "body{color:red}"


def test_bad_asset_extension_422(client, pub):
    a = [{"name": "run.sh", "b64": "eA=="}]
    assert _post(client, {"handle": H, "slug": "a", "html": PAGE, "assets": a}).status_code == 422


def test_index_updated_and_mine(client, pub):
    root, _ = pub
    _post(client, {"handle": H, "slug": "one", "html": PAGE})
    _post(client, {"handle": H, "slug": "two", "html": PAGE.replace("Hello", "Second")})
    idx = json.loads((root / "acme-vault-box1" / "_index.json").read_text())
    assert idx["handle"] == H
    assert idx["pages"]["one"]["title"] == "Hello"
    assert idx["pages"]["two"]["title"] == "Second" and idx["pages"]["two"]["updated_at"]
    r = client.get("/pub/mine", params={"handle": H}, headers=SIGNED)
    assert r.status_code == 200
    names = {f["name"] for f in r.json()["files"]}
    assert {"one.html", "two.html", "_index.json"} <= names
    assert all(f["bytes"] > 0 and f["mtime"] for f in r.json()["files"])
    assert client.get("/pub/mine", params={"handle": H}).status_code == 403
    assert client.get("/pub/mine", params={"handle": H},
                      headers=_xba("other/agent", "o-token")).status_code == 403


def test_dir_collision_with_other_handle_refused(client, pub):
    root, _ = pub
    d = root / "acme-vault-box1"; d.mkdir()
    (d / "_index.json").write_text(json.dumps({"handle": "acme-vault/box1", "pages": {}}))
    assert _post(client, {"handle": H, "slug": "x", "html": PAGE}).status_code == 403


def test_unwritable_root_spools(client, pub, tmp_path, monkeypatch):
    root, _ = pub
    from focc_core.bus import pub as p
    monkeypatch.setattr(p, "_writable", lambda _p: False)
    r = _post(client, {"handle": H, "slug": "spooled", "html": PAGE})
    assert r.status_code == 200 and r.json()["delivery"] == "spooled"
    assert (tmp_path / "spool" / "acme-vault-box1" / "spooled.html").read_text() == PAGE
    assert (tmp_path / "spool" / ".pending").exists()
    assert not (root / "acme-vault-box1").exists()
    mine = client.get("/pub/mine", params={"handle": H}, headers=SIGNED).json()
    assert any(f["name"] == "spooled.html" and f["where"] == "spooled" for f in mine["files"])


def test_spool_sync_copies_and_rechecks(client, pub, tmp_path, monkeypatch):
    import importlib.util
    root, _ = pub
    from focc_core.bus import pub as p
    monkeypatch.setattr(p, "_writable", lambda _p: False)
    assert _post(client, {"handle": H, "slug": "via-spool", "html": PAGE}).status_code == 200
    planted = tmp_path / "spool" / "acme-vault-box1" / "planted.html"
    planted.write_text(PAGE.replace("hi", "sk-abcdefghijklmnopqrstuvwxyz123"))
    spec = importlib.util.spec_from_file_location(
        "busd_pub_spool_sync",
        os.path.join(os.path.dirname(__file__), "../../src/focc_core/jobs/busd_pub_spool_sync.py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    assert mod.main() == 0
    d = root / "acme-vault-box1"
    assert (d / "via-spool.html").read_text() == PAGE
    assert (d / "_index.json").exists()
    assert not (d / "planted.html").exists()
    assert (tmp_path / "spool" / "acme-vault-box1" / "via-spool.html").exists()  # copy-only
