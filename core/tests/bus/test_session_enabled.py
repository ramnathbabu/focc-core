"""POST /desk/session-enabled: the Desk's enable/disable route."""
import pytest
from fastapi.testclient import TestClient

from focc_core.bus import directory
from tests.bus.test_api import client  # noqa: F401

SECRET = "toggle-secret"
A, LEAD = "acme/alpha", "acme/lead"
PATH = "/desk/session-enabled"


@pytest.fixture
def desk(client, tmp_path, monkeypatch):  # noqa: F811
    from focc_core.bus import app as appmod
    sf = tmp_path / "desk-secret"
    sf.write_text(SECRET + "\n")
    monkeypatch.setenv("BUSD_DESK_SECRET", str(sf))
    conn = appmod._conn()
    for h in (A, LEAD):
        directory.register(conn, handle=h, project="acme", perspective=h.split("/")[1])
        directory.set_enabled(conn, h, True)
    directory.set_coordinator(conn, handle=LEAD, value=True)
    appmod._ensure_desk_sender(conn)
    yield type("D", (), {"conn": conn, "app": appmod, "far": client,
                         "loop": TestClient(appmod.app, base_url="http://testserver", client=("127.0.0.1", 5000))})
    conn.close()


def post(c, handle, enabled, secret=SECRET):
    return c.post(PATH, json={"handle": handle, "enabled": enabled}, headers={"X-Desk-Secret": secret} if secret else {})


def test_desk_session_enabled_requires_desk_secret(desk):
    assert post(desk.loop, A, False, None).status_code == 403
    assert post(desk.loop, A, False, "wrong").status_code == 403
    assert post(desk.far, A, False).status_code == 403                 # right secret, not loopback
    assert directory.is_enabled(desk.conn, A)


def test_desk_session_enabled_toggles_and_404s_unknown_handle(desk):
    r = post(desk.loop, A, False)
    assert r.status_code == 200 and r.json() == {"ok": True, "handle": A, "enabled": False}
    assert not directory.is_enabled(desk.conn, A)
    assert desk.loop.get("/inbox", params={"handle": A}).status_code == 403
    assert post(desk.loop, A, True).json()["enabled"] is True and directory.is_enabled(desk.conn, A)
    n = desk.conn.execute("SELECT COUNT(*) FROM perspectives").fetchone()[0]
    assert post(desk.loop, "acme/nobody", True).status_code == 404
    assert desk.conn.execute("SELECT COUNT(*) FROM perspectives").fetchone()[0] == n


def test_coordinators_and_the_desk_sender_cannot_be_disabled(desk):
    for h in (LEAD, desk.app.DESK_SENDER):
        assert post(desk.loop, h, False).status_code == 409 and directory.is_enabled(desk.conn, h)
    assert post(desk.loop, LEAD, True).status_code == 200
    rows = desk.loop.get("/desk/observe/sessions", headers={"X-Desk-Secret": SECRET}).json()["sessions"]
    assert {r["handle"]: r["protected"] for r in rows} == {A: False, LEAD: True, desk.app.DESK_SENDER: True}
