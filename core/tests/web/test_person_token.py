"""Personal identity tokens (fp_): prove WHO a person is to a command-line tool, and nothing else."""
import os
import re
import stat
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from focc_core.auth.store import AuthError
from focc_core.web.app import PUBLIC_PATHS

from .test_agent_rest_events_runner import HDR, agent, bearer, env  # noqa: F401
from .test_web_auth import PW

DAY = 86400


@pytest.fixture
def pe(env):
    env.auth.add_user("ann", "Ann", "core", PW)
    env.auth.add_user("vic", "Vic", "viewer", PW, ["/pub/a/"])
    return env


def whoami(c, tok):
    return c.get("/api/whoami", headers=bearer(tok))


def login(env, handle):
    c = TestClient(env.app, follow_redirects=False)
    assert c.post("/login", data={"handle": handle, "password": PW}).status_code == 303
    return c


def test_issue_whoami_for_every_role(pe):
    with TestClient(pe.app, follow_redirects=False) as c:
        for h, role in (("olive", "admin"), ("ann", "core"), ("vic", "viewer")):
            raw, info = pe.auth.person_token_issue(h, "laptop", None, "test")
            assert raw.startswith("fp_")
            body = whoami(c, raw).json()
            assert body["handle"] == h and body["kind"] == "person" and body["role"] == role
            assert body["token_label"] == "laptop" and body["expires_at"].startswith("20")
            assert info["expires_at"] - info["created_at"] == 90 * DAY
        assert c.get("/api/whoami").status_code == 401
        assert whoami(c, "fp_nope").status_code == 401
        assert c.get("/api/whoami", headers={"X-Agent-Token": raw}).json()["handle"] == "vic"


def test_hash_only_several_per_person_and_validation(pe):
    a, _ = pe.auth.person_token_issue("ann", "home", 30, "t")
    b, _ = pe.auth.person_token_issue("ann", "work", 365, "t")
    assert a != b and {t["label"] for t in pe.auth.person_token_list("ann")} == {"home", "work"}
    import sqlite3
    db = sqlite3.connect(pe.auth.path)
    assert a not in repr(db.execute("SELECT * FROM person_tokens").fetchall())
    for bad in (0, -1, 366):
        with pytest.raises(AuthError):
            pe.auth.person_token_issue("ann", "x", bad, "t")
    with pytest.raises(AuthError):
        pe.auth.person_token_issue("ann", "home", 5, "t")            # live label clash
    with pytest.raises(AuthError):
        pe.auth.person_token_issue("ann", " ", 5, "t")
    with pytest.raises(AuthError):
        pe.auth.person_token_issue("nobody", "x", 5, "t")
    audit = [r[0] for r in db.execute("SELECT event FROM auth_audit")]
    assert audit.count("person-token-issue") == 2


def test_expiry(pe):
    t0 = pe.auth.now()
    raw, _ = pe.auth.person_token_issue("ann", "short", 1, "t")
    with TestClient(pe.app, follow_redirects=False) as c:
        assert whoami(c, raw).status_code == 200
        pe.auth.now = lambda: t0 + DAY - 5
        assert whoami(c, raw).status_code == 200
        pe.auth.now = lambda: t0 + DAY + 5
        assert whoami(c, raw).status_code == 401


def test_revoke_one_leaves_the_other_and_is_audited(pe):
    a, ia = pe.auth.person_token_issue("ann", "a", None, "t")
    b, _ = pe.auth.person_token_issue("ann", "b", None, "t")
    with TestClient(pe.app, follow_redirects=False) as c:
        assert pe.auth.person_token_revoke("ann", "t", label="a") == 1
        assert whoami(c, a).status_code == 401 and whoami(c, b).status_code == 200
        assert pe.auth.person_token_revoke("ann", "t", label="a") == 0
    import sqlite3
    assert "person-token-revoke" in [r[0] for r in sqlite3.connect(pe.auth.path).execute("SELECT event FROM auth_audit")]


def test_disabled_person_tokens_die_and_stay_dead(pe):
    raw, _ = pe.auth.person_token_issue("ann", "a", None, "t")
    with TestClient(pe.app, follow_redirects=False) as c:
        assert whoami(c, raw).status_code == 200
        pe.auth.set_status("ann", "disabled")
        assert whoami(c, raw).status_code == 401
        pe.auth.set_status("ann", "active")                         # re-enabling does not resurrect it
        assert whoami(c, raw).status_code == 401
        pe.auth.set_status("vic", "disabled")
        with pytest.raises(AuthError):
            pe.auth.person_token_issue("vic", "x", None, "t")


def test_person_token_refused_on_every_other_route(pe):
    raw, _ = pe.auth.person_token_issue("olive", "a", None, "t")        # an ADMIN token: still identity only
    seen = 0
    with TestClient(pe.app, follow_redirects=False) as c:
        paths = {(getattr(r, "path", None), m) for r in pe.app.routes for m in (getattr(r, "methods", None) or {"GET", "POST"})}
        paths |= {("/mcp", "GET"), ("/mcp", "POST")}
        for path, m in sorted(paths, key=str):
            if not path or m in ("HEAD", "OPTIONS") or path in PUBLIC_PATHS or path == "/api/whoami" \
                    or path.startswith(("/desk-icon-", "/.well-known/")):
                continue
            url = re.sub(r"\{[^}]*\}", "x", path)
            for hdr in (bearer(raw), {"X-Agent-Token": raw}):
                r = c.request(m, url, headers={**HDR, **hdr}, json={} if m != "GET" else None)
                assert r.status_code in (401, 403) or (r.status_code == 303 and r.headers["location"] == "/login"), (m, path, r.status_code)
                seen += 1
        assert seen >= 40
        assert not any(x[1].endswith(("/send", "/answer")) for x in pe.bus.calls)


def test_person_token_cannot_answer_a_desk_card(pe):
    raw, _ = pe.auth.person_token_issue("olive", "a", None, "t")
    with TestClient(pe.app, follow_redirects=False) as c:
        before = len(pe.bus.calls)
        for body in ({"ask_id": "a", "action": "answer", "option": "A"}, {}):
            assert c.post("/api/desk/act", headers=bearer(raw), json=body).status_code == 401
        assert c.get("/api/desk.json", headers=bearer(raw)).status_code == 401
        assert len(pe.bus.calls) == before


def test_agent_tokens_answer_whoami_too_and_agent_status_is_unchanged(pe):
    with TestClient(pe.app, follow_redirects=False) as c:
        tok = agent(pe, "team/w", ["bus:read"])
        assert whoami(c, tok).json() == {"handle": "team/w", "kind": "agent", "role": None, "token_label": None, "expires_at": None}
        st = c.post("/api/agent/tools/agent_status", headers=bearer(tok), json={}).json()["result"]
        assert set(st) == {"handle", "status", "scopes", "requested"}
        pending = agent(pe, "team/p", ["bus:read"], approve=False)
        assert whoami(c, pending).status_code == 403
        pe.service.revoke("team/w", "olive")
        assert whoami(c, tok).status_code == 401


def test_settings_shows_an_admins_token_once_then_lists_it_by_label_with_revoke(pe):
    c = login(pe, "olive")
    csrf = {"X-CSRF-Token": c.get("/api/me").json()["csrf"]}
    page = c.get("/settings").text
    assert "Create a personal token" in page and "fp_" not in page
    assert c.post("/api/me/tokens", json={"label": "x", "days": 30}).status_code == 403          # CSRF enforced
    r = c.post("/api/me/tokens", json={"label": "work laptop", "days": 30}, headers=csrf)
    tok = r.json()["token"]
    assert r.status_code == 200 and tok.startswith("fp_") and r.headers["cache-control"] == "no-store"
    assert whoami(c, tok).json()["token_label"] == "work laptop"
    after = c.get("/settings").text
    assert tok not in after and "work laptop" in after and "data-revoke" in after and "Revoke" in after
    assert c.post("/api/me/tokens", json={"label": "z", "days": 400}, headers=csrf).status_code == 422
    tid = pe.auth.person_token_list("olive")[0]["id"]
    assert c.post(f"/api/me/tokens/{tid}/revoke", headers=csrf).status_code == 200
    assert whoami(c, tok).status_code == 401 and "work laptop" not in c.get("/settings").text


def test_non_admins_have_no_settings_page_and_cannot_self_issue(pe):
    raw, info = pe.auth.person_token_issue("ann", "cli", None, "t")                # the admin CLI path still works for them
    for h in ("ann", "vic"):
        c = login(pe, h)
        csrf = {"X-CSRF-Token": c.get("/api/me").json()["csrf"]}
        assert c.get("/settings").status_code == 404
        assert c.post("/api/me/tokens", json={"label": "x"}, headers=csrf).status_code == 404
        assert c.post(f"/api/me/tokens/{info['id']}/revoke", headers=csrf).status_code == 404
    assert pe.auth.person_by_token(raw) is not None
    assert pe.auth.person_token_list("vic") == []


def cli(cfg, *args):
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("FOCC_", "PYTEST"))}
    return subprocess.run([sys.executable, "-m", "focc_core.cli", "--config", str(cfg), *args],
                          capture_output=True, text=True, env=clean)


def test_cli_issues_to_a_private_file_never_prints_and_revokes(tmp_path):
    cfg = tmp_path / "t.toml"
    cfg.write_text(f'[paths]\ndata_root = "{tmp_path / "data"}"\n')
    pw = tmp_path / "pw"
    pw.write_text(PW)
    assert cli(cfg, "init").returncode == 0
    assert cli(cfg, "user-add", "ann", "Ann", "--role", "core", "--password-file", str(pw), "--off-roster").returncode == 0
    tf = tmp_path / "w" / "p.tok"
    r = cli(cfg, "person-token", "ann", "--label", "ci", "--days", "30", "--token-file", str(tf))
    assert r.returncode == 0, r.stderr
    tok = tf.read_text().strip()
    assert tok.startswith("fp_") and stat.S_IMODE(tf.stat().st_mode) == 0o600
    assert tok not in r.stdout + r.stderr
    assert cli(cfg, "person-token", "ann", "--label", "ci2", "--token-file", str(tf)).returncode == 2        # no overwrite
    assert cli(cfg, "person-token", "ann", "--label", "ci", "--token-file", str(tmp_path / "b")).returncode == 2   # label clash
    assert not (tmp_path / "b").exists()
    assert cli(cfg, "person-token", "ann", "--label", "big", "--days", "999", "--token-file", str(tmp_path / "c")).returncode == 2
    assert cli(cfg, "person-token", "ghost", "--label", "x", "--token-file", str(tmp_path / "d")).returncode == 2
    from focc_core.auth.store import AuthStore
    st = AuthStore(tmp_path / "data" / "auth.db")
    assert st.person_by_token(tok)[0].handle == "ann"
    assert cli(cfg, "person-token-revoke", "ann", "--label", "ci").stdout.strip() == "revoked"
    assert st.person_by_token(tok) is None
