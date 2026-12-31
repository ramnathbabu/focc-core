"""Pub v2 gateway: stage -> submit -> promote, uniqueness, checks, write-once folders."""
import base64
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.bus.test_api import client, _reg  # noqa: F401

H = "acme/vault-test-box1"
AD = "acme-vault-test-box1"
HDR = {"X-Bus-Auth": f"{H}:t-token"}
EDITOR = "focc/pub-editor"
COS = "focc/coordinator"

_JOB = Path(__file__).resolve().parents[2] / "src" / "focc_core" / "jobs" / "busd_pub_v2_job.py"
_spec = importlib.util.spec_from_file_location("busd_pub_v2_job", _JOB)
job = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(job)

CSS = """:root{--bg:#fff;--text:#111}@media (prefers-color-scheme: dark){:root{--bg:#000;--text:#eee}}
body{background:var(--bg);color:var(--text)}"""


def page(title="Home", extra="", css=CSS, viewport=True):
    vp = '<meta name="viewport" content="width=device-width, initial-scale=1">' if viewport else ""
    return (f"<!doctype html><html><head><meta charset=utf-8>{vp}<title>{title}</title>"
            f"<style>{css}</style></head><body><h1>{title}</h1>{extra}</body></html>")


def manifest(**kw):
    m = {"bundle": "demo", "intent": "new", "kind": "report", "entry": "index.html",
         "authored_at": "2026-10-01T09:00:00Z", "tenant": "acme", "shelf": "report"}
    if kw.get("intent") == "revise":
        m["correction"] = "test revise"        # reports are frozen once promoted (1.22.0)
    m.update(kw)
    return {k: v for k, v in m.items() if v is not None}


def body(m=None, files=None, **kw):
    files = files if files is not None else {
        "index.html": page("Home", '<a href="two.html">two</a>'),
        "two.html": page("Two", '<a href="index.html">home</a>')}
    return {"manifest": m or manifest(),
            "files": [{"path": p, **({"text": c} if isinstance(c, str) else {"b64": base64.b64encode(c).decode()})}
                      for p, c in files.items()], **kw}


@pytest.fixture
def gw(client, tmp_path, monkeypatch):
    from focc_core.bus import app as appmod
    for h in (H, "other/agent", EDITOR, COS):
        ns, _, nm = h.partition("/")
        _reg(client, h, ns, nm)
    tf = tmp_path / "hashes.json"
    tf.write_text(json.dumps({h: hashlib.sha256(t.encode()).hexdigest() for h, t in
                              {H: "t-token", "other/agent": "o-token", EDITOR: "e-token", COS: "c-token"}.items()}))
    repo = tmp_path / "fleet-pub"
    repo.mkdir()
    for a in (["init", "-q", "-b", "main"], ["config", "user.name", "t"], ["config", "user.email", "t@t"]):
        subprocess.run(["git", "-C", str(repo), *a], check=True)
    (repo / "README.md").write_text("x")
    (repo / ".gitignore").write_text(".lock\n.tmp-*/\n")
    subprocess.run(["git", "-C", str(repo), "add", "README.md", ".gitignore"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True)
    v2 = tmp_path / "v2"
    monkeypatch.setattr(appmod, "_TOKEN_HASHES", str(tf))
    monkeypatch.setattr(appmod, "AGENT_AUTH_LOG", str(tmp_path / "auth.log"))
    monkeypatch.setenv("BUSD_PUB_V2", str(v2))
    monkeypatch.setenv("BUSD_FLEET_PUB", str(repo))
    monkeypatch.setenv("BUSD_PUB_LOG", str(tmp_path / "pub.log"))
    monkeypatch.delenv("BUSD_PUB_REVIEW_REQUIRED", raising=False)
    appmod._PUB_TIMES.clear()

    class G:
        pass
    g = G()
    g.client, g.repo, g.v2 = client, repo, v2
    # The job's _bus_send POSTs to the LIVE busd (BUSD_URL defaults to 127.0.0.1:8530). Without this stub
    # every test run sent a real "pub archive needs approver: acme-vault-test-box1/old" to the CoS
    # (seen 5, 11 and 17 Nov 2026). Record the sends instead.
    g.bus_sent = []
    monkeypatch.setattr(job, "_bus_send", lambda to, subject, body: g.bus_sent.append((to, subject, body)))
    g.run_job = lambda checker=lambda *a: []: job.process(v2, repo, checker)
    g.stage = lambda b, hdr=HDR: client.post("/pub/stage", json=b, headers=hdr)
    g.status = lambda sid, hdr=HDR: client.get(f"/pub/submission/{sid}", headers=hdr)
    g.submit = lambda sid, hdr=HDR: client.post(f"/pub/submit/{sid}", headers=hdr)
    g.review = lambda sid, verdict, who, tok: client.post(
        f"/pub/review/{sid}", json={"verdict": verdict}, headers={"X-Bus-Auth": f"{who}:{tok}"})
    g.promote = lambda sid, hdr=HDR: client.post(f"/pub/promote/{sid}", headers=hdr)

    def approve(sid):
        g.run_job()
        assert g.submit(sid).status_code == 200
        assert g.review(sid, "approve", EDITOR, "e-token").status_code == 200
    g.approve = approve

    def publish(b):
        sid = g.stage(b).json()["submission_id"]
        approve(sid)
        import threading
        t = threading.Timer(0.5, g.run_job)   # the real path unit runs the job when promote touches .pending
        t.start()
        r = g.promote(sid)
        t.join()
        return sid, r
    g.publish = publish
    return g


def rules(st):
    return {f["rule"] for f in st["findings"]}


def test_stage_requires_signature(gw):
    assert gw.stage(body(), hdr={}).status_code == 403
    assert gw.stage(body(), hdr={"X-Bus-Auth": f"{H}:wrong"}).status_code == 403


def test_stage_ok_and_status(gw):
    r = gw.stage(body())
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["submission_id"].startswith("sub-") and j["state"] == "staged"
    assert j["checks"]["static"] == "pass" and j["checks"]["browser"] == "pending"
    assert j["pages"] == 2
    assert gw.status(j["submission_id"]).json()["bundle"] == "demo"
    # another handle cannot read it
    assert gw.status(j["submission_id"], hdr={"X-Bus-Auth": "other/agent:o-token"}).status_code == 403


def test_new_with_existing_name_is_409_revise_missing_refused(gw):
    sid, r = gw.publish(body())
    assert r.json()["state"] == "promoted", r.text
    again = gw.stage(body(files={"index.html": page("Home v2")}))
    assert again.status_code == 409 and "revise" in again.json()["detail"]
    r = gw.stage(body(manifest(bundle="ghost", intent="revise")))
    assert r.status_code == 404


def test_identical_hash_is_noop(gw):
    gw.publish(body())
    r = gw.stage(body(manifest(intent="revise")))
    assert r.status_code == 200 and r.json()["noop"] is True and "submission_id" not in r.json()


def test_promote_makes_new_write_once_folder_and_leaves_earlier_alone(gw):
    sid1, r1 = gw.publish(body())
    j1 = r1.json()
    assert j1["state"] == "promoted" and j1["promoted"]["rev"] == 1, j1
    bdir = gw.repo / AD / "demo"
    f1 = j1["promoted"]["folder"]
    before = {p.relative_to(bdir): p.read_bytes() for p in (bdir / f1).rglob("*") if p.is_file()}
    sid2, r2 = gw.publish(body(manifest(intent="revise", authored_at="2026-10-02T00:00:00Z"),
                               files={"index.html": page("Home", '<a href="three.html">3</a>'),
                                      "three.html": page("Three")}))
    j2 = r2.json()
    assert j2["promoted"]["rev"] == 2 and j2["promoted"]["folder"] != f1, j2
    after = {p.relative_to(bdir): p.read_bytes() for p in (bdir / f1).rglob("*") if p.is_file()}
    assert before == after
    bj = json.loads((bdir / "bundle.json").read_text())
    assert bj["current"] == j2["promoted"]["folder"] and [h["rev"] for h in bj["history"]] == [1, 2]
    assert bj["history"][0]["authored_at"] == "2026-10-01T09:00:00Z" and bj["history"][1]["published_at"]
    assert bj["archived"] is False and bj["superseded_by"] is None and bj["kind"] == "report"
    log = subprocess.run(["git", "-C", str(gw.repo), "log", "--format=%B", "-2"], capture_output=True, text=True).stdout
    assert f"publisher: {H}" in log and sid2 in log and "reviewer: " + EDITOR in log
    assert (bdir / f1 / "index.html").stat().st_mode & 0o222 == 0     # read-only on disk
    st = subprocess.run(["git", "-C", str(gw.repo), "status", "--porcelain"], capture_output=True, text=True).stdout
    assert st.strip() == ""


def test_promote_gate_needs_review(gw):
    sid = gw.stage(body()).json()["submission_id"]
    gw.run_job()
    assert gw.promote(sid).status_code == 409                       # not submitted
    gw.submit(sid)
    r = gw.promote(sid)
    assert r.status_code == 409 and "review" in r.json()["detail"]
    assert gw.status(sid).json()["state"] == "awaiting-editor"


def test_promote_blocked_while_browser_pending(gw):
    sid = gw.stage(body()).json()["submission_id"]
    gw.submit(sid)
    r = gw.promote(sid)
    assert r.status_code == 409 and "browser" in r.json()["detail"]


def test_review_disabled_allows_promote_without_editor(gw, monkeypatch):
    monkeypatch.setenv("BUSD_PUB_REVIEW_REQUIRED", "0")
    sid = gw.stage(body()).json()["submission_id"]
    gw.run_job()
    import threading
    threading.Timer(0.5, gw.run_job).start()
    r = gw.promote(sid)
    assert r.json()["state"] == "promoted", r.text
    assert "review disabled" in subprocess.run(["git", "-C", str(gw.repo), "log", "-1", "--format=%B"],
                                               capture_output=True, text=True).stdout


def test_config_file_flips_review_without_restart(gw):
    sid = gw.stage(body()).json()["submission_id"]
    gw.run_job()
    assert gw.promote(sid).status_code == 409
    (gw.v2 / "config.json").write_text(json.dumps({"review_required": False}))
    import threading
    threading.Timer(0.5, gw.run_job).start()
    assert gw.promote(sid).json()["state"] == "promoted"


def test_escalation_and_cos_clear(gw):
    sid = gw.stage(body()).json()["submission_id"]
    gw.run_job()
    gw.submit(sid)
    assert gw.review(sid, "approve", "other/agent", "o-token").status_code == 403
    assert gw.review(sid, "cos-clear", COS, "c-token").status_code == 409        # rounds not exhausted
    for i in (1, 2):
        j = gw.review(sid, "changes", EDITOR, "e-token").json()
        assert j["state"] == "changes-requested" and j["review"]["pushbacks"] == i
    j = gw.review(sid, "changes", EDITOR, "e-token").json()
    assert j["state"] == "escalated-to-cos"
    assert gw.promote(sid).status_code == 409
    assert gw.review(sid, "cos-clear", EDITOR, "e-token").status_code == 403
    assert gw.review(sid, "cos-clear", COS, "c-token").json()["state"] == "cos-cleared"
    import threading
    threading.Timer(0.5, gw.run_job).start()
    assert gw.promote(sid).json()["state"] == "promoted"


def test_checks_fail_no_dark_theme_and_public_ip(gw):
    light = page("Light", css=":root{--bg:#fff}body{background:var(--bg)}")
    r = gw.stage(body(files={"index.html": light + " <p>host 8.8.8.8</p>"}))
    j = r.json()
    assert j["state"] == "checks-failed" and j["checks"]["passed"] is False
    assert {"theme.dark", "scan.ip"} <= rules(j)
    assert all(set(f) == {"rule", "file", "message", "severity"} for f in j["findings"])
    assert gw.submit(j["submission_id"]).status_code == 422
    assert gw.promote(j["submission_id"]).status_code == 422


@pytest.mark.parametrize("html,rule", [
    ("<html><head><meta name=viewport content=x><style>" + CSS + "</style></head><body>x</body></html>", "title"),
    (page(viewport=False), "viewport"),
    (page(extra='<a href="nope.html">x</a>'), "links"),
    (page(extra='<a href="../../etc/passwd">x</a>'), "links"),
    (page(extra='<script src="https://evil.example.com/x.js"></script>'), "scripts"),
    (page(extra='<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>'), "scripts"),
    (page(extra='<p>api_' + 'key = "abcdefghijklmnopqrstuvwx"</p>'), "scan.secret"),
    (page(extra="<p>secret-venture clinic</p>"), "scan.tenant"),
    (page(css="body{color:red}"), "theme.tokens"),
])
def test_individual_rules_fail(gw, html, rule):
    j = gw.stage(body(files={"index.html": html})).json()
    assert rule in rules(j), j["findings"]


def test_allowed_pinned_cdn_passes(gw):
    ok = page(extra='<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>'
                    '<script src="https://cdnjs.cloudflare.com/ajax/libs/d3/7.8.5/d3.min.js"></script>'
                    '<script src="https://unpkg.com/mermaid@10.9.0/dist/mermaid.min.js"></script>')
    assert gw.stage(body(files={"index.html": ok})).json()["checks"]["static"] == "pass"


def test_linked_css_provides_theme(gw):
    html = ('<!doctype html><html><head><meta name="viewport" content="width=device-width"><title>T</title>'
            '<link rel="stylesheet" href="s/theme.css"></head><body>x</body></html>')
    j = gw.stage(body(files={"index.html": html, "s/theme.css": CSS})).json()
    assert j["checks"]["static"] == "pass", j["findings"]


def test_manifest_validation(gw):
    j = gw.stage(body(manifest(kind="nope", tenant="secret-venture", authored_at="yesterday", entry="missing.html"))).json()
    assert [f["rule"] for f in j["findings"]].count("manifest.invalid") >= 4
    assert j["state"] == "checks-failed"


def test_limits(gw):
    files = {f"p{i}.html": page(f"P{i}") for i in range(chk_pages())}
    files["index.html"] = page("Home")
    j = gw.stage(body(files=files)).json()
    assert "limits" in rules(j)


def chk_pages():
    from focc_core.bus import pub_checks
    return pub_checks.MAX_PAGES + 1


@pytest.mark.parametrize("path", ["../x.html", "/abs.html", "a/../b.html", "a\\b.html", ".hidden.html",
                                  "a//b.html", "a/b/c/d/e.html"])
def test_path_traversal_refused_at_stage(gw, path):
    r = gw.stage(body(files={"index.html": page(), path: page("x")}))
    assert r.status_code == 422, (path, r.text)


def test_bad_base64_and_bad_json(gw):
    b = body()
    b["files"][0] = {"path": "index.html", "b64": "!!notb64"}
    assert gw.stage(b).status_code == 422
    r = gw.client.post("/pub/stage", content=b"[1]", headers=HDR)
    assert r.status_code == 422


def test_submission_id_traversal(gw):
    assert gw.status("../../etc").status_code in (404, 422)
    assert gw.client.get("/pub/submission/sub-x", headers=HDR).status_code == 404


def test_namespace_is_per_handle(gw):
    gw.publish(body())
    other = {"X-Bus-Auth": "other/agent:o-token"}
    r = gw.stage(body(), hdr=other)       # same bundle name, other namespace: fine, it is NEW there
    assert r.status_code == 200 and r.json()["agent_dir"] == "other-agent"


def test_resubmission_inherits_pushbacks(gw):
    sid = gw.stage(body()).json()["submission_id"]
    gw.run_job()
    gw.submit(sid)
    gw.review(sid, "changes", EDITOR, "e-token")
    sid2 = gw.stage(body(files={"index.html": page("Home2")}, resubmission_of=sid)).json()["submission_id"]
    assert gw.status(sid2).json()["review"]["pushbacks"] == 1


def _real_job(gw, monkeypatch):
    """Run the actual script under the system python (where playwright lives), as the path unit does."""
    import os
    env = {**os.environ, "BUSD_PUB_V2": str(gw.v2), "BUSD_FLEET_PUB": str(gw.repo),
           "BUSD_URL": "http://127.0.0.1:9"}   # never the live bus; _bus_send swallows the refusal
    r = subprocess.run([sys.executable, str(_JOB)], env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr


def test_real_browser_flags_overflow(gw, monkeypatch):
    pytest.importorskip("fastapi")
    if subprocess.run([sys.executable, "-c", "import playwright"], capture_output=True).returncode:
        pytest.skip("playwright not installed in this environment (browser check is off by default)")
    wide = page(extra='<div style="width:900px;background:#ccc">wide</div>')
    sid = gw.stage(body(files={"index.html": wide})).json()["submission_id"]
    ok = gw.stage(body(manifest(bundle="fits"), files={"index.html": page(extra="<p>narrow</p>")})).json()["submission_id"]
    _real_job(gw, monkeypatch)
    st = gw.status(sid).json()
    assert st["checks"]["browser"] == "fail" and "browser.overflow" in rules(st), st
    assert st["state"] == "checks-failed" and gw.submit(sid).status_code == 422
    assert gw.status(ok).json()["checks"] == {"static": "pass", "browser": "pass", "passed": True,
                                              "errors": 0, "warnings": 0}


# ---------------------------------------------------------------------------
# wave 2 (busd 1.15.0): authored_at, review state machine, archive, supersede
# ---------------------------------------------------------------------------
def _ts(minutes=0):
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_future_authored_at_refused_small_skew_allowed(gw):
    j = gw.stage(body(manifest(authored_at=_ts(60)))).json()
    assert j["state"] == "checks-failed" and "authored_at.future" in rules(j)
    assert gw.submit(j["submission_id"]).status_code == 422
    assert "authored_at.future" not in rules(gw.stage(body(manifest(authored_at=_ts(5)))).json())
    naive = gw.stage(body(manifest(authored_at="2026-10-01T09:00:00"))).json()
    assert "manifest.invalid" in rules(naive)
    assert "authored_at.future" not in rules(gw.stage(body(manifest(authored_at=_ts(-1)))).json())


def _awaiting(gw, **kw):
    sid = gw.stage(body(**kw)).json()["submission_id"]
    gw.run_job()
    assert gw.submit(sid).status_code == 200
    return sid


def test_review_needs_submit_and_editor(gw):
    sid = gw.stage(body()).json()["submission_id"]
    assert gw.review(sid, "approve", EDITOR, "e-token").status_code == 409        # not submitted yet
    gw.run_job()
    gw.submit(sid)
    assert gw.review(sid, "approve", H, "t-token").status_code == 403             # publisher cannot approve own work
    assert gw.review(sid, "bogus", EDITOR, "e-token").status_code == 422
    assert gw.status(sid).json()["state"] == "awaiting-editor"


def test_review_stores_findings_and_approve_with_suggestions_does_not_push_back(gw):
    sid = _awaiting(gw)
    r = gw.client.post(f"/pub/review/{sid}", headers={"X-Bus-Auth": f"{EDITOR}:e-token"}, json={
        "verdict": "approve", "note": "fine",
        "findings": [{"severity": "suggestion", "page": "index.html", "rule": "short-sentences",
                      "message": "long", "suggestion": "split"}, {"junk": 1}, "x"]})
    j = r.json()
    assert j["state"] == "approved" and j["review"]["pushbacks"] == 0
    f = j["review"]["history"][-1]["findings"]
    assert len(f) == 1 and f[0]["severity"] == "suggestion" and f[0]["rule"] == "short-sentences"
    assert gw.client.post(f"/pub/promote/{sid}", headers=HDR).status_code in (200, 409)   # gate open (job not run)


def test_changes_then_resubmit_then_third_pushback_escalates_and_only_cos_unlocks(gw):
    sid = _awaiting(gw)
    chain = [sid]
    for i in (1, 2):
        j = gw.client.post(f"/pub/review/{chain[-1]}", headers={"X-Bus-Auth": f"{EDITOR}:e-token"}, json={
            "verdict": "changes", "findings": [{"severity": "must-fix", "message": f"m{i}"}]}).json()
        assert j["state"] == "changes-requested" and j["review"]["pushbacks"] == i
        assert gw.promote(chain[-1]).status_code == 409
        nxt = gw.stage(body(files={"index.html": page(f"Home {i}")}, resubmission_of=chain[-1])).json()["submission_id"]
        gw.run_job()
        gw.client.post(f"/pub/submit/{nxt}", headers=HDR, json={"note": f"I disagree {i}"})
        st = gw.status(nxt).json()
        assert st["state"] == "awaiting-editor" and st["review"]["pushbacks"] == i
        assert st["publisher_note"] == f"I disagree {i}" and st["resubmission_of"] == chain[-1]
        chain.append(nxt)
    j = gw.review(chain[-1], "changes", EDITOR, "e-token").json()
    assert j["state"] == "escalated-to-cos"
    assert gw.promote(chain[-1]).status_code == 409
    assert gw.review(chain[-1], "approve", EDITOR, "e-token").json()["state"] == "approved"  # editor may still relent
    assert gw.review(chain[-1], "changes", EDITOR, "e-token").json()["state"] == "escalated-to-cos"
    assert gw.review(chain[-1], "cos-clear", H, "t-token").status_code == 403
    assert gw.review(chain[-1], "cos-clear", COS, "c-token").json()["state"] == "cos-cleared"


def _api(gw, method, path, who=(H, "t-token"), **kw):
    return getattr(gw.client, method)(path, headers={"X-Bus-Auth": f"{who[0]}:{who[1]}"}, **kw)


def _files_on_disk(gw):
    return sorted(str(p.relative_to(gw.repo)) for p in gw.repo.rglob("*") if p.is_file() and ".git" not in p.parts)


def test_archive_publisher_report_applies_and_never_deletes(gw):
    sid, r = gw.publish(body())
    assert r.json()["state"] == "promoted"
    before = _files_on_disk(gw)
    assert _api(gw, "post", f"/pub/archive/{AD}/demo", who=("other/agent", "o-token")).status_code == 403
    assert _api(gw, "post", f"/pub/archive/{AD}/ghost").status_code == 404
    a = _api(gw, "post", f"/pub/archive/{AD}/demo", json={"reason": "obsolete"}).json()
    assert a["state"] == "requested" and not a.get("needs_cos_clear")
    assert json.loads((gw.repo / AD / "demo/bundle.json").read_text())["archived"] is False   # nothing until the job runs
    gw.run_job()
    bj = json.loads((gw.repo / AD / "demo/bundle.json").read_text())
    assert bj["archived"] is True and bj["archived_by"] == H and bj["archive_reason"] == "obsolete"
    assert set(before) <= set(_files_on_disk(gw)), "archive must never delete a file"
    assert _api(gw, "post", f"/pub/archive/{AD}/demo").json()["state"] == "already-archived"
    log = subprocess.run(["git", "-C", str(gw.repo), "log", "--format=%s", "-1"], capture_output=True, text=True).stdout
    assert "archived" in log
    rows = _api(gw, "get", "/pub/archives").json()["requests"]
    assert rows and rows[-1]["state"] == "applied"


def test_reference_archive_waits_for_cos_clear_and_cos_is_notified(gw):
    gw.publish(body(manifest(kind="reference", context={"why": "w", "when": "t", "who": "me"})))
    a = _api(gw, "post", f"/pub/archive/{AD}/demo", json={"reason": "stale"}).json()
    assert a["state"] == "pending-approver" and a["needs_cos_clear"] is True
    gw.run_job()
    bj = json.loads((gw.repo / AD / "demo/bundle.json").read_text())
    assert bj["archived"] is False, "a reference archive must not take effect before the CoS clears it"
    inbox = _api(gw, "get", f"/inbox?handle={COS}", who=(COS, "c-token")).json()
    msgs = inbox if isinstance(inbox, list) else inbox.get("messages", [])
    assert any("pub archive needs approver" in (m.get("subject") or "") for m in msgs)
    assert _api(gw, "post", f"/pub/archive/{AD}/demo", who=(COS, "c-token")).json()["state"] == "cleared"
    gw.run_job()
    assert json.loads((gw.repo / AD / "demo/bundle.json").read_text())["archived"] is True


def test_cos_can_archive_a_reference_directly(gw):
    gw.publish(body(manifest(kind="reference", context={"why": "w", "when": "t", "who": "me"})))
    assert _api(gw, "post", f"/pub/archive/{AD}/demo", who=(COS, "c-token")).json()["state"] == "requested"
    gw.run_job()
    assert json.loads((gw.repo / AD / "demo/bundle.json").read_text())["archived"] is True


def test_supersede_marks_old_and_archives_it(gw):
    gw.publish(body(manifest(bundle="old")))
    sid, r = gw.publish(body(manifest(bundle="new", supersedes="old")))
    assert r.json()["state"] == "promoted", r.text
    old = json.loads((gw.repo / AD / "old/bundle.json").read_text())
    assert old["superseded_by"] == "new"
    gw.run_job()
    old = json.loads((gw.repo / AD / "old/bundle.json").read_text())
    assert old["archived"] is True and old["superseded_by"] == "new"
    assert json.loads((gw.repo / AD / "new/bundle.json").read_text())["supersedes"] == "old"
    assert (gw.repo / AD / "old" / old["current"] / "index.html").is_file()


def test_supersede_of_reference_needs_cos_clear(gw):
    gw.publish(body(manifest(bundle="old", kind="reference", context={"why": "w", "when": "t", "who": "me"})))
    gw.publish(body(manifest(bundle="new", supersedes="old")))
    gw.run_job()
    old = json.loads((gw.repo / AD / "old/bundle.json").read_text())
    assert old["superseded_by"] == "new" and old["archived"] is False
    pend = [x for x in _api(gw, "get", "/pub/archives", who=(COS, "c-token")).json()["requests"]
            if x["bundle"] == "old"]
    assert pend and pend[-1]["state"] == "pending-approver"
    assert _api(gw, "post", f"/pub/archive/{AD}/old", who=(COS, "c-token")).json()["state"] == "cleared"
    gw.run_job()
    assert json.loads((gw.repo / AD / "old/bundle.json").read_text())["archived"] is True


def test_promote_history_carries_review_summary(gw):
    sid = _awaiting(gw)
    gw.client.post(f"/pub/review/{sid}", headers={"X-Bus-Auth": f"{EDITOR}:e-token"}, json={
        "verdict": "approve", "findings": [{"severity": "suggestion", "message": "x"}]})
    import threading
    threading.Timer(0.5, gw.run_job).start()
    assert gw.promote(sid).json()["state"] == "promoted"
    bj = json.loads((gw.repo / AD / "demo/bundle.json").read_text())
    assert bj["review"]["gate"] == "approved" and bj["review"]["suggestions"] == 1




def test_job_lists_awaiting_editor_only_after_browser_and_submit(gw):
    sid = gw.stage(body()).json()["submission_id"]
    assert job.awaiting_editor(gw.v2) == []
    gw.run_job()
    assert job.awaiting_editor(gw.v2) == []                  # checks done, not submitted
    gw.submit(sid)
    assert job.awaiting_editor(gw.v2) == [sid]
    gw.review(sid, "approve", EDITOR, "e-token")
    assert job.awaiting_editor(gw.v2) == []


# ---------------------------------------------------------------------------
# shelves (busd 1.22.0)
# ---------------------------------------------------------------------------
import datetime as _dt

TODAY = _dt.datetime.now(_dt.timezone.utc).date()
CARD = {"base_url": "http://127.0.0.1:9999", "auth": "X-Bus-Auth header, per-agent token",
        "endpoints": [{"method": "GET", "path": "/ping", "what": "liveness"}],
        "reachable_from": ["host1"], "status": "live"}


def svc(**kw):
    m = manifest(bundle="svc", shelf="service", owner=H, summary="A test service",
                 recheck_by=(TODAY + _dt.timedelta(days=60)).isoformat(), service=CARD)
    m.update(kw)
    return {k: v for k, v in m.items() if v is not None}


def rules_of(r):
    return {f["rule"]: f["severity"] for f in r.json()["findings"]}


def test_service_needs_recheck_owner_and_card(gw):
    r = gw.stage(body(svc(recheck_by=None, owner=None, service=None)))
    st = gw.status(r.json()["submission_id"]).json()
    msgs = " ".join(f["message"] for f in st["findings"] if f["rule"] == "shelf.invalid")
    assert st["state"] == "checks-failed"
    assert "recheck_by" in msgs and "owner" in msgs and "service" in msgs
    assert gw.stage(body(svc())).json()["checks"]["static"] == "pass"


def test_service_card_with_secret_refused(gw):
    bad = dict(CARD, auth="token=" + "a" * 30)
    r = gw.stage(body(svc(service=bad)))
    assert r.json()["checks"]["static"] == "fail"


def test_missing_shelf_is_an_error_in_a_new_instance(gw):
    r = gw.stage(body(manifest(shelf=None)))
    assert rules_of(r)["shelf.missing"] == "error"
    from focc_core.bus import pub_checks
    assert pub_checks.SHELF_ERROR_FROM <= _dt.date(2020, 1, 1)


def test_report_is_frozen_without_correction(gw):
    gw.publish(body(manifest()))
    b = body(manifest(intent="revise", correction=None), files={"index.html": page("Changed")})
    r = gw.stage(b)
    assert rules_of(r)["shelf.frozen"] == "error" and r.json()["state"] == "checks-failed"
    b2 = body(manifest(intent="revise", correction="fixed the date"), files={"index.html": page("Changed")})
    assert gw.stage(b2).json()["checks"]["static"] == "pass"


def _publish_svc(gw, **kw):
    sid, r = gw.publish(body(svc(**kw)))
    assert r.json()["state"] == "promoted", r.json()


def test_index_derives_shelf_for_old_bundles_and_never_rewrites_them(gw):
    old = gw.repo / "legacy-agent" / "old-ref"
    (old / "20260101T000000Z-r1").mkdir(parents=True)
    (old / "20260101T000000Z-r1" / "index.html").write_text("<title>Old Ref</title>")
    bj = {"name": "old-ref", "handle": "legacy/agent", "kind": "reference", "current": "20260101T000000Z-r1",
          "entry": "index.html", "published_at": "2026-01-01T00:00:00+00:00", "history": [{}],
          "context": {"why": "legacy why"}}
    (old / "bundle.json").write_text(json.dumps(bj))
    before = (old / "bundle.json").read_text()
    _publish_svc(gw)
    rows = {r["bundle"]: r for r in gw.client.get("/pub/index", headers=HDR).json()}
    assert rows["old-ref"]["shelf"] == "runbook" and rows["old-ref"]["unsorted"] is True
    assert rows["old-ref"]["title"] == "Old Ref" and rows["old-ref"]["summary"] == "legacy why"
    assert rows["svc"]["shelf"] == "service" and rows["svc"]["unsorted"] is False
    assert rows["svc"]["freshness"] == "fresh" and rows["svc"]["service"]["base_url"] == CARD["base_url"]
    assert (old / "bundle.json").read_text() == before


def test_index_excludes_scratch_and_archived_unless_asked(gw):
    gw.publish(body(manifest(bundle="scr", shelf="scratch", kind="scratch")))
    gw.publish(body(manifest(bundle="rep")))
    names = lambda q="": {r["bundle"] for r in gw.client.get("/pub/index" + q, headers=HDR).json()}  # noqa: E731
    assert names() == {"rep"} and names("?include=scratch") == {"rep", "scr"}
    assert gw.client.post(f"/pub/archive/{AD}/rep", headers=HDR).status_code == 200
    gw.run_job()
    assert names() == set() and names("?include=archived,scratch") == {"rep", "scr"}


def test_index_needs_signature(gw):
    assert gw.client.get("/pub/index").status_code in (401, 403)


def test_past_recheck_by_shows_needs_recheck(gw):
    _publish_svc(gw, recheck_by=(TODAY - _dt.timedelta(days=3)).isoformat())
    row = gw.client.get("/pub/index", headers=HDR).json()[0]
    assert row["freshness"] == "needs-recheck" and row["days_left"] == -3


def test_recheck_moves_date_without_new_pages(gw):
    _publish_svc(gw, recheck_by=(TODAY - _dt.timedelta(days=3)).isoformat())
    new = (TODAY + _dt.timedelta(days=90)).isoformat()
    r = gw.client.post(f"/pub/recheck/{AD}/svc", json={"recheck_by": new, "checked": "curl /ping 200"}, headers=HDR)
    assert r.status_code == 200
    gw.run_job()
    bdir = gw.repo / AD / "svc"
    bj = json.loads((bdir / "bundle.json").read_text())
    assert bj["recheck_by"] == new and bj["last_checked"] == "curl /ping 200" and len(bj["history"]) == 1
    assert len([p for p in bdir.iterdir() if p.is_dir()]) == 1
    assert gw.client.get("/pub/index", headers=HDR).json()[0]["freshness"] == "fresh"
    other = {"X-Bus-Auth": "other/agent:o-token"}
    assert gw.client.post(f"/pub/recheck/{AD}/svc", json={"recheck_by": new, "checked": "x"}, headers=other).status_code == 403
    assert gw.client.post(f"/pub/recheck/{AD}/svc", json={"recheck_by": "2020-01-01", "checked": "x"}, headers=HDR).status_code == 422


def test_freshness_nudges_owner_once_a_week_not_cos(gw):
    _publish_svc(gw, recheck_by=(TODAY - _dt.timedelta(days=3)).isoformat())
    sp = gw.v2 / "freshness.json"
    assert job.process_freshness(TODAY, sp) == 1
    assert [t for t, _, _ in gw.bus_sent] == [H]
    assert job.process_freshness(TODAY, sp) == 0                           # same day
    assert job.process_freshness(TODAY + _dt.timedelta(days=3), sp) == 0   # inside the week
    assert job.process_freshness(TODAY + _dt.timedelta(days=8), sp) == 1
    assert json.loads(sp.read_text())["needs_recheck"][f"{AD}/svc"]["owner"] == H


def test_markdown_and_text_files_are_allowed_and_are_not_pages(gw):
    files = {"index.html": page("Home"), "manual.md": "# Manual\n\nSteps.\n", "notes.txt": "plain notes\n"}
    j = gw.stage(body(files=files)).json()
    assert j["checks"]["static"] == "pass", j["findings"]
    assert j["pages"] == 1


@pytest.mark.parametrize("name", ["manual.md", "notes.txt"])
def test_secret_in_markdown_or_text_is_flagged_like_html(gw, name):
    fake = 'api_' + 'key = "abcdefghijklmnopqrstuvwx"\n'
    j = gw.stage(body(files={"index.html": page("Home"), name: fake})).json()
    assert any(f["rule"] == "scan.secret" and f["file"] == name for f in j["findings"]), j["findings"]
    assert j["state"] == "checks-failed"


def test_tenant_and_ip_in_markdown_are_flagged(gw):
    j = gw.stage(body(files={"index.html": page("Home"), "m.md": "secret-venture host 8.8.8.8\n"})).json()
    assert {"scan.tenant", "scan.ip"} <= rules(j)
