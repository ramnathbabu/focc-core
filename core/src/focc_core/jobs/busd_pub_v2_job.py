#!/usr/bin/env python3
"""Pub v2 ubuntu-side job (busd 1.14.0, 2026-10-31): browser check + promotion into fleet-pub.

busd (sandboxed to coordination/) stages submissions under coordination/busd-pub-v2/subs/<id>/
and touches busd-pub-v2/.pending; the user path unit busd-pub-v2.path runs this as ubuntu. A cron
line is the safety net. Per submission, in order:

  1. BROWSER STAGE  no job.json "browser_done": run headless Chromium at 375 px, fail any page whose
                    document is wider than the viewport (rule browser.overflow). Result -> job.json.
  2. PROMOTE        submission.json has promote_requested and job.json has no result: re-run ALL
                    static checks, re-verify the content hash, then write a NEW write-once folder
                    <fleet-pub>/<agent>/<bundle>/<UTC>-r<N>/, update bundle.json, git commit.

  3. ARCHIVE        archive-requests/<id>.req.json in state requested|cleared (busd 1.15.0): set
                    archived=true in bundle.json + one git commit. A promotion whose manifest has
                    `supersedes: X` marks X superseded_by (banner at serve time) and files an archive
                    request for X (kind=reference waits in pending-approver for a coordinator clearance).
  3b. RECHECK / FRESHNESS (1.22.0) recheck-requests move recheck_by; once a day, owners of overdue
                    service/runbook bundles get one bus message per bundle per week.
  4. EDITOR KICK    awaiting-editor submissions with finished browser checks start
                    automation/pub_editor_run.py (detached, single-flight flock inside the runner).

Never overwrites or deletes: an existing folder is refused, staging stays on disk, failures are
recorded in job.json (promote_error) and the submission can be re-staged. busd and this job own
different files (submission.json vs job.json) so they never race on one JSON.
"""
from __future__ import annotations

import fcntl
import json
import os
import shutil
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from focc_core.config import get_settings

from focc_core.bus import pub, pub_checks as chk, pub_v2  # noqa: E402

VIEWPORT = {"width": 375, "height": 800}
EDITOR_RUN = Path(__file__).resolve().with_name("pub_editor_run.py")
EDITOR_TOKEN = Path(os.environ.get("PUB_EDITOR_TOKEN_FILE", str(get_settings().secret("pub-editor.token"))))
EDITOR_HANDLE = os.environ.get("PUB_EDITOR_HANDLE", get_settings().handles.pub_editor)
_PASS_ENV = ("BUSD_URL", "BUSD_PUB_V2", "BUSD_FLEET_PUB", "PUB_EDITOR_TOKEN_FILE", "PUB_EDITOR_HANDLE",
             "PUB_EDITOR_CLAUDE")
BUSD = os.environ.get("BUSD_URL", "http://127.0.0.1:8530")
GIT_ID = ["-c", "user.name=pub gateway", "-c", "user.email=pub@example.invalid"]


def log(msg: str) -> None:
    print(f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {msg}", flush=True)


# ---------------------------------------------------------------------------
# 1. browser stage
# ---------------------------------------------------------------------------
def browser_overflow(files_dir: Path, pages: list[str]) -> list[dict]:
    """Headless Chromium at 375 px. External requests are blocked so the result is deterministic
    and the job never fetches third-party content."""
    from playwright.sync_api import sync_playwright
    out: list[dict] = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        try:
            for page_path in pages:
                ctx = b.new_context(viewport=VIEWPORT, is_mobile=False)
                pg = ctx.new_page()
                pg.route("**/*", lambda r: r.continue_() if r.request.url.startswith(("file:", "data:"))
                         else r.abort())
                try:
                    pg.goto((files_dir / page_path).resolve().as_uri(), wait_until="load", timeout=15000)
                    w = pg.evaluate("Math.max(document.documentElement.scrollWidth, document.body ? document.body.scrollWidth : 0)")
                    if w > VIEWPORT["width"] + 1:
                        culprit = pg.evaluate("""() => { const W = document.documentElement.clientWidth; let worst = null, over = 0;
                            for (const e of document.querySelectorAll('body *')) { const r = e.getBoundingClientRect();
                              if (r.right - W > over) { over = r.right - W; worst = e; } }
                            return worst ? worst.tagName.toLowerCase() + (worst.className && typeof worst.className === 'string' ? '.' + worst.className.split(' ')[0] : '') : null; }""")
                        out.append(chk.finding(
                            "browser.overflow",
                            f"page is {w}px wide at a 375px viewport (sideways scroll)"
                            + (f"; widest element: {culprit}" if culprit else ""), page_path))
                except Exception as e:  # noqa: BLE001
                    out.append(chk.finding("browser.load", f"page failed to load in headless Chromium: {type(e).__name__}",
                                           page_path, "warn"))
                finally:
                    ctx.close()
        finally:
            b.close()
    return out


def do_browser(d: Path, checker=browser_overflow) -> None:
    sub = pub_v2.read_json(d / "submission.json")
    pages = [f for f in sub.get("files", []) if f.endswith(".html")]
    findings = [] if chk.has_errors(sub.get("static_findings") or []) else checker(d / "files", pages)
    job = pub_v2.read_json(d / "job.json")
    job.update({"browser_done": True, "browser_at": pub_v2.now_iso(), "browser_findings": findings})
    pub_v2.write_json(d / "job.json", job)
    log(f"browser {sub.get('id')}: {len(findings)} finding(s)")


# ---------------------------------------------------------------------------
# 2. promotion
# ---------------------------------------------------------------------------
class PromoteError(Exception):
    pass


def _git(repo: Path, *args: str) -> str:
    """Git is an audit trail, not a requirement: without a git binary promotion still works (no commit history)."""
    if shutil.which("git") is None:
        return ""
    if not (repo / ".git").exists():
        subprocess.run(["git", "-C", str(repo), "init", "-q"], capture_output=True)
    r = subprocess.run(["git", *GIT_ID, "-C", str(repo), *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise PromoteError(f"git {args[0]} failed: {r.stderr.strip()[:300]}")
    return r.stdout.strip()


def _load_files(d: Path, names: list[str]) -> dict[str, bytes]:
    root = (d / "files").resolve()
    out = {}
    for n in names:
        chk.clean_path(n)
        f = (root / n)
        if f.is_symlink() or not f.is_file() or root not in f.resolve().parents:
            raise PromoteError(f"staged file missing or unsafe: {n}")
        out[n] = f.read_bytes()
    return out


def _next_rev(bdir: Path) -> int:
    revs = [int(m.group(1)) for c in bdir.iterdir() if c.is_dir() and (m := pub_v2.FOLDER_RE.match(c.name))]
    return max(revs, default=0) + 1


def _find_existing(bdir: Path, sid: str) -> str | None:
    """Folder already created for this submission (crash between rename and commit)."""
    for c in bdir.iterdir():
        if c.is_dir() and pub_v2.FOLDER_RE.match(c.name):
            if pub_v2.read_json(c / "pub.yaml").get("submission_id") == sid:
                return c.name
    return None


def do_promote(d: Path, repo: Path) -> dict:
    sub = pub_v2.read_json(d / "submission.json")
    job = pub_v2.read_json(d / "job.json")
    req = sub.get("promote_requested") or {}
    m, sid, handle, adir = sub["manifest"], sub["id"], sub["handle"], sub["agent_dir"]
    name = m["bundle"]
    if adir != pub.agent_dir(handle):
        raise PromoteError("agent_dir does not match handle")
    files = _load_files(d, sub["files"])
    if chk.content_hash(m["entry"], files) != sub["content_hash"]:
        raise PromoteError("staged files changed after checks (content hash mismatch)")
    findings = chk.run_static(m, files) + list(job.get("browser_findings") or [])
    errs = [f for f in findings if f["severity"] == "error"]
    if errs:
        raise PromoteError(f"checks no longer pass: {errs[0]['rule']} {errs[0].get('file') or ''}")
    if not job.get("browser_done"):
        raise PromoteError("browser stage has not run")
    if (req.get("gate") not in ("review-disabled", "approved", "cos-cleared")):
        raise PromoteError(f"promotion gate not satisfied: {req.get('gate')!r}")

    repo.mkdir(parents=True, exist_ok=True)
    with open(repo / ".lock", "a+") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        ndir = repo / adir
        ndir.mkdir(mode=0o750, exist_ok=True)
        bdir = ndir / name
        owner = pub_v2.namespace_owner(adir)
        if owner and owner != handle:
            raise PromoteError(f"namespace {adir} belongs to {owner}")
        bj = pub_v2.read_json(bdir / "bundle.json")
        if bdir.exists() and bdir.is_symlink():
            raise PromoteError("bundle dir is a symlink")
        if m["intent"] == "new" and bj and not _find_existing(bdir, sid):
            raise PromoteError(f"bundle {name} already exists; stage again with intent revise")
        if m["intent"] == "revise" and not bj:
            raise PromoteError(f"bundle {name} does not exist; stage again with intent new")
        if bj and bj.get("current_hash") == sub["content_hash"] and not _find_existing(bdir, sid):
            return {"noop": True, "folder": bj.get("current"), "message": "identical to current version"}
        bdir.mkdir(mode=0o750, exist_ok=True)
        folder = _find_existing(bdir, sid)
        published_at = pub_v2.now_iso()
        if not folder:
            rev = _next_rev(bdir)
            folder = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-r{rev}"
            final, tmp = bdir / folder, bdir / f".tmp-{sid}"
            if final.exists():
                raise PromoteError("version folder already exists (write-once)")
            if tmp.exists():
                raise PromoteError("stale temp dir present; refusing to reuse")
            tmp.mkdir(mode=0o750)
            for p, data in files.items():
                t = tmp / p
                t.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
                t.write_bytes(data)
                os.chmod(t, 0o440)
            manifest_out = {**m, "submission_id": sid, "publisher": handle, "published_at": published_at,
                            "content_hash": sub["content_hash"], "rev": rev,
                            "pages": [f for f in sorted(files) if f.endswith(".html")],
                            "reviewer": (sub.get("review") or {}).get("reviewer")}
            (tmp / "pub.yaml").write_text(json.dumps(manifest_out, indent=1, sort_keys=True) + "\n")
            os.chmod(tmp / "pub.yaml", 0o440)
            for dp, dn, _ in os.walk(tmp, topdown=False):
                os.chmod(dp, 0o550)
            os.rename(tmp, final)          # atomic; fails rather than replaces a non-empty dir
        else:
            rev = int(pub_v2.FOLDER_RE.match(folder).group(1))
            manifest_out = pub_v2.read_json(bdir / folder / "pub.yaml")
            published_at = manifest_out.get("published_at", published_at)
        pages = len(manifest_out["pages"])
        reviewer = (req.get("reviewer") if req.get("gate") != "review-disabled" else None) or "none (review disabled)"
        hist = list(bj.get("history") or [])
        rvw = sub.get("review") or {}
        last_editor = next((h for h in reversed(rvw.get("history") or []) if h.get("verdict") in ("approve", "changes")), {})
        review_summary = {"gate": req.get("gate"), "state": rvw.get("state"), "pushbacks": rvw.get("pushbacks", 0),
                          "suggestions": sum(1 for f in (last_editor.get("findings") or [])
                                             if f.get("severity") == "suggestion")}
        if not any(h.get("folder") == folder for h in hist):
            hist.append({"review": review_summary, **{"folder": folder, "rev": rev, "authored_at": m["authored_at"],
                         "published_at": published_at, "submission_id": sid, "pages": pages,
                         "content_hash": sub["content_hash"], "publisher": handle, "reviewer": reviewer,
                         "gate": req.get("gate"),
                         **({"correction": str(m["correction"])[:500]} if m.get("correction") else {})}})
        new_bj = {"name": name, "agent_dir": adir, "handle": handle, "kind": m["kind"], "tenant": m["tenant"],
                  "entry": m["entry"], "current": folder, "current_hash": sub["content_hash"],
                  "current_pages": pages, "authored_at": m["authored_at"], "published_at": published_at,
                  "history": hist, "archived": bj.get("archived", False),
                  "review": review_summary,
                  "superseded_by": bj.get("superseded_by"), "supersedes": m.get("supersedes"),
                  "context": m.get("context")}
        for k in ("shelf", "summary", "owner", "service", "title"):       # 1.22.0 shelves
            if m.get(k) is not None:
                new_bj[k] = m[k]
        for k in ("recheck_by", "last_checked_at", "last_checked"):       # a revise keeps a recorded re-check
            if bj.get(k) is not None and k != "recheck_by":
                new_bj[k] = bj[k]
        if m.get("recheck_by"):
            new_bj["recheck_by"] = m["recheck_by"]
        elif bj.get("recheck_by"):
            new_bj["recheck_by"] = bj["recheck_by"]
        pub_v2.write_json(bdir / "bundle.json", new_bj)
        rel = f"{adir}/{name}"
        _git(repo, "add", "--", f"{rel}/bundle.json", f"{rel}/{folder}")
        msg = (f"pub({rel}): r{rev} {m['kind']} ({m['intent']})\n\n"
               f"publisher: {handle}\nauthored_at: {m['authored_at']}\npublished_at: {published_at}\n"
               f"submission: {sid}\nreviewer: {reviewer}\ncontent_hash: {sub['content_hash']}\npages: {pages}\n")
        _git(repo, "commit", "-q", "-m", msg)
        commit = _git(repo, "rev-parse", "--short", "HEAD")
    return {"folder": folder, "rev": rev, "commit": commit, "published_at": published_at,
            "url": pub_v2.public_url(adir, name)}


# ---------------------------------------------------------------------------
# 3. archive / supersede
# ---------------------------------------------------------------------------
def _bus_send(to: str, subject: str, body: str) -> None:
    """Best-effort bus message signed as the pub-editor (a coordinator recipient is reachable by any sender)."""
    try:
        tok = EDITOR_TOKEN.read_text().strip()
        req = urllib.request.Request(
            BUSD + "/send", method="POST",
            data=json.dumps({"from": EDITOR_HANDLE, "to": [to], "subject": subject, "body": body,
                             "kind": "ask"}).encode(),
            headers={"Content-Type": "application/json", "X-Bus-Auth": f"{EDITOR_HANDLE}:{tok}"})
        urllib.request.urlopen(req, timeout=10).read()
    except Exception as e:  # noqa: BLE001
        log(f"notify {to} failed: {type(e).__name__}")


def do_archive(req: dict, repo: Path) -> dict:
    """Flag bundle.json archived=true and commit. Never touches or removes a version folder."""
    adir, name = req["agent_dir"], req["bundle"]
    with open(repo / ".lock", "a+") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        bdir = repo / adir / name
        if bdir.is_symlink():
            raise PromoteError("bundle dir is a symlink")
        bj = pub_v2.read_json(bdir / "bundle.json")
        if not bj:
            raise PromoteError("no such bundle")
        if bj.get("archived"):
            return {"already_archived": True}
        at = pub_v2.now_iso()
        bj.update(archived=True, archived_at=at, archived_by=req.get("requested_by"),
                  archive_reason=req.get("reason") or "", archive_request=req["id"])
        if req.get("superseded_by"):
            bj["superseded_by"] = req["superseded_by"]
        pub_v2.write_json(bdir / "bundle.json", bj)
        rel = f"{adir}/{name}"
        _git(repo, "add", "--", f"{rel}/bundle.json")
        _git(repo, "commit", "-q", "-m",
             f"pub({rel}): archived\n\nrequested_by: {req.get('requested_by')} ({req.get('role')})\n"
             f"cleared_by: {((req.get('cleared') or {}).get('by')) or '-'}\nreason: {req.get('reason') or '-'}\n"
             f"request: {req['id']}\nNo files were deleted; archived is a flag in bundle.json.\n")
        return {"archived_at": at, "commit": _git(repo, "rev-parse", "--short", "HEAD")}


def process_archives(repo: Path) -> int:
    n = 0
    adir = pub_v2.arch_dir()
    for r in pub_v2.archive_requests():
        if r["state"] not in ("requested", "cleared"):
            continue
        try:
            res = {"state": "applied", **do_archive(r, repo)}
            log(f"archived {r['agent_dir']}/{r['bundle']}: {res}")
        except (PromoteError, OSError, KeyError, ValueError) as e:
            res = {"state": "failed", "error": str(e)[:300]}
            log(f"archive FAILED {r.get('id')}: {e}")
        pub_v2.write_json(adir / f"{r['id']}.done.json", {**res, "at": pub_v2.now_iso()})
        n += 1
    return n


def do_recheck(req: dict, repo: Path) -> dict:
    """Move recheck_by in bundle.json and commit. Adds no pages and never touches a version folder."""
    adir, name = req["agent_dir"], req["bundle"]
    with open(repo / ".lock", "a+") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        bdir = repo / adir / name
        if bdir.is_symlink():
            raise PromoteError("bundle dir is a symlink")
        bj = pub_v2.read_json(bdir / "bundle.json")
        if not bj:
            raise PromoteError("no such bundle")
        at = pub_v2.now_iso()
        bj.update(recheck_by=req["recheck_by"], last_checked_at=at, last_checked=req["checked"],
                  last_checked_by=req["by"])
        pub_v2.write_json(bdir / "bundle.json", bj)
        rel = f"{adir}/{name}"
        _git(repo, "add", "--", f"{rel}/bundle.json")
        _git(repo, "commit", "-q", "-m",
             f"pub({rel}): re-checked, recheck_by {req['recheck_by']}\n\nby: {req['by']}\nchecked: {req['checked']}\n"
             f"request: {req['id']}\nNo pages were added or changed.\n")
        return {"applied_at": at, "commit": _git(repo, "rev-parse", "--short", "HEAD")}


def process_rechecks(repo: Path) -> int:
    n = 0
    for r in pub_v2.recheck_requests():
        if r["state"] != "requested":
            continue
        try:
            res = {"state": "applied", **do_recheck(r, repo)}
            log(f"rechecked {r['agent_dir']}/{r['bundle']}: {res}")
        except (PromoteError, OSError, KeyError, ValueError) as e:
            res = {"state": "failed", "error": str(e)[:300]}
            log(f"recheck FAILED {r.get('id')}: {e}")
        pub_v2.write_json(pub_v2.recheck_dir() / f"{r['id']}.done.json", {**res, "at": pub_v2.now_iso()})
        n += 1
    return n


NUDGE_EVERY_DAYS = 7


def process_freshness(today=None, state_path: Path | None = None) -> int:
    """Daily: record which service/runbook bundles are past recheck_by (job-owned freshness.json; bundle.json
    is not rewritten) and send each OWNER, never the coordinator, one bus message per overdue bundle per week.
    Returns the number of messages sent. Runs at most once per UTC day."""
    today = today or datetime.now(timezone.utc).date()
    state_path = state_path or (pub_v2.v2_root() / "freshness.json")
    st = pub_v2.read_json(state_path)
    if st.get("last_run") == today.isoformat():
        return 0
    nudged, overdue, sent = dict(st.get("nudged") or {}), {}, 0
    for r in pub_v2.index(today=today):
        if r["freshness"] != "needs-recheck":
            continue
        key = f"{r['agent_dir']}/{r['bundle']}"
        overdue[key] = {"owner": r["owner"], "recheck_by": r["recheck_by"]}
        last = chk.parse_day(str(nudged.get(key) or ""))
        if last and (today - last).days < NUDGE_EVERY_DAYS:
            continue
        if not r["owner"]:
            continue
        _bus_send(r["owner"], f"pub re-check due: {key}",
                  f"Your {r['shelf']} page {key} was due for a re-check on {r['recheck_by']}. Open it, confirm it is "
                  f"still true, then record it without touching the pages:\n"
                  f"POST /pub/recheck/{r['agent_dir']}/{r['bundle']}  "
                  f'{{"recheck_by": "YYYY-MM-DD", "checked": "<one line: what you verified>"}}\n'
                  f"If it is out of date, stage a revise instead. {r['url']}")
        nudged[key] = today.isoformat()
        sent += 1
    nudged = {k: v for k, v in nudged.items() if k in overdue}
    pub_v2.write_json(state_path, {"last_run": today.isoformat(), "needs_recheck": overdue, "nudged": nudged})
    return sent


def do_supersede(repo: Path, sub: dict) -> None:
    """Promotion of a bundle whose manifest says `supersedes: X` (same namespace): mark X
    superseded_by (the served pages get a banner) and file an archive request for X."""
    m, adir, new = sub["manifest"], sub["agent_dir"], sub["manifest"]["bundle"]
    old = m.get("supersedes")
    if not old or old == new:
        return
    with open(repo / ".lock", "a+") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        bdir = repo / adir / old
        bj = pub_v2.read_json(bdir / "bundle.json")
        if not bj or bdir.is_symlink():
            log(f"supersede: {adir}/{old} does not exist; ignored")
            return
        if bj.get("superseded_by") != new:
            bj["superseded_by"] = new
            pub_v2.write_json(bdir / "bundle.json", bj)
            _git(repo, "add", "--", f"{adir}/{old}/bundle.json")
            _git(repo, "commit", "-q", "-m", f"pub({adir}/{old}): superseded by {new}\n\npublisher: {sub['handle']}\n")
    if bj.get("archived") or pub_v2.open_archive_request(adir, old):
        return
    ref = bj.get("kind") == "reference"
    pub_v2.write_archive_request(adir, old, sub["handle"], "publisher",
                                 "pending-approver" if ref else "requested",
                                 f"superseded by {new}", superseded_by=new)
    if ref:
        cos = sorted(pub_v2.cos_handles())[:1]
        if cos:
            _bus_send(cos[0], f"pub archive needs approver: {adir}/{old}",
                      f"{sub['handle']} promoted {adir}/{new}, which supersedes the kind=reference bundle "
                      f"{adir}/{old}. The old bundle now shows a 'superseded by' banner, but it stays "
                      f"visible until you clear the archive: ask an approver, then POST /pub/archive/{adir}/{old} "
                      f"signed as the coordinator. Nothing is deleted either way.")


# ---------------------------------------------------------------------------
# 4. editor kick
# ---------------------------------------------------------------------------
def awaiting_editor(root: Path | None = None) -> list[str]:
    root = root or pub_v2.v2_root()
    out = []
    subs = root / "subs"
    if not subs.is_dir():
        return out
    for d in sorted(subs.iterdir()):
        if d.is_symlink() or not d.is_dir() or not pub_v2.SID_RE.match(d.name):
            continue
        st = pub_v2.status_of(d)
        if st["state"] == "awaiting-editor" and st["checks"]["browser"] == "pass":
            out.append(d.name)
    return out


def kick_editor() -> None:
    if not awaiting_editor() or not pub_v2.review_required():
        return
    if not EDITOR_TOKEN.is_file() or EDITOR_HANDLE not in pub_v2.editors():
        log("editor kick skipped: pub-editor token or config missing")
        return
    with open(EDITOR_RUN.with_name(".pub_editor.lock"), "a+") as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return                       # a review is already running; it re-scans before it exits
    stamp = datetime.now(timezone.utc).strftime("%H%M%S")
    cmd = [sys.executable, str(EDITOR_RUN)]
    try:
        # systemd-run escapes this oneshot's cgroup, which would otherwise kill the runner when we exit.
        setenv = [f"--setenv={k}={os.environ[k]}" for k in _PASS_ENV if k in os.environ]
        subprocess.run(["systemd-run", "--user", "--collect", "--quiet", f"--unit=pub-editor-run-{stamp}", *setenv, *cmd],
                       check=True, capture_output=True, timeout=20)
        log("editor run started (systemd-run)")
    except (OSError, subprocess.SubprocessError):
        subprocess.Popen(cmd, start_new_session=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log("editor run started (detached)")


# ---------------------------------------------------------------------------
def process(root: Path | None = None, repo: Path | None = None, checker=browser_overflow) -> int:
    root, repo = root or pub_v2.v2_root(), repo or pub_v2.fleet_pub()
    subs = root / "subs"
    if not subs.is_dir():
        return 0
    n = 0
    for d in sorted(subs.iterdir()):
        if d.is_symlink() or not d.is_dir() or not pub_v2.SID_RE.match(d.name):
            continue
        sub = pub_v2.read_json(d / "submission.json")
        if not sub:
            continue
        job = pub_v2.read_json(d / "job.json")
        try:
            if not job.get("browser_done"):
                do_browser(d, checker)
                n += 1
            job = pub_v2.read_json(d / "job.json")
            if (sub.get("promote_requested") or {}).get("at") and not job.get("promoted") \
                    and not job.get("promote_error"):
                try:
                    res = do_promote(d, repo)
                    job["promoted"] = res
                    log(f"promoted {d.name}: {res}")
                    if not res.get("noop"):
                        try:
                            do_supersede(repo, sub)
                        except Exception as e:  # noqa: BLE001 — the promotion itself succeeded
                            log(f"supersede FAILED {d.name}: {type(e).__name__}: {e}")
                except (PromoteError, OSError, KeyError, ValueError, pub.PubError) as e:
                    job["promote_error"] = str(e)[:500]
                    log(f"promote FAILED {d.name}: {e}")
                pub_v2.write_json(d / "job.json", job)
                n += 1
        except Exception as e:  # noqa: BLE001 — one bad submission must not stop the others
            log(f"error {d.name}: {type(e).__name__}: {e}")
    try:
        n += process_archives(repo)
    except Exception as e:  # noqa: BLE001
        log(f"archive pass error: {type(e).__name__}: {e}")
    try:
        n += process_rechecks(repo)
    except Exception as e:  # noqa: BLE001
        log(f"recheck pass error: {type(e).__name__}: {e}")
    return n


def main() -> int:
    root = pub_v2.v2_root()
    root.mkdir(parents=True, exist_ok=True)
    with open(root / ".job.lock", "a+") as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0                       # another run is active; it will see the new work
        # a second pass picks up a promote request that arrived while the first one ran
        for _ in range(2):
            if process() == 0:
                break
        try:
            process_freshness()
        except Exception as e:  # noqa: BLE001
            log(f"freshness pass error: {type(e).__name__}: {e}")
        try:
            kick_editor()
        except Exception as e:  # noqa: BLE001
            log(f"editor kick error: {type(e).__name__}: {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
