"""Pub v2 gateway logic (busd 1.14.0 -> 1.15.0, 2026-10-31). Plan: memory/plans/pub-v2-plan-2026-10-31.html

    POST /pub/stage        upload manifest + files -> submission id, automatic checks run
    GET  /pub/submission/<id>   status + structured findings
    POST /pub/submit/<id>  request review (wave 1: waits in "awaiting-editor")
    POST /pub/review/<id>  pub-editor / coordinator verdict (approve | changes | cos-clear)
    POST /pub/archive/<agent>/<bundle>  publisher or coordinator: archive a bundle (flag only, never deletes)
    POST /pub/promote/<id> the publisher's "go" -> write-once folder in fleet-pub + git commit

WHERE THINGS LIVE. busd runs under ProtectSystem=strict and may write only coordination/. So busd
owns coordination/busd-pub-v2/subs/<id>/ (submission.json, files/, promote.json) and touches
busd-pub-v2/.pending. The ubuntu-side job automation/busd_pub_v2_job.py (user path unit
busd-pub-v2.path) owns job.json in the same dir: the 375 px browser check and the promotion into
the promoted-pub directory (git). Two writers, two files, so they never race on one JSON.

STATE (derived, see _state):
    checks-failed | staged | awaiting-editor | changes-requested | escalated-to-cos | approved |
    cos-cleared | ready | promote-requested | promoted | promote-failed | noop
Nothing is ever deleted: submissions stay on disk after promotion.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import secrets
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from focc_core.bus import pub, pub_checks as chk
from focc_core.config import get_settings

DEFAULT_V2 = Path(get_settings().paths.pub_v2)
DEFAULT_FLEET_PUB = Path(get_settings().paths.pub_root) / "promoted"
SID_RE = re.compile(r"^sub-\d{8}T\d{6}Z-[0-9a-f]{6}$")
FOLDER_RE = re.compile(r"^\d{8}T\d{6}Z-r(\d+)$")
MAX_PUSHBACKS = 2


def v2_root() -> Path:
    return Path(os.environ.get("BUSD_PUB_V2") or DEFAULT_V2)


def fleet_pub() -> Path:
    return Path(os.environ.get("BUSD_FLEET_PUB") or DEFAULT_FLEET_PUB)


def _config() -> dict:
    """Optional busd-pub-v2/config.json, read on every call so wave 2 can flip switches without a
    restart or root: {"review_required": bool, "editors": [handles], "cos": [handles]}.
    The file wins over the BUSD_PUB_* environment variables, which win over the defaults."""
    return read_json(v2_root() / "config.json")


def review_required() -> bool:
    cfg = _config()
    if isinstance(cfg.get("review_required"), bool):
        return cfg["review_required"]
    return os.environ.get("BUSD_PUB_REVIEW_REQUIRED", "1").strip().lower() not in ("0", "false", "no", "off")


def _handles(key: str, env: str, default: str) -> set[str]:
    cfg = _config().get(key)
    if isinstance(cfg, list):
        return {str(h) for h in cfg}
    return {h.strip() for h in os.environ.get(env, default).split(",") if h.strip()}


def editors() -> set[str]:
    return _handles("editors", "BUSD_PUB_EDITORS", get_settings().handles.pub_editor)


def cos_handles() -> set[str]:
    return _handles("cos", "BUSD_PUB_COS", get_settings().handles.coordinator)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# small json helpers
# ---------------------------------------------------------------------------
def read_json(p: Path) -> dict:
    if p.is_symlink() or not p.is_file():
        return {}
    try:
        d = json.loads(p.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(p: Path, data: dict) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        os.chmod(tmp, 0o664)
        os.replace(tmp, p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def touch_pending() -> None:
    r = v2_root()
    r.mkdir(mode=0o775, parents=True, exist_ok=True)
    (r / ".pending").write_text(now_iso() + "\n")


def sub_dir(sid: str) -> Path:
    if not isinstance(sid, str) or not SID_RE.match(sid):
        raise pub.PubError(404, "no such submission")
    d = v2_root() / "subs" / sid
    if d.is_symlink() or not d.is_dir():
        raise pub.PubError(404, "no such submission")
    return d


# ---------------------------------------------------------------------------
# existing bundles (read-only view of fleet-pub)
# ---------------------------------------------------------------------------
def bundle_json(adir: str, name: str) -> dict:
    return read_json(fleet_pub() / adir / name / "bundle.json")


def namespace_owner(adir: str) -> str | None:
    d = fleet_pub() / adir
    if d.is_symlink() or not d.is_dir():
        return None
    for b in sorted(d.iterdir()):
        h = read_json(b / "bundle.json").get("handle")
        if h:
            return h
    return None


def public_url(adir: str, name: str) -> str:
    return f"{pub.PUBLIC_BASE}/{adir}/{name}/"


# ---------------------------------------------------------------------------
# stage
# ---------------------------------------------------------------------------
def _decode_files(raw: object) -> dict[str, bytes]:
    if not isinstance(raw, list) or not raw:
        raise pub.PubError(422, "files must be a non-empty list of {path, text|b64}")
    if len(raw) > chk.MAX_FILES + 20:
        raise pub.PubError(413, "too many files")
    out: dict[str, bytes] = {}
    seen_ci: set[str] = set()
    for f in raw:
        if not isinstance(f, dict):
            raise pub.PubError(422, "each file must be {path, text|b64}")
        path = chk.clean_path(f.get("path"))
        if path.lower() in seen_ci:
            raise pub.PubError(422, f"duplicate file path: {path}")
        seen_ci.add(path.lower())
        if "text" in f:
            if not isinstance(f["text"], str):
                raise pub.PubError(422, f"{path}: text must be a string")
            data = f["text"].encode("utf-8")
        elif "b64" in f:
            try:
                data = base64.b64decode(f["b64"] or "", validate=True)
            except (binascii.Error, ValueError, TypeError):
                raise pub.PubError(422, f"{path}: not valid base64")
        else:
            raise pub.PubError(422, f"{path}: needs text or b64")
        if len(data) > chk.MAX_FILE:
            raise pub.PubError(413, f"{path}: larger than 2 MB")
        out[path] = data
    return out


def stage(handle: str, body: dict) -> dict:
    """Validate, run the static checks, persist. Raises PubError for structural problems and the
    uniqueness refusals (409 / 404); check failures are returned as findings, not raised."""
    adir = pub.agent_dir(handle)
    manifest = body.get("manifest")
    if not isinstance(manifest, dict):
        raise pub.PubError(422, "manifest must be a JSON object")
    files = _decode_files(body.get("files"))
    findings = chk.run_static(manifest, files)
    name, intent = manifest.get("bundle"), manifest.get("intent")
    entry = manifest.get("entry") if isinstance(manifest.get("entry"), str) else ""

    if isinstance(name, str) and pub.SLUG_RE.match(name):
        owner = namespace_owner(adir)
        if owner and owner != handle:
            raise pub.PubError(403, f"pub namespace {adir} belongs to another handle")
        cur = bundle_json(adir, name)
        if intent == "new" and cur:
            raise pub.PubError(409, (
                f"bundle {name!r} already exists in your namespace ({adir}). Use intent 'revise' to add a new "
                f"version, or pick a different bundle name."))
        if intent == "revise" and not cur:
            raise pub.PubError(404, f"bundle {name!r} does not exist in your namespace ({adir}); use intent 'new'")
        if intent == "revise" and cur:
            shelf, _ = chk.derive_shelf(cur.get("shelf"), cur.get("kind"))
            if shelf == "report" and not str(manifest.get("correction") or "").strip():
                findings.append(chk.finding(
                    "shelf.frozen", f"{name!r} is a report, which is frozen once promoted. A revise needs "
                    "`correction`: one line on what was wrong and why it is being corrected.", "pub.yaml"))
        if cur and not has_blocking_structure(findings) and not chk.has_errors(findings):
            if cur.get("current_hash") == chk.content_hash(entry, files):
                return {"ok": True, "noop": True, "state": "noop", "bundle": name, "agent_dir": adir,
                        "current": cur.get("current"), "url": public_url(adir, name),
                        "message": "identical content to the current version; nothing to publish"}

    sid = f"sub-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"
    d = v2_root() / "subs" / sid
    (d / "files").mkdir(mode=0o775, parents=True)
    for p, data in files.items():
        t = d / "files" / p
        t.parent.mkdir(mode=0o775, parents=True, exist_ok=True)
        t.write_bytes(data)
        os.chmod(t, 0o664)
    prior = body.get("resubmission_of")
    pushbacks = 0
    if isinstance(prior, str) and SID_RE.match(prior):
        ps = read_json(v2_root() / "subs" / prior / "submission.json")
        if ps.get("handle") == handle and (ps.get("manifest") or {}).get("bundle") == name:
            pushbacks = int((ps.get("review") or {}).get("pushbacks", 0))
    sub = {
        "id": sid, "handle": handle, "agent_dir": adir, "staged_at": now_iso(),
        "manifest": manifest, "files": sorted(files), "pages": sum(1 for p in files if p.endswith(".html")),
        "bytes": sum(len(b) for b in files.values()),
        "content_hash": chk.content_hash(entry, files),
        "static_findings": findings, "browser_required": True,
        "submitted_at": None,
        "review": {"required_at_stage": review_required(), "state": "none", "pushbacks": pushbacks,
                   "history": []},
        "resubmission_of": prior if isinstance(prior, str) else None,
        "publisher_note": str(body.get("note") or "")[:2000] or None,
    }
    write_json(d / "submission.json", sub)
    touch_pending()
    return {"ok": True, **status_of(d)}


def has_blocking_structure(findings: list[dict]) -> bool:
    """Manifest/limit errors make the no-op shortcut unsafe (the entry might not exist)."""
    return any(f["severity"] == "error" and f["rule"] in ("manifest.invalid", "limits") for f in findings)


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------
def _all_findings(sub: dict, job: dict) -> list[dict]:
    return list(sub.get("static_findings") or []) + list(job.get("browser_findings") or [])


def _state(sub: dict, job: dict) -> str:
    promoted = job.get("promoted")
    if promoted:
        return "noop" if promoted.get("noop") else "promoted"
    if job.get("promote_error"):
        return "promote-failed"
    if (sub.get("promote_requested") or {}).get("at"):
        return "promote-requested"
    if chk.has_errors(_all_findings(sub, job)):
        return "checks-failed"
    rv = (sub.get("review") or {}).get("state", "none")
    if sub.get("submitted_at"):
        if rv in ("approved", "cos-cleared", "changes-requested", "escalated-to-cos"):
            return rv
        return "awaiting-editor" if review_required() else "ready"
    return "staged"


def status_of(d: Path) -> dict:
    sub, job = read_json(d / "submission.json"), read_json(d / "job.json")
    findings = _all_findings(sub, job)
    m = sub.get("manifest") or {}
    browser_done = bool(job.get("browser_done")) or not sub.get("browser_required", True)
    errors = [f for f in findings if f["severity"] == "error"]
    out = {
        "submission_id": sub.get("id"), "state": _state(sub, job), "handle": sub.get("handle"),
        "bundle": m.get("bundle"), "intent": m.get("intent"), "kind": m.get("kind"),
        "agent_dir": sub.get("agent_dir"), "pages": sub.get("pages"), "bytes": sub.get("bytes"),
        "staged_at": sub.get("staged_at"), "submitted_at": sub.get("submitted_at"),
        "resubmission_of": sub.get("resubmission_of"), "publisher_note": sub.get("publisher_note"),
        "checks": {"static": "fail" if chk.has_errors(sub.get("static_findings") or []) else "pass",
                   "browser": ("fail" if chk.has_errors(job.get("browser_findings") or []) else "pass")
                   if browser_done else "pending",
                   "passed": (not errors) and browser_done, "errors": len(errors),
                   "warnings": len(findings) - len(errors)},
        "findings": findings,
        "review": {**(sub.get("review") or {}), "required": review_required(),
                   "max_pushbacks": MAX_PUSHBACKS},
    }
    if job.get("promoted"):
        out["promoted"] = job["promoted"]
        out["url"] = public_url(sub.get("agent_dir"), m.get("bundle"))
    if job.get("promote_error"):
        out["promote_error"] = job["promote_error"]
    return out


def _owned(handle: str, sid: str, allow_reviewers: bool = False) -> Path:
    d = sub_dir(sid)
    sub = read_json(d / "submission.json")
    if sub.get("handle") != handle and not (allow_reviewers and handle in (editors() | cos_handles())):
        raise pub.PubError(403, "this submission belongs to another handle")
    return d


def get_status(handle: str, sid: str) -> dict:
    return status_of(_owned(handle, sid, allow_reviewers=True))


# ---------------------------------------------------------------------------
# submit / review / promote
# ---------------------------------------------------------------------------
def submit(handle: str, sid: str, note: str = "") -> dict:
    d = _owned(handle, sid)
    st = status_of(d)
    if st["state"] in ("promoted", "noop", "promote-requested"):
        raise pub.PubError(409, f"submission already {st['state']}")
    if st["checks"]["static"] == "fail" or st["checks"]["browser"] == "fail":
        raise pub.PubError(422, "automatic checks failed; fix the findings and stage again")
    sub = read_json(d / "submission.json")
    if note and note.strip():
        sub["publisher_note"] = note.strip()[:2000]      # the publisher's view, shown to the coordinator on escalation
    if not sub.get("submitted_at"):
        sub["submitted_at"] = now_iso()
    write_json(d / "submission.json", sub)
    touch_pending()
    return {"ok": True, **status_of(d)}


def clean_findings(raw: object) -> list[dict]:
    """Structured editor findings: [{severity: must-fix|suggestion, page, rule, message, suggestion}]."""
    out: list[dict] = []
    if not isinstance(raw, list):
        return out
    for f in raw[:40]:
        if not isinstance(f, dict):
            continue
        sev = "must-fix" if str(f.get("severity", "")).lower().replace("_", "-") in ("must-fix", "must", "error") \
            else "suggestion"
        if not str(f.get("message") or "").strip():
            continue
        out.append({"severity": sev, **{k: str(f.get(k) or "")[:600] for k in ("page", "rule", "message", "suggestion")}})
    return out


def review(handle: str, sid: str, verdict: str, note: str = "", findings: object = None) -> dict:
    """The pub-editor (config `editors`) approves or pushes back; after MAX_PUSHBACKS push-backs the
    next `changes` becomes escalated-to-cos; only a coordinator handle (config `cos`) may clear an escalated
    submission. Editorial findings count as push-backs only when the verdict is `changes`: an
    `approve` may carry suggestions and never counts."""
    d = sub_dir(sid)
    sub = read_json(d / "submission.json")
    if not sub.get("submitted_at"):
        raise pub.PubError(409, "submission has not been submitted for review")
    rv = sub.setdefault("review", {"pushbacks": 0, "history": []})
    if verdict in ("approve", "changes"):
        if handle not in editors():
            raise pub.PubError(403, "only the pub-editor may approve or request changes")
    elif verdict == "cos-clear":
        if handle not in cos_handles():
            raise pub.PubError(403, "only the coordinator may clear an escalated submission")
        if rv.get("pushbacks", 0) < MAX_PUSHBACKS:
            raise pub.PubError(409, "editor rounds are not exhausted yet")
    else:
        raise pub.PubError(422, "verdict must be approve | changes | cos-clear")
    if verdict == "approve":
        rv["state"] = "approved"
    elif verdict == "changes":
        if rv.get("pushbacks", 0) >= MAX_PUSHBACKS:
            rv["state"] = "escalated-to-cos"
        else:
            rv["pushbacks"] = rv.get("pushbacks", 0) + 1
            rv["state"] = "changes-requested"
    else:
        rv["state"] = "cos-cleared"
    rv["reviewer"] = handle
    rv.setdefault("history", []).append({"at": now_iso(), "by": handle, "verdict": verdict,
                                         "note": (note or "")[:6000], "findings": clean_findings(findings)})
    write_json(d / "submission.json", sub)
    return {"ok": True, **status_of(d)}


def promote_gate(st: dict) -> tuple[int, str] | None:
    """(http status, reason) when promotion is not allowed yet, else None. Allowed only when the
    checks pass AND (editor approved, OR editor rounds exhausted and coordinator cleared, OR review is
    disabled by config)."""
    if st["state"] in ("promoted", "noop", "promote-requested"):
        return 409, f"already {st['state']}"
    if st["checks"]["static"] == "fail" or st["checks"]["browser"] == "fail":
        return 422, "automatic checks failed"
    if st["checks"]["browser"] == "pending":
        return 409, "browser checks still running; retry in a few seconds"
    if not review_required():
        return None
    if st["state"] in ("approved", "cos-cleared"):
        return None
    if st["state"] == "staged":
        return 409, "not submitted for review yet (POST /pub/submit/<id>)"
    return 409, (f"review not complete (state: {st['state']}); needs editor approval, or coordinator "
                 f"clearance after {MAX_PUSHBACKS} push-backs")


def promote(handle: str, sid: str, wait_s: float = 20.0) -> dict:
    d = _owned(handle, sid)
    st = status_of(d)
    blocked = promote_gate(st)
    if blocked:
        raise pub.PubError(*blocked)
    sub = read_json(d / "submission.json")
    rv = sub.get("review") or {}
    sub["promote_requested"] = {"at": now_iso(), "by": handle,
                                "gate": "review-disabled" if not review_required() else rv.get("state"),
                                "reviewer": rv.get("reviewer")}
    write_json(d / "submission.json", sub)
    touch_pending()
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        job = read_json(d / "job.json")
        if job.get("promoted") or job.get("promote_error"):
            break
        time.sleep(0.4)
    return {"ok": True, **status_of(d)}


def mine(handle: str) -> dict:
    root = v2_root() / "subs"
    out = []
    if root.is_dir():
        for d in sorted(root.iterdir(), reverse=True):
            if d.is_symlink() or not d.is_dir() or read_json(d / "submission.json").get("handle") != handle:
                continue
            s = status_of(d)
            out.append({k: s[k] for k in ("submission_id", "state", "bundle", "intent", "staged_at")})
    return {"handle": handle, "submissions": out[:100]}


# ---------------------------------------------------------------------------
# archive (busd 1.15.0). A flag in bundle.json plus a git commit; NEVER deletes a file.
#
# busd cannot write fleet-pub (sandbox), so it records the intent as small write-once files in
# busd-pub-v2/archive-requests/ and the ubuntu job applies them. One writer per file:
#   <id>.req.json    the request (busd, or the job for a supersede)       state requested | pending-approver
#   <id>.clear.json  coordinator clearance of a pending-approver request (busd)
#   <id>.done.json   the job's result (applied | failed)
# A kind=reference bundle archived by its publisher waits in pending-approver until the coordinator clears
# it (the coordinator asks the approver first). A coordinator-signed archive is itself the clearance.
# ---------------------------------------------------------------------------
ARCH_ID_RE = re.compile(r"^arch-\d{8}T\d{6}Z-[0-9a-f]{6}$")
_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")


def arch_dir() -> Path:
    d = v2_root() / "archive-requests"
    d.mkdir(mode=0o775, parents=True, exist_ok=True)
    return d


def arch_state(rid: str) -> dict:
    base = arch_dir()
    req = read_json(base / f"{rid}.req.json")
    clear, done = read_json(base / f"{rid}.clear.json"), read_json(base / f"{rid}.done.json")
    state = done.get("state") if done else ("cleared" if clear else req.get("state"))
    return {**req, "state": state, "cleared": clear or None, "result": done or None}


def archive_requests() -> list[dict]:
    out = []
    for f in sorted(arch_dir().glob("arch-*.req.json")):
        rid = f.name[: -len(".req.json")]
        if ARCH_ID_RE.match(rid):
            out.append(arch_state(rid))
    return out


def write_archive_request(adir: str, bundle: str, by: str, role: str, state: str, reason: str = "",
                          superseded_by: str | None = None) -> dict:
    rid = f"arch-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"
    req = {"id": rid, "agent_dir": adir, "bundle": bundle, "requested_by": by, "role": role,
           "state": state, "reason": (reason or "")[:500], "superseded_by": superseded_by,
           "created_at": now_iso()}
    write_json(arch_dir() / f"{rid}.req.json", req)
    touch_pending()
    return req


def open_archive_request(adir: str, bundle: str) -> dict | None:
    for r in archive_requests():
        if r.get("agent_dir") == adir and r.get("bundle") == bundle and r["state"] in (
                "requested", "pending-approver", "cleared"):
            return r
    return None


def archive(handle: str, adir: str, bundle: str, reason: str = "") -> dict:
    if not isinstance(adir, str) or not _SEG_RE.match(adir) or ".." in adir:
        raise pub.PubError(404, "no such bundle")
    if not isinstance(bundle, str) or not pub.SLUG_RE.match(bundle) or ".." in bundle:
        raise pub.PubError(404, "no such bundle")
    bj = bundle_json(adir, bundle)
    if not bj:
        raise pub.PubError(404, "no such bundle")
    is_cos = handle in cos_handles()
    if not is_cos and bj.get("handle") != handle:
        raise pub.PubError(403, "only the publisher of this bundle, or the coordinator, may archive it")
    base = {"bundle": bundle, "agent_dir": adir, "kind": bj.get("kind")}
    if bj.get("archived"):
        return {"ok": True, "state": "already-archived", **base}
    cur = open_archive_request(adir, bundle)
    if cur:
        if is_cos and cur["state"] == "pending-approver":
            write_json(arch_dir() / f"{cur['id']}.clear.json", {"by": handle, "at": now_iso()})
            touch_pending()
            return {"ok": True, "state": "cleared", "request_id": cur["id"], "new": False, **base}
        return {"ok": True, "state": cur["state"], "request_id": cur["id"], "new": False, **base}
    needs_cos = (not is_cos) and bj.get("kind") == "reference"
    req = write_archive_request(adir, bundle, handle, "cos" if is_cos else "publisher",
                                "pending-approver" if needs_cos else "requested", reason)
    return {"ok": True, "state": req["state"], "request_id": req["id"], "new": True,
            "needs_cos_clear": needs_cos, **base,
            "message": ("kind=reference: the coordinator must clear this after asking the approver; nothing changes until then"
                        if needs_cos else "archive recorded; it is applied within seconds. Files are never deleted.")}


def archives_for(handle: str) -> dict:
    cos = handle in cos_handles()
    rows = [r for r in archive_requests()
            if cos or bundle_json(r.get("agent_dir", ""), r.get("bundle", "")).get("handle") == handle]
    return {"handle": handle, "requests": rows[-100:]}


# ---------------------------------------------------------------------------
# index (busd 1.22.0): the fleet's service directory. Read-only; shelf and freshness are DERIVED here
# at read time, so bundles published before shelves are never rewritten.
# ---------------------------------------------------------------------------
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _title_of(adir: str, name: str, bj: dict) -> str:
    cur = bj.get("current") or ""
    base = fleet_pub() / adir / name / cur
    m = read_json(base / "pub.yaml")
    if isinstance(m.get("title"), str) and m["title"].strip():
        return m["title"].strip()[:200]
    try:
        entry = base / (bj.get("entry") or "index.html")
        if entry.is_file() and not entry.is_symlink():
            t = _TITLE_RE.search(entry.read_text(errors="replace")[:20000])
            if t and t.group(1).strip():
                return " ".join(t.group(1).split())[:200]
    except OSError:
        pass
    return name


def index_row(adir: str, name: str, bj: dict, today=None) -> dict:
    m = read_json(fleet_pub() / adir / name / (bj.get("current") or "-") / "pub.yaml")
    pick = lambda k: bj.get(k) if bj.get(k) is not None else m.get(k)   # noqa: E731
    shelf, unsorted = chk.derive_shelf(pick("shelf"), bj.get("kind"))
    summary = pick("summary")
    if not summary:
        summary = str((bj.get("context") or {}).get("why") or "")[:240]
    recheck_by = pick("recheck_by")
    row = {"agent_dir": adir, "bundle": name, "title": _title_of(adir, name, bj), "shelf": shelf,
           "unsorted": unsorted, "kind": bj.get("kind"), "summary": " ".join(str(summary).split()),
           "owner": pick("owner") or bj.get("handle"), "current_rev": len(bj.get("history") or []) or None,
           "published_at": bj.get("published_at"), "recheck_by": recheck_by,
           "last_checked_at": bj.get("last_checked_at"), "last_checked": bj.get("last_checked"),
           "freshness": chk.freshness(shelf, recheck_by, today)["state"],
           "days_left": chk.freshness(shelf, recheck_by, today)["days_left"],
           "archived": bool(bj.get("archived")), "url": public_url(adir, name)}
    if pick("service"):
        row["service"] = pick("service")
    if unsorted:
        row["unsorted_note"] = "unsorted: owner please confirm the shelf"
    return row


def index(include: str = "", today=None) -> list[dict]:
    """Rows for every promoted bundle except archived and scratch; include='archived,scratch' adds them."""
    want = {x.strip() for x in str(include or "").split(",") if x.strip()}
    out: list[dict] = []
    root = fleet_pub()
    if root.is_dir():
        for a in sorted(root.iterdir()):
            if a.name.startswith(".") or a.is_symlink() or not a.is_dir():
                continue
            for b in sorted(a.iterdir()):
                if b.is_symlink() or not b.is_dir():
                    continue
                bj = read_json(b / "bundle.json")
                if not bj.get("current"):
                    continue
                row = index_row(a.name, b.name, bj, today)
                if (row["archived"] and "archived" not in want) or (row["shelf"] == "scratch" and "scratch" not in want):
                    continue
                out.append(row)
    out.sort(key=lambda r: r.get("published_at") or "", reverse=True)
    return out


# ---------------------------------------------------------------------------
# recheck (busd 1.22.0): the owner verifies a service/runbook page without new pages. busd records a
# request; the ubuntu job moves recheck_by in bundle.json (one git commit). Same one-writer-per-file
# pattern as archive: <id>.req.json (busd) and <id>.done.json (job).
# ---------------------------------------------------------------------------
RECHECK_ID_RE = re.compile(r"^rck-\d{8}T\d{6}Z-[0-9a-f]{6}$")
MAX_RECHECK_DAYS = 400


def recheck_dir() -> Path:
    d = v2_root() / "recheck-requests"
    d.mkdir(mode=0o775, parents=True, exist_ok=True)
    return d


def recheck_requests() -> list[dict]:
    base, out = recheck_dir(), []
    for f in sorted(base.glob("rck-*.req.json")):
        rid = f.name[: -len(".req.json")]
        if RECHECK_ID_RE.match(rid):
            done = read_json(base / f"{rid}.done.json")
            out.append({**read_json(f), "state": done.get("state", "requested"), "result": done or None})
    return out


def recheck(handle: str, adir: str, bundle: str, recheck_by: object, checked: object) -> dict:
    if not isinstance(adir, str) or not _SEG_RE.match(adir) or ".." in adir:
        raise pub.PubError(404, "no such bundle")
    if not isinstance(bundle, str) or not pub.SLUG_RE.match(bundle) or ".." in bundle:
        raise pub.PubError(404, "no such bundle")
    bj = bundle_json(adir, bundle)
    if not bj:
        raise pub.PubError(404, "no such bundle")
    row = index_row(adir, bundle, bj)
    if handle not in (row["owner"], bj.get("handle")) and handle not in cos_handles():
        raise pub.PubError(403, "only the owner of this bundle, or the coordinator, may record a re-check")
    if row["shelf"] not in ("service", "runbook"):
        raise pub.PubError(422, "only service and runbook bundles have a recheck_by")
    if bj.get("archived"):
        raise pub.PubError(409, "bundle is archived")
    d = chk.parse_day(recheck_by)
    today = datetime.now(timezone.utc).date()
    if d is None or d <= today or (d - today).days > MAX_RECHECK_DAYS:
        raise pub.PubError(422, f"recheck_by must be a future date (YYYY-MM-DD) within {MAX_RECHECK_DAYS} days")
    note = str(checked or "").strip()
    if not note or "\n" in note or len(note) > 300:
        raise pub.PubError(422, "checked must be one line (max 300 characters) saying what you verified")
    rid = f"rck-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"
    req = {"id": rid, "agent_dir": adir, "bundle": bundle, "by": handle, "recheck_by": recheck_by,
           "checked": note, "created_at": now_iso()}
    write_json(recheck_dir() / f"{rid}.req.json", req)
    touch_pending()
    return {"ok": True, "state": "requested", "request_id": rid, "bundle": bundle, "agent_dir": adir,
            "message": "re-check recorded; recheck_by moves within seconds. No pages are added."}
