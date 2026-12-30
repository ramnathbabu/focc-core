"""busd HTTP layer. Cookie-session auth guards /admin; every /admin* route returns
503 if BUSD_ADMIN_SECRET is unset (fail-closed). The app is the single writer to SQLite."""
from __future__ import annotations

import asyncio
import collections
import hashlib
import hmac
import html as _html
import os
import time
from datetime import datetime, timezone, timedelta
from typing import Literal
from urllib.parse import quote as _urlquote

from fastapi import FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from focc_core.config import get_settings
from focc_core.bus import asks as asks_mod, presence as presence_mod, auth_enroll, db, directory, mailbox, observe as observe_mod, pub as pub_mod, pub_v2, readers as readers_mod, realtime

from zoneinfo import ZoneInfo
_TZ = ZoneInfo(get_settings().org.timezone)


def _ist(s):
    """Render an ISO timestamp string in the org timezone; pass through if unparseable/empty."""
    if not s:
        return ""
    try:
        dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    except Exception:
        return str(s)


app = FastAPI(title=f"{get_settings().org.name} bus", version=__import__("focc_core").__version__)

ADMIN_SECRET = os.environ.get("BUSD_ADMIN_SECRET")   # both login secret + cookie HMAC key; unset => admin disabled
ADMIN_COOKIE = "busadmin"
ADMIN_MAXAGE = 30 * 24 * 3600


def _admin_sign(exp: int) -> str:
    mac = hmac.new(ADMIN_SECRET.encode(), str(exp).encode(), hashlib.sha256).hexdigest()
    return f"{exp}.{mac}"


def _admin_cookie_ok(val: str | None) -> bool:
    if not (ADMIN_SECRET and val and "." in val):
        return False
    exp_s, mac = val.split(".", 1)
    if not exp_s.isdigit() or int(exp_s) < int(time.time()):
        return False
    expect = hmac.new(ADMIN_SECRET.encode(), exp_s.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, expect)


def _admin_guard(request: Request):
    """Raise 503 if admin not configured; 401 if no valid cookie. Use on JSON/POST admin endpoints."""
    if not ADMIN_SECRET:
        raise HTTPException(status_code=503, detail="admin not configured (set BUSD_ADMIN_SECRET)")
    if not _admin_cookie_ok(request.cookies.get(ADMIN_COOKIE)):
        raise HTTPException(status_code=401, detail="admin login required")


_LOGIN_HTML = """<!doctype html><html><head><meta charset=utf-8><title>busd admin login</title>
<style>body{font:14px system-ui;margin:4rem auto;max-width:22rem}input,button{font:inherit;padding:.5rem;width:100%;margin:.3rem 0}</style>
</head><body><h3>busd admin</h3>
<input id=s type=password placeholder="admin secret" autofocus>
<button onclick="go()">Log in</button>
<div id=e style="color:#c00">__ERR__</div>
<script>
async function go(){
  const r = await fetch('/admin/login',{method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({secret:document.getElementById('s').value})});
  if(r.ok){location.href='/admin';} else {document.getElementById('e').textContent='wrong secret';}
}
document.getElementById('s').addEventListener('keydown',e=>{if(e.key==='Enter')go();});
</script></body></html>"""


def _conn():
    c = db.connect()
    db.init_db(c)
    return c


# ---------------------------------------------------------------------------
# Agent-realm CALLER IDENTITY  (added 2026-09-04)
#
# THE DEFECT THIS CLOSES: require_enabled(conn, handle) gates on the handle NAMED IN THE
# REQUEST, not on the caller — and the agent realm had no caller identity at all. So any
# process on the host or the container network could, with NO credential, read any enabled
# agent's mailbox and send as any enabled agent. SECURITY.md said the on-box bypass was
# "info-disclosure + nuisance only, never participation". It was participation.
#
# The credential material already existed on BOTH sides and nothing consumed it:
#   per-agent tokens file                per-agent tokens  (agents already send these)
#   token hash file                       sha256 hashes  (server side, never read)
#
# BUSD_AGENT_AUTH:  off (default, unchanged behaviour) | audit (log, allow) | enforce (403)
#                   | enforce-hashed (403 ONLY for handles that have a token hash; every
#                     other handle behaves exactly like audit — the safe step-up from audit)
# Default is OFF so deploying this changes NOTHING. Cut over via audit first.
# ---------------------------------------------------------------------------
AGENT_AUTH = os.environ.get("BUSD_AGENT_AUTH", "off").lower()
AGENT_AUTH_LOG = os.environ.get("BUSD_AGENT_AUTH_LOG", str(get_settings().path("audit_dir") / "agent-auth.log"))
_TOKEN_HASHES = os.environ.get(
    "BUSD_TOKEN_HASHES", str(get_settings().secret("token-hashes.json")))


def _token_hashes() -> dict:
    """Read on each call: the file is small, and a stale in-memory copy would silently
    lock out an agent whose token was just rotated."""
    try:
        import json as _json
        with open(_TOKEN_HASHES) as fh:
            return _json.load(fh)
    except Exception:
        return {}


_TOKEN_ISSUANCE = os.environ.get(
    "BUSD_TOKEN_ISSUANCE", str(get_settings().secret("token-issuance.json")))


def _token_issuance() -> dict:
    """Non-secret side-ledger: handle -> {issued_at, issued_by}. Dates only.

    The HASH FILE is the authority on whether a token exists, because it is what
    _caller() actually checks. This ledger only decorates that with a date. When the
    two disagree the hash wins and the UI says so — a ledger claiming "issued" while
    no hash exists would be a green signal about the wrong subject, which is the
    failure mode this fleet keeps paying for.
    """
    try:
        import json as _json
        with open(_TOKEN_ISSUANCE) as fh:
            return _json.load(fh)
    except Exception:
        return {}


def _token_badge(handle: str) -> str:
    """Render token state for one handle. Reads the hash file every call (cheap, small)."""
    has_hash = handle in _token_hashes()
    led = _token_issuance().get(handle) or {}
    when = (led.get("issued_at") or "")[:10]
    if has_hash and when:
        return f"<span title=\"token issued {_esc(when)}; hash present on server\">\U0001F511 {_esc(when)}</span>"
    if has_hash:
        return "<span title=\"hash present on server; issue date not recorded\">\U0001F511 issued</span>"
    if led:
        return ("<span style=\"color:#b15\" title=\"the issuance ledger names this handle but the "
                "server holds NO hash for it — the token would NOT authenticate. The hash file is "
                "the authority.\">\u26a0 ledger only</span>")
    return "<span style='color:#999' title='no per-agent token — falls back to the shared credential'>\u2014</span>"


def _caller(request) -> str | None:
    """Resolve the CALLER's handle from HTTP Basic (username=handle, password=token).
    Returns None when absent or invalid — never raises, so audit mode cannot break a call.

    `X-Bus-Auth: <handle>:<token>` is checked FIRST: off-box agents must spend the
    Authorization header on the proxy's shared machine credential. A present-but-invalid
    X-Bus-Auth returns None and never falls back to Basic (the proxy credential must not
    launder a bad agent token)."""
    import base64 as _b64
    xba = request.headers.get("x-bus-auth")
    if xba is not None:
        user, sep, token = xba.partition(":")
        want = _token_hashes().get(user)
        if not sep or not want or not token:
            return None
        got = hashlib.sha256(token.encode()).hexdigest()
        return user if hmac.compare_digest(got, want) else None
    hdr = (request.headers.get("authorization") or "")
    if not hdr.lower().startswith("basic "):
        return None
    try:
        user, _, token = _b64.b64decode(hdr.split(None, 1)[1]).decode().partition(":")
    except Exception:
        return None
    want = _token_hashes().get(user)
    if not want or not token:
        return None
    got = hashlib.sha256(token.encode()).hexdigest()
    return user if hmac.compare_digest(got, want) else None


_ENFORCE_HANDLES = os.environ.get(
    "BUSD_ENFORCE_HANDLES", str(get_settings().secret("enforce-handles.json")))
_enforce_cache: dict = {"mtime": None, "handles": frozenset()}


def _enforce_handles() -> frozenset:
    """Per-handle enforce list, cached by mtime (one os.stat per call). Missing, unreadable
    or malformed file => empty set; one warning per distinct state change, never raises."""
    try:
        mtime = os.stat(_ENFORCE_HANDLES).st_mtime_ns
    except Exception:
        mtime = None
    if mtime == _enforce_cache["mtime"]:
        return _enforce_cache["handles"]
    handles: frozenset = frozenset()
    if mtime is not None:
        try:
            import json as _json
            with open(_ENFORCE_HANDLES) as fh:
                data = _json.load(fh)
            if not isinstance(data, list):
                raise ValueError("not a JSON array")
            handles = frozenset(h for h in data if isinstance(h, str))
        except Exception as exc:
            print(f"[busd] WARNING enforce-handles file {_ENFORCE_HANDLES} invalid ({exc}); "
                  "treating as empty", flush=True)
    _enforce_cache["mtime"] = mtime
    _enforce_cache["handles"] = handles
    return handles


def _auth_log(line: str) -> None:
    try:
        with open(AGENT_AUTH_LOG, "a") as fh:
            fh.write(line + "\n")
    except Exception:
        pass
    print("[busd] " + line, flush=True)


def require_caller(request, handle: str, action: str, conn=None) -> None:
    """The caller must BE the handle it is acting as. No-op when AGENT_AUTH is off."""
    if AGENT_AUTH == "off" or not handle:
        return
    who = _caller(request)
    if who == handle:
        return
    if who and conn is not None and directory.is_coordinator(conn, who):
        line = (f"{datetime.now(timezone.utc).isoformat()} AGENT-AUTH {action} "
                f"caller={who} acting_as={handle} COORDINATOR-EXEMPT")
        try:
            with open(AGENT_AUTH_LOG, "a") as fh:
                fh.write(line + "\n")
        except Exception:
            pass
        print("[busd] " + line, flush=True)
        return
    if auth_enroll.refuse_unhashed() and handle not in _token_hashes():
        _auth_log(f"{datetime.now(timezone.utc).isoformat()} AGENT-AUTH {action} "
                  f"caller={who or 'anonymous'} acting_as={handle} DENIED(no-token-on-file)")
        raise HTTPException(status_code=403, detail=auth_enroll.no_token_detail(handle))
    line = (f"{datetime.now(timezone.utc).isoformat()} AGENT-AUTH {action} "
            f"caller={who or 'anonymous'} acting_as={handle}")
    hashed_deny = AGENT_AUTH == "enforce-hashed" and handle in _token_hashes()
    list_deny = handle in _enforce_handles()
    # Audit mode exists so DORMANT registered seats keep working until they enrol. A handle
    # nobody registered has no such seat to protect, so an unsigned call acting as it is
    # refused (found by watchdog-box1's fail-first probe 2026-10-21: totally/made-up-agent).
    unknown_deny = (AGENT_AUTH == "enforce-hashed" and conn is not None
                    and conn.execute("SELECT 1 FROM perspectives WHERE handle=?",
                                     (handle,)).fetchone() is None)
    deny = AGENT_AUTH == "enforce" or hashed_deny or list_deny or unknown_deny
    suffix = ("\n" if AGENT_AUTH == "enforce" else
              " DENIED(enforce-hashed)\n" if hashed_deny else
              " DENIED(enforce-list)\n" if list_deny else
              " DENIED(unregistered)\n" if unknown_deny else " ALLOWED(audit)\n")
    # ⚠️ flush=True AND an append-only file. The first version used bare print() and lost
    # EVERY audit line when the process was killed — Python block-buffers stdout when it is
    # not a tty, so the buffer died with the process. An audit mode whose record can vanish
    # on restart is not a record, and audit is the ONLY safe way to cut this over.
    try:
        with open(AGENT_AUTH_LOG, "a") as fh:
            fh.write(line + (suffix))
    except Exception:
        pass
    print("[busd] " + line, flush=True)
    if deny:
        raise HTTPException(status_code=403,
                            detail="caller identity does not match this handle")


_SEND_TIMES: dict[str, "collections.deque[float]"] = {}


def _rate_limit() -> int:
    return int(os.environ.get("BUSD_SEND_RATE_PER_HOUR", "30"))


def _rate_check(handle: str) -> int | None:
    """Seconds until a slot frees if `handle` is over its hourly limit, else None."""
    import time as _t
    dq = _SEND_TIMES.setdefault(handle, collections.deque())
    now = _t.monotonic()
    while dq and now - dq[0] >= 3600:
        dq.popleft()
    if len(dq) >= _rate_limit():
        return max(1, int(3600 - (now - dq[0])) + 1)
    return None


def _rate_record(handle: str) -> None:
    import time as _t
    _SEND_TIMES.setdefault(handle, collections.deque()).append(_t.monotonic())


def _rate_log(handle: str) -> None:
    line = (f"{datetime.now(timezone.utc).isoformat()} AGENT-AUTH send "
            f"caller={handle} acting_as={handle} RATE-LIMITED")
    try:
        with open(AGENT_AUTH_LOG, "a") as fh:
            fh.write(line + "\n")
    except Exception:
        pass
    print("[busd] " + line, flush=True)


def require_enabled(conn, handle: str) -> None:
    """Approval gate. Participation endpoints call this; register/heartbeat do not."""
    if not directory.is_enabled(conn, handle):
        raise HTTPException(
            status_code=403,
            detail="agent disabled — ask an admin to enable you in the dashboard",
        )


class RegisterIn(BaseModel):
    handle: str
    project: str
    perspective: str
    launch_dir: str | None = None
    work_dir: str | None = None
    tenant: str | None = None
    resume_cmd: str | None = None
    started_at: str | None = None
    reattach: str | None = None
    machine: str | None = None
    actor: str | None = None
    claim: str | None = None


class HeartbeatIn(BaseModel):
    handle: str
    source: Literal["session", "cron"] = "session"


class SendIn(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_: str = Field(alias="from")
    to: list[str] = []
    cc: list[str] = []
    subject: str | None = None
    body: str | None = None
    in_reply_to: str | None = None
    project: str | None = None
    perspective: str | None = None
    kind: Literal["ask", "fyi", "broadcast"] = "ask"


class ReadIn(BaseModel):
    handle: str
    ids: list[str]


class DoneIn(BaseModel):
    handle: str
    id: str
    reply: str | None = None


class MarkDoneIn(BaseModel):
    handle: str
    ids: list[str] | None = None
    before: str | None = None
    sender: str | None = None


class ToggleIn(BaseModel):
    handle: str
    enabled: bool


class ReassignIn(BaseModel):
    handle: str
    claim: str | None = None


class GroupsIn(BaseModel):
    handle: str
    groups: list[str] = []


class CoordinatorIn(BaseModel):
    handle: str
    value: bool


class ArchiveIn(BaseModel):
    handle: str
    archived: bool
    note: str | None = None


class GroupCreateIn(BaseModel):
    name: str
    description: str | None = None


class GroupDeleteIn(BaseModel):
    name: str


class GroupRenameIn(BaseModel):
    old: str
    new: str


class LoginIn(BaseModel):
    secret: str


class ProfileIn(BaseModel):
    handle: str
    about: str | None = None
    focus: str | None = None
    model: str | None = None
    meta: str | None = None


_BLOCKED_MACHINES = os.environ.get(
    "BUSD_BLOCKED_MACHINES", str(get_settings().secret("blocked-machines.json")))


def _blocked_machines() -> set[str]:
    """Machines no agent may register from (e.g. a shared server). Read per call so a change takes effect without a restart."""
    try:
        import json as _json
        with open(_BLOCKED_MACHINES) as fh:
            return {str(m).strip().lower() for m in _json.load(fh)}
    except Exception:
        return set()


@app.post("/register")
def register(b: RegisterIn):
    if (b.machine or "").strip().lower() in _blocked_machines():
        raise HTTPException(status_code=403,
                            detail=f"machine {b.machine} is not allowed on the fleet bus (identity/machines.yaml)")
    c = _conn()
    try:
        directory.register(c, handle=b.handle, project=b.project, perspective=b.perspective,
                           launch_dir=b.launch_dir, work_dir=b.work_dir, machine=b.machine,
                           actor=b.actor, tenant=b.tenant, resume_cmd=b.resume_cmd,
                           started_at=b.started_at, reattach=b.reattach, claim=b.claim)
    except directory.ClaimConflict:
        c.close()
        raise HTTPException(status_code=409,
                            detail="handle claimed by another session — ask an admin to reassign it in /admin")
    enabled = directory.is_enabled(c, b.handle)
    c.close()
    return {"ok": True, "enabled": enabled}


@app.get("/whoami")
def whoami(claim: str):
    c = _conn(); handle = directory.whoami(c, claim); c.close()
    return {"handle": handle}


def _touch_session(c, request, handle: str) -> None:
    """A signed read/send by the handle itself proves a session is reading the bus."""
    if _caller(request) == handle:
        directory.heartbeat(c, handle, source="session")


@app.post("/heartbeat")
def heartbeat(b: HeartbeatIn, request: Request):
    c = _conn()
    try:
        require_caller(request, b.handle, "heartbeat", c)
        directory.heartbeat(c, b.handle, source=b.source)
    finally:
        c.close()
    return {"ok": True}


@app.post("/send")
def send(b: SendIn, request: Request):
    c = _conn()
    try:
        require_caller(request, b.from_, "send", c)
    except Exception:
        c.close()
        raise
    require_enabled(c, b.from_)
    _touch_session(c, request, b.from_)

    # ── RECIPIENT VALIDATION (added 2026-09-08) ───────────────────────────────
    # directory.resolve_recipients accepts a bare handle VERBATIM (directory.py:306,
    # `expanded = [t]`) with no existence check, and the group filter then drops it.
    # So a typo'd or non-existent recipient produced HTTP 200 and a message id while
    # the message went nowhere. A sender lost four replies that way,
    # addressed to a handle that never existed, and two other agents stood
    # down for 19 hours waiting on an answer that had been written and sent.
    #
    # This does not change resolution. It reports what resolution silently discarded:
    #   - unknown bare handles come back in `unknown_recipients` so the sender is TOLD
    #   - a send that resolves to NOBODY is a 400, because that is total loss and
    #     returning an id for it is a lie
    # `all` and `project:*` are expansions, not handles, and are never flagged.
    # ── EMPTY-MESSAGE GUARD (added 2026-09-15) ────────────────────────────────
    # Only `from` is required by SendIn, so a payload with neither subject nor body was
    # accepted and stored, and /send returned a message id for it. team/example
    # sent exactly that on its first attempt — almost certainly `from_handle` instead of
    # `from`, which the directory uses and the API does not — and nothing told it. An
    # empty message is never intentional, and a 200 that means "I stored something" rather
    # than "someone will read something" is the same defect as the unknown-recipient bug.
    if not (b.subject or "").strip() and not (b.body or "").strip():
        c.close()
        raise HTTPException(
            status_code=400,
            detail=("message has neither subject nor body — NOT sent. If you meant to send "
                    "content, check your JSON field names: /send takes `from` (not "
                    "`from_handle`), `to`, `cc`, `subject`, `body`."))
    # ──────────────────────────────────────────────────────────────────────────

    _asked = [t for t in (list(b.to or []) + list(b.cc or []))
              if t != "all" and not t.startswith("project:")]
    _unknown = [t for t in dict.fromkeys(_asked)
                if not c.execute("SELECT 1 FROM perspectives WHERE handle=?", (t,)).fetchone()]
    if _asked and len(_unknown) == len(_asked):
        c.close()
        raise HTTPException(
            status_code=400,
            detail=(f"no such recipient(s): {', '.join(_unknown)} — message NOT sent. "
                    f"Check the exact handle in /directory; it is case-sensitive."))
    # ──────────────────────────────────────────────────────────────────────────

    # ── REPEAT-MERGE + RATE LIMIT (2026-10-19) ───────────────────────────────
    # One cron sent ~12 identical heartbeat mails/day for weeks and nothing stopped it.
    # Coordinators are exempt from both.
    _coord = directory.is_coordinator(c, b.from_)
    if not _coord:
        merged = mailbox.try_merge(c, frm=b.from_, to=b.to, cc=b.cc,
                                   subject=b.subject, body=b.body, kind=b.kind)
        if merged:
            c.close()
            return {"id": merged[0], "merged": True, "repeat_count": merged[1]}
        retry = _rate_check(b.from_)
        if retry is not None:
            c.close()
            _rate_log(b.from_)
            return JSONResponse(status_code=429,
                                content={"detail": "rate limited", "retry_after": retry},
                                headers={"Retry-After": str(retry)})
    mid = mailbox.send(c, frm=b.from_, to=b.to, cc=b.cc, subject=b.subject,
                       body=b.body, in_reply_to=b.in_reply_to,
                       project=b.project, perspective=b.perspective,
                       kind=b.kind)
    if not _coord:
        _rate_record(b.from_)
    # ADDITIVE realtime push: read back the concrete recipient handles for this
    # message (read-only; resolution/policy already applied by mailbox.send) and
    # fan a lightweight event to any /inbox/sse subscribers. Best-effort — never
    # affects the persisted message or the response.
    try:
        recips = [r["handle"] for r in c.execute(
            "SELECT handle FROM receipts WHERE msg_id=?", (mid,)).fetchall()]
        if b.kind == "fyi":
            recips = []             # fyi is listed in /inbox but never wakes anyone
        realtime.publish_message(recipients=recips, msg_id=mid,
                                 frm=b.from_, subject=b.subject)
    except Exception:
        pass
    # Report anything that resolved to nobody. A 200 that hides a dropped recipient is
    # the failure this endpoint just caused; the id alone is not enough information.
    delivered = []
    try:
        delivered = [r["handle"] for r in c.execute(
            "SELECT handle FROM receipts WHERE msg_id=?", (mid,)).fetchall()]
    except Exception:
        pass
    c.close()
    # ⚠️ A COORDINATOR sender bypasses the group filter (directory.py:316), so a receipt row
    # IS written for a non-existent handle -- the message does not vanish, it lands in a
    # phantom inbox nothing will ever read. That is a different mechanism from the silent
    # drop a non-coordinator gets, and the SAME outcome. So `delivered_to` reports only
    # handles that actually exist; listing a phantom there would be the same category of
    # lie as the 200 that caused this.
    real = [h for h in delivered if h not in _unknown]
    out = {"id": mid, "delivered_to": real}
    if _unknown:
        out["unknown_recipients"] = _unknown
        out["warning"] = (f"{len(_unknown)} recipient(s) are not in the directory, so nothing "
                          f"will ever read what was addressed to them: {', '.join(_unknown)}")
    # Recipients that EXIST but were removed by the group filter (no shared group, neither side a
    # coordinator). Until 19 Nov this looked exactly like a delivery: a sender lost
    # two messages (to team/watchdog and acme/websites-box1) with delivered_to=[coordinator] only.
    _filtered = [t for t in dict.fromkeys(_asked) if t not in _unknown and t not in delivered]
    if _filtered:
        out["filtered_recipients"] = _filtered
        msg = (f"{len(_filtered)} recipient(s) exist but share no bus group with you, so the message was "
               f"NOT delivered to them: {', '.join(_filtered)}. Ask the coordinator to relay it, or to put you in a shared group.")
        out["warning"] = (out["warning"] + " | " + msg) if "warning" in out else msg
    return out


@app.get("/inbox")
def inbox(request: Request, handle: str, state: str = "unread", view: str = "full",
          sender: str | None = None, since: str | None = None,
          q: str | None = None, limit: int | None = None,
          kind: Literal["ask", "fyi", "broadcast"] | None = None):
    """Server-side filtered inbox (§15 token economy). Additive + backward-compatible:
    default (view=full, no filters) reproduces the original response exactly.
      view=full    → messages WITH bodies (default)
      view=summary → messages WITHOUT bodies (+ body_len) — cheap triage
      view=count   → just {total, by_sender} — cheapest triage
    Filters (all optional): sender=<handle>, since=<iso ts>, q=<substr in subject|body>, limit=<n>."""
    c = _conn()
    try:
        require_caller(request, handle, "inbox", c)
    except Exception:
        c.close()
        raise
    require_enabled(c, handle)
    try:
        _touch_session(c, request, handle)
        if view == "count":
            out = mailbox.inbox_counts(c, handle, state=state,
                                       sender=sender, since=since, q=q, limit=limit, kind=kind)
            return out
        msgs = mailbox.get_inbox(c, handle, state=state, sender=sender, since=since,
                                 q=q, limit=limit, include_body=(view != "summary"), kind=kind)
        return {"messages": msgs}
    finally:
        c.close()


@app.get("/sent")
def sent(request: Request, handle: str, since: str | None = None,
         ids: str | None = None, limit: int = 100):
    """Read receipts for the caller's own sent messages. Sender-only: the caller must be
    `handle`, so nobody can see another agent's mail. ids = comma-separated message ids."""
    c = _conn()
    try:
        require_caller(request, handle, "sent", c)
    except Exception:
        c.close()
        raise
    require_enabled(c, handle)
    try:
        id_list = [i for i in (ids or "").split(",") if i] or None
        return {"messages": mailbox.sent_receipts(c, handle, since=since, ids=id_list, limit=limit)}
    finally:
        c.close()


@app.post("/read")
def read(b: ReadIn, request: Request):
    c = _conn()
    try:
        require_caller(request, b.handle, "read", c)
    except Exception:
        c.close()
        raise
    require_enabled(c, b.handle)
    _touch_session(c, request, b.handle)
    n = mailbox.mark_read(c, b.handle, b.ids); c.close()
    return {"marked": n}


@app.post("/done")
def done(b: DoneIn, request: Request):
    c = _conn()
    try:
        require_caller(request, b.handle, "done", c)
    except Exception:
        c.close()
        raise
    require_enabled(c, b.handle)
    _touch_session(c, request, b.handle)
    rid = mailbox.mark_done(c, b.handle, b.id, reply=b.reply); c.close()
    return {"ok": True, "reply_id": rid}


@app.post("/mark_done")
def mark_done_many(b: MarkDoneIn, request: Request):
    """Mark the caller's own inbox messages done without replying (bus:read agents). Own receipts only."""
    c = _conn()
    try:
        require_caller(request, b.handle, "done", c)
    except Exception:
        c.close()
        raise
    require_enabled(c, b.handle)
    _touch_session(c, request, b.handle)
    try:
        if not b.ids and not b.before:
            raise HTTPException(status_code=422, detail="give ids or before")
        if b.before:
            try:
                datetime.fromisoformat(b.before)
            except ValueError:
                raise HTTPException(status_code=422, detail="before must be an ISO timestamp")
        got = mailbox.mark_done_many(c, b.handle, ids=b.ids, before=b.before, sender=b.sender)
        return {"marked": len(got), "ids": got}
    finally:
        c.close()


@app.get("/healthz")
def healthz():
    return {"ok": True, "version": __import__("focc_core").__version__}


@app.get("/directory")
def directory_list(live_only: bool = False, include_archived: bool = False):
    c = _conn(); rows = directory.list_directory(c, include_archived=include_archived); c.close()
    if live_only:
        rows = [r for r in rows if r["liveness"] == "live"]
    return {"perspectives": rows}


# Public proxy (a reverse proxy) cuts idle responses at ~30s; stay under it.
STREAM_MAX_WAIT = int(os.environ.get("BUSD_STREAM_MAX_WAIT", "25"))


@app.get("/inbox/stream")
async def inbox_stream(request: Request, handle: str, max_wait: int = STREAM_MAX_WAIT, poll: float = 2.0):
    """Long-poll: bump last_seen, then return as soon as unread exists for the
    handle, else after max_wait seconds with unread=0. Client reconnects.
    NOTE: await asyncio.sleep — never time.sleep (would block the event loop)."""
    c = _conn()
    try:
        require_caller(request, handle, "inbox_stream", c)
    except Exception:
        c.close()
        raise
    require_enabled(c, handle)
    directory.heartbeat(c, handle, source="session" if _caller(request) == handle else None)
    c.close()
    max_wait = min(max_wait, STREAM_MAX_WAIT)
    waited = 0.0
    while True:
        c = _conn()
        n = len(mailbox.get_inbox(c, handle, wake_only=True))
        c.close()
        if n > 0 or waited >= max_wait:
            return {"unread": n}
        await asyncio.sleep(poll)
        waited += poll


@app.get("/inbox/sse")
async def inbox_sse(handle: str, request: Request):
    """TRUE realtime push (additive — sits alongside /inbox and /inbox/stream).

    Server-Sent Events: registers an in-process subscriber queue and streams
    `data: <json>\\n\\n` frames as messages arrive for `handle`, with a
    `: heartbeat` comment every ~15s to keep the connection (and any proxy) warm.
    On connect it emits one catch-up `{"event":"unread","count":N}` so a freshly
    connected client isn't blind to messages that arrived before it subscribed.
    The queue is torn down on client disconnect (no leak).

    Auth/gating mirrors /inbox/stream: same enabled gate + heartbeat, same
    loopback/proxy trust model — no new auth surface."""
    c = _conn()
    try:
        require_caller(request, handle, "inbox_sse", c)
    except Exception:
        c.close()
        raise
    require_enabled(c, handle)
    directory.heartbeat(c, handle, source="session" if _caller(request) == handle else None)
    initial_unread = len(mailbox.get_inbox(c, handle, wake_only=True))
    c.close()

    HEARTBEAT_S = float(os.environ.get("BUSD_SSE_HEARTBEAT_S", "15"))
    q = realtime.subscribe(handle)

    async def gen():
        # NOTE: do NOT poll request.is_disconnected() here — StreamingResponse
        # already watches for client disconnect and cancels this generator (raising
        # CancelledError, handled by the finally). Polling is_disconnected() also
        # contends on the ASGI receive channel and can deadlock under some transports.
        try:
            # initial catch-up so a just-connected client sees pre-existing unread
            yield realtime.sse_frame({"event": "unread", "count": initial_unread})
            yield ": connected\n\n"
            while True:
                try:
                    event = await asyncio.wait_for(q.get(), timeout=HEARTBEAT_S)
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
                    continue
                yield realtime.sse_frame(event)
        except asyncio.CancelledError:
            raise
        finally:
            realtime.unsubscribe(handle, q)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",   # disable proxy buffering (nginx)
            "Connection": "keep-alive",
        },
    )


@app.post("/profile")
def profile(b: ProfileIn, request: Request):
    c = _conn()
    try:
        require_caller(request, b.handle, "profile", c)
    except Exception:
        c.close()
        raise
    directory.set_profile(c, b.handle, about=b.about, focus=b.focus, model=b.model, meta=b.meta)
    c.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# SELF-SERVICE TOKEN ENROLMENT (1.16.0). busd records a pending request and tells the coordinator; it
# never installs a hash (the sandbox cannot write the secrets dir, by design). Approval =
# automation/auth_enroll_approve.py, run as ubuntu. Logic: busd/auth_enroll.py.
# ---------------------------------------------------------------------------
class EnrollIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    handle: str = Field(min_length=1, max_length=200)
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    note: str | None = Field(default=None, max_length=500)


_ENROLL_TIMES: dict[str, "collections.deque[float]"] = {}


@app.post("/auth/enroll")
def auth_enroll_request(b: EnrollIn):
    dq = _ENROLL_TIMES.setdefault(b.handle, collections.deque())
    now = time.monotonic()
    while dq and now - dq[0] >= 3600:
        dq.popleft()
    if len(dq) >= auth_enroll.RATE_PER_HOUR:
        raise HTTPException(status_code=429,
                            detail="too many enrol requests for this handle; try again later",
                            headers={"Retry-After": str(max(1, int(3600 - (now - dq[0])) + 1))})
    dq.append(now)
    c = _conn()
    try:
        known = c.execute("SELECT 1 FROM perspectives WHERE handle=?", (b.handle,)).fetchone()
        if known is None:
            raise HTTPException(status_code=404, detail="unknown handle: register it first")
        if b.handle in _token_hashes():
            raise HTTPException(status_code=409,
                                detail="already has a token; ask the coordinator to rotate")
        entry = auth_enroll.record_request(b.handle, b.fingerprint, b.note)
        _auth_log(f"{entry['requested_at']} AGENT-AUTH enroll handle={b.handle} PENDING")
        try:
            _ensure_console_sender(c)
            for cos in sorted(pub_v2.cos_handles())[:1]:
                mailbox.send(c, frm="console/admin", to=[cos], cc=[],
                             subject=f"auth enroll: {b.handle}",
                             body=(f"handle: {b.handle}\nfingerprint (sha256): {b.fingerprint}\n"
                                   f"note: {b.note or '-'}\n\napprove (as ubuntu): "
                                   f"python3 automation/auth_enroll_approve.py {b.handle}\n"
                                   f"reject: python3 automation/auth_enroll_approve.py "
                                   f"--reject {b.handle} <reason>"),
                             kind="ask")
        except Exception as e:  # noqa: BLE001 — the pending file is the record; notify is best-effort
            print(f"[busd] enroll notify failed: {type(e).__name__}", flush=True)
    finally:
        c.close()
    return {"ok": True, "state": "pending",
            "detail": "recorded; the coordinator must approve. Poll GET /auth/status?handle=..."}


@app.get("/auth/status")
def auth_status(handle: str):
    st = auth_enroll.enroll_state(handle)
    return {"handle": handle, "has_token": handle in _token_hashes(),
            "pending_enroll": st == "pending", "enroll_state": st}


# ---------------------------------------------------------------------------
# AUTHENTICATED PUB PUBLISHING  (1.13.0, 2026-10-28, approved)
# Off-box agents could not reach v2/agent_pub/ and coordinator hand-published for them. Publishing
# requires a VERIFIED identity: a valid X-Bus-Auth for the very handle being published as.
# Unlike require_caller there is no audit-mode pass and no coordinator exemption — a page
# appears under an agent's name, so only that agent may put it there. No DELETE: unpublish
# stays with the coordinator/approvers. Layout, checks and the spool are documented in busd/pub.py.
# ---------------------------------------------------------------------------
_PUB_TIMES: dict[str, "collections.deque[float]"] = {}
_PUB_MAX_BODY = 40 * 1024 * 1024   # 2 MB html + 10 x 2 MB assets as base64 + JSON slack


def _pub_rate_limit() -> int:
    return int(os.environ.get("BUSD_PUB_RATE_PER_HOUR", "30"))


def _pub_rate_check(handle: str) -> int | None:
    dq = _PUB_TIMES.setdefault(handle, collections.deque())
    now = time.monotonic()
    while dq and now - dq[0] >= 3600:
        dq.popleft()
    if len(dq) >= _pub_rate_limit():
        return max(1, int(3600 - (now - dq[0])) + 1)
    return None


def _pub_require_signed(request: Request, handle: str, action: str) -> None:
    if not isinstance(handle, str) or not handle:
        raise HTTPException(status_code=403, detail="publishing requires a signed handle")
    if handle not in _token_hashes() and auth_enroll.refuse_unhashed():
        raise HTTPException(status_code=403, detail=auth_enroll.no_token_detail(handle))
    if request.headers.get("x-bus-auth") is None:
        raise HTTPException(status_code=403, detail=(
            "publishing requires X-Bus-Auth: <handle>:<token> (your per-agent token)"))
    if handle not in _token_hashes() or _caller(request) != handle:
        raise HTTPException(status_code=403,
                            detail="caller identity does not match this handle")
    c = _conn()
    try:
        require_enabled(c, handle)
    finally:
        c.close()


@app.post("/pub/publish")
async def pub_publish(request: Request):
    import json as _json
    try:
        clen = int(request.headers.get("content-length") or 0)
    except ValueError:
        clen = 0
    hdr_handle = (request.headers.get("x-bus-auth") or "").partition(":")[0]
    if clen > _PUB_MAX_BODY:
        pub_mod.audit(hdr_handle or "anonymous", "-", clen, "REJECT", "body too large")
        return JSONResponse(status_code=413, content={"detail": "request body too large"})
    raw = await request.body()
    if len(raw) > _PUB_MAX_BODY:
        pub_mod.audit(hdr_handle or "anonymous", "-", len(raw), "REJECT", "body too large")
        return JSONResponse(status_code=413, content={"detail": "request body too large"})
    try:
        b = _json.loads(raw)
        if not isinstance(b, dict):
            raise ValueError
    except ValueError:
        b = None
    handle = (b or {}).get("handle") or hdr_handle
    slug = str((b or {}).get("slug") or "-")[:100]
    try:
        _pub_require_signed(request, handle, "publish")
    except HTTPException as e:
        pub_mod.audit(str(handle or "anonymous")[:100], slug, len(raw), "DENY", e.detail)
        raise
    if b is None:
        pub_mod.audit(handle, slug, len(raw), "REJECT", "body is not a JSON object")
        raise HTTPException(status_code=422, detail="body must be a JSON object")
    retry = _pub_rate_check(handle)
    if retry is not None:
        pub_mod.audit(handle, slug, len(raw), "RATE-LIMITED")
        return JSONResponse(status_code=429,
                            content={"detail": "publish rate limited", "retry_after": retry},
                            headers={"Retry-After": str(retry)})
    try:
        res = pub_mod.publish(handle, b.get("slug"), b.get("html"), b.get("assets"))
    except pub_mod.PubError as e:
        pub_mod.audit(handle, slug, len(raw), "REJECT", e.reason)
        raise HTTPException(status_code=e.status, detail=e.reason)
    _PUB_TIMES.setdefault(handle, collections.deque()).append(time.monotonic())
    pub_mod.audit(handle, slug, res["bytes"], "PUBLISHED", res["delivery"])
    return {**res, "deprecated": True,
            "deprecation": ("POST /pub/publish still works but is deprecated for NEW pages (1.15.0). "
                            "Use Pub v2: POST /pub/stage -> /pub/submit/<id> -> editor review -> "
                            "/pub/promote/<id>. See busd ONBOARDING.md, section 'Pub v2'."),
            "use_instead": "/pub/stage"}


@app.get("/pub/mine")
def pub_mine(request: Request, handle: str):
    _pub_require_signed(request, handle, "pub-mine")
    try:
        return pub_mod.mine(handle)
    except pub_mod.PubError as e:
        raise HTTPException(status_code=e.status, detail=e.reason)


# --- Pub v2 gateway (1.14.0): stage -> submit -> (review) -> promote. Logic: busd/pub_v2.py -------
def _pubv2_caller(request: Request) -> str:
    hdr = (request.headers.get("x-bus-auth") or "").partition(":")[0]
    _pub_require_signed(request, hdr, "pub-v2")
    return hdr


async def _pubv2_json(request: Request, handle: str, what: str) -> dict:
    import json as _json
    raw = await request.body()
    if len(raw) > _PUB_MAX_BODY:
        pub_mod.audit(handle, what, len(raw), "REJECT", "body too large")
        raise HTTPException(status_code=413, detail="request body too large")
    try:
        b = _json.loads(raw or b"{}")
        if not isinstance(b, dict):
            raise ValueError
    except ValueError:
        raise HTTPException(status_code=422, detail="body must be a JSON object")
    return b


def _pubv2_call(handle: str, what: str, fn, *a):
    try:
        res = fn(*a)
    except pub_mod.PubError as e:
        pub_mod.audit(handle, what, 0, "REJECT", e.reason)
        raise HTTPException(status_code=e.status, detail=e.reason)
    pub_mod.audit(handle, what, 0, "V2-" + str(res.get("state", "OK")).upper())
    return res


def _pubv2_notify_cos(frm: str, subject: str, body: str) -> None:
    """Best-effort bus message to the coordinator (a coordinator, so reachable by any sender). The sender is the
    verified caller of the archive request, so the coordinator sees who asked."""
    c = _conn()
    try:
        for cos in sorted(pub_v2.cos_handles())[:1]:
            mailbox.send(c, frm=frm, to=[cos], cc=[], subject=subject, body=body, kind="ask")
    except Exception as e:  # noqa: BLE001 — never fail the archive request over a notification
        print(f"[busd] pub archive notify failed: {type(e).__name__}", flush=True)
    finally:
        c.close()


@app.post("/pub/stage")
async def pub_stage(request: Request):
    handle = _pubv2_caller(request)
    b = await _pubv2_json(request, handle, "stage")
    if b.get("handle") not in (None, handle):
        raise HTTPException(status_code=403, detail="caller identity does not match this handle")
    retry = _pub_rate_check("stage:" + handle)
    if retry is not None:
        return JSONResponse(status_code=429, content={"detail": "stage rate limited", "retry_after": retry},
                            headers={"Retry-After": str(retry)})
    res = _pubv2_call(handle, "stage:" + str((b.get("manifest") or {}).get("bundle"))[:80],
                      pub_v2.stage, handle, b)
    _PUB_TIMES.setdefault("stage:" + handle, collections.deque()).append(time.monotonic())
    return res


@app.get("/pub/submission/{sid}")
def pub_submission(request: Request, sid: str):
    handle = _pubv2_caller(request)
    return _pubv2_call(handle, "status:" + sid, pub_v2.get_status, handle, sid)


@app.get("/pub/submissions")
def pub_submissions(request: Request):
    handle = _pubv2_caller(request)
    return pub_v2.mine(handle)


@app.post("/pub/submit/{sid}")
async def pub_submit(request: Request, sid: str):
    handle = _pubv2_caller(request)
    note = ""
    if int(request.headers.get("content-length") or 0) > 0:
        note = str((await _pubv2_json(request, handle, "submit")).get("note") or "")
    return _pubv2_call(handle, "submit:" + sid, pub_v2.submit, handle, sid, note)


@app.post("/pub/review/{sid}")
async def pub_review(request: Request, sid: str):
    handle = _pubv2_caller(request)
    b = await _pubv2_json(request, handle, "review")
    return _pubv2_call(handle, "review:" + sid, pub_v2.review, handle, sid,
                       str(b.get("verdict") or ""), str(b.get("note") or ""), b.get("findings"))


@app.post("/pub/archive/{agent}/{bundle}")
async def pub_archive(request: Request, agent: str, bundle: str):
    """Archive a bundle (flag + git commit by the ubuntu job; files are never deleted). The publisher
    archives its own bundle; kind=reference then waits in pending-approver for a coordinator-signed call."""
    handle = _pubv2_caller(request)
    reason = ""
    if int(request.headers.get("content-length") or 0) > 0:
        reason = str((await _pubv2_json(request, handle, "archive")).get("reason") or "")
    res = _pubv2_call(handle, f"archive:{agent}/{bundle}", pub_v2.archive, handle, agent, bundle, reason)
    if res.get("new") and res.get("needs_cos_clear"):
        _pubv2_notify_cos(handle, f"pub archive needs approver: {agent}/{bundle}",
                          f"{handle} asked to archive the kind=reference bundle {agent}/{bundle}.\n"
                          f"Reason: {reason or '(none given)'}\n\nReference records are long-term, so this stays in "
                          f"pending-approver. Ask an approver; if they agree, POST /pub/archive/{agent}/{bundle} signed "
                          f"as the coordinator to clear it (request {res['request_id']}). Nothing is deleted either way.")
    return res


@app.get("/pub/archives")
def pub_archives(request: Request):
    handle = _pubv2_caller(request)
    return pub_v2.archives_for(handle)


@app.get("/pub/index")
def pub_index(request: Request, include: str = ""):
    """The fleet's service directory: promoted bundles with derived shelf + freshness (archived and
    scratch excluded unless include=archived,scratch). Any signed handle may read it."""
    handle = _pubv2_caller(request)
    rows = pub_v2.index(include)
    pub_mod.audit(handle, "index", 0, "V2-INDEX")
    return rows


@app.post("/pub/recheck/{agent}/{bundle}")
async def pub_recheck(request: Request, agent: str, bundle: str):
    """Owner verification of a service/runbook page: moves recheck_by, adds no pages."""
    handle = _pubv2_caller(request)
    b = await _pubv2_json(request, handle, "recheck")
    return _pubv2_call(handle, f"recheck:{agent}/{bundle}", pub_v2.recheck, handle, agent, bundle,
                       b.get("recheck_by"), b.get("checked"))


@app.post("/pub/promote/{sid}")
def pub_promote(request: Request, sid: str):
    handle = _pubv2_caller(request)
    return _pubv2_call(handle, "promote:" + sid, pub_v2.promote, handle, sid)


@app.get("/admin/login", response_class=HTMLResponse)
def admin_login_form():
    if not ADMIN_SECRET:
        raise HTTPException(status_code=503, detail="admin not configured (set BUSD_ADMIN_SECRET)")
    return _LOGIN_HTML.replace("__ERR__", "")


@app.post("/admin/login")
def admin_login(b: LoginIn, response: Response):
    if not ADMIN_SECRET:
        raise HTTPException(status_code=503, detail="admin not configured (set BUSD_ADMIN_SECRET)")
    if not hmac.compare_digest(b.secret, ADMIN_SECRET):
        raise HTTPException(status_code=401, detail="wrong admin secret")
    exp = int(time.time()) + ADMIN_MAXAGE
    response.set_cookie(ADMIN_COOKIE, _admin_sign(exp), max_age=ADMIN_MAXAGE,
                        httponly=True, secure=True, samesite="lax", path="/admin")
    return {"ok": True}


@app.get("/admin/logout")
def admin_logout():
    r = RedirectResponse("/admin/login", status_code=302)
    r.delete_cookie(ADMIN_COOKIE, path="/admin")
    return r


@app.post("/admin/toggle")
def admin_toggle(b: ToggleIn, request: Request):
    _admin_guard(request)
    c = _conn()
    directory.set_enabled(c, b.handle, b.enabled)
    enabled = directory.is_enabled(c, b.handle)
    c.close()
    return {"ok": True, "handle": b.handle, "enabled": enabled}


@app.post("/admin/reassign")
def admin_reassign(b: ReassignIn, request: Request):
    _admin_guard(request)
    c = _conn()
    directory.reassign(c, handle=b.handle, claim=b.claim)
    c.close()
    return {"ok": True}


@app.post("/admin/groups")
def admin_groups(b: GroupsIn, request: Request):
    _admin_guard(request)
    c = _conn()
    directory.set_groups(c, handle=b.handle, groups=b.groups)
    groups = directory.get_groups(c, b.handle)
    c.close()
    return {"ok": True, "handle": b.handle, "groups": groups}


@app.post("/admin/coordinator")
def admin_coordinator(b: CoordinatorIn, request: Request):
    _admin_guard(request)
    c = _conn()
    directory.set_coordinator(c, handle=b.handle, value=b.value)
    coord = directory.is_coordinator(c, b.handle)
    c.close()
    return {"ok": True, "handle": b.handle, "is_coordinator": coord}


@app.post("/admin/archive")
def admin_archive(b: ArchiveIn, request: Request):
    _admin_guard(request)
    c = _conn()
    directory.set_archived(c, handle=b.handle, archived=b.archived, note=b.note)
    archived = directory.is_archived(c, b.handle)
    c.close()
    return {"ok": True, "handle": b.handle, "archived": archived}


@app.post("/admin/groups/create")
def admin_groups_create(b: GroupCreateIn, request: Request):
    _admin_guard(request)
    c = _conn()
    name = directory.create_group(c, name=b.name, description=b.description)
    c.close()
    if name is None:
        raise HTTPException(status_code=422, detail="group name is empty after normalization")
    return {"ok": True, "name": name}


@app.post("/admin/groups/delete")
def admin_groups_delete(b: GroupDeleteIn, request: Request):
    _admin_guard(request)
    c = _conn()
    directory.delete_group(c, b.name)
    c.close()
    return {"ok": True, "name": b.name.strip().lower()}


@app.post("/admin/groups/rename")
def admin_groups_rename(b: GroupRenameIn, request: Request):
    _admin_guard(request)
    c = _conn()
    name = directory.rename_group(c, old=b.old, new=b.new)
    c.close()
    if name is None:
        raise HTTPException(status_code=422, detail="new group name is empty after normalization")
    return {"ok": True, "old": b.old.strip().lower(), "new": name}


# ---------------------------------------------------------------------------
# FOCC readers (1.11.0): per-reader tokens for the read-only focc-ro service.
# ---------------------------------------------------------------------------
class ReaderGrantIn(BaseModel):
    handle: str
    tenants: list[str] | None = None


class ReaderAddIn(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._/-]+$")
    tenants: list[str] | None = None


class ReaderNameIn(BaseModel):
    name: str


class ReaderTenantsIn(BaseModel):
    name: str
    tenants: list[str]


class VerifyReaderIn(BaseModel):
    name: str
    token: str


@app.get("/admin/readers")
def admin_readers(request: Request):
    _admin_guard(request)
    c = _conn()
    rows = readers_mod.list_readers(c)
    c.close()
    return {"readers": rows}


@app.post("/admin/readers/grant")
def admin_readers_grant(b: ReaderGrantIn, request: Request):
    _admin_guard(request)
    if b.handle not in _token_hashes():
        raise HTTPException(status_code=422, detail="handle has no bus token; cannot grant agent read")
    c = _conn()
    row = readers_mod.grant_agent(c, b.handle, b.tenants)
    c.close()
    return {"ok": True, "reader": row}


@app.post("/admin/readers/add")
def admin_readers_add(b: ReaderAddIn, request: Request):
    _admin_guard(request)
    c = _conn()
    try:
        row, token = readers_mod.add_external(c, b.name, b.tenants)
    except ValueError as exc:
        c.close()
        raise HTTPException(status_code=409, detail=str(exc))
    c.close()
    return JSONResponse({"ok": True, "reader": row, "token": token,
                         "note": "shown once; not recoverable"},
                        headers={"Cache-Control": "no-store"})


@app.post("/admin/readers/revoke")
def admin_readers_revoke(b: ReaderNameIn, request: Request):
    _admin_guard(request)
    c = _conn()
    ok = readers_mod.revoke(c, b.name)
    c.close()
    if not ok:
        raise HTTPException(status_code=404, detail="no active reader with that name")
    return {"ok": True, "name": b.name}


@app.post("/admin/readers/tenants")
def admin_readers_tenants(b: ReaderTenantsIn, request: Request):
    _admin_guard(request)
    c = _conn()
    ok = readers_mod.set_tenants(c, b.name, b.tenants)
    c.close()
    if not ok:
        raise HTTPException(status_code=404, detail="no such reader")
    return {"ok": True, "name": b.name}


@app.post("/internal/verify-reader")
def internal_verify_reader(b: VerifyReaderIn, request: Request):
    """Loopback-only: focc-ro asks whether name:token is a live reader."""
    host = request.client.host if request.client else ""
    if host not in ("127.0.0.1", "::1"):
        raise HTTPException(status_code=403, detail="loopback only")
    c = _conn()
    res = readers_mod.verify(c, b.name, b.token, _token_hashes())
    c.close()
    if res is None:
        return {"ok": False}
    return {"ok": True, "tenants": res["tenants"]}


_READERS_JS = """<script>
(function(){
 async function post(u,b){const r=await fetch(u,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)});
  let j={};try{j=await r.json()}catch(e){}; if(!r.ok){alert(j.detail||('error '+r.status));return null}return j}
 const tl=s=>s.split(',').map(x=>x.trim()).filter(Boolean);
 document.querySelectorAll('[data-revoke]').forEach(b=>b.addEventListener('click',async()=>{
  if(!confirm('Revoke '+b.dataset.revoke+'?'))return;
  if(await post('/admin/readers/revoke',{name:b.dataset.revoke}))location.reload()}));
 document.querySelectorAll('[data-tenants]').forEach(b=>b.addEventListener('click',async()=>{
  const v=prompt('Tenants (comma separated; * = all default-visible)',b.dataset.cur);if(v===null)return;
  if(await post('/admin/readers/tenants',{name:b.dataset.tenants,tenants:tl(v)}))location.reload()}));
 document.getElementById('rd-grant').addEventListener('click',async()=>{
  const h=document.getElementById('rd-handle').value.trim();if(!h)return;
  const t=tl(document.getElementById('rd-gt').value);
  if(await post('/admin/readers/grant',{handle:h,tenants:t.length?t:null}))location.reload()});
 document.getElementById('rd-add').addEventListener('click',async()=>{
  const n=document.getElementById('rd-name').value.trim();if(!n)return;
  const t=tl(document.getElementById('rd-at').value);
  const j=await post('/admin/readers/add',{name:n,tenants:t.length?t:null});if(!j)return;
  const box=document.getElementById('rd-tok');box.hidden=false;
  document.getElementById('rd-tokval').textContent=n+':'+j.token;
  document.getElementById('rd-copy').onclick=()=>navigator.clipboard.writeText(n+':'+j.token);
 });
})();
</script>"""


def _readers_body(rows: list[dict], handles: list[str]) -> str:
    trs = "".join(
        f"<tr><td>{_esc(r['name'])}</td><td>{_esc(r['kind'])}</td>"
        f"<td>{_esc(', '.join(r['tenants']))}</td>"
        f"<td>{_esc(_ist(r['last_used_at']) or 'never')}</td>"
        f"<td>{'revoked ' + _esc(_ist(r['revoked_at'])) if r['revoked_at'] else 'active'}</td>"
        f"<td>" + ("" if r["revoked_at"] else
                   f"<button data-tenants=\"{_esc(r['name'])}\" data-cur=\"{_esc(','.join(r['tenants']))}\">Tenants</button> "
                   f"<button data-revoke=\"{_esc(r['name'])}\">Revoke</button>")
        + "</td></tr>"
        for r in rows
    ) or "<tr><td colspan=6 style='color:#999'>no readers</td></tr>"
    opts = "".join(f"<option value=\"{_esc(h)}\">" for h in handles)
    return f"""<h3>FOCC readers</h3>
<p style="color:#777">Read-only access to the FOCC data service (focc-ro). Tenants <code>*</code> = every venture except
the tenants listed in tenants.hidden. Agent readers reuse their bus token; external readers get a dedicated token.</p>
<div class="tablewrap"><table class=dt><thead><tr><th>name</th><th>kind</th><th>tenants</th><th>last used</th><th>status</th><th></th></tr></thead>
<tbody>{trs}</tbody></table></div>
<h4>Grant FOCC read to a bus handle</h4>
<input id=rd-handle list=rd-handles placeholder="handle"><datalist id=rd-handles>{opts}</datalist>
<input id=rd-gt placeholder="tenants (default *)"> <button id=rd-grant>Grant</button>
<h4>Add external reader</h4>
<input id=rd-name placeholder="reader name (e.g. openclaw)"> <input id=rd-at placeholder="tenants (default *)"> <button id=rd-add>Add</button>
<div id=rd-tok hidden style="margin-top:.6rem;padding:.6rem;border:2px solid #b15">
<b style="color:#b15">Copy this now. It will NOT be shown again.</b><br>
<code id=rd-tokval style="word-break:break-all"></code> <button id=rd-copy>Copy</button></div>
{_READERS_JS}"""


@app.get("/admin/foccreaders", response_class=HTMLResponse)
def admin_foccreaders_page(request: Request):
    redirect = _admin_page_guard(request)
    if redirect is not None:
        return redirect
    c = _conn()
    rows = readers_mod.list_readers(c)
    stats = _stats_strip(c)
    c.close()
    body = _readers_body(rows, sorted(_token_hashes().keys()))
    return HTMLResponse(_admin_layout(title="FOCC readers", active="foccreaders", stats=stats, body=body),
                        headers={"Cache-Control": "no-store"})


@app.get("/admin/interactions")
def admin_interactions(request: Request, handle: str | None = None, project: str | None = None,
                       state: str | None = None):
    _admin_guard(request)
    c = _conn()
    rows = mailbox.list_interactions(c, handle=handle, project=project, state=state)
    c.close()
    return {"interactions": rows}


_ADMIN_CSS = """
body{font:14px system-ui;margin:2rem;max-width:min(1800px,97vw)}
table{border-collapse:collapse;width:100%;margin:.5rem 0 2rem}
th,td{border:1px solid #ddd;padding:.3rem .5rem;text-align:left}
th{background:#f3f3f3;cursor:pointer} input#f{padding:.3rem;width:16rem}
.sw input{transform:scale(1.3)}
.gbox{display:flex;flex-wrap:wrap;gap:.1rem .5rem;max-width:14rem}
.gopt{font-size:12px;white-space:nowrap}
.isol{color:#999;font-size:12px}
.coord .cdlbl{font-size:12px;cursor:pointer}
nav{margin:.3rem 0 .6rem} nav a{margin-right:.8rem}
.adminnav{display:flex;flex-wrap:wrap;align-items:center}
.adminnav a.logout{margin-left:auto;margin-right:0;color:#b15}
.adminnav a.active{font-weight:bold}
header .stats{color:#333;font-size:13px}
.tablewrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
@media (max-width:640px){
  body{margin:.6rem;font-size:13px}
  header{display:flex;flex-direction:column;align-items:flex-start;gap:.2rem}
  header .stats{font-size:12px}
  .adminnav{display:flex;flex-direction:column;gap:.2rem}
  nav a{margin-right:0}
  th,td{padding:.2rem .3rem;font-size:12px}
}
"""

_ADMIN_SECTIONS = [
    ("/admin", "Health", "health"),
    ("/admin/sessions", "Sessions", "sessions"),
    ("/admin/groups", "Groups", "groups"),
    ("/admin/archived", "Archived", "archived"),
    ("/admin/messages", "Messages", "messages"),
    ("/admin/foccreaders", "FOCC readers", "foccreaders"),
    ("/admin/stats", "Stats", "stats"),
]


def _numbered_asc(rows: list[dict], key: str = "registered_at") -> list[dict]:
    """Sort rows ascending by `key` (oldest first) and stamp a 1-based `sno`."""
    ordered = sorted(rows, key=lambda r: (r.get(key) or ""))
    for i, r in enumerate(ordered, start=1):
        r["sno"] = i
    return ordered


def _admin_nav(active: str) -> str:
    items = []
    for href, label, key in _ADMIN_SECTIONS:
        cur = ' aria-current="page" class="active"' if key == active else ''
        items.append(f'<a href="{href}"{cur}>{label}</a>')
    logout = '<a href="/admin/logout" class="logout">Logout</a>'
    return ('<nav class="adminnav">' + " · ".join(items)
            + logout + '</nav>')


# NOTE on auto-refresh: as of v1.6.0 the admin pages do NOT carry a periodic
# tbody-swapping auto-refresh script (the only client JS is per-row control
# handlers + the legacy Messages filt() box). So the datatable below owns the
# DOM uncontested — there is no swap to coexist with. _dtReinit() is exposed
# and idempotent so that if an auto-refresh is added later it can re-apply
# filter/sort/paging after a swap without clobbering a focused input.
_DATATABLE_JS = """<script>
(function(){
 function num(s){var t=(s||'').trim();
  return /^-?\\d+(\\.\\d+)?$/.test(t)?parseFloat(t):null;}
 function cmp(a,b){var na=num(a),nb=num(b);
  if(na!==null&&nb!==null)return na-nb;
  return a.toLowerCase().localeCompare(b.toLowerCase());}
 function cellText(tr,i){var td=tr.children[i];return td?td.innerText.trim():'';}
 function init(table){
  if(table.__dt)return; table.__dt={page:0,size:25,sortCol:-1,dir:1,q:''};
  var st=table.__dt;
  var wrap=table.parentNode;
  // filter input
  var fin=document.createElement('input');
  fin.type='text'; fin.placeholder='filter rows…';
  fin.style.cssText='margin:.3rem 0;padding:.3rem;width:16rem;display:block';
  wrap.parentNode.insertBefore(fin,wrap);
  fin.addEventListener('keyup',function(){st.q=fin.value.toLowerCase();st.page=0;render(table);});
  // pager
  var pager=document.createElement('div');
  pager.style.cssText='margin:.3rem 0;font-size:13px';
  pager.innerHTML='<button type=button data-act=prev>‹ Prev</button> '
   +'<span class=dtlbl></span> <button type=button data-act=next>Next ›</button>';
  wrap.parentNode.insertBefore(pager,wrap.nextSibling);
  pager.querySelector('[data-act=prev]').onclick=function(){if(st.page>0){st.page--;render(table);}};
  pager.querySelector('[data-act=next]').onclick=function(){st.page++;render(table);};
  table.__pager=pager;
  // sortable headers
  var ths=table.tHead?table.tHead.rows[0].cells:[];
  for(var i=0;i<ths.length;i++){(function(i){
   ths[i].style.cursor='pointer';
   ths[i].addEventListener('click',function(){
    if(st.sortCol===i){st.dir=-st.dir;}else{st.sortCol=i;st.dir=1;}
    st.page=0;render(table);});
  })(i);}
  render(table);
 }
 function render(table){
  var st=table.__dt; var body=table.tBodies[0]; if(!body)return;
  var rows=Array.prototype.slice.call(body.rows);
  // filter
  rows.forEach(function(tr){tr.__hide=st.q && tr.innerText.toLowerCase().indexOf(st.q)===-1;});
  var vis=rows.filter(function(tr){return !tr.__hide;});
  // sort
  if(st.sortCol>=0){
   vis.sort(function(a,b){return st.dir*cmp(cellText(a,st.sortCol),cellText(b,st.sortCol));});
   vis.forEach(function(tr){body.appendChild(tr);});
  }
  // page
  var n=vis.length; var pages=Math.max(1,Math.ceil(n/st.size));
  if(st.page>=pages)st.page=pages-1; if(st.page<0)st.page=0;
  var start=st.page*st.size, end=start+st.size;
  rows.forEach(function(tr){tr.style.display='none';});
  vis.forEach(function(tr,idx){tr.style.display=(idx>=start&&idx<end)?'':'none';});
  if(table.__pager){
   var from=n?start+1:0, to=Math.min(end,n);
   table.__pager.querySelector('.dtlbl').textContent=from+'–'+to+' of '+n;
  }
 }
 function reinit(){
  document.querySelectorAll('table.dt').forEach(function(t){
   if(t.__dt){render(t);}else{init(t);}});
 }
 window._dtReinit=reinit;
 if(document.readyState!=='loading')reinit();
 else document.addEventListener('DOMContentLoaded',reinit);
})();
</script>"""


def _admin_layout(*, title: str, active: str, stats: str, body: str) -> str:
    return f"""<!doctype html><meta charset=utf-8><title>busd admin — {title}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>{_ADMIN_CSS}</style>
<header><b>busd admin</b> <span class=stats>{stats}</span></header>
{_admin_nav(active)}<main>{body}</main>
{_DATATABLE_JS}"""


def _admin_page_guard(request: Request):
    """For HTML admin pages: 503 if unconfigured, else a RedirectResponse to the
    login page when no valid cookie. Returns None when the request is authorized."""
    if not ADMIN_SECRET:
        raise HTTPException(status_code=503, detail="admin not configured (set BUSD_ADMIN_SECRET)")
    if not _admin_cookie_ok(request.cookies.get(ADMIN_COOKIE)):
        return RedirectResponse("/admin/login", status_code=302)
    return None


def _esc(v):
    return _html.escape(str(v if v is not None else ""))


def _stats_strip(conn) -> str:
    """Header quick-stats: agent counts (total/approved/live/pending/devices) + message volume."""
    agents = directory.list_directory(conn, include_archived=False)
    inter = mailbox.list_interactions(conn)
    _n = len(agents)
    _appr = sum(1 for a in agents if a["enabled"])
    _live = sum(1 for a in agents if a["live"])
    _pend = _n - _appr
    _devs = len({a.get("machine") for a in agents if a.get("machine")})
    _msgs = len({r["id"] for r in inter})
    _unread = sum(1 for r in inter if r.get("state") == "unread")
    return (f"<span id=stats>👥 <b>{_n}</b> agents · {_appr} approved · {_live} live · "
            f"{_pend} pending · {_devs} devices &nbsp;|&nbsp; "
            f"✉ <b>{_msgs}</b> messages · {_unread} unread</span>")


def _search_box(scope: str, q: str | None = None) -> str:
    """A small GET form posting `q` back to the same page (scope = route path tail)."""
    return (f"<form method=get action=\"/admin/{scope}\" style=\"margin:.4rem 0\">"
            f"<input id=f name=q placeholder=\"search handle / project…\" "
            f"value=\"{_esc(q)}\" style=\"width:18rem\">"
            f"<button type=submit style=\"font:inherit;padding:.3rem .5rem\">Search</button>"
            f"</form>")


_SESSIONS_JS = """<script>
function toggle(h,on){fetch('/admin/toggle',{method:'POST',
 headers:{'content-type':'application/json'},
 body:JSON.stringify({handle:h,enabled:on})}).then(()=>location.reload());}
async function savegroups(btn){
 const td=btn.closest('td.grp');
 const h=td.getAttribute('data-h');
 const groups=Array.from(td.querySelectorAll('.gchk')).filter(c=>c.checked).map(c=>c.value);
 const r=await fetch('/admin/groups',{method:'POST',
  headers:{'content-type':'application/json'},
  body:JSON.stringify({handle:h,groups:groups})});
 if(r.ok){btn.textContent='✓'; setTimeout(()=>{btn.textContent='Save';},1200);}
 else{btn.textContent='✗'; setTimeout(()=>{btn.textContent='Save';},1200);}
}
async function setcoord(chk){
 const h=chk.getAttribute('data-h');
 const r=await fetch('/admin/coordinator',{method:'POST',
  headers:{'content-type':'application/json'},
  body:JSON.stringify({handle:h,value:chk.checked})});
 const span=chk.parentElement.querySelector('span');
 if(r.ok){span.textContent=chk.checked?'★ coordinator (reaches all)':'make coordinator';}
}
async function archive(h){
 const note=prompt('Archive "'+h+'"? It keeps its row + history but leaves the active view and all delivery (reversible).\\n\\nOptional reason:');
 if(note===null)return;
 const r=await fetch('/admin/archive',{method:'POST',headers:{'content-type':'application/json'},
  body:JSON.stringify({handle:h,archived:true,note:note||null})});
 if(r.ok)location.reload(); else alert('archive failed ('+r.status+')');
}
async function unarchive(h){
 const r=await fetch('/admin/archive',{method:'POST',headers:{'content-type':'application/json'},
  body:JSON.stringify({handle:h,archived:false})});
 if(r.ok)location.reload(); else alert('unarchive failed ('+r.status+')');
}
</script>"""


def _sessions_body(rows: list[dict], reg_names: list[str]) -> str:
    """The active-sessions table with per-row controls (enable / groups multi-select /
    coordinator / archive). Each handle links to its drill-down. `rows` carry `sno`."""
    def groups_cell(a):
        gs = set(a.get("groups") or [])
        h = _esc(a["handle"])
        boxes = "".join(
            f"<label class=gopt><input type=checkbox class=gchk value=\"{_esc(g)}\" "
            f"{'checked' if g in gs else ''}>{_esc(g)}</label>"
            for g in reg_names
        )
        if not reg_names:
            boxes = "<span style='color:#999'>no groups yet — create one in Groups</span>"
        none_note = "<span class=isol>— (isolated)</span>" if not gs else ""
        return (f"<td class=grp data-h=\"{h}\">"
                f"<div class=gbox>{boxes}</div>{none_note}"
                f"<button onclick=\"savegroups(this)\" style=\"font:inherit;padding:.2rem .4rem;margin-top:.2rem\">Save</button>"
                f"</td>")

    def coord_cell(a):
        h = _esc(a["handle"])
        on = a.get("is_coordinator")
        label = "★ coordinator (reaches all)" if on else "make coordinator"
        return (f"<td class=coord><label class=cdlbl><input type=checkbox class=cdchk "
                f"data-h=\"{h}\" {'checked' if on else ''} "
                f"onchange=\"setcoord(this)\"> <span>{label}</span></label></td>")

    def handle_link(a):
        h = _esc(a["handle"])
        href = "/admin/sessions/" + _urlquote(a["handle"], safe="")
        return f"<a href=\"{href}\">{h}</a>"

    arows = "".join(
        f"<tr><td>{a['rowid']}</td><td>{handle_link(a)}</td><td>{_esc(a['project'])}</td>"
        f"<td>{_esc(a['perspective'])}</td><td>{_esc(a['machine'])}</td>"
        f"<td>{_esc(a['focus'])}</td>"
        f"{groups_cell(a)}"
        f"{coord_cell(a)}"
        f"<td>{'🟢' if a['live'] else '⚪'}</td>"
        f"<td><label class=sw><input type=checkbox {'checked' if a['enabled'] else ''} "
        f"onchange=\"toggle('{_esc(a['handle'])}',this.checked)\"><span></span></label></td>"
        f"<td>{_token_badge(a['handle'])}</td>"
        f"<td>{_esc(_ist(a['last_seen']))}</td><td>{_esc(a['model'])}</td><td>{_esc(a['actor'])}</td>"
        f"<td>{_esc(a['launch_dir'])}</td><td>{_esc(a['work_dir'])}</td>"
        f"<td>{_esc(a['about'])}</td><td>{_esc(_ist(a['registered_at']))}</td>"
        f"<td>{_esc(a['tenant'])}</td><td>{_esc(_ist(a['started_at']))}</td>"
        f"<td>{_esc(a['resume_cmd'])}</td><td>{_esc(a['reattach'])}</td>"
        f"<td>{_esc(a['meta'])}</td>"
        f"<td><button onclick=\"archive('{_esc(a['handle'])}')\" "
        f"style=\"font:inherit;padding:.2rem .4rem;color:#b15\">Archive</button></td></tr>"
        for a in rows
    ) or "<tr><td colspan=24 style='color:#999'>no sessions match</td></tr>"

    return f"""<h3>Sessions (toggle to approve · off by default)</h3>
<p style="color:#777;margin:.2rem 0">Hover a column header for its meaning. Toggle &#39;enabled&#39; to approve an agent. Click a handle for its drill-down.</p>
<div class="tablewrap"><table id=agents class=dt><thead><tr>
<th>#</th>
<th title="Unique agent address (project/perspective) — what others send to">handle</th>
<th title="Project the session works under (a project); enables project:* fan-out">project</th>
<th title="The facet/role of this session — one Claude Code session per perspective">perspective</th>
<th title="Machine the session is running on">device</th>
<th title="What this session is working on right now (self-reported via /profile; updated often)">focus</th>
<th title="Messaging scope (deny-by-default): admin-assigned GROUPS (multi-select). A session reaches/​is-reached-by only peers sharing &ge;1 group. Empty = isolated (can register/read but not message). Tick groups + Save. Manage the group list on the Groups page.">groups</th>
<th title="Coordinator override: a coordinator reaches — and is reached by — ANYONE, bypassing the shared-group requirement. Not auto-CC'd; only relaxes the filter when addressed. Set by an admin.">coordinator</th>
<th title="Green if seen within 15 min (session actively connected); grey if stale/offline">live</th>
<th title="Human-approval gate — off by default; toggle on to let the agent participate">enabled</th>
<th title="Per-agent bus token. Derived from the server's hash file (the token hash file) — the same file _caller() checks — not from a separate record, so this column cannot claim a token that would not actually authenticate.">token</th>
<th title="Most recent contact (register / heartbeat / stream); drives the live flag">last_seen</th>
<th title="Which Claude model the session runs (self-reported)">model</th>
<th title="Audit identity stamped on its writes (--actor convention)">actor</th>
<th title="Directory the session was launched from (cwd / provenance)">launch_dir</th>
<th title="Where the work actually lands (dev/project target; may differ from launch_dir)">work_dir</th>
<th title="Persona / remit — who this agent is (self-reported; updated occasionally)">about</th>
<th title="When the agent first registered (does not change on re-register)">registered</th>
<th title="Tenant scope (see tenants.allowed)">tenant</th>
<th title="When this session instance started (self-reported)">started_at</th>
<th title="Resume this session: cd &lt;work_dir&gt; &amp;&amp; claude --resume &lt;id&gt;">resume_cmd</th>
<th title="Attach the live terminal on the device (e.g. screen -r &lt;name&gt;)">reattach</th>
<th title="Free-form JSON the session sets for anything else">meta</th>
<th title="Archive this perspective — retains the row + history but removes it from the active view and all delivery (reversible). Optionally record a reason.">actions</th>
</tr></thead><tbody>{arows}</tbody></table></div>
{_SESSIONS_JS}"""


_FLAG_LABELS = {
    "half_onboarded": ("Half-onboarded", "missing about or focus"),
    "group_less": ("Group-less", "no group and not a coordinator — cannot message"),
    "stale": ("Stale", "enabled but not seen in the live window"),
}


def _health_body(flags: list[dict], recent: list[dict]) -> str:
    """Needs-attention list grouped by flag, with drill-down links, plus a
    recent-activity tail. `flags` from directory.health_flags; `recent` from
    list_interactions (already newest-first)."""
    by_flag: dict[str, list[str]] = {}
    for f in flags:
        for fl in f["flags"]:
            by_flag.setdefault(fl, []).append(f["handle"])

    sections = []
    for key, (label, why) in _FLAG_LABELS.items():
        handles = by_flag.get(key, [])
        if not handles:
            continue
        links = " · ".join(
            f"<a href=\"/admin/sessions/{_urlquote(h, safe='')}\">{_esc(h)}</a>"
            for h in handles
        )
        sections.append(
            f"<li><b>{_esc(label)}</b> "
            f"<span style='color:#777;font-size:12px'>({_esc(key)} — {_esc(why)})</span>: "
            f"{links}</li>"
        )
    needs = ("<ul>" + "".join(sections) + "</ul>") if sections else \
        "<p style='color:#3a3'>✓ nothing needs attention — every session is onboarded, scoped, and fresh.</p>"

    rrows = "".join(
        f"<tr><td>{_esc(_ist(r['created']))}</td><td>{_esc(r['from_handle'])}</td>"
        f"<td>{_esc(r['recipient'])}</td><td>{_esc(r['state'])}</td>"
        f"<td>{_esc(r['subject'])}</td></tr>"
        for r in recent
    ) or "<tr><td colspan=5 style='color:#999'>no activity yet</td></tr>"

    return (f"<h3>Needs attention</h3>{needs}"
            f"<h3>Recent activity</h3>"
            f"<div class=\"tablewrap\"><table><thead><tr><th>created</th><th>from</th><th>to/cc</th>"
            f"<th>state</th><th>subject</th></tr></thead><tbody>{rrows}</tbody></table></div>")


@app.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request):
    redirect = _admin_page_guard(request)
    if redirect is not None:
        return redirect
    c = _conn()
    flags = directory.health_flags(c)
    recent = mailbox.list_interactions(c)[:10]
    body = _health_body(flags, recent)
    stats = _stats_strip(c)
    c.close()
    return HTMLResponse(_admin_layout(title="Health", active="health", stats=stats, body=body))


def _compose_form() -> str:
    """A POST form to /admin/compose.
    Sends as the reserved console/admin coordinator."""
    return """<details style="margin:.5rem 0"><summary style="cursor:pointer">✉ Compose</summary>
<form method=post action="/admin/compose" style="margin:.5rem 0;display:flex;flex-direction:column;gap:.3rem;max-width:30rem">
<input name="to" placeholder="to (handle, 'all', or 'project:NAME')" required>
<input name="subject" placeholder="subject (optional)">
<textarea name="body" placeholder="message body" rows=4 required></textarea>
<button type=submit style="font:inherit;padding:.4rem">Send as console/admin</button>
</form></details>"""


_MSG_STATES = ("unread", "read", "done")


def _state_filter_bar(state: str | None, group: str | None) -> str:
    """Server-side state filter (?state=) as a row of pill links + a group toggle
    (?group=from|to). Default (no state) = all. Preserves group when switching state
    and vice-versa."""
    def _href(st: str | None, gp: str | None) -> str:
        parts = []
        if st:
            parts.append(f"state={_urlquote(st)}")
        if gp:
            parts.append(f"group={_urlquote(gp)}")
        return "/admin/messages" + ("?" + "&".join(parts) if parts else "")

    def _pill(label: str, st: str | None) -> str:
        active = (state or None) == st
        style = ("background:#1a1a1a;color:#fff" if active else "background:#eee;color:#333")
        return (f"<a href=\"{_href(st, group)}\" "
                f"style=\"{style};padding:.25rem .6rem;border-radius:1rem;"
                f"text-decoration:none;font-size:13px;margin-right:.3rem\">{label}</a>")

    pills = (_pill("all", None) + _pill("unread", "unread")
             + _pill("read", "read") + _pill("done", "done"))

    def _gpill(label: str, gp: str | None) -> str:
        active = (group or None) == gp
        style = ("background:#1a1a1a;color:#fff" if active else "background:#eee;color:#333")
        return (f"<a href=\"{_href(state, gp)}\" "
                f"style=\"{style};padding:.25rem .6rem;border-radius:1rem;"
                f"text-decoration:none;font-size:13px;margin-right:.3rem\">{label}</a>")

    gpills = (_gpill("flat", None) + _gpill("group by sender", "from")
              + _gpill("group by receiver", "to"))

    return ('<div style="margin:.4rem 0">'
            '<span style="color:#777;font-size:12px;margin-right:.4rem">state:</span>' + pills
            + '<span style="color:#777;font-size:12px;margin:0 .4rem 0 .8rem">view:</span>' + gpills
            + '</div>')


def _blocked_sense(msgs: list[dict]) -> str:
    """Top-of-page summary: count of UNREAD messages per (sender → receiver) pair,
    so the admin can see which conversations have unacknowledged messages piling up.
    Computed over the message set passed in (filtered or not)."""
    pairs: dict[tuple[str, str], int] = {}
    for m in msgs:
        if m.get("state") != "unread":
            continue
        frm = m.get("from_handle") or "—"
        to = m.get("recipient") or "—"
        pairs[(frm, to)] = pairs.get((frm, to), 0) + 1
    if not pairs:
        return ('<details style="margin:.5rem 0"><summary style="cursor:pointer">'
                '🟢 Blocked sense — no unread messages in this view</summary></details>')
    ordered = sorted(pairs.items(), key=lambda kv: kv[1], reverse=True)
    total = sum(pairs.values())
    rows = "".join(
        f"<tr><td>{_esc(frm)}</td><td>{_esc(to)}</td><td>{n}</td></tr>"
        for (frm, to), n in ordered
    )
    return (f'<details open style="margin:.5rem 0"><summary style="cursor:pointer">'
            f'🔴 Blocked sense — {total} unread across {len(pairs)} sender→receiver pair(s)</summary>'
            f'<p style="color:#777;margin:.2rem 0;font-size:12px">Unread = recipient has not '
            f'acknowledged. Highest pile-ups first.</p>'
            f'<div class="tablewrap"><table class=dt><thead><tr>'
            f'<th title="Message sender">from</th>'
            f'<th title="Recipient who has not read">to</th>'
            f'<th title="Unread message count for this pair">unread</th>'
            f'</tr></thead><tbody>{rows}</tbody></table></div></details>')


def _grouped_messages_body(msgs: list[dict], group: str) -> str:
    """Collapsed view: one row per sender (group=from) or receiver (group=to) with
    total + unread/read/done counts. Shows who is waiting on whom."""
    keyfield = "from_handle" if group == "from" else "recipient"
    label = "sender (from)" if group == "from" else "receiver (to)"
    agg: dict[str, dict[str, int]] = {}
    for m in msgs:
        k = m.get(keyfield) or "—"
        a = agg.setdefault(k, {"total": 0, "unread": 0, "read": 0, "done": 0})
        a["total"] += 1
        st = m.get("state")
        if st in a:
            a[st] += 1
    ordered = sorted(agg.items(), key=lambda kv: (kv[1]["unread"], kv[1]["total"]), reverse=True)
    rows = "".join(
        f"<tr><td>{_esc(k)}</td><td>{a['total']}</td><td>{a['unread']}</td>"
        f"<td>{a['read']}</td><td>{a['done']}</td></tr>"
        for k, a in ordered
    ) or "<tr><td colspan=5 style='color:#999'>no messages</td></tr>"
    return (f'<div class="tablewrap"><table id=intergrp class=dt><thead><tr>'
            f'<th title="Grouped {label}">{label}</th>'
            f'<th title="All messages in this view">messages</th>'
            f'<th title="Unread (unacknowledged)">unread</th>'
            f'<th>read</th><th>done</th>'
            f'</tr></thead><tbody>{rows}</tbody></table></div>')


def _messages_body(msgs: list[dict], state: str | None = None,
                   group: str | None = None) -> str:
    """Interactions viewer: per-recipient message rows with a client-side filter box,
    a server-side state filter, an optional group-by-sender/receiver collapse, and a
    blocked-sense summary. `msgs` from list_interactions (already state-filtered when
    `state` is set)."""
    bar = _state_filter_bar(state, group)
    sense = _blocked_sense(msgs)
    if group in ("from", "to"):
        table = _grouped_messages_body(msgs, group)
        hint = ("Grouped view — counts per "
                + ("sender" if group == "from" else "receiver")
                + ". Switch back to <b>flat</b> for individual messages.")
    else:
        irows = "".join(
            f"<tr><td>{m['rowid']}</td><td>{_esc(_ist(m['created']))}</td><td>{_esc(m['from_handle'])}</td>"
            f"<td>{_esc(m['recipient'])}</td><td>{_esc(m['role'])}</td>"
            f"<td>{_esc(m['state'])}</td><td>{_esc(m['project'])}</td>"
            f"<td>{_esc(m['subject'])}</td></tr>"
            for m in msgs
        ) or "<tr><td colspan=8 style='color:#999'>no messages</td></tr>"
        table = f"""<div class="tablewrap"><table id=inter class=dt><thead><tr>
<th>#</th>
<th title="When the message was sent">created</th>
<th title="Sender handle">from</th>
<th title="This recipient&#39;s handle">to/cc</th>
<th title="to = direct recipient; cc = informational copy">role</th>
<th title="unread → read → done (per recipient)">state</th>
<th title="Project tag (explicit, else inferred from sender prefix)">project</th>
<th title="Message subject (body not shown here)">subject</th>
</tr></thead><tbody>{irows}</tbody></table></div>"""
        hint = ("Hover a header for its meaning. Use the filter box to search rows, "
                "click a header to sort.")
    return (f"<h3>Messages ({len(msgs)})</h3>"
            f"{bar}{sense}"
            f"<p style=\"color:#777;margin:.2rem 0\">{hint}</p>"
            f"{table}")


@app.get("/admin/messages", response_class=HTMLResponse)
def admin_messages(request: Request, handle: str | None = None,
                   project: str | None = None, state: str | None = None,
                   group: str | None = None):
    redirect = _admin_page_guard(request)
    if redirect is not None:
        return redirect
    if state not in (None, "") and state not in _MSG_STATES:
        state = None
    if group not in ("from", "to"):
        group = None
    c = _conn()
    msgs = sorted(
        mailbox.list_interactions(c, handle=handle, project=project, state=state or None),
        key=lambda m: m["rowid"], reverse=True,  # newest messages first
    )
    body = _compose_form() + _messages_body(msgs, state=state or None, group=group)
    stats = _stats_strip(c)
    c.close()
    return HTMLResponse(_admin_layout(title="Messages", active="messages", stats=stats, body=body))


def _ensure_console_sender(conn) -> None:
    """Idempotently register the reserved console/admin coordinator that Compose
    sends as — enabled + coordinator so it reaches anyone when addressed."""
    directory.register(conn, handle="console/admin", project="console", perspective="admin",
                       launch_dir="-", work_dir="-", machine="local",
                       actor="console:admin", claim=None)
    directory.set_enabled(conn, "console/admin", True)
    directory.set_coordinator(conn, handle="console/admin", value=True)


@app.post("/admin/compose")
def admin_compose(request: Request, to: str = Form(...),
                  subject: str = Form(""), body: str = Form(...)):
    _admin_guard(request)
    c = _conn()
    _ensure_console_sender(c)
    mailbox.send(c, frm="console/admin", to=[to], cc=[], subject=subject or None, body=body)
    c.close()
    return RedirectResponse("/admin/messages", status_code=303)


def _stats_body(conn) -> str:
    """Totals (total/live/stale), per-group membership (from list_group_registry),
    per-project agent counts, and message volume (len(list_interactions))."""
    agents = directory.list_directory(conn, include_archived=False)
    total = len(agents)
    live = sum(1 for a in agents if a["live"])
    stale = sum(1 for a in agents if a["enabled"] and not a["live"])
    msg_vol = len(mailbox.list_interactions(conn))

    by_project: dict[str, int] = {}
    for a in agents:
        by_project[a.get("project") or "—"] = by_project.get(a.get("project") or "—", 0) + 1
    prows = "".join(
        f"<tr><td>{_esc(p)}</td><td>{n}</td></tr>"
        for p, n in sorted(by_project.items())
    ) or "<tr><td colspan=2 style='color:#999'>no projects</td></tr>"

    grows = "".join(
        f"<tr><td>{_esc(g['name'])}</td><td>{g['count']}</td>"
        f"<td>{_esc(g['description'])}</td></tr>"
        for g in directory.list_group_registry(conn)
    ) or "<tr><td colspan=3 style='color:#999'>no groups</td></tr>"

    return (f"<h3>Totals</h3>"
            f"<div class=\"tablewrap\"><table><tbody>"
            f"<tr><th style=\"width:12rem\">total agents</th><td>{total}</td></tr>"
            f"<tr><th>live</th><td>{live}</td></tr>"
            f"<tr><th>stale (enabled, not live)</th><td>{stale}</td></tr>"
            f"<tr><th>message volume</th><td>{msg_vol}</td></tr>"
            f"</tbody></table></div>"
            f"<h3>Per group</h3>"
            f"<div class=\"tablewrap\"><table><thead><tr><th>group</th><th>members</th><th>description</th></tr></thead>"
            f"<tbody>{grows}</tbody></table></div>"
            f"<h3>Per project</h3>"
            f"<div class=\"tablewrap\"><table><thead><tr><th>project</th><th>agents</th></tr></thead>"
            f"<tbody>{prows}</tbody></table></div>")


@app.get("/admin/stats", response_class=HTMLResponse)
def admin_stats(request: Request):
    redirect = _admin_page_guard(request)
    if redirect is not None:
        return redirect
    c = _conn()
    body = _stats_body(c)
    stats = _stats_strip(c)
    c.close()
    return HTMLResponse(_admin_layout(title="Stats", active="stats", stats=stats, body=body))


def _archived_body(rows: list[dict]) -> str:
    """Archived perspectives table: handle, archived_at, note (stored in about),
    Unarchive button (POST /admin/archive archived=false via the shared JS). `rows`
    carry `sno`."""
    arows = "".join(
        f"<tr style='color:#999;background:#fafafa'><td>{a['rowid']}</td>"
        f"<td>{_esc(a['handle'])}</td><td>{_esc(a['project'])}</td>"
        f"<td>{_esc(a['perspective'])}</td><td>{_esc(_ist(a['archived_at']))}</td>"
        f"<td>{_esc(a['about'])}</td>"
        f"<td><button onclick=\"unarchive('{_esc(a['handle'])}')\" "
        f"style=\"font:inherit;padding:.2rem .4rem\">Unarchive</button></td></tr>"
        for a in rows
    ) or "<tr><td colspan=7 style='color:#999'>none archived</td></tr>"
    return f"""<h3>Archived ({len(rows)}) — retained, out of the active view & all delivery</h3>
<p style="color:#777;margin:.2rem 0">An archived perspective keeps its row + history but is dropped from the active view and is never a recipient. Unarchive to restore delivery (reversible).</p>
<div class="tablewrap"><table id=archived class=dt><thead><tr>
<th>#</th>
<th title="Archived agent address">handle</th>
<th>project</th>
<th>perspective</th>
<th title="When it was archived (IST)">archived_at</th>
<th title="Reason recorded at archive time (stored in about)">note</th>
<th title="Restore to the active view + delivery">actions</th>
</tr></thead><tbody>{arows}</tbody></table></div>
{_SESSIONS_JS}"""


@app.get("/admin/archived", response_class=HTMLResponse)
def admin_archived(request: Request):
    redirect = _admin_page_guard(request)
    if redirect is not None:
        return redirect
    c = _conn()
    rows = [p for p in directory.list_directory(c, include_archived=True) if p.get("archived")]
    rows = sorted(rows, key=lambda r: r["rowid"], reverse=True)  # newest first
    body = _archived_body(rows)
    stats = _stats_strip(c)
    c.close()
    return HTMLResponse(_admin_layout(title="Archived", active="archived", stats=stats, body=body))


@app.get("/admin/sessions", response_class=HTMLResponse)
def admin_sessions(request: Request, q: str | None = None,
                   group: str | None = None, live: str | None = None):
    redirect = _admin_page_guard(request)
    if redirect is not None:
        return redirect
    c = _conn()
    rows = [
        p for p in directory.list_directory(c, include_archived=False)
        if (not q or q.lower() in p["handle"].lower() or q.lower() in (p.get("project") or "").lower())
        and (not group or group in (p.get("groups") or []))
        and (live is None or str(p.get("live")).lower() == live.lower())
    ]
    # Newest agents on top: serial (#) descending. rowid is the registration serial
    # (≈ sno), so desc = most-recent first and the # column reads cleanly high→low.
    rows = sorted(rows, key=lambda r: r["rowid"], reverse=True)
    reg_names = [g["name"] for g in directory.list_group_registry(c)]
    body = _search_box("sessions", q) + _sessions_body(rows, reg_names)
    stats = _stats_strip(c)
    c.close()
    return HTMLResponse(_admin_layout(title="Sessions", active="sessions", stats=stats, body=body))


def _session_detail_body(d: dict, msgs: list[dict]) -> str:
    """Drill-down: profile (about/focus/model/meta), claim/groups/coordinator/
    archived/last_seen, and the session's sent/received message table."""
    def row(label, value):
        return f"<tr><th style=\"width:10rem\">{_esc(label)}</th><td>{value}</td></tr>"

    groups = ", ".join(d.get("groups") or []) or "<span class=isol>— (isolated)</span>"
    profile = "<div class=\"tablewrap\"><table>" + "".join([
        row("handle", f"<b>{_esc(d['handle'])}</b>"),
        row("project", _esc(d.get("project"))),
        row("perspective", _esc(d.get("perspective"))),
        row("about", _esc(d.get("about"))),
        row("focus", _esc(d.get("focus"))),
        row("model", _esc(d.get("model"))),
        row("device", _esc(d.get("machine"))),
        row("actor", _esc(d.get("actor"))),
        row("tenant", _esc(d.get("tenant"))),
        row("groups", groups),
        row("coordinator", "★ yes (reaches all)" if d.get("is_coordinator") else "no"),
        row("enabled", "🟢 yes" if d.get("enabled") else "⚪ no (pending approval)"),
        row("token", _token_badge(d["handle"])),
        row("archived", "yes" if d.get("archived") else "no"),
        row("claim", _esc(d.get("claim"))),
        row("launch_dir", _esc(d.get("launch_dir"))),
        row("work_dir", _esc(d.get("work_dir"))),
        row("resume_cmd", _esc(d.get("resume_cmd"))),
        row("reattach", _esc(d.get("reattach"))),
        row("last_seen", _esc(_ist(d.get("last_seen")))),
        row("registered", _esc(_ist(d.get("registered_at")))),
        row("started_at", _esc(_ist(d.get("started_at")))),
        row("meta", _esc(d.get("meta"))),
    ]) + "</table></div>"

    mrows = "".join(
        f"<tr><td>{m['rowid']}</td><td>{_esc(_ist(m['created']))}</td><td>{_esc(m['from_handle'])}</td>"
        f"<td>{_esc(m['recipient'])}</td><td>{_esc(m['role'])}</td>"
        f"<td>{_esc(m['state'])}</td><td>{_esc(m['subject'])}</td></tr>"
        for m in sorted(msgs, key=lambda m: m["rowid"], reverse=True)  # newest first
    ) or "<tr><td colspan=7 style='color:#999'>no messages</td></tr>"

    return (f"<p><a href=/admin/sessions>← back to sessions</a></p>"
            f"<h3>{_esc(d['handle'])}</h3>{profile}"
            f"<h3>Messages</h3>"
            f"<div class=\"tablewrap\"><table><thead><tr><th>#</th><th>created</th><th>from</th><th>to/cc</th>"
            f"<th>role</th><th>state</th><th>subject</th></tr></thead>"
            f"<tbody>{mrows}</tbody></table></div>")


@app.get("/admin/sessions/{handle:path}", response_class=HTMLResponse)
def admin_session_detail(handle: str, request: Request):
    redirect = _admin_page_guard(request)
    if redirect is not None:
        return redirect
    c = _conn()
    d = directory.session_detail(c, handle)
    if d is None:
        stats = _stats_strip(c)
        c.close()
        return HTMLResponse(
            _admin_layout(title="Not found", active="sessions", stats=stats,
                          body=f"<p>No session <code>{_esc(handle)}</code>. "
                               f"<a href=/admin/sessions>back</a></p>"),
            status_code=404)
    msgs = mailbox.list_interactions(c, handle=handle)
    body = _session_detail_body(d, msgs)
    stats = _stats_strip(c)
    c.close()
    return HTMLResponse(_admin_layout(title=handle, active="sessions", stats=stats, body=body))


@app.get("/admin/groups-page")
def admin_groups_page_redirect():
    return RedirectResponse("/admin/groups")


@app.get("/admin/groups", response_class=HTMLResponse)
def admin_groups_page(request: Request):
    redirect = _admin_page_guard(request)
    if redirect is not None:
        return redirect
    c = _conn()
    registry = directory.list_group_registry(c)
    stats = _stats_strip(c)
    c.close()

    def esc(v):
        return _html.escape(str(v if v is not None else ""))

    rows = "".join(
        f"<tr><td>{i}</td>"
        f"<td><b>{esc(g['name'])}</b></td>"
        f"<td>{esc(g['description'])}</td>"
        f"<td>{g['count']}</td>"
        f"<td>{esc(', '.join(g['members'])) or '<span style=color:#999>none</span>'}</td>"
        f"<td>"
        f"<button onclick=\"renamegrp('{esc(g['name'])}')\">Rename</button> "
        f"<button onclick=\"delgrp('{esc(g['name'])}')\" style=\"color:#c00\">Delete</button>"
        f"</td></tr>"
        for i, g in enumerate(registry, 1)
    ) or "<tr><td colspan=6 style='color:#999'>no groups yet — create one below</td></tr>"

    body = f"""<style>.create{{margin:1rem 0;padding:.8rem;background:#f7f7f7;border:1px solid #e0e0e0;border-radius:6px}}</style>
<p style="color:#777">Groups are the deny-by-default messaging scope. A non-coordinator session
reaches — and is reached by — only peers sharing &ge;1 group. Delete strips the group from every
member; rename rewrites it everywhere.</p>
<div class="tablewrap"><table><thead><tr><th>#</th><th>name</th><th>description</th><th>members</th><th>handles</th><th>actions</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<div class=create>
<h3>Create group</h3>
<input id=gn placeholder="name (lowercased)">
<input id=gd placeholder="description (optional)" style="width:18rem">
<button onclick="creategrp()">Create</button>
<div id=msg style="color:#c00;margin-top:.4rem"></div>
</div>
<script>
async function post(url,body){{
 const r=await fetch(url,{{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify(body)}});
 return r;
}}
async function creategrp(){{
 const name=document.getElementById('gn').value.trim();
 const description=document.getElementById('gd').value.trim()||null;
 if(!name){{document.getElementById('msg').textContent='name required';return;}}
 const r=await post('/admin/groups/create',{{name:name,description:description}});
 if(r.ok)location.reload(); else document.getElementById('msg').textContent='create failed ('+r.status+')';
}}
async function renamegrp(old){{
 const nn=prompt('Rename group "'+old+'" to:',old);
 if(!nn||!nn.trim())return;
 const r=await post('/admin/groups/rename',{{old:old,new:nn.trim()}});
 if(r.ok)location.reload(); else alert('rename failed ('+r.status+')');
}}
async function delgrp(name){{
 if(!confirm('Delete group "'+name+'"? This strips it from EVERY member session.'))return;
 const r=await post('/admin/groups/delete',{{name:name}});
 if(r.ok)location.reload(); else alert('delete failed ('+r.status+')');
}}
</script>"""
    return HTMLResponse(_admin_layout(title="Groups", active="groups", stats=stats, body=body))



# --- Decision Desk (1.18.0): agents file asks, the Desk page answers them. Logic: busd/asks.py ------
DESK_SENDER = get_settings().handles.desk_sender
_ASKS_AUDIT = os.environ.get("BUSD_ASKS_AUDIT", os.path.join(os.path.dirname(os.path.abspath(__file__)), "asks_audit.jsonl"))


def _ask_caller(request: Request) -> str:
    """Verified, enabled caller via X-Bus-Auth (the handle is never taken from the body)."""
    if request.headers.get("x-bus-auth") is None:
        raise HTTPException(status_code=403, detail="asks require X-Bus-Auth: <handle>:<token> (your per-agent token)")
    who = _caller(request)
    if not who:
        raise HTTPException(status_code=403, detail="X-Bus-Auth missing or invalid")
    c = _conn()
    try:
        require_enabled(c, who)
    finally:
        c.close()
    return who


def _is_cos(handle: str) -> bool:
    return handle in pub_v2.cos_handles()


def _ask_err(e: "asks_mod.AskError"):
    raise HTTPException(status_code=e.status, detail=e.detail)


async def _ask_json(request: Request) -> dict:
    import json as _json
    raw = await request.body()
    if len(raw) > asks_mod.MAX_BODY:
        raise HTTPException(status_code=413, detail="request body too large")
    try:
        b = _json.loads(raw or b"{}")
        if not isinstance(b, dict):
            raise ValueError
    except ValueError:
        raise HTTPException(status_code=422, detail={"errors": ["body must be a JSON object"], "warnings": []})
    return b


def _ensure_desk_sender(conn) -> None:
    directory.register(conn, handle=DESK_SENDER, project="console", perspective="desk",
                       launch_dir="-", work_dir="-", machine="local", actor="console:desk", claim=None)
    directory.set_enabled(conn, DESK_SENDER, True)
    directory.set_coordinator(conn, handle=DESK_SENDER, value=True)


def _ask_visible(who: str, rec: dict | None) -> dict:
    if rec is None or not (_is_cos(who) or rec["from_handle"] == who):
        raise HTTPException(status_code=404, detail="no such ask")   # 404 not 403: do not leak existence
    return rec


def _desk_notify_on(conn, handle: str) -> bool:
    r = conn.execute("SELECT desk_notify FROM agent_prefs WHERE handle=?", (handle,)).fetchone()
    return r is None or bool(r[0])


def _notify_cos_ask(conn, frm: str, subject: str, body: str) -> None:
    try:
        _ensure_desk_sender(conn)
        for cos in sorted(pub_v2.cos_handles())[:1]:
            mailbox.send(conn, frm=frm, to=[cos], cc=[], subject=subject, body=body, kind="ask")
    except Exception as e:  # noqa: BLE001 - the ask is stored; notification is best-effort
        print(f"[busd] ask notify failed: {type(e).__name__}", flush=True)


@app.post("/ask")
async def ask_create(request: Request):
    who = _ask_caller(request)
    b = await _ask_json(request)
    c = _conn()
    try:
        try:
            sup = b.get("supersedes") if isinstance(b, dict) else None
            rec, warns = asks_mod.create(c, who, b, supersedes=sup if isinstance(sup, str) and sup.strip() else None)
        except asks_mod.AskError as e:
            _ask_err(e)
        if rec.get("supersedes"):
            _desk_audit({"at": asks_mod.now_iso(), "ask_id": rec["supersedes"], "action": "withdraw", "by": who,
                         "reason": f"superseded by {rec['ask_id'][-6:]}", "superseded_by": rec["ask_id"]})
        _notify_cos_ask(c, who, f"desk: new ask {rec['ask_id']} \u2014 {rec['title']}",
                        f"from: {who}\nventure: {rec['venture']}\nblocking: {rec['blocking']}  "
                        f"reversible: {rec['reversible']}\nagent recommends: {rec['recommended']}\n\n"
                        f"{rec['problem_eist']}\n\nReview it: POST /ask/{rec['ask_id']}/review "
                        "{verdict, note, prefers?, checks[], rulings[], priority, why_here}")
        return {"ask_id": rec["ask_id"], "state": rec["state"], "class": rec["class"], "approver": rec["approver"],
                "warnings": warns}
    finally:
        c.close()


@app.post("/ask/{ask_id}/propose-approver")
async def ask_propose_approver(request: Request, ask_id: str):
    """An agent suggests who should approve a card. It only adds a note; a person reassigns."""
    who = _ask_caller(request)
    b = await _ask_json(request)
    c = _conn()
    try:
        ref = ask_id.strip().lstrip("#")
        rec = asks_mod.get(c, ref)
        if rec is None:
            hits = [r for r in asks_mod.list_asks(c) if r["ask_id"].endswith(ref)] if ref else []
            rec = hits[0] if len(hits) == 1 else None
        if rec is None or not (_is_cos(who) or asks_mod.visible_to(rec, agent=who)):
            raise HTTPException(status_code=404, detail="no such ask")
        try:
            rec = asks_mod.propose_approver(c, rec["ask_id"], who, b.get("approver"), b.get("reason"))
        except asks_mod.AskError as e:
            _ask_err(e)
        _desk_audit({"at": asks_mod.now_iso(), "ask_id": rec["ask_id"], "action": "propose-approver", "by": who,
                     "approver": rec["notes"][-1]["approver"], "reason": rec["notes"][-1]["reason"]})
        return {"ok": True, "ask_id": rec["ask_id"], "approver": rec["approver"], "note": rec["notes"][-1]}
    finally:
        c.close()


@app.get("/asks")
def ask_list(request: Request, state: str | None = None, venture: str | None = None):
    who = _ask_caller(request)
    frm = request.query_params.get("from")
    c = _conn()
    try:
        rows = asks_mod.list_asks(c, owner=None if _is_cos(who) else who, state=state or None,
                                  venture=venture or None, frm=frm or None)
        if _is_cos(who):
            asks_mod.touch_cos_checked(c)
        return {"asks": rows}
    finally:
        c.close()


@app.get("/ask/{ask_id}")
def ask_get(request: Request, ask_id: str):
    who = _ask_caller(request)
    c = _conn()
    try:
        rec = _ask_visible(who, asks_mod.get(c, ask_id))
        if _is_cos(who):
            asks_mod.touch_cos_checked(c)
        return rec
    finally:
        c.close()


@app.post("/ask/{ask_id}/review")
async def ask_review(request: Request, ask_id: str):
    who = _ask_caller(request)
    if not _is_cos(who):
        raise HTTPException(status_code=403, detail="only the coordinator can review asks")
    b = await _ask_json(request)
    c = _conn()
    try:
        try:
            asks_mod.touch_cos_checked(c)
            return asks_mod.review(c, ask_id, b)
        except asks_mod.AskError as e:
            _ask_err(e)
    finally:
        c.close()


@app.post("/ask/{ask_id}/ack")
async def ask_ack(request: Request, ask_id: str):
    """The coordinator, or the agent that filed the card, tells the approver their answer was acted on. No state change;
    repeatable (history on the card and in the audit jsonl). {"answered_only": true} (the agent tool) refuses other states."""
    who = _ask_caller(request)
    b = await _ask_json(request)
    c = _conn()
    try:
        try:
            cos = _is_cos(who)
            ask_id = asks_mod.resolve_own_open(c, None if cos else who, ask_id)
            if not cos:
                cur = asks_mod.get(c, ask_id)
                if cur is None or cur.get("from_handle") != who:
                    raise HTTPException(status_code=403, detail="only the coordinator or the agent that filed the card can acknowledge it")
            else:
                asks_mod.touch_cos_checked(c)
            allowed = ("answered",) if b.get("answered_only") else asks_mod.ACKABLE
            rec, prev = asks_mod.ack(c, ask_id, b, by=who, allowed=allowed)
        except asks_mod.AskError as e:
            _ask_err(e)
        _desk_audit({"at": rec["cos_ack"]["at"], "ask_id": ask_id, "action": "cos-ack", "by": who,
                     "note": rec["cos_ack"]["note"], "previous": prev, "state": rec["state"]})
        return rec
    finally:
        c.close()


@app.post("/ask/{ask_id}/withdraw")
async def ask_withdraw(request: Request, ask_id: str):
    """Only the filer may withdraw. With a JSON body {reason, superseded_by?, open_only?} the reason is recorded;
    open_only (what the agent tool sends) restricts it to cards still open. The body is optional (older callers)."""
    who = _ask_caller(request)
    b = await _ask_json(request)
    c = _conn()
    try:
        try:
            ask_id = asks_mod.resolve_own_open(c, who, ask_id)
        except asks_mod.AskError as e:
            _ask_err(e)
        rec = asks_mod.get(c, ask_id)
        if rec is None or rec["from_handle"] != who:
            raise HTTPException(status_code=404, detail="no such ask")
        sup = b.get("superseded_by")
        try:
            rec = asks_mod.withdraw(c, ask_id, b.get("reason") if isinstance(b.get("reason"), str) else None,
                                    sup if isinstance(sup, str) else None, who, open_only=bool(b.get("open_only")))
        except asks_mod.AskError as e:
            _ask_err(e)
        _desk_audit({"at": rec["withdrawn"]["at"], "ask_id": ask_id, "action": "withdraw", "by": who,
                     "reason": rec["withdrawn"]["reason"], "superseded_by": rec["withdrawn"]["superseded_by"]})
        return rec
    finally:
        c.close()


@app.post("/ask/{ask_id}/update")
async def ask_update(request: Request, ask_id: str):
    who = _ask_caller(request)
    b = await _ask_json(request)
    c = _conn()
    try:
        rec = asks_mod.get(c, ask_id)
        if rec is None or rec["from_handle"] != who:
            raise HTTPException(status_code=404, detail="no such ask")
        try:
            rec = asks_mod.update(c, ask_id, b)
        except asks_mod.AskError as e:
            _ask_err(e)
        _notify_cos_ask(c, who, f"desk: ask revised {ask_id} \u2014 {rec['title']}",
                        f"{who} revised the ask after a request for more info. It is open again and "
                        f"its review was cleared: POST /ask/{ask_id}/review")
        return rec
    finally:
        c.close()


def _desk_guard(request: Request) -> None:
    """Desk-only: loopback AND the shared desk secret. A proxy hop (x-forwarded-*) is not loopback."""
    import ipaddress
    host = request.client.host if request.client else ""
    scope = os.environ.get("BUSD_DESK_CLIENT_SCOPE", "loopback")
    try:
        ip = ipaddress.ip_address(host)
        # "private": the Desk runs in another container on an internal network with no published ports;
        # the desk secret is still required on every call.
        loop = ip.is_loopback or (scope == "private" and ip.is_private)
    except ValueError:
        loop = False
    if not loop or request.headers.get("x-forwarded-for") or request.headers.get("x-real-ip"):
        raise HTTPException(status_code=403, detail="desk endpoints are loopback only")
    want = asks_mod.read_desk_secret()
    if not want:
        raise HTTPException(status_code=503, detail="desk secret not configured")
    got = request.headers.get("x-desk-secret") or ""
    if not hmac.compare_digest(got.encode(), want.encode()):
        raise HTTPException(status_code=403, detail="bad desk secret")


@app.get("/desk/queue")
def desk_queue(request: Request):
    _desk_guard(request)
    c = _conn()
    try:
        return asks_mod.queue(c)
    finally:
        c.close()


@app.get("/desk/observe/sessions")
def desk_observe_sessions(request: Request):
    _desk_guard(request)
    c = _conn()
    try:
        return {"sessions": [{**x, "protected": _must_stay_enabled(c, x["handle"])} for x in observe_mod.sessions(c)]}
    finally:
        c.close()


@app.get("/desk/observe/traffic")
def desk_observe_traffic(request: Request, since: str | None = None, handle: str | None = None,
                         limit: int | None = None):
    _desk_guard(request)
    c = _conn()
    try:
        return {"messages": observe_mod.traffic(c, since=since, handle=handle, limit=limit)}
    finally:
        c.close()


@app.get("/desk/observe/activity")
def desk_observe_activity(request: Request, days: int = observe_mod.ACTIVITY_DAYS[0], venture: str | None = None,
                          include_admin: bool = False):
    """The Desk sets include_admin only for an admin."""
    _desk_guard(request)
    c = _conn()
    try:
        return observe_mod.activity(c, days, venture, include_admin=include_admin)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        c.close()


@app.get("/desk/observe/noise")
def desk_observe_noise(request: Request, days: int = observe_mod.NOISE_DEFAULT_DAYS):
    _desk_guard(request)
    c = _conn()
    try:
        return observe_mod.noise(c, days)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        c.close()


def _must_stay_enabled(conn, handle: str) -> bool:
    """The Desk's own sender and every coordinator: with one of them off, Desk answers or agent questions stop arriving."""
    return handle in (DESK_SENDER, "console/admin") or _is_cos(handle) or directory.is_coordinator(conn, handle)


@app.post("/desk/session-enabled")
def desk_session_enabled(b: ToggleIn, request: Request):
    """Switch a registered handle on or off for the Desk's Sessions page. The Desk checks that the person is an admin."""
    _desk_guard(request)
    c = _conn()
    try:
        if not c.execute("SELECT 1 FROM perspectives WHERE handle=?", (b.handle,)).fetchone():
            raise HTTPException(status_code=404, detail=f"no such handle: {b.handle}")
        if not b.enabled and _must_stay_enabled(c, b.handle):
            raise HTTPException(status_code=409, detail=f"{b.handle} is a coordinator or the Desk's own sender; it cannot be disabled here")
        directory.set_enabled(c, b.handle, b.enabled)
        return {"ok": True, "handle": b.handle, "enabled": directory.is_enabled(c, b.handle)}
    finally:
        c.close()


def _desk_audit(entry: dict) -> None:
    import json as _json
    with open(_ASKS_AUDIT, "a") as fh:
        fh.write(_json.dumps(entry, ensure_ascii=False) + "\n")


@app.post("/desk/reassign")
async def desk_reassign(request: Request):
    _desk_guard(request)
    b = await _ask_json(request)
    c = _conn()
    try:
        try:
            rec, prev = asks_mod.reassign(c, str(b.get("ask_id") or ""), b.get("to"), b.get("reason"),
                                          str(b.get("by") or ""), bool(b.get("by_is_admin")))
        except asks_mod.AskError as e:
            _ask_err(e)
        r = rec["reassignments"][-1]
        _desk_audit({"at": r["at"], "ask_id": rec["ask_id"], "action": "reassign", "from": prev, "to": r["to"],
                     "by": r["by"], "reason": r["reason"]})
        return {"ok": True, "ask_id": rec["ask_id"], "approver": rec["approver"], "reassignment": r}
    finally:
        c.close()


@app.post("/desk/act")
async def desk_act(request: Request):
    _desk_guard(request)
    b = await _ask_json(request)
    c = _conn()
    try:
        try:
            rec, action = asks_mod.act(c, b)
        except asks_mod.AskError as e:
            _ask_err(e)
        lines = [f"{b.get('answered_by')}: {action}"]
        if action == "answer":
            a = rec["answer"]
            lines.append("chosen: " + (f"Other \u2014 {a['other_text']}" if a["option"] == "other"
                                       else asks_mod.option_label(rec, a["option"])))
        if action == "defer":
            lines.append(f"deferred until {rec['defer_until']}; carry on with other work")
        cm = (rec.get("answer") or {}).get("comment") if action == "answer" else \
            (rec.get("comments") or [{}])[-1].get("comment")
        if cm:
            lines.append(f"comment: {cm}")
        if action == "more-info":
            lines.append(f"reply by POST /ask/{rec['ask_id']}/update with the revised fields")
        subject = f"desk: {action} on {rec['ask_id']} \u2014 {rec['title']}"
        mid = None
        try:
            quiet = action != "more-info" and not _desk_notify_on(c, rec["from_handle"])
            if not quiet:
                _ensure_desk_sender(c)
            mid = None if quiet else mailbox.send(c, frm=DESK_SENDER, to=[rec["from_handle"]], cc=[], subject=subject,
                               body="\n".join(lines), kind="ask" if action == "more-info" else "fyi")
        except Exception as e:  # noqa: BLE001
            print(f"[busd] desk deliver failed: {type(e).__name__}", flush=True)
        _desk_audit({"at": asks_mod.now_iso(), "ask_id": rec["ask_id"], "action": action,
                     "to": rec["from_handle"], "state": rec["state"], "message_id": mid,
                     "answer": rec.get("answer"), "defer_until": rec.get("defer_until")})
        return {"ok": True, "ask_id": rec["ask_id"], "state": rec["state"], "message_id": mid}
    finally:
        c.close()


# --- Presence P0 (1.20.0): manual per-person presence switch. Logic: busd/presence.py ---------------
_PRESENCE_AUDIT = os.environ.get("BUSD_PRESENCE_AUDIT",
                                 os.path.join(os.path.dirname(os.path.abspath(__file__)), "presence_audit.jsonl"))


@app.post("/desk/presence")
async def desk_presence_set(request: Request):
    _desk_guard(request)
    b = await _ask_json(request)
    c = _conn()
    try:
        try:
            res = presence_mod.set_presence(c, b)
        except presence_mod.PresenceError as e:
            raise HTTPException(status_code=e.status, detail=e.detail)
        import json as _json
        with open(_PRESENCE_AUDIT, "a") as fh:
            fh.write(_json.dumps({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                  **{k: b[k] for k in ("person", "place", "attention", "device", "device_place") if k in b},
                                  "by": b.get("set_by") or "console:desk"}) + "\n")
        return res
    finally:
        c.close()


@app.get("/presence")
def presence_get(request: Request):
    _ask_caller(request)
    c = _conn()
    try:
        return presence_mod.get(c)
    finally:
        c.close()


@app.get("/presence/advice")
def presence_advice(request: Request):
    _ask_caller(request)
    c = _conn()
    try:
        return presence_mod.get(c)["advice"]
    finally:
        c.close()


@app.get("/desk/presence")
def desk_presence_get(request: Request):
    _desk_guard(request)
    c = _conn()
    try:
        return presence_mod.get(c)
    finally:
        c.close()
