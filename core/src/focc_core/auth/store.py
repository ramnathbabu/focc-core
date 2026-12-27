"""Users, server-side sessions and read-only API tokens (MVP).

Passwords: argon2id (salted by the library). Session ids and API tokens are stored as sha256 only;
the raw value is shown once at issue time. Agent bus tokens are NOT handled here (they stay in the bus).

TODO (post-MVP, see docs/TODO.md): invite/reset flows, TOTP, per-IP throttle, session list/revoke UI.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import posixpath
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

ROLES = ("admin", "core", "viewer")
LEGACY_ROLES = {"owner": "admin", "approver": "core", "member": "viewer"}   # 0.1/0.2 databases
AGENT_SCOPES = ("bus:read", "bus:write", "desk:read", "desk:file", "desk:review", "pub:read", "pub:write",
                "write:request", "write:resolve", "bus:observe")
AGENT_HANDLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}/[A-Za-z0-9._-]{1,60}$")
SCOPE_RE = re.compile(r"^/pub/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*/$")
HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,31}$")
_PH = PasswordHasher()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  handle TEXT PRIMARY KEY, display_name TEXT NOT NULL, role TEXT NOT NULL,
  pw_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
  created_at REAL NOT NULL, last_login_at REAL, failed INTEGER NOT NULL DEFAULT 0, locked_until REAL,
  scopes TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY, user_handle TEXT NOT NULL, csrf TEXT NOT NULL,
  created_at REAL NOT NULL, last_seen REAL NOT NULL, expires_at REAL NOT NULL, revoked_at REAL
);
CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'read-only',
  hash TEXT NOT NULL UNIQUE, created_at REAL NOT NULL, revoked_at REAL
);
CREATE TABLE IF NOT EXISTS agents (
  handle TEXT PRIMARY KEY, status TEXT NOT NULL, scopes TEXT NOT NULL DEFAULT '[]',
  requested TEXT NOT NULL DEFAULT '[]', token_hash TEXT NOT NULL, ask_id TEXT, note TEXT,
  created_at REAL NOT NULL, approved_by TEXT, approved_at REAL, revoked_at REAL
);
CREATE TABLE IF NOT EXISTS watch_tokens (
  handle TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, created_at REAL NOT NULL, revoked_at REAL
);
CREATE TABLE IF NOT EXISTS watch_seen (
  handle TEXT PRIMARY KEY, connected_at REAL, beat_at REAL
);
CREATE TABLE IF NOT EXISTS person_tokens (
  id TEXT PRIMARY KEY, handle TEXT NOT NULL, label TEXT NOT NULL, hash TEXT NOT NULL UNIQUE,
  created_at REAL NOT NULL, expires_at REAL NOT NULL, last_used_at REAL, revoked_at REAL
);
CREATE TABLE IF NOT EXISTS join_codes (
  code_hash TEXT PRIMARY KEY, handle TEXT NOT NULL, scopes TEXT NOT NULL, created_by TEXT NOT NULL,
  created_at REAL NOT NULL, expires_at REAL NOT NULL, used_at REAL
);
CREATE TABLE IF NOT EXISTS pub_stars (
  handle TEXT NOT NULL, url TEXT NOT NULL, created_at REAL NOT NULL, PRIMARY KEY (handle, url)
);
CREATE TABLE IF NOT EXISTS auth_audit (
  at REAL NOT NULL, event TEXT NOT NULL, who TEXT, detail TEXT
);
"""


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class User:
    handle: str
    display_name: str
    role: str
    scopes: tuple = ()

    @property
    def can_answer(self) -> bool:
        return self.role in ("admin", "core")

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_viewer(self) -> bool:
        return self.role == "viewer"

    def may_view(self, path: str) -> bool:
        """Viewer page scope: the normalised request path must sit under one of the allowed prefixes."""
        p = posixpath.normpath("/" + path.lstrip("/"))
        p = p if p.endswith("/") else p + "/"
        return any(p.startswith(sc) for sc in self.scopes)


@dataclass(frozen=True)
class Agent:
    handle: str
    status: str                     # pending | active | revoked
    scopes: tuple
    requested: tuple = ()
    note: str | None = None
    ask_id: str | None = None
    token_hash: str = ""


def check_scopes(scopes) -> list[str]:
    out = sorted(set(scopes or []))
    bad = [x for x in out if x not in AGENT_SCOPES]
    if bad:
        raise AuthError(f"unknown scope(s) {bad}; valid: {', '.join(AGENT_SCOPES)}")
    return out


@dataclass(frozen=True)
class Session:
    user: User
    csrf: str


def _h(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


class _AuthStoreBase:
    def __init__(self, path: str | Path, *, ttl_hours: float = 12, idle_minutes: float = 120,
                 max_failures: int = 5, lockout_minutes: float = 15, min_pw_len: int = 12):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.ttl, self.idle = ttl_hours * 3600, idle_minutes * 60
        self.max_failures, self.lockout = max_failures, lockout_minutes * 60
        self.min_pw_len = min_pw_len
        self.now = time.time          # injectable clock for tests
        with self._c() as c:
            c.executescript(SCHEMA)
            if "scopes" not in {r["name"] for r in c.execute("PRAGMA table_info(users)")}:
                c.execute("ALTER TABLE users ADD COLUMN scopes TEXT NOT NULL DEFAULT '[]'")
            for old, new in LEGACY_ROLES.items():
                c.execute("UPDATE users SET role=? WHERE role=?", (new, old))

    def _c(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        return c

    def _audit(self, c, event: str, who: str | None, detail: str = "") -> None:
        c.execute("INSERT INTO auth_audit VALUES (?,?,?,?)", (self.now(), event, who, detail[:200]))

    # ---- users
    def add_user(self, handle: str, display_name: str, role: str, password: str, scopes: list[str] | None = None) -> None:
        scopes = sorted(set(scopes or []))
        for sc in scopes:
            if not SCOPE_RE.match(sc) or any(seg in (".", "..") for seg in sc.split("/")):
                raise AuthError(f"scope {sc!r}: must look like /pub/<name>/ (trailing slash, no '..')")
        if scopes and role != "viewer":
            raise AuthError("page scopes apply to viewers only")
        if role == "viewer" and not scopes:
            raise AuthError("a viewer needs at least one --scope (a viewer with no scope sees nothing)")
        if not HANDLE_RE.match(handle):
            raise AuthError("handle: 2-32 chars, lowercase letters, digits, . _ -")
        if role not in ROLES:
            raise AuthError(f"role must be one of {ROLES}")
        if len(password) < self.min_pw_len:
            raise AuthError(f"password must be at least {self.min_pw_len} characters")
        if not display_name.strip():
            raise AuthError("display name required")
        with self._c() as c:
            if c.execute("SELECT 1 FROM users WHERE handle=?", (handle,)).fetchone():
                raise AuthError("user already exists")
            c.execute("INSERT INTO users(handle,display_name,role,pw_hash,created_at,scopes) VALUES (?,?,?,?,?,?)",
                      (handle, display_name.strip(), role, _PH.hash(password), self.now(), json.dumps(scopes)))
            self._audit(c, "user-add", handle, role)

    def list_users(self) -> list[dict]:
        with self._c() as c:
            return [dict(r) | {"scopes": json.loads(r["scopes"])} for r in c.execute(
                "SELECT handle,display_name,role,status,last_login_at,scopes FROM users ORDER BY handle")]

    def set_status(self, handle: str, status: str) -> None:
        with self._c() as c:
            if not c.execute("UPDATE users SET status=? WHERE handle=?", (status, handle)).rowcount:
                raise AuthError("no such user")
            if status != "active":
                c.execute("UPDATE sessions SET revoked_at=? WHERE user_handle=? AND revoked_at IS NULL",
                          (self.now(), handle))
                if c.execute("UPDATE person_tokens SET revoked_at=? WHERE handle=? AND revoked_at IS NULL",
                             (self.now(), handle)).rowcount:
                    self._audit(c, "person-token-revoke", handle, "all: person disabled")
            self._audit(c, "user-status", handle, status)

    def set_password(self, handle: str, password: str) -> None:
        if len(password) < self.min_pw_len:
            raise AuthError(f"password must be at least {self.min_pw_len} characters")
        with self._c() as c:
            if not c.execute("UPDATE users SET pw_hash=?, failed=0, locked_until=NULL WHERE handle=?",
                             (_PH.hash(password), handle)).rowcount:
                raise AuthError("no such user")
            c.execute("UPDATE sessions SET revoked_at=? WHERE user_handle=? AND revoked_at IS NULL",
                      (self.now(), handle))
            self._audit(c, "password-set", handle)

    # ---- login / sessions
    def login(self, handle: str, password: str) -> tuple[str, Session] | None:
        """Returns (raw session id, Session) or None. Same result for unknown user / bad password / locked."""
        now = self.now()
        with self._c() as c:
            r = c.execute("SELECT * FROM users WHERE handle=?", (handle,)).fetchone()
            if r is None:
                _PH.hash("dummy-work-to-even-out-timing")
                self._audit(c, "login-fail", handle, "unknown")
                return None
            if r["status"] != "active" or (r["locked_until"] and r["locked_until"] > now):
                self._audit(c, "login-fail", handle, "locked-or-disabled")
                return None
            try:
                _PH.verify(r["pw_hash"], password)
            except (VerificationError, InvalidHashError):
                failed = r["failed"] + 1
                locked = now + self.lockout if failed >= self.max_failures else None
                c.execute("UPDATE users SET failed=?, locked_until=? WHERE handle=?",
                          (0 if locked else failed, locked, handle))
                self._audit(c, "login-fail", handle, "bad-password" + (" (locked)" if locked else ""))
                return None
            c.execute("UPDATE users SET failed=0, locked_until=NULL, last_login_at=? WHERE handle=?", (now, handle))
            raw, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
            c.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?,NULL)",
                      (_h(raw), handle, csrf, now, now, now + self.ttl))
            self._audit(c, "login-ok", handle)
            return raw, Session(User(handle, r["display_name"], r["role"], tuple(json.loads(r["scopes"]))), csrf)

    def session(self, raw: str | None) -> Session | None:
        if not raw:
            return None
        now = self.now()
        with self._c() as c:
            r = c.execute("SELECT s.*, u.display_name, u.role, u.status, u.scopes FROM sessions s "
                          "JOIN users u ON u.handle=s.user_handle WHERE s.id_hash=?", (_h(raw),)).fetchone()
            if (r is None or r["revoked_at"] or r["status"] != "active"
                    or r["expires_at"] < now or r["last_seen"] + self.idle < now):
                return None
            c.execute("UPDATE sessions SET last_seen=? WHERE id_hash=?", (now, r["id_hash"]))
            return Session(User(r["user_handle"], r["display_name"], r["role"], tuple(json.loads(r["scopes"]))), r["csrf"])

    def logout(self, raw: str | None) -> None:
        if raw:
            with self._c() as c:
                c.execute("UPDATE sessions SET revoked_at=? WHERE id_hash=? AND revoked_at IS NULL",
                          (self.now(), _h(raw)))

    # ---- read-only API tokens (for the other organisation's fleet; GET only, enforced in the web layer)
    def issue_read_token(self, name: str) -> str:
        raw = "ro_" + secrets.token_urlsafe(32)
        with self._c() as c:
            c.execute("INSERT INTO api_tokens(id,name,hash,created_at) VALUES (?,?,?,?)",
                      (secrets.token_hex(4), name, _h(raw), self.now()))
            self._audit(c, "token-issue", name, "read-only")
        return raw

    def check_read_token(self, raw: str | None) -> str | None:
        """Returns the token's name when valid, else None."""
        if not raw:
            return None
        with self._c() as c:
            for r in c.execute("SELECT name, hash FROM api_tokens WHERE revoked_at IS NULL"):
                if hmac.compare_digest(r["hash"], _h(raw)):
                    return r["name"]
        return None

    def revoke_read_token(self, name: str) -> int:
        with self._c() as c:
            n = c.execute("UPDATE api_tokens SET revoked_at=? WHERE name=? AND revoked_at IS NULL",
                          (self.now(), name)).rowcount
            self._audit(c, "token-revoke", name)
            return n


PERSON_TOKEN_DEFAULT_DAYS, PERSON_TOKEN_MAX_DAYS = 90, 365
LABEL_RE = re.compile(r"^[^\x00-\x1f<>]{1,60}$")


class PersonTokenMixin:
    """fp_ tokens: prove WHO a person is to a command-line tool (GET /api/whoami) and nothing else."""

    def person_token_issue(self, handle: str, label: str, days: float | None, by: str) -> tuple[str, dict]:
        """Mint a token for one ACTIVE person; the raw value is returned once, only its sha256 is stored."""
        label = (label or "").strip()
        if not LABEL_RE.match(label):
            raise AuthError("label must be 1-60 printable characters")
        days = PERSON_TOKEN_DEFAULT_DAYS if days is None else days
        if not 0 < days <= PERSON_TOKEN_MAX_DAYS:
            raise AuthError(f"days must be between 1 and {PERSON_TOKEN_MAX_DAYS}")
        now = self.now()
        with self._c() as c:
            c.execute("BEGIN IMMEDIATE")
            u = c.execute("SELECT status FROM users WHERE handle=?", (handle,)).fetchone()
            if u is None or u["status"] != "active":
                raise AuthError(f"{handle} is not an active person")
            if c.execute("SELECT 1 FROM person_tokens WHERE handle=? AND label=? AND revoked_at IS NULL AND expires_at>?",
                         (handle, label, now)).fetchone():
                raise AuthError(f"{handle} already has a live token labelled {label!r}; revoke it or pick another label")
            raw, tid = "fp_" + secrets.token_urlsafe(32), secrets.token_hex(4)
            exp = now + days * 86400
            c.execute("INSERT INTO person_tokens(id,handle,label,hash,created_at,expires_at) VALUES (?,?,?,?,?,?)",
                      (tid, handle, label, _h(raw), now, exp))
            self._audit(c, "person-token-issue", handle, f"{by}: {label} ({tid}) until {int(exp)}")
        return raw, {"id": tid, "label": label, "created_at": now, "expires_at": exp}

    def person_token_list(self, handle: str) -> list[dict]:
        with self._c() as c:
            return [dict(r) for r in c.execute(
                "SELECT id,label,created_at,expires_at,last_used_at FROM person_tokens "
                "WHERE handle=? AND revoked_at IS NULL AND expires_at>? ORDER BY created_at", (handle, self.now()))]

    def person_token_revoke(self, handle: str, by: str, *, label: str | None = None, token_id: str | None = None) -> int:
        if (label is None) == (token_id is None):
            raise AuthError("give a label or a token id")
        col, val = ("label", label) if label is not None else ("id", token_id)
        with self._c() as c:
            n = c.execute(f"UPDATE person_tokens SET revoked_at=? WHERE handle=? AND {col}=? AND revoked_at IS NULL",
                          (self.now(), handle, val)).rowcount
            if n:
                self._audit(c, "person-token-revoke", handle, f"{by}: {val}")
        return n

    def person_by_token(self, raw: str | None) -> tuple[User, dict] | None:
        """A live fp_ token -> (its ACTIVE person, token facts), else None (unknown, revoked, expired, person disabled)."""
        if not raw or not raw.startswith("fp_"):
            return None
        now = self.now()
        with self._c() as c:
            r = c.execute("SELECT t.id,t.label,t.expires_at,u.handle,u.display_name,u.role,u.scopes FROM person_tokens t "
                          "JOIN users u ON u.handle=t.handle WHERE t.hash=? AND t.revoked_at IS NULL AND t.expires_at>? "
                          "AND u.status='active'", (_h(raw), now)).fetchone()
            if r is None:
                return None
            c.execute("UPDATE person_tokens SET last_used_at=? WHERE id=?", (now, r["id"]))
        return (User(r["handle"], r["display_name"], r["role"], tuple(json.loads(r["scopes"]))),
                {"id": r["id"], "label": r["label"], "expires_at": r["expires_at"]})


class AgentMixin:
    """Agent identities for MCP/REST: join codes, pending/active/revoked agents and their granted scopes.

    The agent token is minted at enrolment time (returned once, stored as sha256 only) but is inert while the
    agent is pending; approval activates it with exactly the granted scopes. Only admins call the grant methods
    (the web layer and CLI enforce that).
    """

    @staticmethod
    def _agent(r) -> Agent:
        return Agent(r["handle"], r["status"], tuple(json.loads(r["scopes"])), tuple(json.loads(r["requested"])),
                     r["note"], r["ask_id"], r["token_hash"])

    def agent_invite(self, handle: str, scopes: list[str], by: str, ttl_minutes: float = 60) -> str:
        if not AGENT_HANDLE_RE.match(handle):
            raise AuthError("agent handle must look like <group>/<name>")
        scopes = check_scopes(scopes)
        raw = "fj_" + secrets.token_urlsafe(24)
        now = self.now()
        with self._c() as c:
            r = c.execute("SELECT status FROM agents WHERE handle=?", (handle,)).fetchone()
            if r and r["status"] in ("pending", "active"):
                raise AuthError(f"{handle} already exists ({r['status']}); revoke it first to re-invite")
            c.execute("INSERT INTO join_codes VALUES (?,?,?,?,?,?,NULL)",
                      (_h(raw), handle, json.dumps(scopes), by, now, now + ttl_minutes * 60))
            self._audit(c, "agent-invite", handle, ",".join(scopes))
        return raw

    def join_code(self, raw: str | None) -> dict | None:
        """Valid (unused, unexpired) join code -> {handle, scopes}, else None. Does not consume it."""
        if not raw:
            return None
        with self._c() as c:
            r = c.execute("SELECT * FROM join_codes WHERE code_hash=?", (_h(raw),)).fetchone()
        if r is None or r["used_at"] or r["expires_at"] < self.now():
            return None
        return {"handle": r["handle"], "scopes": json.loads(r["scopes"])}

    def agent_enroll(self, code: str, note: str | None = None, requested: list[str] | None = None) -> tuple[str, Agent]:
        """Consume the join code (single use) and create a PENDING agent. Returns (raw token, agent)."""
        now = self.now()
        with self._c() as c:
            c.execute("BEGIN IMMEDIATE")
            r = c.execute("SELECT * FROM join_codes WHERE code_hash=?", (_h(code),)).fetchone()
            if r is None or r["used_at"] or r["expires_at"] < now:
                raise AuthError("join code is invalid, expired or already used")
            live = c.execute("SELECT status FROM agents WHERE handle=?", (r["handle"],)).fetchone()
            if live and live["status"] in ("pending", "active"):       # a spare invite must never take over an existing agent
                raise AuthError(f"{r['handle']} already exists ({live['status']}); revoke it before enrolling again")
            allowed = json.loads(r["scopes"])
            req = check_scopes(requested) if requested else allowed
            if set(req) - set(allowed):
                raise AuthError("requested scopes exceed what the invite offers")
            c.execute("UPDATE join_codes SET used_at=? WHERE code_hash=?", (now, _h(code)))
            raw = "fa_" + secrets.token_urlsafe(32)
            c.execute("INSERT OR REPLACE INTO agents(handle,status,scopes,requested,token_hash,note,created_at) "
                      "VALUES (?,?,?,?,?,?,?)", (r["handle"], "pending", "[]", json.dumps(req), _h(raw),
                                                 (note or "")[:300], now))
            self._audit(c, "agent-enroll", r["handle"], ",".join(req))
            row = c.execute("SELECT * FROM agents WHERE handle=?", (r["handle"],)).fetchone()
        return raw, self._agent(row)

    def agent_create_pending(self, handle: str, requested: list[str], note: str = "") -> Agent:
        """A pending agent with no usable token (OAuth connectors authenticate with OAuth tokens, not an fa_ token)."""
        if not AGENT_HANDLE_RE.match(handle):
            raise AuthError("agent handle must look like <group>/<name>")
        req = check_scopes(requested)
        with self._c() as c:
            if c.execute("SELECT 1 FROM agents WHERE handle=?", (handle,)).fetchone():
                raise AuthError(f"{handle} already exists")
            c.execute("INSERT INTO agents(handle,status,scopes,requested,token_hash,note,created_at) VALUES (?,?,?,?,?,?,?)",
                      (handle, "pending", "[]", json.dumps(req), _h("unusable-" + secrets.token_hex(16)), note[:300], self.now()))
            self._audit(c, "agent-create-pending", handle, ",".join(req))
        return self.agent_get(handle)

    def agent_by_token(self, raw: str | None) -> Agent | None:
        if not raw or not raw.startswith("fa_"):
            return None
        with self._c() as c:
            r = c.execute("SELECT * FROM agents WHERE token_hash=?", (_h(raw),)).fetchone()
        if r is None or r["status"] not in ("pending", "active"):
            return None
        return self._agent(r)

    def agent_get(self, handle: str) -> Agent | None:
        with self._c() as c:
            r = c.execute("SELECT * FROM agents WHERE handle=?", (handle,)).fetchone()
        return self._agent(r) if r else None

    def agent_list(self) -> list[Agent]:
        with self._c() as c:
            return [self._agent(r) for r in c.execute("SELECT * FROM agents ORDER BY handle")]

    def agent_by_ask(self, ask_id: str) -> Agent | None:
        with self._c() as c:
            r = c.execute("SELECT * FROM agents WHERE ask_id=?", (ask_id,)).fetchone()
        return self._agent(r) if r else None

    def agent_set_ask(self, handle: str, ask_id: str) -> None:
        with self._c() as c:
            c.execute("UPDATE agents SET ask_id=? WHERE handle=?", (ask_id, handle))

    def agent_approve(self, handle: str, by: str, scopes: list[str] | None = None) -> Agent:
        with self._c() as c:
            r = c.execute("SELECT * FROM agents WHERE handle=?", (handle,)).fetchone()
            if r is None or r["status"] != "pending":
                raise AuthError(f"{handle} is not a pending agent")
            granted = check_scopes(scopes) if scopes is not None else json.loads(r["requested"])
            c.execute("UPDATE agents SET status='active', scopes=?, approved_by=?, approved_at=? WHERE handle=?",
                      (json.dumps(granted), by, self.now(), handle))
            self._audit(c, "agent-approve", handle, f"{by}: {','.join(granted)}")
        return self.agent_get(handle)

    def agent_set_scopes(self, handle: str, scopes: list[str], by: str) -> Agent:
        with self._c() as c:
            r = c.execute("SELECT status FROM agents WHERE handle=?", (handle,)).fetchone()
            if r is None or r["status"] != "active":
                raise AuthError(f"{handle} is not an active agent")
            sc = check_scopes(scopes)
            c.execute("UPDATE agents SET scopes=? WHERE handle=?", (json.dumps(sc), handle))
            self._audit(c, "agent-scopes", handle, f"{by}: {','.join(sc)}")
        return self.agent_get(handle)

    def agent_revoke(self, handle: str, by: str) -> bool:
        with self._c() as c:
            n = c.execute("UPDATE agents SET status='revoked', scopes='[]', revoked_at=? WHERE handle=? "
                          "AND status!='revoked'", (self.now(), handle)).rowcount
            self._audit(c, "agent-revoke", handle, by)
            if c.execute("UPDATE watch_tokens SET revoked_at=? WHERE handle=? AND revoked_at IS NULL",
                         (self.now(), handle)).rowcount:
                self._audit(c, "watch-revoke", handle, f"{by}: with the agent")
        return bool(n)

    # ---- watch tokens: a second credential for one active agent, good for the event stream and nothing else
    def watch_issue(self, handle: str, by: str) -> str:
        """Mint the agent's watch token (returned once, stored as sha256 only). One live token per handle."""
        with self._c() as c:
            c.execute("BEGIN IMMEDIATE")
            a = c.execute("SELECT status FROM agents WHERE handle=?", (handle,)).fetchone()
            if a is None or a["status"] != "active":
                raise AuthError(f"{handle} is not an active agent")
            w = c.execute("SELECT revoked_at FROM watch_tokens WHERE handle=?", (handle,)).fetchone()
            if w is not None and w["revoked_at"] is None:
                raise AuthError(f"{handle} already has a watch token; revoke it first (agent-watch-revoke)")
            raw = "fw_" + secrets.token_urlsafe(32)
            c.execute("DELETE FROM watch_seen WHERE handle=?", (handle,))      # a new token starts unseen
            c.execute("INSERT OR REPLACE INTO watch_tokens(handle,hash,created_at,revoked_at) VALUES (?,?,?,NULL)",
                      (handle, _h(raw), self.now()))
            self._audit(c, "watch-issue", handle, by)
        return raw

    def watch_revoke(self, handle: str, by: str) -> bool:
        with self._c() as c:
            n = c.execute("UPDATE watch_tokens SET revoked_at=? WHERE handle=? AND revoked_at IS NULL",
                          (self.now(), handle)).rowcount
            c.execute("DELETE FROM watch_seen WHERE handle=?", (handle,))
            self._audit(c, "watch-revoke", handle, by)
        return bool(n)

    def watch_exists(self, handle: str) -> bool:
        with self._c() as c:
            return c.execute("SELECT 1 FROM watch_tokens WHERE handle=? AND revoked_at IS NULL", (handle,)).fetchone() is not None

    def watch_touch(self, handle: str, connected: bool = False) -> None:
        """Record that the event stream of this handle's watch token is open right now (called at connect and on each
        keep-alive). This is what the server can observe; it does not depend on any file on the agent's machine."""
        t = self.now()
        with self._c() as c:
            c.execute("INSERT INTO watch_seen(handle,connected_at,beat_at) VALUES (?,?,?) "
                      "ON CONFLICT(handle) DO UPDATE SET beat_at=excluded.beat_at"
                      + (", connected_at=excluded.connected_at" if connected else ""),
                      (handle, t if connected else None, t))

    def watch_seen(self, handle: str) -> float | None:
        """Last time the watch stream of this handle was observed open (epoch seconds), or None."""
        with self._c() as c:
            r = c.execute("SELECT beat_at FROM watch_seen WHERE handle=?", (handle,)).fetchone()
        return r["beat_at"] if r else None

    def watch_stale(self, max_age: float) -> list[dict]:
        """Active agents with a live watch token whose stream has not been seen for `max_age` seconds (or never, when the
        token itself is older than that). Oldest silence first. A busy agent that has not re-armed its watcher is listed too."""
        now = self.now()
        with self._c() as c:
            rows = c.execute("SELECT w.handle, w.created_at, s.connected_at, s.beat_at FROM watch_tokens w "
                             "JOIN agents a ON a.handle=w.handle AND a.status='active' "
                             "LEFT JOIN watch_seen s ON s.handle=w.handle WHERE w.revoked_at IS NULL").fetchall()
        out = []
        for r in rows:
            seen = r["beat_at"]
            if seen is not None and seen < r["created_at"]:
                seen = None                                  # a sighting of an earlier token
            ref = seen if seen is not None else r["created_at"]
            if now - ref > max_age:
                out.append({"handle": r["handle"], "last_seen": seen, "age": now - ref, "never": seen is None})
        return sorted(out, key=lambda d: -d["age"])

    def watch_agent(self, raw: str | None) -> Agent | None:
        """A live watch token -> its ACTIVE parent agent, else None (revoked token, or parent not active)."""
        if not raw or not raw.startswith("fw_"):
            return None
        with self._c() as c:
            r = c.execute("SELECT a.* FROM watch_tokens w JOIN agents a ON a.handle=w.handle "
                          "WHERE w.hash=? AND w.revoked_at IS NULL AND a.status='active'", (_h(raw),)).fetchone()
        return self._agent(r) if r else None


class PubStarMixin:
    """Which published pages a person starred. Private to that person; the caller checks that they may see the page."""

    def star(self, handle: str, url: str) -> None:
        with self._c() as c:
            c.execute("INSERT OR IGNORE INTO pub_stars(handle,url,created_at) VALUES (?,?,?)", (handle, url, self.now()))

    def unstar(self, handle: str, url: str) -> None:
        with self._c() as c:
            c.execute("DELETE FROM pub_stars WHERE handle=? AND url=?", (handle, url))

    def stars(self, handle: str) -> set[str]:
        with self._c() as c:
            return {r["url"] for r in c.execute("SELECT url FROM pub_stars WHERE handle=?", (handle,))}


class AuthStore(PersonTokenMixin, AgentMixin, PubStarMixin, _AuthStoreBase):
    pass
