"""FOCC read-only readers: who may call focc-ro, and which ventures they may see.

Two kinds. `agent` readers reuse the agent's existing bus token (hash in
agent-token-hashes.json); `external` readers hold a dedicated token whose sha256 is
stored here. External tokens are never in the bus hash file, so they can never
authenticate a bus endpoint (X-Bus-Auth / Basic are checked against that file only).

tenants is a JSON list of allowed ventures. The sentinel "*" means "every venture
except the default-hidden ones" (tenants listed in tenants.hidden); focc-ro applies
that rule, busd just stores it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone

DEFAULT_TENANTS = ["*"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS readers (
  name         TEXT PRIMARY KEY,
  kind         TEXT NOT NULL CHECK (kind IN ('agent','external')),
  token_sha256 TEXT,
  tenants      TEXT NOT NULL DEFAULT '["*"]',
  created_at   TEXT NOT NULL,
  revoked_at   TEXT,
  last_used_at TEXT
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _norm_tenants(tenants) -> list[str]:
    if not tenants:
        return list(DEFAULT_TENANTS)
    out = []
    for t in tenants:
        t = str(t).strip().lower()
        if t and t not in out:
            out.append(t)
    return out or list(DEFAULT_TENANTS)


def _row(r) -> dict:
    return {
        "name": r["name"], "kind": r["kind"],
        "tenants": json.loads(r["tenants"] or '["*"]'),
        "created_at": r["created_at"], "revoked_at": r["revoked_at"],
        "last_used_at": r["last_used_at"],
    }


def list_readers(conn) -> list[dict]:
    """Never includes token hashes."""
    return [_row(r) for r in conn.execute("SELECT * FROM readers ORDER BY created_at, name")]


def grant_agent(conn, handle: str, tenants=None) -> dict:
    conn.execute(
        "INSERT INTO readers(name, kind, token_sha256, tenants, created_at) "
        "VALUES(?, 'agent', NULL, ?, ?) "
        "ON CONFLICT(name) DO UPDATE SET kind='agent', token_sha256=NULL, revoked_at=NULL, "
        "tenants=excluded.tenants",
        (handle, json.dumps(_norm_tenants(tenants)), _now()))
    conn.commit()
    return _row(conn.execute("SELECT * FROM readers WHERE name=?", (handle,)).fetchone())


def add_external(conn, name: str, tenants=None) -> tuple[dict, str]:
    """Returns (row, plaintext_token). The plaintext exists only in this return value."""
    if conn.execute("SELECT 1 FROM readers WHERE name=?", (name,)).fetchone():
        raise ValueError("reader name already exists")
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO readers(name, kind, token_sha256, tenants, created_at) "
        "VALUES(?, 'external', ?, ?, ?)",
        (name, hashlib.sha256(token.encode()).hexdigest(),
         json.dumps(_norm_tenants(tenants)), _now()))
    conn.commit()
    return _row(conn.execute("SELECT * FROM readers WHERE name=?", (name,)).fetchone()), token


def revoke(conn, name: str) -> bool:
    cur = conn.execute(
        "UPDATE readers SET revoked_at=? WHERE name=? AND revoked_at IS NULL", (_now(), name))
    conn.commit()
    return cur.rowcount > 0


def set_tenants(conn, name: str, tenants) -> bool:
    cur = conn.execute("UPDATE readers SET tenants=? WHERE name=?",
                       (json.dumps(_norm_tenants(tenants)), name))
    conn.commit()
    return cur.rowcount > 0


def verify(conn, name: str, token: str, agent_hashes: dict) -> dict | None:
    """Return {'tenants': [...]} when name/token is a live reader, else None."""
    r = conn.execute("SELECT * FROM readers WHERE name=?", (name,)).fetchone()
    if r is None or r["revoked_at"] or not token:
        return None
    got = hashlib.sha256(token.encode()).hexdigest()
    want = agent_hashes.get(name) if r["kind"] == "agent" else r["token_sha256"]
    if not want or not hmac.compare_digest(got, want):
        return None
    conn.execute("UPDATE readers SET last_used_at=? WHERE name=?", (_now(), name))
    conn.commit()
    return {"tenants": json.loads(r["tenants"] or '["*"]')}
