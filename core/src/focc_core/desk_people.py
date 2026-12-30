"""Who may approve Desk cards: the active users of the instance and the approver resolution order.

Reads the user table of the instance's auth database read-only, so the bus (a separate process) and the
web app agree without sharing code paths. No users yet means no approver (an empty string); admins can
still answer every card.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

from focc_core.config import Settings, get_settings

ANSWERING_ROLES = ("admin", "core")


def person_handles(s: Settings | None = None) -> set[str]:
    """Every person's handle, disabled ones included: who counts as human when looking back in time."""
    return {u["handle"] for u in users(s, active_only=False)}


def users(s: Settings | None = None, active_only: bool = True) -> list[dict]:
    """Active users (or all of them), oldest first: [{handle, name, role}]."""
    s = s or get_settings()
    db = Path(s.paths.data_root) / "auth.db"
    if not db.is_file():
        return []
    try:
        c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        c.row_factory = sqlite3.Row
        try:
            rows = c.execute("SELECT handle, display_name, role FROM users " + ("WHERE status='active' " if active_only else "")
                             + "ORDER BY created_at, handle").fetchall()
        finally:
            c.close()
    except sqlite3.Error:
        return []
    return [{"handle": r["handle"], "name": r["display_name"], "role": r["role"]} for r in rows]


def first_admin(s: Settings | None = None) -> str:
    return next((u["handle"] for u in users(s) if u["role"] == "admin"), "")


def can_approve(handle: str, s: Settings | None = None, *, admin_only: bool = False) -> bool:
    roles = ("admin",) if admin_only else ANSWERING_ROLES
    return any(u["handle"] == handle and u["role"] in roles for u in users(s))


def informed_for(*, venture: str, function: str | None = None, s: Settings | None = None) -> list[str]:
    """Handles only notified about a card (they may have no Desk seat); never approvers."""
    s = s or get_settings()
    out: list[str] = []
    for key in ((function or "").strip().lower(), (venture or "").strip().lower()):
        for h in s.desk.informed.get(key, []):
            if h not in out:
                out.append(h)
    return out


def resolve_approver(*, klass: str, venture: str, function: str | None = None, recommended: str | None = None,
                     s: Settings | None = None) -> tuple[str, str]:
    """(handle, source). Order: recommended, function, venture, first admin. An admin card needs an admin."""
    s = s or get_settings()
    admin_only = klass == "admin"
    cands = [("recommended", (recommended or "").strip()),
             ("function", s.desk.functions.get((function or "").strip().lower(), "")),
             ("venture", s.desk.owners.get((venture or "").strip().lower(), ""))]
    for source, handle in cands:
        if handle and can_approve(handle, s, admin_only=admin_only):
            return handle, source
    return first_admin(s), "first-admin"
