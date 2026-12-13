"""Perspective directory: who exists, who's live, address resolution."""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone

LIVE_WINDOW_MIN = int(os.environ.get("BUSD_LIVE_WINDOW_MIN", "15"))


class ClaimConflict(Exception):
    pass


def _now(now: datetime | None) -> datetime:
    return now or datetime.now(timezone.utc)


def _is_fresh(last_seen: str, now: datetime | None) -> bool:
    return (_now(now) - datetime.fromisoformat(last_seen)).total_seconds() <= LIVE_WINDOW_MIN * 60


def register(conn: sqlite3.Connection, *, handle: str, project: str,
             perspective: str, launch_dir: str | None = None,
             work_dir: str | None = None, machine: str | None = None,
             actor: str | None = None, tenant: str | None = None,
             resume_cmd: str | None = None, started_at: str | None = None,
             reattach: str | None = None, claim: str | None = None,
             now: datetime | None = None) -> None:
    ts = _now(now).isoformat()
    existing = conn.execute("SELECT claim FROM perspectives WHERE handle=?",
                            (handle,)).fetchone()
    if existing and existing["claim"] is not None and claim is not None and existing["claim"] != claim:
        raise ClaimConflict(handle)
    conn.execute(
        """INSERT INTO perspectives
             (handle, project, perspective, launch_dir, work_dir, machine, actor,
              tenant, resume_cmd, started_at, reattach, claim, registered_at, last_seen)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(handle) DO UPDATE SET
             project=excluded.project, perspective=excluded.perspective,
             launch_dir=excluded.launch_dir, work_dir=excluded.work_dir,
             machine=excluded.machine, actor=excluded.actor,
             tenant=excluded.tenant, resume_cmd=excluded.resume_cmd,
             started_at=excluded.started_at, reattach=excluded.reattach,
             claim=COALESCE(excluded.claim, perspectives.claim),
             last_seen=excluded.last_seen""",
        (handle, project, perspective, launch_dir, work_dir, machine, actor,
         tenant, resume_cmd, started_at, reattach, claim, ts, ts),
    )
    conn.commit()


def heartbeat(conn: sqlite3.Connection, handle: str,
              now: datetime | None = None, source: str | None = None) -> None:
    """Always bumps last_seen. source='session' / 'cron' also stamps the matching
    column; None (unauthenticated reads) stamps neither, so it can't fake a session."""
    ts = _now(now).isoformat()
    col = {"session": "last_session_seen", "cron": "last_cron_seen"}.get(source)
    if col:
        conn.execute(f"UPDATE perspectives SET last_seen=?, {col}=? WHERE handle=?",
                     (ts, ts, handle))
    else:
        conn.execute("UPDATE perspectives SET last_seen=? WHERE handle=?", (ts, handle))
    conn.commit()


def liveness_of(row, now: datetime | None = None) -> str:
    """live = session seen in window; cron-only = only a cron heartbeat in window; else stale."""
    def fresh(k):
        v = row[k] if k in row.keys() else None
        return bool(v) and _is_fresh(v, now)
    if fresh("last_session_seen"):
        return "live"
    if fresh("last_cron_seen"):
        return "cron-only"
    return "stale"


def is_live(conn: sqlite3.Connection, handle: str,
            now: datetime | None = None) -> bool:
    row = conn.execute("SELECT last_seen FROM perspectives WHERE handle=?",
                       (handle,)).fetchone()
    if not row:
        return False
    return _is_fresh(row["last_seen"], now)


def is_enabled(conn: sqlite3.Connection, handle: str) -> bool:
    row = conn.execute("SELECT enabled FROM perspectives WHERE handle=?",
                       (handle,)).fetchone()
    return bool(row and row["enabled"])


def set_enabled(conn: sqlite3.Connection, handle: str, enabled: bool) -> None:
    conn.execute("UPDATE perspectives SET enabled=? WHERE handle=?",
                 (1 if enabled else 0, handle))
    conn.commit()


def set_coordinator(conn: sqlite3.Connection, *, handle: str, value: bool) -> None:
    """Mark/unmark a session as a coordinator (reaches / is reached by anyone,
    bypassing the shared-group requirement)."""
    conn.execute("UPDATE perspectives SET is_coordinator=? WHERE handle=?",
                 (1 if value else 0, handle))
    conn.commit()


def is_coordinator(conn: sqlite3.Connection, handle: str) -> bool:
    row = conn.execute("SELECT is_coordinator FROM perspectives WHERE handle=?",
                       (handle,)).fetchone()
    return bool(row and row["is_coordinator"])


def is_archived(conn: sqlite3.Connection, handle: str) -> bool:
    row = conn.execute("SELECT archived FROM perspectives WHERE handle=?",
                       (handle,)).fetchone()
    return bool(row and row["archived"])


def set_archived(conn: sqlite3.Connection, *, handle: str, archived: bool,
                 note: str | None = None, now: datetime | None = None) -> None:
    """Reversible archive flag. Archiving stamps archived_at (and stores an optional
    note in `about`); un-archiving clears archived_at (leaves `about` as-is). An
    archived perspective keeps its row + history but is dropped from the active view
    and is NEVER a recipient (see resolve_recipients)."""
    if archived:
        ts = _now(now).isoformat()
        if note is not None:
            conn.execute("UPDATE perspectives SET archived=1, archived_at=?, about=? WHERE handle=?",
                         (ts, note, handle))
        else:
            conn.execute("UPDATE perspectives SET archived=1, archived_at=? WHERE handle=?",
                         (ts, handle))
    else:
        conn.execute("UPDATE perspectives SET archived=0, archived_at=NULL WHERE handle=?",
                     (handle,))
    conn.commit()


def _normalize_groups(groups: list[str]) -> list[str]:
    """Strip, lowercase, drop empties, dedupe (order-preserving)."""
    out: list[str] = []
    for g in groups:
        g = (g or "").strip().lower()
        if g and g not in out:
            out.append(g)
    return out


def _groups_of(conn: sqlite3.Connection, handle: str) -> set[str]:
    """Load a handle's groups as a set; null/empty/missing -> empty set."""
    row = conn.execute("SELECT groups FROM perspectives WHERE handle=?",
                       (handle,)).fetchone()
    if not row or not row["groups"]:
        return set()
    try:
        return set(json.loads(row["groups"]))
    except (ValueError, TypeError):
        return set()


def set_groups(conn: sqlite3.Connection, *, handle: str, groups: list[str]) -> None:
    """Admin sets the session's full group list (normalized + deduped, JSON array).
    Permissive: any assigned name not yet in the registry is auto-created so an
    assignment never fails on a missing group."""
    norm = _normalize_groups(groups)
    conn.execute("UPDATE perspectives SET groups=? WHERE handle=?",
                 (json.dumps(norm), handle))
    for g in norm:
        create_group(conn, name=g)
    conn.commit()


def get_groups(conn: sqlite3.Connection, handle: str) -> list[str]:
    return sorted(_groups_of(conn, handle))


def list_groups(conn: sqlite3.Connection) -> dict[str, list[str]]:
    """group_name -> sorted [handles] across all registered sessions."""
    out: dict[str, list[str]] = {}
    for r in conn.execute("SELECT handle, groups FROM perspectives ORDER BY handle"):
        if not r["groups"]:
            continue
        try:
            gs = json.loads(r["groups"])
        except (ValueError, TypeError):
            continue
        for g in gs:
            out.setdefault(g, []).append(r["handle"])
    return {g: sorted(hs) for g, hs in out.items()}


def create_group(conn: sqlite3.Connection, *, name: str,
                 description: str | None = None,
                 now: datetime | None = None) -> str | None:
    """Idempotent upsert into the groups registry (name normalized: strip/lowercase).
    A later non-null description overwrites a prior null; returns the normalized
    name (or None if the name normalizes to empty)."""
    n = (name or "").strip().lower()
    if not n:
        return None
    conn.execute(
        """INSERT INTO groups_registry (name, description, created_at)
           VALUES (?,?,?)
           ON CONFLICT(name) DO UPDATE SET
             description=COALESCE(excluded.description, groups_registry.description)""",
        (n, description, _now(now).isoformat()),
    )
    conn.commit()
    return n


def delete_group(conn: sqlite3.Connection, name: str) -> None:
    """Remove a group from the registry AND strip it from every perspective's groups."""
    n = (name or "").strip().lower()
    conn.execute("DELETE FROM groups_registry WHERE name=?", (n,))
    for r in conn.execute("SELECT handle, groups FROM perspectives").fetchall():
        cur = _groups_of(conn, r["handle"])
        if n in cur:
            cur.discard(n)
            conn.execute("UPDATE perspectives SET groups=? WHERE handle=?",
                         (json.dumps(sorted(cur)), r["handle"]))
    conn.commit()


def rename_group(conn: sqlite3.Connection, *, old: str, new: str) -> str | None:
    """Rename a group in the registry AND rewrite the name in every perspective's
    groups array. Returns the normalized new name (None if it normalizes to empty)."""
    o = (old or "").strip().lower()
    n = (new or "").strip().lower()
    if not n:
        return None
    row = conn.execute("SELECT description, created_at FROM groups_registry WHERE name=?",
                       (o,)).fetchone()
    desc = row["description"] if row else None
    created = row["created_at"] if row else _now(None).isoformat()
    conn.execute("DELETE FROM groups_registry WHERE name=?", (o,))
    conn.execute(
        """INSERT INTO groups_registry (name, description, created_at)
           VALUES (?,?,?)
           ON CONFLICT(name) DO UPDATE SET
             description=COALESCE(excluded.description, groups_registry.description)""",
        (n, desc, created),
    )
    for r in conn.execute("SELECT handle, groups FROM perspectives").fetchall():
        cur = _groups_of(conn, r["handle"])
        if o in cur:
            cur.discard(o)
            cur.add(n)
            conn.execute("UPDATE perspectives SET groups=? WHERE handle=?",
                         (json.dumps(sorted(cur)), r["handle"]))
    conn.commit()
    return n


def list_group_registry(conn: sqlite3.Connection) -> list[dict]:
    """Every registry group with computed membership:
    [{name, description, members:[handles], count}] — includes zero-member groups."""
    members = list_groups(conn)        # name -> sorted [handles] (members-only)
    out: list[dict] = []
    seen: set[str] = set()
    for r in conn.execute("SELECT name, description FROM groups_registry ORDER BY name"):
        ms = members.get(r["name"], [])
        out.append({"name": r["name"], "description": r["description"],
                    "members": ms, "count": len(ms)})
        seen.add(r["name"])
    # groups that exist only as memberships (registry row not yet created) still surface
    for name, ms in sorted(members.items()):
        if name not in seen:
            out.append({"name": name, "description": None,
                        "members": ms, "count": len(ms)})
    return out


def whoami(conn: sqlite3.Connection, claim: str) -> str | None:
    """Return the handle owned by this claim (session UUID), or None."""
    row = conn.execute("SELECT handle FROM perspectives WHERE claim=?",
                       (claim,)).fetchone()
    return row["handle"] if row else None


def reassign(conn: sqlite3.Connection, *, handle: str, claim: str | None) -> None:
    """Admin override: set (or clear, with None) the claim owning a handle."""
    conn.execute("UPDATE perspectives SET claim=? WHERE handle=?", (claim, handle))
    conn.commit()


def _live_handles(conn: sqlite3.Connection, now: datetime | None,
                  project: str | None = None) -> list[str]:
    rows = conn.execute("SELECT handle, last_seen, project, archived FROM perspectives").fetchall()
    out = []
    for r in rows:
        if r["archived"]:
            continue
        if project is not None and r["project"] != project:
            continue
        if _is_fresh(r["last_seen"], now):
            out.append(r["handle"])
    return out


def resolve_recipients(conn: sqlite3.Connection, *, sender: str,
                       to: list[str], cc: list[str],
                       now: datetime | None = None) -> list[tuple[str, str]]:
    """Expand to/cc targets into concrete (handle, role) pairs.
    - 'all'           -> all LIVE handles
    - 'project:NAME'  -> LIVE handles in that project
    - bare handle     -> itself (queues even if not live)
    Sender is always excluded. 'to' wins if a handle appears in both.
    Deny-by-default scope: between two NON-coordinators a candidate is kept only if
    it shares >=1 group with the sender. A coordinator bypasses this — a coordinator
    sender reaches any candidate, and a coordinator recipient is reachable by any
    sender. Coordinators are not auto-CC'd; they only relax the group filter when
    explicitly addressed (direct, all, or project:*)."""
    role_of: dict[str, str] = {}
    for role, targets in (("cc", cc), ("to", to)):  # 'to' applied last -> wins
        for t in targets:
            if t == "all":
                expanded = _live_handles(conn, now)
            elif t.startswith("project:"):
                expanded = _live_handles(conn, now, project=t.split(":", 1)[1])
            else:
                expanded = [t]
            for h in expanded:
                role_of[h] = role
    role_of.pop(sender, None)
    sender_coord = is_coordinator(conn, sender)
    sender_groups = _groups_of(conn, sender)
    out: list[tuple[str, str]] = []
    for h, r in role_of.items():
        if is_archived(conn, h):
            continue                       # archived rows are NEVER recipients (direct or fan-out)
        if sender_coord or is_coordinator(conn, h) or (sender_groups & _groups_of(conn, h)):
            out.append((h, r))
    return sorted(out)


def set_profile(conn: sqlite3.Connection, handle: str, *, about: str | None = None,
                focus: str | None = None, model: str | None = None,
                meta: str | None = None) -> None:
    """Update only the provided profile fields (None = leave unchanged)."""
    sets, vals = [], []
    for col, v in (("about", about), ("focus", focus), ("model", model), ("meta", meta)):
        if v is not None:
            sets.append(f"{col}=?")
            vals.append(v)
    if not sets:
        return
    vals.append(handle)
    conn.execute(f"UPDATE perspectives SET {', '.join(sets)} WHERE handle=?", vals)
    conn.commit()


def health_flags(conn: sqlite3.Connection, now: datetime | None = None) -> list[dict]:
    """Per-session needs-attention flags over the active directory:
    half_onboarded (missing about or focus), group_less (no group and not a
    coordinator), stale (enabled but not live). Only sessions with >=1 flag."""
    out = []
    for p in list_directory(conn, now=now, include_archived=False):
        flags = []
        if not (p.get("about") and p.get("focus")):
            flags.append("half_onboarded")
        if not p.get("groups") and not p.get("is_coordinator"):
            flags.append("group_less")
        if p.get("enabled") and not p.get("live"):
            flags.append("stale")
        if flags:
            out.append({"handle": p["handle"], "flags": flags})
    return out


def session_detail(conn: sqlite3.Connection, handle: str) -> dict | None:
    """Full profile for one handle (dict), with groups as a sorted list and
    is_coordinator/archived as bools. None if the handle is unknown."""
    row = conn.execute("SELECT * FROM perspectives WHERE handle=?", (handle,)).fetchone()
    if row is None:
        return None
    d = dict(row)
    d["groups"] = sorted(_groups_of(conn, handle))
    d["is_coordinator"] = bool(d.get("is_coordinator"))
    d["archived"] = bool(d.get("archived"))
    return d


def list_directory(conn: sqlite3.Connection,
                   now: datetime | None = None,
                   include_archived: bool = False) -> list[dict]:
    """Active rows by default. Archived rows are excluded unless include_archived=True;
    when included they always carry live=False so a stale row can't read as live."""
    rows = conn.execute("SELECT rowid AS rowid, * FROM perspectives ORDER BY rowid").fetchall()
    out = []
    for r in rows:
        archived = bool(r["archived"])
        if archived and not include_archived:
            continue
        d = dict(r)
        d["rowid"] = r["rowid"]
        d["archived"] = archived
        d["archived_at"] = r["archived_at"]
        d["live"] = False if archived else _is_fresh(r["last_seen"], now)
        d["liveness"] = "stale" if archived else liveness_of(r, now)
        d["groups"] = sorted(_groups_of(conn, r["handle"]))
        d["is_coordinator"] = bool(r["is_coordinator"])
        d["lifecycle"] = _lifecycle_of(d)
        out.append(d)
    return out


def _lifecycle_of(d: dict) -> str:
    """Distinguish INTENTIONALLY-PARKED agents from BROKEN ones.

    Operator request: "some agents are stopped after their work is completed.
    we have not archived them since we will revive them later as needed."
    So a stale heartbeat is NOT automatically a fault — an agent that finished
    its job and was stopped is healthy-but-dormant, and must stay listed and
    revivable. Only an agent EXPECTED to be running and silent is a problem.

    Set dormancy by writing meta on POST /profile, e.g.
        {"lifecycle": "dormant", "reason": "...", "revive_cmd": "..."}

    Returns: archived | dormant | active | bus-deaf | disabled
    """
    if d.get("archived"):
        return "archived"
    meta = d.get("meta")
    if meta:
        try:
            import json as _json
            m = meta if isinstance(meta, dict) else _json.loads(meta)
            if str(m.get("lifecycle", "")).lower() == "dormant":
                return "dormant"
        except Exception:
            # tolerate free-text meta — fall through to the derived states
            if "dormant" in str(meta).lower():
                return "dormant"
    if not d.get("enabled"):
        return "disabled"
    return "active" if d.get("live") else "bus-deaf"
