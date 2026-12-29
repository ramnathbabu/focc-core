"""SQLite connection + schema for busd. WAL mode; row dicts."""
from __future__ import annotations

import os
import sqlite3

from focc_core.config import get_settings

DEFAULT_DB = os.environ.get("BUSD_DB") or str(get_settings().paths.db)

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
  id          TEXT PRIMARY KEY,
  created     TEXT NOT NULL,
  from_handle TEXT NOT NULL,
  to_handles  TEXT NOT NULL,
  cc_handles  TEXT NOT NULL DEFAULT '[]',
  subject     TEXT,
  body        TEXT,
  in_reply_to TEXT,
  project     TEXT,
  perspective TEXT
);
CREATE TABLE IF NOT EXISTS receipts (
  msg_id  TEXT NOT NULL REFERENCES messages(id),
  handle  TEXT NOT NULL,
  role    TEXT NOT NULL CHECK (role IN ('to','cc')),
  state   TEXT NOT NULL DEFAULT 'unread' CHECK (state IN ('unread','read','done')),
  read_at TEXT,
  done_at TEXT,
  PRIMARY KEY (msg_id, handle)
);
CREATE TABLE IF NOT EXISTS agent_prefs (
  handle      TEXT PRIMARY KEY,
  desk_notify INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_receipts_inbox ON receipts(handle, state);
CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created);
CREATE TABLE IF NOT EXISTS perspectives (
  handle        TEXT PRIMARY KEY,
  project       TEXT NOT NULL,
  perspective   TEXT NOT NULL,
  launch_dir    TEXT,
  work_dir      TEXT,
  resume_cmd    TEXT,
  tenant        TEXT,
  started_at    TEXT,
  reattach      TEXT,
  meta          TEXT,
  machine       TEXT,
  actor         TEXT,
  enabled       INTEGER NOT NULL DEFAULT 0,
  registered_at TEXT NOT NULL,
  last_seen     TEXT NOT NULL,
  about         TEXT,
  focus         TEXT,
  model         TEXT,
  claim         TEXT,
  groups        TEXT,
  is_coordinator INTEGER NOT NULL DEFAULT 0,
  archived      INTEGER NOT NULL DEFAULT 0,
  archived_at   TEXT,
  last_session_seen TEXT,
  last_cron_seen TEXT
);
CREATE TABLE IF NOT EXISTS groups_registry (
  name        TEXT PRIMARY KEY,
  description TEXT,
  created_at  TEXT
);
"""


def connect(path: str | None = None) -> sqlite3.Connection:
    target = path or DEFAULT_DB
    import os as _os
    if _os.environ.get("PYTEST_CURRENT_TEST") and _os.path.abspath(target) == _os.path.abspath(str(get_settings().paths.db)):
        raise RuntimeError(
            f"refusing to open production DB {get_settings().paths.db} under pytest; set BUSD_DB to a tmp path"
        )
    c = sqlite3.connect(target, check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    return c


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    from focc_core.bus import readers as _readers
    conn.executescript(_readers.SCHEMA)
    from focc_core.bus import asks as _asks
    conn.executescript(_asks.SCHEMA)
    from focc_core.bus import presence as _presence
    conn.executescript(_presence.SCHEMA)
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(perspectives)")}
    if "folder" in cols and "launch_dir" not in cols:
        conn.execute("ALTER TABLE perspectives RENAME COLUMN folder TO launch_dir")
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(perspectives)")}
    for col in ("work_dir", "resume_cmd", "tenant", "started_at", "reattach", "meta", "about", "focus", "model", "claim", "groups", "archived_at"):
        if col not in cols:
            conn.execute(f"ALTER TABLE perspectives ADD COLUMN {col} TEXT")
    if "is_coordinator" not in cols:
        conn.execute("ALTER TABLE perspectives ADD COLUMN is_coordinator INTEGER NOT NULL DEFAULT 0")
    if "archived" not in cols:
        conn.execute("ALTER TABLE perspectives ADD COLUMN archived INTEGER NOT NULL DEFAULT 0")
    for col in ("last_session_seen", "last_cron_seen"):
        if col not in cols:
            conn.execute(f"ALTER TABLE perspectives ADD COLUMN {col} TEXT")
    mcols = {r["name"] for r in conn.execute("PRAGMA table_info(messages)")}
    if "repeat_count" not in mcols:
        conn.execute("ALTER TABLE messages ADD COLUMN repeat_count INTEGER NOT NULL DEFAULT 1")
    if "last_repeat_at" not in mcols:
        conn.execute("ALTER TABLE messages ADD COLUMN last_repeat_at TEXT")
    if "kind" not in mcols:
        conn.execute("ALTER TABLE messages ADD COLUMN kind TEXT NOT NULL DEFAULT 'ask'")
    if "to_all" not in mcols:            # 1 = addressed to 'all'. No backfill: to_handles only keeps the handles it expanded to
        conn.execute("ALTER TABLE messages ADD COLUMN to_all INTEGER NOT NULL DEFAULT 0")
    conn.commit()
