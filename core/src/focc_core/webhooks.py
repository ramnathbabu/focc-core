"""Outbound webhooks for cloud-hosted bots that cannot hold an SSE connection.

Per agent an admin stores a destination URL, a bearer and an optional HMAC secret. They are encrypted at rest with
a key from the instance secrets directory and are WRITE-ONLY: no CLI command or API returns them, and nothing here
ever logs them (errors are reduced to a status code or an exception class name).

On each event the agent may see (the same scope filter as the SSE stream) FOCC POSTs a small JSON body without any
message text; the bot pulls the text with its own scoped token. Failures retry with backoff, then land in a
dead-letter list the admin can read and re-send. A per-agent hourly cap keeps a loop from running up the bot's usage.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets as _secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from cryptography.fernet import Fernet

from focc_core import agent_events
from focc_core.auth.store import AuthError, AuthStore

SCHEMA = """
CREATE TABLE IF NOT EXISTS webhooks (
  handle TEXT PRIMARY KEY, url_enc BLOB NOT NULL, bearer_enc BLOB NOT NULL, hmac_enc BLOB,
  events TEXT NOT NULL, backlog INTEGER NOT NULL DEFAULT 0, initialised INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL, created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhook_seen (handle TEXT NOT NULL, key TEXT NOT NULL, val TEXT, PRIMARY KEY (handle, key));
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id INTEGER PRIMARY KEY AUTOINCREMENT, handle TEXT NOT NULL, key TEXT NOT NULL, status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, last_status TEXT, payload TEXT, at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wd_handle ON webhook_deliveries(handle, at);
"""
RETRY_DELAYS = (2.0, 8.0)          # between the 3 tries


class WebhookError(AuthError):
    pass


def _key(s) -> bytes:
    p = s.secret("webhook-key")
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(Fernet.generate_key().decode() + "\n")
    except FileExistsError:
        pass
    return p.read_text().strip().encode()


class WebhookService:
    def __init__(self, s, auth: AuthStore, sleep: Callable[[float], None] = time.sleep,
                 opener: Callable | None = None):
        self.s, self.auth, self.sleep = s, auth, sleep
        self.opener = opener or self._post
        self._fernet = Fernet(_key(s))
        with auth._c() as c:
            c.executescript(SCHEMA)
        from focc_core.writereq import WriteRequests
        self.writes = WriteRequests(s, auth)                 # read-only here: the requester's own requests for write_request events

    # ---- configuration (admin only; callers enforce that)
    def configure(self, handle: str, url: str, bearer: str, events: list[str], by: str, hmac_secret: str | None = None,
                  backlog: bool = False, allow_insecure: bool = False) -> None:
        ag = self.auth.agent_get(handle)
        if ag is None or ag.status != "active":
            raise WebhookError(f"{handle} is not an active agent")
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("https", "http") or not u.netloc or u.username or u.password:
            raise WebhookError("webhook URL must be an http(s) URL without credentials in it")
        if u.scheme == "http" and not allow_insecure:
            raise WebhookError("webhook URL must be https (use --allow-insecure-http only for local testing)")
        if not bearer or len(bearer) < 8:
            raise WebhookError("bearer must be at least 8 characters")
        bad = [e for e in events if e not in agent_events.EVENT_TYPES]
        if bad or not events:
            raise WebhookError(f"events must be a non-empty subset of {', '.join(agent_events.EVENT_TYPES)}")
        enc = lambda v: self._fernet.encrypt(v.encode())            # noqa: E731
        with self.auth._c() as c:
            c.execute("INSERT OR REPLACE INTO webhooks(handle,url_enc,bearer_enc,hmac_enc,events,backlog,initialised,active,"
                      "created_at,created_by) VALUES (?,?,?,?,?,?,0,1,?,?)",
                      (handle, enc(url), enc(bearer), enc(hmac_secret) if hmac_secret else None,
                       json.dumps(sorted(set(events))), 1 if backlog else 0, self.auth.now(), by))
            c.execute("DELETE FROM webhook_seen WHERE handle=?", (handle,))
            self.auth._audit(c, "webhook-set", handle, f"{by}: {','.join(events)}")      # never the URL or bearer

    def set_events(self, handle: str, events: list[str], by: str) -> None:
        """Change which events are pushed without re-entering (or ever seeing) the URL, bearer and HMAC secret."""
        bad = [e for e in events if e not in agent_events.EVENT_TYPES]
        if bad or not events:
            raise WebhookError(f"events must be a non-empty subset of {', '.join(agent_events.EVENT_TYPES)}")
        with self.auth._c() as c:
            if not c.execute("UPDATE webhooks SET events=? WHERE handle=?", (json.dumps(sorted(set(events))), handle)).rowcount:
                raise WebhookError(f"{handle} has no webhook")
            self.auth._audit(c, "webhook-events", handle, f"{by}: {','.join(events)}")

    def remove(self, handle: str, by: str) -> bool:
        with self.auth._c() as c:
            n = c.execute("DELETE FROM webhooks WHERE handle=?", (handle,)).rowcount
            self.auth._audit(c, "webhook-remove", handle, by)
        return bool(n)

    def list(self) -> list[dict]:
        """Configuration status without any secret, and without even the host."""
        with self.auth._c() as c:
            rows = c.execute("SELECT handle,events,backlog,active,created_at,created_by FROM webhooks ORDER BY handle").fetchall()
            out = []
            for r in rows:
                dead = c.execute("SELECT count(*) FROM webhook_deliveries WHERE handle=? AND status='dead'", (r["handle"],)).fetchone()[0]
                last = c.execute("SELECT status,last_status,at FROM webhook_deliveries WHERE handle=? AND status IN ('ok','dead') "
                                 "ORDER BY id DESC LIMIT 1", (r["handle"],)).fetchone()
                out.append({"handle": r["handle"], "events": json.loads(r["events"]), "active": bool(r["active"]),
                            "configured": True, "dead_letters": dead,
                            "last_delivery": dict(last) if last else None, "created_by": r["created_by"]})
        return out

    def dead_letters(self, handle: str | None = None) -> list[dict]:
        with self.auth._c() as c:
            q = "SELECT id,handle,key,attempts,last_status,at,payload FROM webhook_deliveries WHERE status='dead'"
            rows = c.execute(q + (" AND handle=?" if handle else "") + " ORDER BY id", (handle,) if handle else ()).fetchall()
        return [dict(r) | {"payload": json.loads(r["payload"])} for r in rows]

    # ---- delivery
    def _row(self, handle: str):
        with self.auth._c() as c:
            return c.execute("SELECT * FROM webhooks WHERE handle=? AND active=1", (handle,)).fetchone()

    def _dec(self, blob) -> str | None:
        return self._fernet.decrypt(blob).decode() if blob else None

    @staticmethod
    def _post(url: str, headers: dict, body: bytes, timeout: float) -> int:
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def payload(self, ev: agent_events.Event, handle: str) -> dict:
        base = self.s.urls.base_url.rstrip("/")
        d = ev.data
        subject = d.get("subject") or d.get("title")
        out = {"event": ev.kind, "id": ev.id, "from": d.get("from"), "subject": subject,
               "created": d.get("created"), "instance": self.s.org.slug, "agent": handle,
               "links": {"rest_tool_url": base + "/api/agent/tools", "mcp_url": base + "/mcp"}}
        # A write request resolved or answered: give the request id so the bot can fetch the result with its own token
        # (write_request_status), with or without bus access. No result text is ever in the webhook body.
        rid = d.get("request_id") or (re.search(r"\bwr-[0-9a-f]{10}\b", subject or "") or [None])[0]
        if rid:
            out["request_id"] = rid
            out["links"]["write_request_status"] = {"tool": "write_request_status", "url": base + "/api/agent/tools/write_request_status",
                                                    "arguments": {"id": rid}}
            if d.get("status"):
                out["status"] = d["status"]
        return out

    def _sign(self, secret: str | None, body: bytes, headers: dict) -> None:
        if not secret:
            return
        ts = str(int(time.time()))
        headers["X-FOCC-Timestamp"] = ts
        headers["X-FOCC-Signature"] = "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()

    def _deliver(self, row, payload: dict) -> tuple[bool, str]:
        url, bearer, secret = self._dec(row["url_enc"]), self._dec(row["bearer_enc"]), self._dec(row["hmac_enc"])
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode()
        last = "no attempt"
        for attempt in range(3):
            headers = {"Authorization": f"Bearer {bearer}", "Content-Type": "application/json",
                       "User-Agent": "focc-webhook/1", "X-FOCC-Event": payload["event"], "X-FOCC-Delivery": _secrets.token_hex(8)}
            self._sign(secret, body, headers)
            try:
                code = self.opener(url, headers, body, float(self.s.agents.webhook_timeout_s))
                last = f"http {code}"
                if 200 <= code < 300:
                    return True, last
                if 400 <= code < 500 and code not in (408, 429):
                    return False, last                          # the receiver rejected it: retrying will not help
            except Exception as e:  # noqa: BLE001 - class name only: exception text can contain the URL
                last = f"error {type(e).__name__}"
            if attempt < 2:
                self.sleep(RETRY_DELAYS[attempt])
        return False, last

    def _sent_last_hour(self, handle: str) -> int:
        with self.auth._c() as c:
            return c.execute("SELECT count(*) FROM webhook_deliveries WHERE handle=? AND status IN ('ok','dead') AND at>?",
                             (handle, self.auth.now() - 3600)).fetchone()[0]

    def run_once(self, handle: str | None = None) -> dict:
        """One pass over every (or one) configured agent. Returns counts; never raises on delivery problems."""
        from focc_core.bus import db
        stats = {"sent": 0, "dead": 0, "limited": 0}
        with self.auth._c() as c:
            handles = [r["handle"] for r in c.execute("SELECT handle FROM webhooks WHERE active=1")]
        if handle:
            handles = [h for h in handles if h == handle]
        if not handles:
            return stats
        conn = db.connect(str(self.s.paths.db))
        db.init_db(conn)
        try:
            for h in handles:
                self._pass(conn, h, stats)
        finally:
            conn.close()
        return stats

    def _pass(self, conn, handle: str, stats: dict) -> None:
        row, ag = self._row(handle), self.auth.agent_get(handle)
        if row is None or ag is None or ag.status != "active":
            return                                              # revoked or paused: nothing is pushed
        types = set(json.loads(row["events"]))
        with self.auth._c() as c:
            rows = c.execute("SELECT key,val FROM webhook_seen WHERE handle=?", (handle,)).fetchall()
        seen = {r["key"] for r in rows}
        state = {"seen": {k.split(":", 1)[1] for k in seen if k.startswith(("message:", "mention:"))},
                 "asks": {r["key"][9:]: r["val"] for r in rows if r["key"].startswith("askstate:")},
                 "reqs": {r["key"][9:]: r["val"] for r in rows if r["key"].startswith("reqstate:")}}
        first = not row["initialised"]
        events = agent_events.scan(agent_events.DbSource(conn, handle, self.writes), handle, set(ag.scopes), state, first, types)
        with self.auth._c() as c:                               # remember ask and request states so old results never replay
            c.executemany("INSERT OR REPLACE INTO webhook_seen VALUES (?,?,?)",
                          [(handle, f"askstate:{a}", st) for a, st in state["asks"].items()]
                          + [(handle, f"reqstate:{a}", st) for a, st in state.get("reqs", {}).items()])
        if first:
            with self.auth._c() as c:
                c.execute("UPDATE webhooks SET initialised=1 WHERE handle=?", (handle,))
            if not row["backlog"]:                              # only what happens after configuration
                with self.auth._c() as c:
                    c.executemany("INSERT OR IGNORE INTO webhook_seen VALUES (?,?,NULL)", [(handle, e.key) for e in events])
                return
        # answers need the previous ask states: persist them as seen keys
        events = [e for e in events if e.key not in seen]
        cap = int(self.s.agents.webhook_rate_per_hour)
        for ev in events:
            if self._sent_last_hour(handle) >= cap:
                stats["limited"] += 1
                self._note_limited(handle)
                continue                                        # not marked seen: it goes out when the budget frees up
            payload = self.payload(ev, handle)
            ok, last = self._deliver(row, payload)
            with self.auth._c() as c:
                c.execute("INSERT OR IGNORE INTO webhook_seen VALUES (?,?,NULL)", (handle, ev.key))
                c.execute("INSERT INTO webhook_deliveries(handle,key,status,attempts,last_status,payload,at) VALUES (?,?,?,?,?,?,?)",
                          (handle, ev.key, "ok" if ok else "dead", 1 if ok else 3, last, json.dumps(payload), self.auth.now()))
            stats["sent" if ok else "dead"] += 1

    def _note_limited(self, handle: str) -> None:
        hour = int(self.auth.now() // 3600)
        with self.auth._c() as c:
            c.execute("INSERT OR IGNORE INTO webhook_deliveries(handle,key,status,attempts,last_status,payload,at) "
                      "SELECT ?,?,?,0,?,?,? WHERE NOT EXISTS (SELECT 1 FROM webhook_deliveries WHERE handle=? AND key=?)",
                      (handle, f"limited:{hour}", "limited", "rate limit reached", "{}", self.auth.now(), handle, f"limited:{hour}"))

    def retry_dead(self, delivery_id: int) -> tuple[bool, str]:
        with self.auth._c() as c:
            r = c.execute("SELECT * FROM webhook_deliveries WHERE id=? AND status='dead'", (delivery_id,)).fetchone()
        if r is None:
            raise WebhookError("no such dead letter")
        row = self._row(r["handle"])
        if row is None:
            raise WebhookError("the agent has no active webhook")
        ok, last = self._deliver(row, json.loads(r["payload"]))
        with self.auth._c() as c:
            c.execute("UPDATE webhook_deliveries SET status=?, last_status=?, attempts=attempts+3 WHERE id=?",
                      ("ok" if ok else "dead", last, delivery_id))
        return ok, last
