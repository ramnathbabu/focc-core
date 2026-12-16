"""Agent lifecycle: invite -> enrol (pending) -> admin approval -> active -> revoke.

The auth store keeps who the agent is and which scopes were granted. This service adds the side effects on the
bus: the agent's token hash is installed in the bus's token-hash file only on approval and removed on revoke (so
the bus itself stops honouring a revoked agent immediately), the handle is registered and enabled in the bus
directory, and an enrolment ask card is filed on the Desk so an admin can approve there.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from focc_core.auth.store import AGENT_SCOPES, AuthError, AuthStore

APPROVE, DECLINE = "A", "B"


def _atomic_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tok.")
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


class AgentService:
    def __init__(self, s, auth: AuthStore):
        self.s, self.auth = s, auth
        from focc_core.writereq import WriteRequests
        self.writes = WriteRequests(s, auth, self._bus_conn)
        self.hash_file = Path(os.environ.get("BUSD_TOKEN_HASHES") or s.secret("token-hashes.json"))

    # ---- bus side effects
    def _hashes(self) -> dict:
        try:
            d = json.loads(self.hash_file.read_text())
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def _bus_conn(self):
        from focc_core.bus import db
        c = db.connect(str(self.s.paths.db))
        db.init_db(c)
        return c

    def _is_oauth_connector(self, handle: str) -> bool:
        """True when this handle is the agent behind a registered OAuth client. Such a connector authenticates with OAuth
        tokens, so no bus token hash is installed for it. The namespace of the handle says nothing: an agent enrolled with
        an fa_ token may well be called connector/something and must get its bus token."""
        import sqlite3
        try:
            with self.auth._c() as c:
                return c.execute("SELECT 1 FROM oauth_clients WHERE agent_handle=?", (handle,)).fetchone() is not None
        except sqlite3.OperationalError:                     # no OAuth tables: nothing can be a connector
            return False

    def repair_identities(self) -> list[str]:
        """Install the bus identity (token hash + directory row) of every active agent that lacks one. Fixes agents approved by
        0.8.0-0.8.2, which skipped the hash for any handle under connector/. OAuth connectors are left alone. Idempotent."""
        have = self._hashes()
        fixed = []
        for a in self.auth.agent_list():
            if a.status == "active" and a.handle not in have and not self._is_oauth_connector(a.handle):
                self._install_identity(a)
                fixed.append(a.handle)
        return fixed

    def _install_identity(self, agent, oauth_connector: bool = False) -> None:
        from focc_core.bus import directory
        if not oauth_connector:
            h = self._hashes()
            h[agent.handle] = agent.token_hash
            _atomic_json(self.hash_file, h)
        ns, _, name = agent.handle.partition("/")
        c = self._bus_conn()
        try:
            directory.register(c, handle=agent.handle, project=ns, perspective=name, launch_dir="-", work_dir="-",
                               machine="mcp", actor="mcp:enrol", claim=None)
            directory.set_enabled(c, agent.handle, True)
        finally:
            c.close()

    def _remove_identity(self, handle: str) -> None:
        from focc_core.bus import directory
        h = self._hashes()
        if h.pop(handle, None) is not None:
            _atomic_json(self.hash_file, h)
        c = self._bus_conn()
        try:
            directory.set_enabled(c, handle, False)
        finally:
            c.close()

    def _close_card(self, ask_id: str | None, option_or_drop: str, by: str) -> None:
        if not ask_id:
            return
        from focc_core.bus import asks
        c = self._bus_conn()
        try:
            body = {"ask_id": ask_id, "answered_by": by}
            body.update({"action": "answer", "option": option_or_drop} if option_or_drop in (APPROVE, DECLINE)
                        else {"action": "drop"})
            asks.act(c, body)
        except asks.AskError:
            pass                                    # already answered or gone
        finally:
            c.close()

    # ---- lifecycle
    def invite(self, handle: str, scopes: list[str], by: str, ttl_minutes: float = 60) -> str:
        return self.auth.agent_invite(handle, scopes, by, ttl_minutes)

    def enroll_request(self, code: str, note: str | None = None, requested: list[str] | None = None) -> dict:
        token, agent = self.auth.agent_enroll(code, note, requested)
        self._file_card(agent)
        return {"status": "pending", "handle": agent.handle, "token": token, "requested_scopes": list(agent.requested),
                "next": "keep this token private; it works only after an admin approves (check agent_status)"}

    def _file_card(self, agent, what: str = "agent") -> None:
        from focc_core.bus import asks
        scopes = ", ".join(agent.requested) or "(none)"
        body = {
            "title": f"New {what} {agent.handle} wants scopes: {scopes}"[:100],
            "venture": self.s.tenants.default, "blocking": "not-blocking", "reversible": True, "class": "admin",
            "problem": f"{agent.handle} used a one-time join code and is PENDING. It can do nothing until approved. "
                       f"Requested scopes: {scopes}. Note from the agent: {agent.note or '(none)'}",
            "problem_eist": f"An agent called {agent.handle} asked to join. If you approve, it gets exactly: {scopes}. "
                            "Only an admin can approve; to grant fewer scopes use the CLI (agent-approve --scopes).",
            "options": [
                {"key": APPROVE, "label": "Approve", "eist": f"Let it in with: {scopes}.", "tradeoff": "It can act within those scopes at once."},
                {"key": DECLINE, "label": "Decline", "eist": "Keep it out and revoke the pending token.", "tradeoff": "The agent needs a fresh invite."}],
            "recommended": DECLINE, "recommended_why": "Approve only if you invited this agent yourself.",
        }
        c = self._bus_conn()
        try:
            rec, _ = asks.create(c, self.s.handles.coordinator, body)
        finally:
            c.close()
        self.auth.agent_set_ask(agent.handle, rec["ask_id"])

    def ensure_connector(self, client: dict, requested: list[str], by_admin: bool, by: str, handle: str | None = None):
        """The agent behind an OAuth client: created on first consent. An admin's consent activates it at once;
        anyone else's leaves it pending behind a Desk card (the same as an enrolled agent)."""
        if client.get("agent_handle"):
            return self.auth.agent_get(client["agent_handle"])
        import re
        slug = re.sub(r"[^a-z0-9]+", "-", client["name"].lower()).strip("-")[:24] or "connector"
        handle = handle or f"connector/{slug}-{client['client_id'][3:9].lower().replace('_', 'x').replace('-', 'y')}"
        agent = self.auth.agent_create_pending(handle, requested, f"OAuth connector {client['name']}")
        if by_admin:
            agent = self.approve(handle, by, oauth_connector=True)    # not bound to its client yet at this point
        else:
            self._file_card(agent, "connector")
        return agent

    def approve(self, handle: str, by: str, scopes: list[str] | None = None, oauth_connector: bool | None = None):
        agent = self.auth.agent_approve(handle, by, scopes)
        self._install_identity(agent, self._is_oauth_connector(handle) if oauth_connector is None else oauth_connector)
        self._close_card(agent.ask_id, APPROVE, by)
        return agent

    def decline(self, handle: str, by: str) -> None:
        a = self.auth.agent_get(handle)
        if a is None or a.status != "pending":
            raise AuthError(f"{handle} is not a pending agent")
        self.auth.agent_revoke(handle, by)
        self._close_card(a.ask_id, DECLINE, by)

    def set_scopes(self, handle: str, scopes: list[str], by: str):
        return self.auth.agent_set_scopes(handle, scopes, by)

    def revoke(self, handle: str, by: str) -> bool:
        a = self.auth.agent_get(handle)
        ok = self.auth.agent_revoke(handle, by)
        self._remove_identity(handle)
        if a is not None and a.status == "pending":
            self._close_card(a.ask_id, "drop", by)
        return ok

    def public(self, agent) -> dict:
        return {"handle": agent.handle, "status": agent.status, "scopes": list(agent.scopes),
                "requested": list(agent.requested), "note": agent.note}
