"""OAuth 2.1 authorization server for external MCP connectors (claude.ai custom connectors, hosted bots, ChatGPT).

Follows the MCP authorization spec (2025-06-18): the Desk app's /mcp is the protected resource (RFC 9728 metadata),
this is its authorization server (RFC 8414 metadata), clients register dynamically (RFC 7591), authorization-code flow
with PKCE S256 only, resource indicators (RFC 8707) bind every token to the /mcp URL, refresh tokens rotate with reuse
detection, and revocation follows RFC 7009. Codes and tokens are stored as sha256 only.

A connector is an agent principal (agents.py): one agent per registered client, handle connector/<name>-<id>. Only an
admin's consent activates it; anyone else's consent leaves it pending with a Desk card, like agent-approve.
Connectors never get direct-write scopes; their writes go through write requests.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import urllib.parse
from dataclasses import dataclass

from focc_core.auth.store import AuthError, AuthStore

DEFAULT_SCOPES = ("desk:read", "pub:read", "write:request")
GRANTABLE_SCOPES = ("bus:read", "desk:read", "pub:read", "write:request")      # never the direct-write scopes
ACCESS_TTL, REFRESH_TTL, CODE_TTL, REQUEST_TTL = 3600, 30 * 86400, 300, 600
MAX_CLIENTS = 500
VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
SCHEMA = """
CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY, name TEXT NOT NULL, redirect_uris TEXT NOT NULL, secret_hash TEXT,
  agent_handle TEXT, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_requests (
  id TEXT PRIMARY KEY, user_handle TEXT NOT NULL, params TEXT NOT NULL, expires_at REAL NOT NULL, used_at REAL
);
CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL,
  resource TEXT NOT NULL, scopes TEXT NOT NULL, user_handle TEXT NOT NULL, expires_at REAL NOT NULL, used_at REAL
);
CREATE TABLE IF NOT EXISTS oauth_tokens (
  token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT NOT NULL, family TEXT NOT NULL, resource TEXT NOT NULL,
  expires_at REAL NOT NULL, used_at REAL, revoked_at REAL, last_used_at REAL
);
CREATE INDEX IF NOT EXISTS idx_ot_family ON oauth_tokens(family);
CREATE INDEX IF NOT EXISTS idx_ot_client ON oauth_tokens(client_id);
"""


class OAuthError(Exception):
    """An OAuth protocol error: `code` is the RFC error code, `status` the HTTP status for the token endpoint."""

    def __init__(self, code: str, desc: str = "", status: int = 400):
        super().__init__(desc or code)
        self.code, self.desc, self.status = code, desc, status


def _h(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def valid_redirect(uri: str) -> bool:
    try:
        u = urllib.parse.urlsplit(uri)
    except ValueError:
        return False
    if u.fragment or u.username or u.password or not u.netloc:
        return False
    if u.scheme == "https":
        return True
    return u.scheme == "http" and (u.hostname or "") in ("localhost", "127.0.0.1", "::1")


@dataclass
class AuthRequest:
    id: str
    client_id: str
    redirect_uri: str
    state: str
    challenge: str
    resource: str
    scopes: list


class OAuthServer:
    def __init__(self, s, auth: AuthStore, grantable: tuple | None = None, default_scopes: tuple | None = None):
        """grantable / default_scopes let a deployment with a smaller tool set offer fewer scopes (never more than AGENT_SCOPES)."""
        self.s, self.auth = s, auth
        self.grantable = tuple(grantable or GRANTABLE_SCOPES)
        self.default_scopes = tuple(default_scopes or DEFAULT_SCOPES)
        with auth._c() as c:
            c.executescript(SCHEMA)

    # ---- identifiers
    @property
    def issuer(self) -> str:
        return self.s.urls.base_url.rstrip("/")

    @property
    def resource(self) -> str:
        return self.issuer + "/mcp"

    def metadata(self) -> dict:
        i = self.issuer
        return {"issuer": i, "authorization_endpoint": i + "/authorize", "token_endpoint": i + "/token",
                "registration_endpoint": i + "/register", "revocation_endpoint": i + "/revoke",
                "response_types_supported": ["code"], "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"], "scopes_supported": list(self.grantable),
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
                "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post"],
                "authorization_response_iss_parameter_supported": True}

    def resource_metadata(self) -> dict:
        return {"resource": self.resource, "authorization_servers": [self.issuer], "scopes_supported": list(self.grantable),
                "bearer_methods_supported": ["header"], "resource_name": f"{self.s.org.name} FOCC"}

    def resource_metadata_url(self) -> str:
        return self.issuer + "/.well-known/oauth-protected-resource/mcp"

    # ---- dynamic client registration (RFC 7591)
    def register(self, body: dict) -> dict:
        if not isinstance(body, dict):
            raise OAuthError("invalid_client_metadata", "body must be a JSON object")
        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not 1 <= len(uris) <= 5 or not all(isinstance(u, str) and valid_redirect(u) for u in uris):
            raise OAuthError("invalid_redirect_uri", "redirect_uris: 1 to 5 https URLs (http only for localhost), no fragments")
        method = body.get("token_endpoint_auth_method", "none")
        if method not in ("none", "client_secret_post"):
            raise OAuthError("invalid_client_metadata", "token_endpoint_auth_method must be none or client_secret_post")
        if body.get("grant_types") and not set(body["grant_types"]) <= {"authorization_code", "refresh_token"}:
            raise OAuthError("invalid_client_metadata", "only authorization_code and refresh_token are supported")
        name = re.sub(r"[^\w .@:/-]", "", str(body.get("client_name") or "MCP connector"))[:60].strip() or "MCP connector"
        with self.auth._c() as c:
            if c.execute("SELECT count(*) FROM oauth_clients").fetchone()[0] >= MAX_CLIENTS:
                raise OAuthError("invalid_client_metadata", "too many registered clients", 429)
            cid = "fc_" + secrets.token_urlsafe(18)
            secret = secrets.token_urlsafe(32) if method == "client_secret_post" else None
            c.execute("INSERT INTO oauth_clients VALUES (?,?,?,?,NULL,?)",
                      (cid, name, json.dumps(uris), _h(secret) if secret else None, self.auth.now()))
            self.auth._audit(c, "oauth-register", cid, name)
        out = {"client_id": cid, "client_id_issued_at": int(self.auth.now()), "client_name": name, "redirect_uris": uris,
               "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
               "token_endpoint_auth_method": method}
        if secret:
            out["client_secret"] = secret
        return out

    def client(self, client_id: str) -> dict | None:
        with self.auth._c() as c:
            r = c.execute("SELECT * FROM oauth_clients WHERE client_id=?", (client_id or "",)).fetchone()
        return (dict(r) | {"redirect_uris": json.loads(r["redirect_uris"])}) if r else None

    # ---- authorization request
    def begin(self, q: dict, user_handle: str) -> AuthRequest:
        """Validate an /authorize request. Raises OAuthError with code 'show' (do not redirect) for a bad client/redirect."""
        cl = self.client(q.get("client_id", ""))
        ru = q.get("redirect_uri", "")
        if cl is None:
            raise OAuthError("show", "unknown client")
        if ru not in cl["redirect_uris"]:
            raise OAuthError("show", "redirect_uri is not registered for this client")
        state = q.get("state", "")

        def err(code, desc):
            e = OAuthError(code, desc)
            e.redirect = (ru, state)       # type: ignore[attr-defined]
            return e
        if q.get("response_type") != "code":
            raise err("unsupported_response_type", "only response_type=code")
        ch = q.get("code_challenge", "")
        if not ch or q.get("code_challenge_method") != "S256" or not re.match(r"^[A-Za-z0-9_-]{43}$", ch):
            raise err("invalid_request", "PKCE is required: code_challenge (S256) and code_challenge_method=S256")
        resource = q.get("resource") or self.resource
        if resource != self.resource:
            raise err("invalid_target", f"resource must be {self.resource}")
        asked = [x for x in q.get("scope", "").split() if x in self.grantable]
        scopes = [x for x in self.grantable if x in asked] or list(self.default_scopes)
        rid = secrets.token_urlsafe(24)
        with self.auth._c() as c:
            c.execute("INSERT INTO oauth_requests VALUES (?,?,?,?,NULL)", (rid, user_handle, json.dumps({
                "client_id": cl["client_id"], "redirect_uri": ru, "state": state, "challenge": ch, "resource": resource,
                "scopes": scopes}), self.auth.now() + REQUEST_TTL))
        return AuthRequest(rid, cl["client_id"], ru, state, ch, resource, scopes)

    def request(self, rid: str, user_handle: str) -> AuthRequest | None:
        with self.auth._c() as c:
            r = c.execute("SELECT * FROM oauth_requests WHERE id=?", (rid or "",)).fetchone()
        if r is None or r["used_at"] or r["expires_at"] < self.auth.now() or r["user_handle"] != user_handle:
            return None
        p = json.loads(r["params"])
        return AuthRequest(r["id"], p["client_id"], p["redirect_uri"], p["state"], p["challenge"], p["resource"], p["scopes"])

    def consume_request(self, rid: str) -> None:
        with self.auth._c() as c:
            c.execute("UPDATE oauth_requests SET used_at=? WHERE id=?", (self.auth.now(), rid))

    def issue_code(self, req: AuthRequest, user_handle: str, scopes: list[str]) -> str:
        raw = secrets.token_urlsafe(32)
        with self.auth._c() as c:
            c.execute("INSERT INTO oauth_codes VALUES (?,?,?,?,?,?,?,?,NULL)",
                      (_h(raw), req.client_id, req.redirect_uri, req.challenge, req.resource, json.dumps(scopes),
                       user_handle, self.auth.now() + CODE_TTL))
        return raw

    # ---- token endpoint
    @staticmethod
    def _fail(c, code: str, desc: str):
        """Keep what the failing request already wrote (a burnt code, a revoked family), then raise."""
        c.execute("COMMIT")
        raise OAuthError(code, desc)

    def _client_auth(self, client_id: str, secret: str | None) -> dict:
        cl = self.client(client_id)
        if cl is None:
            raise OAuthError("invalid_client", "unknown client", 401)
        if cl["secret_hash"] and not (secret and hmac.compare_digest(cl["secret_hash"], _h(secret))):
            raise OAuthError("invalid_client", "client authentication failed", 401)
        return cl

    def _mint(self, c, client_id: str, family: str, resource: str) -> tuple[str, str]:
        now = self.auth.now()
        acc, ref = "fo_" + secrets.token_urlsafe(32), "fr_" + secrets.token_urlsafe(32)
        c.execute("INSERT INTO oauth_tokens VALUES (?,?,?,?,?,?,NULL,NULL,NULL)", (_h(acc), "access", client_id, family, resource, now + ACCESS_TTL))
        c.execute("INSERT INTO oauth_tokens VALUES (?,?,?,?,?,?,NULL,NULL,NULL)", (_h(ref), "refresh", client_id, family, resource, now + REFRESH_TTL))
        return acc, ref

    def _response(self, c, cl: dict, family: str, resource: str) -> dict:
        acc, ref = self._mint(c, cl["client_id"], family, resource)
        ag = self.auth.agent_get(cl["agent_handle"]) if cl["agent_handle"] else None
        return {"access_token": acc, "token_type": "Bearer", "expires_in": ACCESS_TTL, "refresh_token": ref,
                "scope": " ".join(ag.scopes) if ag else ""}

    def token(self, f: dict) -> dict:
        gt = f.get("grant_type")
        cl = self._client_auth(f.get("client_id", ""), f.get("client_secret"))
        now = self.auth.now()
        if gt == "authorization_code":
            code = f.get("code", "")
            with self.auth._c() as c:
                c.execute("BEGIN IMMEDIATE")
                r = c.execute("SELECT * FROM oauth_codes WHERE code_hash=?", (_h(code),)).fetchone()
                if r is None or r["client_id"] != cl["client_id"]:
                    raise OAuthError("invalid_grant", "unknown authorization code")
                if r["used_at"]:                       # a replayed code: everything issued from it is revoked
                    c.execute("UPDATE oauth_tokens SET revoked_at=? WHERE family=? AND revoked_at IS NULL", (now, "c:" + r["code_hash"][:16]))
                    self.auth._audit(c, "oauth-code-reuse", cl["client_id"], "family revoked")
                    self._fail(c, "invalid_grant", "authorization code already used")
                c.execute("UPDATE oauth_codes SET used_at=? WHERE code_hash=?", (now, r["code_hash"]))
                if r["expires_at"] < now:
                    self._fail(c, "invalid_grant", "authorization code expired")
                if f.get("redirect_uri") != r["redirect_uri"]:
                    self._fail(c, "invalid_grant", "redirect_uri does not match the authorization request")
                v = f.get("code_verifier", "")
                if not VERIFIER_RE.match(v) or not hmac.compare_digest(s256(v), r["challenge"]):
                    self._fail(c, "invalid_grant", "PKCE verification failed")      # the code is burnt either way
                if f.get("resource") and f["resource"] != r["resource"]:
                    self._fail(c, "invalid_target", "resource does not match the authorization request")
                return self._response(c, cl, "c:" + r["code_hash"][:16], r["resource"])
        if gt == "refresh_token":
            raw = f.get("refresh_token", "")
            with self.auth._c() as c:
                c.execute("BEGIN IMMEDIATE")
                r = c.execute("SELECT * FROM oauth_tokens WHERE token_hash=? AND kind='refresh'", (_h(raw),)).fetchone()
                if r is None or r["client_id"] != cl["client_id"] or r["revoked_at"]:
                    raise OAuthError("invalid_grant", "invalid refresh token")
                if r["used_at"]:                       # reuse of a rotated token: assume theft, kill the whole family
                    c.execute("UPDATE oauth_tokens SET revoked_at=? WHERE family=? AND revoked_at IS NULL", (now, r["family"]))
                    self.auth._audit(c, "oauth-refresh-reuse", cl["client_id"], "family revoked")
                    self._fail(c, "invalid_grant", "refresh token already used")
                if r["expires_at"] < now:
                    raise OAuthError("invalid_grant", "refresh token expired")
                if f.get("resource") and f["resource"] != r["resource"]:
                    raise OAuthError("invalid_target", "resource does not match")
                ag = self.auth.agent_get(cl["agent_handle"]) if cl["agent_handle"] else None
                if ag is None or ag.status != "active":
                    raise OAuthError("invalid_grant", "this connector is not active")
                c.execute("UPDATE oauth_tokens SET used_at=? WHERE token_hash=?", (now, r["token_hash"]))
                return self._response(c, cl, r["family"], r["resource"])
        raise OAuthError("unsupported_grant_type", "authorization_code or refresh_token")

    def revoke(self, f: dict) -> None:
        """RFC 7009: always succeeds from the caller's view; revoking either token kills its whole family."""
        cl = self._client_auth(f.get("client_id", ""), f.get("client_secret"))
        with self.auth._c() as c:
            r = c.execute("SELECT * FROM oauth_tokens WHERE token_hash=?", (_h(f.get("token", "")),)).fetchone()
            if r and r["client_id"] == cl["client_id"]:
                c.execute("UPDATE oauth_tokens SET revoked_at=? WHERE family=? AND revoked_at IS NULL", (self.auth.now(), r["family"]))
                self.auth._audit(c, "oauth-revoke", cl["client_id"], r["kind"])

    # ---- resolving an access token (called on every /mcp request)
    def access(self, raw: str, audience: str | None) -> dict | None:
        """Valid access token -> {client_id, agent_handle}; None if unknown, expired, revoked or for another audience."""
        with self.auth._c() as c:
            r = c.execute("SELECT t.*, o.agent_handle FROM oauth_tokens t JOIN oauth_clients o ON o.client_id=t.client_id "
                          "WHERE t.token_hash=? AND t.kind='access'", (_h(raw),)).fetchone()
            if r is None or r["revoked_at"] or r["expires_at"] < self.auth.now() or not audience or r["resource"] != audience:
                return None
            c.execute("UPDATE oauth_tokens SET last_used_at=? WHERE token_hash=?", (self.auth.now(), r["token_hash"]))
        return {"client_id": r["client_id"], "agent_handle": r["agent_handle"]}

    # ---- connectors = agents
    def connector_for(self, client_id: str) -> str | None:
        cl = self.client(client_id)
        return cl["agent_handle"] if cl else None

    def bind_agent(self, client_id: str, handle: str) -> None:
        with self.auth._c() as c:
            c.execute("UPDATE oauth_clients SET agent_handle=? WHERE client_id=?", (handle, client_id))

    def connectors(self) -> list[dict]:
        out = []
        with self.auth._c() as c:
            rows = c.execute("SELECT * FROM oauth_clients ORDER BY created_at").fetchall()
            for r in rows:
                last = c.execute("SELECT max(last_used_at) FROM oauth_tokens WHERE client_id=?", (r["client_id"],)).fetchone()[0]
                live = c.execute("SELECT count(*) FROM oauth_tokens WHERE client_id=? AND kind='refresh' AND revoked_at IS NULL "
                                 "AND used_at IS NULL AND expires_at>?", (r["client_id"], self.auth.now())).fetchone()[0]
                ag = self.auth.agent_get(r["agent_handle"]) if r["agent_handle"] else None
                out.append({"client_id": r["client_id"], "name": r["name"], "agent": r["agent_handle"],
                            "status": ag.status if ag else "unconnected", "scopes": list(ag.scopes) if ag else [],
                            "live_sessions": live, "last_used_at": last})
        return out

    def revoke_client(self, client_id: str) -> None:
        with self.auth._c() as c:
            c.execute("UPDATE oauth_tokens SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL", (self.auth.now(), client_id))
