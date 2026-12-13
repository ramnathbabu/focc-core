"""Request body size limits and per-client rate limits for the Desk app (pure ASGI, in-memory).

Body limit: bodies over `limits.max_body_bytes` (default 1 MiB) get 413, whether announced by Content-Length or streamed
chunked. Only the agent upload paths (`/mcp`, `/api/agent/tools/pub_stage`) may go up to `limits.max_upload_bytes`.

Rate limit: a token bucket per (rule, client) on the unauthenticated or credential-checking POSTs: /login, /register,
/token, /authorize/decision. A limit of 0 disables a rule. The client is the peer address; when the peer is a loopback or
private address (a reverse proxy in front) the LAST X-Forwarded-For entry is used instead, which is the address the proxy
itself appended. Limits are per process and reset on restart: a brake against floods and guessing, not a quota system.
"""
from __future__ import annotations

import ipaddress
import json
import time

UPLOAD_PATHS = ("/mcp", "/api/agent/tools/pub_stage")
SEC = [(b"x-frame-options", b"DENY"), (b"x-content-type-options", b"nosniff"), (b"cache-control", b"no-store")]


def _respond(status: int, body: dict, extra: list | None = None):
    raw = json.dumps(body).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode()), *SEC, *(extra or [])]
    return [{"type": "http.response.start", "status": status, "headers": headers}, {"type": "http.response.body", "body": raw}]


class _TooLarge(Exception):
    pass


def _is_too_large(e: BaseException) -> bool:
    if isinstance(e, _TooLarge):
        return True
    return isinstance(e, BaseExceptionGroup) and bool(e.exceptions) and all(_is_too_large(x) for x in e.exceptions)


class BodyLimit:
    def __init__(self, app, default_limit: int, upload_limit: int, upload_paths=UPLOAD_PATHS):
        self.app, self.default, self.upload, self.upload_paths = app, int(default_limit), int(upload_limit), tuple(upload_paths)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = self.upload if scope.get("path") in self.upload_paths else self.default
        if limit <= 0:
            return await self.app(scope, receive, send)
        headers = dict(scope.get("headers") or [])
        try:
            declared = int(headers.get(b"content-length", b"0") or 0)
        except ValueError:
            declared = limit + 1
        if declared > limit:
            for m in _respond(413, {"error": "request body too large", "limit_bytes": limit}):
                await send(m)
            return
        seen, started = 0, False

        async def counted():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > limit:
                    raise _TooLarge()
            return msg

        async def tracking_send(m):
            nonlocal started
            started = started or m["type"] == "http.response.start"
            await send(m)
        try:
            await self.app(scope, counted, tracking_send)
        except BaseException as e:                                     # BaseHTTPMiddleware wraps it in an exception group
            if not _is_too_large(e):
                raise
            if not started:
                for m in _respond(413, {"error": "request body too large", "limit_bytes": limit}):
                    await send(m)


class Limiter:
    """Token buckets: capacity = the per-minute limit, refilled continuously."""

    def __init__(self, rules: dict[str, int], clock=time.monotonic):
        self.rules, self.clock, self.buckets = {k: int(v) for k, v in rules.items() if int(v) > 0}, clock, {}

    def allow(self, rule: str, client: str) -> tuple[bool, int]:
        per_min = self.rules.get(rule, 0)
        if per_min <= 0:
            return True, 0
        now = self.clock()
        tokens, last = self.buckets.get((rule, client), (float(per_min), now))
        tokens = min(float(per_min), tokens + (now - last) * per_min / 60.0)
        if tokens >= 1.0:
            self.buckets[(rule, client)] = (tokens - 1.0, now)
            ok, wait = True, 0
        else:
            self.buckets[(rule, client)] = (tokens, now)
            ok, wait = False, int((1.0 - tokens) * 60.0 / per_min) + 1
        if len(self.buckets) > 20000:                                  # bound memory: drop buckets that are full again
            self.buckets = {k: v for k, v in self.buckets.items() if v[0] < self.rules.get(k[0], 0) - 0.5}
        return ok, wait


def client_key(scope) -> str:
    peer = (scope.get("client") or ("-", 0))[0]
    try:
        ip = ipaddress.ip_address(peer)
    except ValueError:
        return str(peer)
    if ip.is_loopback or ip.is_private:
        xff = dict(scope.get("headers") or []).get(b"x-forwarded-for", b"").decode("latin-1")
        last = xff.split(",")[-1].strip() if xff else ""
        if last:
            return last
    return str(ip)


class RateLimit:
    RULES = {"/login": "login", "/register": "register", "/token": "token", "/authorize/decision": "decision"}

    def __init__(self, app, limiter: Limiter):
        self.app, self.limiter = app, limiter

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("method") == "POST":
            rule = self.RULES.get(scope.get("path"))
            if rule:
                ok, wait = self.limiter.allow(rule, client_key(scope))
                if not ok:
                    for m in _respond(429, {"error": "too many requests", "retry_after": wait}, [(b"retry-after", str(wait).encode())]):
                        await send(m)
                    return
        await self.app(scope, receive, send)
