"""MCP server (official Python SDK, low-level API so the tool list can differ per caller).

Transports: stdio (`focc-core mcp-serve`, token from FOCC_AGENT_TOKEN or --token-file) and streamable HTTP, served
by the desk app at /mcp with `Authorization: Bearer <agent token>`. Tools the caller's grants do not allow are
not listed, and are refused if called anyway.
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import os
from typing import Callable

import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager

from focc_core import __version__
from focc_core import agent_api as api

_ctx: contextvars.ContextVar = contextvars.ContextVar("focc_agent_ctx", default=None)


def build_server(s, get_ctx: Callable[[], api.Ctx | None], registry=None) -> Server:
    registry = registry or api._default
    server = Server(f"{s.org.name} FOCC", version=__version__)

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        ctx = get_ctx()
        if ctx is None:
            return []
        return [types.Tool(name=t.name, description=f"[{t.scope or 'identity'}] {t.description}", inputSchema=t.schema)
                for t in registry.visible(ctx.principal)]

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict | None):
        ctx = get_ctx()
        if ctx is None:
            raise PermissionError("not authenticated")
        try:
            res = await asyncio.to_thread(registry.call, ctx, name, arguments)
        except api.ToolError as e:
            raise RuntimeError(f"{e.status}: {e.detail}") from None
        except Exception as e:  # noqa: BLE001 - AuthError etc. become a tool error, not a crash
            raise RuntimeError(str(e)) from None
        return [types.TextContent(type="text", text=json.dumps(res, ensure_ascii=False, default=str))]

    return server


class McpHttp:
    """ASGI app for /mcp: authenticates each request, then hands it to the SDK's stateless session manager."""

    def __init__(self, s, auth, service, bus, oauth=None, registry=None):
        self.s, self.auth, self.service, self.bus, self.oauth = s, auth, service, bus, oauth
        self.server = build_server(s, _ctx.get, registry)
        self.manager = StreamableHTTPSessionManager(app=self.server, stateless=True, json_response=True)

    def run(self):
        return self.manager.run()

    async def __call__(self, scope, receive, send):
        hdrs = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        raw = hdrs.get("authorization", "")
        raw = raw[7:].strip() if raw.lower().startswith("bearer ") else hdrs.get("x-agent-token", "").strip()
        audience = self.oauth.resource if self.oauth else None
        principal = await asyncio.to_thread(api.resolve, self.auth, raw, audience, self.oauth)
        if principal is None:
            body = json.dumps({"error": "invalid, revoked or expired token"}).encode()
            challenge = "Bearer" + (f' resource_metadata="{self.oauth.resource_metadata_url()}"' if self.oauth else "")
            if raw:
                challenge += ', error="invalid_token"'
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"www-authenticate", challenge.encode())]})
            await send({"type": "http.response.body", "body": body})
            return
        tok = _ctx.set(api.Ctx(self.s, self.bus, self.service, principal))
        try:
            await self.manager.handle_request(scope, receive, send)
        finally:
            _ctx.reset(tok)


async def serve_stdio(s, auth, service, bus, token: str) -> None:
    from mcp.server.stdio import stdio_server

    def get_ctx():
        p = api.resolve(auth, token)               # re-checked on every call: revoke cuts access at once
        return api.Ctx(s, bus, service, p) if p else None

    server = build_server(s, get_ctx)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())
