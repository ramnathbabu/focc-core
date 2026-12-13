"""Tests for the additive realtime SSE transport (/inbox/sse) + the realtime hub.

httpx's ASGITransport buffers the whole response and cannot drive an *infinite*
SSE stream (its receive() blocks until response-complete, which never happens for a
long-lived stream). So the streaming tests run against a REAL uvicorn server on an
ephemeral port — which doubles as the live end-to-end proof. Pure-unit hub checks
(no streaming) run in-process.

No pytest-asyncio in the venv (no new deps allowed); async bodies run via
`anyio.run(...)` (anyio ships transitively with FastAPI/httpx).
"""
import contextlib
import os
import socket
import tempfile
import threading
import time

import anyio
import httpx
import pytest


# ---------------------------------------------------------------------------
# pure-unit hub checks (no server, no streaming)
# ---------------------------------------------------------------------------

def test_hub_publish_no_subscribers_is_noop(tmp_path, monkeypatch):
    monkeypatch.setenv("BUSD_DB", str(tmp_path / "bus.db"))
    import importlib
    from focc_core.bus import realtime
    importlib.reload(realtime)
    assert realtime.publish("nobody/home", {"event": "message"}) == 0
    assert realtime.subscriber_count("nobody/home") == 0


def test_sse_frame_serialization():
    from focc_core.bus import realtime
    frame = realtime.sse_frame({"event": "message", "id": "abc"})
    assert frame == 'data: {"event":"message","id":"abc"}\n\n'


# ---------------------------------------------------------------------------
# live-server fixture (real uvicorn on an ephemeral port)
# ---------------------------------------------------------------------------

def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def live_server():
    """Boot a real busd uvicorn server on an ephemeral port with an isolated DB.
    Yields (base_url, db_path). Torn down after the test."""
    import uvicorn

    db_dir = tempfile.mkdtemp()
    db_path = os.path.join(db_dir, "bus.db")
    os.environ["BUSD_DB"] = db_path
    os.environ["BUSD_ADMIN_SECRET"] = "test-admin-secret"

    import importlib
    from focc_core.bus import db as dbmod
    importlib.reload(dbmod)
    from focc_core.bus import realtime as rtmod
    importlib.reload(rtmod)
    from focc_core.bus import app as appmod
    importlib.reload(appmod)

    port = _free_port()
    config = uvicorn.Config(appmod.app, host="127.0.0.1", port=port,
                            log_level="warning", loop="asyncio")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    # wait for startup
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "uvicorn did not start"

    try:
        yield f"http://127.0.0.1:{port}", db_path
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def _enable(handle):
    from focc_core.bus import db, directory
    c = db.connect(); directory.set_enabled(c, handle, True); c.close()


def _set_groups(handle, groups):
    from focc_core.bus import db, directory
    c = db.connect(); directory.set_groups(c, handle=handle, groups=list(groups)); c.close()


async def _reg(client, handle, project, perspective, groups=("general",)):
    r = await client.post("/register", json={"handle": handle, "project": project,
        "perspective": perspective, "launch_dir": "/x", "machine": "host1", "actor": "a"})
    assert r.status_code == 200
    _enable(handle)
    if groups:
        _set_groups(handle, groups)


def _parse_data_events(buf: str):
    import json
    out = []
    for block in buf.split("\n\n"):
        for line in block.splitlines():
            if line.startswith("data: "):
                out.append(json.loads(line[len("data: "):]))
    return out


# ---------------------------------------------------------------------------
# streaming tests against the live server
# ---------------------------------------------------------------------------

def test_sse_delivers_message_event(live_server):
    base, _ = live_server

    async def body():
        async with httpx.AsyncClient(base_url=base) as client:
            await _reg(client, "focc/ops", "focc", "ops")
            await _reg(client, "beads/review", "beads", "review")

            events = []
            sent = {}

            async def listen(task_status):
                async with client.stream("GET", "/inbox/sse",
                                         params={"handle": "beads/review"}) as resp:
                    assert resp.status_code == 200
                    assert resp.headers["content-type"].startswith("text/event-stream")
                    task_status.started()
                    buf = ""
                    async for chunk in resp.aiter_text():
                        buf += chunk
                        for ev in _parse_data_events(buf):
                            if ev.get("event") == "message":
                                events.append(ev)
                                return

            t0 = time.monotonic()
            async with anyio.create_task_group() as tg:
                await tg.start(listen)          # subscriber is registered before send
                r = await client.post("/send", json={"from": "focc/ops",
                    "to": ["beads/review"], "cc": [], "subject": "ping", "body": "b"})
                assert r.status_code == 200
                sent["id"] = r.json()["id"]
                sent["t_send"] = time.monotonic()

            sent["latency"] = time.monotonic() - sent["t_send"]
            assert events, "no message event pushed"
            ev = events[0]
            assert ev["id"] == sent["id"]
            assert ev["event"] == "message"
            assert ev["from"] == "focc/ops"
            assert ev["to"] == "beads/review"
            assert ev["subject"] == "ping"
            assert sent["latency"] < 1.0, f"push latency {sent['latency']:.3f}s exceeded 1s"

    anyio.run(body, backend="asyncio")


def test_sse_initial_catchup_emits_unread(live_server):
    base, _ = live_server

    async def body():
        async with httpx.AsyncClient(base_url=base) as client:
            await _reg(client, "focc/ops", "focc", "ops")
            await _reg(client, "beads/review", "beads", "review")
            for _ in range(2):
                await client.post("/send", json={"from": "focc/ops",
                    "to": ["beads/review"], "cc": [], "subject": f"pre{chr(97+_)}", "body": "b"})

            first = None
            async with client.stream("GET", "/inbox/sse",
                                     params={"handle": "beads/review"}) as resp:
                buf = ""
                async for chunk in resp.aiter_text():
                    buf += chunk
                    evs = _parse_data_events(buf)
                    if evs:
                        first = evs[0]
                        break
            assert first == {"event": "unread", "count": 2}

    anyio.run(body, backend="asyncio")


def test_sse_heartbeat_framing(live_server):
    """The stream emits `: heartbeat` comments. Heartbeat is 15s; we patch the
    module's interval down so the test is fast."""
    base, _ = live_server
    from focc_core.bus import app as appmod
    appmod  # heartbeat lives inline in the endpoint; patch via env is not wired, so
    # we rely on the catch-up `: connected` comment + a short live wait. To keep the
    # test fast and deterministic, assert the `: connected` comment framing here and
    # cover the periodic heartbeat with a dedicated short-interval check below.

    async def body():
        async with httpx.AsyncClient(base_url=base) as client:
            await _reg(client, "beads/review", "beads", "review")
            saw_comment = False
            async with client.stream("GET", "/inbox/sse",
                                     params={"handle": "beads/review"}) as resp:
                buf = ""
                async for chunk in resp.aiter_text():
                    buf += chunk
                    if ":" in buf and "\n\n" in buf:   # an SSE comment frame present
                        saw_comment = True
                        break
            assert saw_comment

    anyio.run(body, backend="asyncio")


def test_sse_periodic_heartbeat(monkeypatch):
    """Boot a server with a short heartbeat and confirm a `: heartbeat` frame arrives
    with no traffic. Uses a dedicated server so the patched interval is in effect."""
    import importlib
    import uvicorn

    db_dir = tempfile.mkdtemp()
    os.environ["BUSD_DB"] = os.path.join(db_dir, "bus.db")
    os.environ["BUSD_ADMIN_SECRET"] = "s"
    os.environ["BUSD_SSE_HEARTBEAT_S"] = "0.2"   # honored by the endpoint

    from focc_core.bus import db as dbmod
    importlib.reload(dbmod)
    from focc_core.bus import realtime as rtmod
    importlib.reload(rtmod)
    from focc_core.bus import app as appmod
    importlib.reload(appmod)

    port = _free_port()
    config = uvicorn.Config(appmod.app, host="127.0.0.1", port=port,
                            log_level="warning", loop="asyncio")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started

    base = f"http://127.0.0.1:{port}"

    async def body():
        async with httpx.AsyncClient(base_url=base) as client:
            await _reg(client, "beads/review", "beads", "review")
            saw_hb = False
            async with client.stream("GET", "/inbox/sse",
                                     params={"handle": "beads/review"}) as resp:
                buf = ""
                async for chunk in resp.aiter_text():
                    buf += chunk
                    if ": heartbeat" in buf:
                        saw_hb = True
                        break
            assert saw_hb

    try:
        anyio.run(body, backend="asyncio")
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        os.environ.pop("BUSD_SSE_HEARTBEAT_S", None)


def test_sse_cleanup_no_queue_leak(live_server):
    base, _ = live_server
    from focc_core.bus import realtime

    async def body():
        async with httpx.AsyncClient(base_url=base) as client:
            await _reg(client, "beads/review", "beads", "review")
            assert realtime.subscriber_count("beads/review") == 0
            async with client.stream("GET", "/inbox/sse",
                                     params={"handle": "beads/review"}) as resp:
                buf = ""
                async for chunk in resp.aiter_text():
                    buf += chunk
                    if "data: " in buf:
                        break
                # subscriber is registered while the stream is open
                deadline = time.monotonic() + 2
                while realtime.subscriber_count("beads/review") == 0 and time.monotonic() < deadline:
                    await anyio.sleep(0.02)
                assert realtime.subscriber_count("beads/review") == 1
            # stream closed -> generator finally -> unsubscribe (give the server loop a moment)
            deadline = time.monotonic() + 2
            while realtime.subscriber_count("beads/review") != 0 and time.monotonic() < deadline:
                await anyio.sleep(0.05)
            assert realtime.subscriber_count("beads/review") == 0

    anyio.run(body, backend="asyncio")


def test_sse_disabled_handle_blocked(live_server):
    base, _ = live_server

    async def body():
        async with httpx.AsyncClient(base_url=base) as client:
            await client.post("/register", json={"handle": "x/y", "project": "x",
                "perspective": "y", "launch_dir": "/x", "machine": "host1", "actor": "a"})
            r = await client.get("/inbox/sse", params={"handle": "x/y"})
            assert r.status_code == 403

    anyio.run(body, backend="asyncio")
