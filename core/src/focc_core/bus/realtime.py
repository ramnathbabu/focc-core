"""In-process realtime pub/sub for busd — an ADDITIVE transport layer.

A true push channel that lives ALONGSIDE the existing poll (`/inbox`) and
long-poll (`/inbox/stream`) endpoints. It does NOT touch the data layer: events
are derived from reads of the existing `messages`/`receipts` tables; nothing here
writes to SQLite or changes any existing endpoint's behaviour.

Model: a registry mapping `handle -> set[asyncio.Queue]`. The `/send` path calls
`publish_message(...)` after the message is persisted; each recipient handle's
subscriber queues receive a lightweight event. `GET /inbox/sse` registers a queue,
streams SSE frames as events arrive, heartbeats to keep the connection alive, and
cleans up its queue on disconnect.

asyncio only — no new dependencies, no threads of our own. The hub is per-process;
with a single uvicorn worker (as busd runs) every `/send` and every `/inbox/sse`
subscriber share one event loop, so in-process delivery is sufficient. (A future
multi-worker deploy would need a cross-process fanout — noted in the GO-LIVE plan.)

Thread-safety note: `/send` is a SYNC FastAPI endpoint, so it runs in Starlette's
threadpool, NOT on the event-loop thread, while `/inbox/sse` (async) lives on the
loop. `asyncio.Queue` is not thread-safe, so every cross-thread enqueue is marshalled
onto the queue's own loop via `loop.call_soon_threadsafe`. Each subscriber records
the loop it was created on at subscribe time.
"""
from __future__ import annotations

import asyncio
import json
from collections import defaultdict

# handle -> set of subscriber queues. Each /inbox/sse connection owns one queue.
_subscribers: dict[str, set[asyncio.Queue]] = defaultdict(set)
# queue -> the event loop it belongs to (for threadsafe cross-thread enqueue).
_loops: "dict[asyncio.Queue, asyncio.AbstractEventLoop]" = {}

# Bounded so a stuck/slow client can't grow a queue without limit. On overflow we
# drop the oldest event and enqueue a "lag" marker; the client can re-sync via the
# existing /inbox poll. Delivery is best-effort wake-ups, not a guaranteed log.
_QUEUE_MAXSIZE = 256


def subscribe(handle: str) -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue(maxsize=_QUEUE_MAXSIZE)
    _subscribers[handle].add(q)
    try:
        _loops[q] = asyncio.get_running_loop()
    except RuntimeError:
        pass  # no running loop (shouldn't happen from an async endpoint)
    return q


def unsubscribe(handle: str, q: asyncio.Queue) -> None:
    _loops.pop(q, None)
    subs = _subscribers.get(handle)
    if not subs:
        return
    subs.discard(q)
    if not subs:
        _subscribers.pop(handle, None)


def subscriber_count(handle: str) -> int:
    return len(_subscribers.get(handle, ()))


def _offer(q: asyncio.Queue, event: dict) -> None:
    """Non-blocking enqueue. On a full queue, drop the oldest and push a lag marker
    so the consumer knows to re-sync rather than silently miss an event."""
    try:
        q.put_nowait(event)
    except asyncio.QueueFull:
        try:
            q.get_nowait()
        except asyncio.QueueEmpty:
            pass
        try:
            q.put_nowait({"event": "lag", "note": "events dropped — re-sync via /inbox"})
        except asyncio.QueueFull:
            pass


def publish(handle: str, event: dict) -> int:
    """Fan an event out to every current subscriber of `handle`. Returns the number
    of queues notified. Safe to call from EITHER a sync (threadpool) or async
    (loop) context: each enqueue is marshalled onto the queue's own loop via
    call_soon_threadsafe. Never blocks."""
    subs = _subscribers.get(handle)
    if not subs:
        return 0
    for q in list(subs):
        loop = _loops.get(q)
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(_offer, q, event)
        else:
            _offer(q, event)
    return len(subs)


def publish_message(*, recipients: list[str], msg_id: str, frm: str,
                    subject: str | None) -> None:
    """Publish a 'message' event to each recipient handle's subscribers. `recipients`
    are the concrete handles a message landed for (read back from receipts by the
    caller) — already group/coordinator/archive resolved, so no policy lives here."""
    for h in recipients:
        publish(h, {
            "event": "message",
            "to": h,
            "id": msg_id,
            "from": frm,
            "subject": subject,
        })


def sse_frame(event: dict) -> str:
    """Serialize an event dict as an SSE `data:` frame."""
    return f"data: {json.dumps(event, separators=(',', ':'))}\n\n"
