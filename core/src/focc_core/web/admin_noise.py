"""Noise page: which agents send, and which are woken by it. Read-only metadata, never a message body."""
from __future__ import annotations

from focc_core.agent_api import ToolError
from focc_core.web.admin_bus import CSS, _e, _table

DEFAULT_DAYS = 7
MAX_DAYS = 30
RANGES = (1, 7, 14, 30)
BAD_DAYS = f"days must be 1 to {MAX_DAYS}"
_EMPTY = {"days": [], "agents": [], "noisy_senders": [], "wide_broadcasts": [], "thresholds": {}}
_FLAG = "<b class=flag>! flagged</b>"


def parse_days(raw: str) -> int | None:
    """1 to MAX_DAYS, or None for anything else."""
    n = int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 3 else 0
    return n if 1 <= n <= MAX_DAYS else None


def collect(bus, days: int) -> dict:
    """The bus's noise query, with `bus_error` set (and empty lists) when the bus cannot answer."""
    try:
        d = bus.call("GET", "/desk/observe/noise", desk=True, params={"days": days})
        return {**{k: d[k] for k in _EMPTY}, "bus_error": None}
    except (ToolError, KeyError, TypeError) as e:
        return {**_EMPTY, "bus_error": f"bus unavailable ({getattr(e, 'status', type(e).__name__)})"}


def render(data: dict, org: str, days: int) -> str:
    noisy = {x["handle"] for x in data["noisy_senders"] if x["flagged"]}

    def flag(on) -> str:
        return _FLAG if on else "-"

    senders = _table(
        ["handle", "flag", "sent", "repeats", "busiest day", "average per active day", "recipients", "wakes caused"],
        [[_e(x["handle"]), flag(x["flagged"]), _e(x["sent"]), _e(x["repeats"]), _e(x["busiest_day"]),
          _e(x["avg_per_active_day"]), _e(x["recipients"]), _e(x["wakes_caused"])] for x in data["noisy_senders"]])
    wide = _table(
        ["time", "from", "kind", "flag", "recipients", "subject"],
        [[_e(x["created"]), _e(x["from"]), "ask to all" if x["kind"] == "ask" else _e(x["kind"]), flag(x["flagged"]),
          _e(x["recipients"]), _e(x["subject"] or "-")]
         for x in data["wide_broadcasts"]])
    newest_first = list(reversed(data["days"]))

    def cell(c) -> str:
        busy = c["sent"] or c["woken"] or c["cards_filed"]
        return f"{_e(c['sent'])} / {_e(c['woken'])} / {_e(c['cards_filed'])}" if busy else "<span class=dim>-</span>"

    grid = _table(
        ["handle", "total", *(_e(d[5:]) for d in newest_first)],
        [[_e(a["handle"]) + (" " + _FLAG if a["handle"] in noisy else ""), cell(a["totals"]),
          *(cell(c) for c in reversed(a["days"]))] for a in data["agents"]])
    note = f"<p class=err>{_e(data['bus_error'])}</p>" if data["bus_error"] else ""
    limits = data["thresholds"]
    rule = (f"<p class=dim>Flagged: {_e(limits['sent_per_day'])} or more messages (repeats included) on one day, or a broadcast or "
            f"ask to all with {_e(limits['broadcast_recipients'])} or more recipients.</p>") if limits else ""
    ranges = " &middot; ".join(f"<b>{n} d</b>" if n == days else f"<a href='/admin/noise?days={n}'>{n} d</a>" for n in RANGES)
    title = f"Agent noise - {_e(org)}"
    return (f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=color-scheme content='light dark'><title>{title}</title><style>{CSS}\n.flag{{color:var(--red);white-space:nowrap}}</style><body>"
            f"<p><a href=/desk>Desk</a> &middot; <a href=/settings>Settings</a> &middot; <a href=/admin>Bus admin</a> &middot; "
            f"<a href=/admin/sessions>Sessions</a> &middot; <a href='/admin/noise?days={days}'>Refresh</a></p>"
            f"<h1>Agent noise</h1><p>Last {days} day{'' if days == 1 else 's'} (UTC, today included): {ranges}</p>"
            f"<p class=dim>Read-only. Every wake costs the recipient a turn; an fyi message wakes nobody. Repeats are identical "
            f"re-sends the bus folded into an unread message, so they woke nobody again. Message bodies are never shown.</p>{note}{rule}"
            f"<h2>Noisiest senders</h2>{senders}<h2>Widest broadcasts</h2>{wide}"
            f"<h2>Per agent and day</h2><p class=dim>Each cell: sent / woken / cards filed. Most woken first.</p>{grid}</body></html>")
