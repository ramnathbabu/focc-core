"""Activity page: how much happens on this instance and who drives it, people or agents. Counts only; charts are inline SVG."""
from __future__ import annotations

from urllib.parse import urlencode

from focc_core.agent_api import ToolError
from focc_core.web.admin_bus import CSS, _e, _table

DAYS = (30, 90)
BAD_DAYS = "days must be 30 or 90"
SERIES = (("messages", "Messages", "all traffic, by sender"), ("cards_filed", "Desk cards filed", "by who filed them"),
          ("cards_answered", "Desk cards answered", "by who filed them"), ("decisions", "Decisions", "by who answered the card"))
_ZERO = {"human": 0, "agent": 0}
_EMPTY = {"days": [], "venture": None, "ventures": [], "messages_filtered": False, "decisions_counted": "answered",
          "series": {k: [] for k, _, _ in SERIES}, "totals": {k: _ZERO for k, _, _ in SERIES}}

W, H, LEFT, RIGHT, TOP, BOTTOM = 720, 170, 40, 18, 18, 22          # one chart, in SVG units
PLOT_W, PLOT_H = W - LEFT - RIGHT, H - TOP - BOTTOM


def parse_days(raw: str) -> int | None:
    return next((d for d in DAYS if raw == str(d)), None)


def collect(bus, days: int, venture: str, include_admin: bool) -> dict:
    """The bus's activity query, with `bus_error` set (and nothing to plot) when the bus cannot answer."""
    try:
        d = bus.call("GET", "/desk/observe/activity", desk=True,
                     params={"days": days, "venture": venture.strip()[:100], "include_admin": "1" if include_admin else None})
        return {**{k: d[k] for k in _EMPTY}, "bus_error": None}
    except (ToolError, KeyError, TypeError) as e:
        return {**_EMPTY, "bus_error": f"bus unavailable ({getattr(e, 'status', type(e).__name__)})"}


def _axis_max(peak: int) -> int:
    """The smallest 2, 4 or 10 times a power of ten that fits the peak, so that the middle tick is a whole number too."""
    step = 1
    while True:
        for m in (2, 4, 10):
            if m * step >= peak:
                return m * step
        step *= 10


def _column(x: float, y: float, w: float, h: float, rounded: bool, cls: str) -> str:
    r = min(4.0, w / 2, h) if rounded else 0
    return (f"<path class={cls} d='M{x:.1f} {y + h:.1f}V{y + r:.1f}q0 {-r:.1f} {r:.1f} {-r:.1f}h{w - 2 * r:.1f}"
            f"q{r:.1f} 0 {r:.1f} {r:.1f}V{y + h:.1f}z'/>")


def chart(points: list[dict], label: str) -> str:
    """Stacked columns, people at the bottom and agents on top. Each day has a <title> with the exact counts."""
    totals = [p["human"] + p["agent"] for p in points]
    top = _axis_max(max(totals, default=0))
    band = PLOT_W / max(len(points), 1)
    width = min(24.0, max(band - 2, 1.5))
    base = TOP + PLOT_H
    grid = "".join(f"<line class=grid x1={LEFT} x2={W - RIGHT} y1={y:.1f} y2={y:.1f} /><text x={LEFT - 6} y={y + 4:.1f} text-anchor=end>{v:,}</text>"
                   for v, y in ((0, base), (top // 2, TOP + PLOT_H / 2), (top, TOP)))
    every = 7 if len(points) <= 31 else 15
    peak = max(range(len(points)), key=totals.__getitem__, default=0)
    bars = []
    for i, p in enumerate(points):
        left = LEFT + i * band
        x = left + (band - width) / 2
        human, agent = (max(p[k] / top * PLOT_H, 1.5) if p[k] else 0.0 for k in ("human", "agent"))
        gap = 2.0 if human > 3 and agent > 3 else 0.0                # the space between the two parts, taken from the upper one
        marks = _column(x, base - human, width, human, not agent, "human") if human else ""
        if agent:
            marks += _column(x, base - human - agent, width, agent - gap, True, "agent")
        if totals[i] and i == peak:
            marks += f"<text class=peak x={x + width / 2:.1f} y={max(base - human - agent - 4, 11):.1f} text-anchor=middle>{totals[i]:,}</text>"
        if (len(points) - 1 - i) % every == 0:
            marks += f"<text x={left + band / 2:.1f} y={H - 6} text-anchor=middle>{_e(p['date'][5:])}</text>"
        bars.append(f"<g><title>{_e(p['date'])}: people {p['human']:,}, agents {p['agent']:,}</title>"
                    f"<rect class=hit x={left:.1f} y={TOP} width={band:.1f} height={PLOT_H} />{marks}</g>")
    return f"<div class='wrap chart'><svg viewBox='0 0 {W} {H}' role=img aria-label=\"{_e(label)}\">{grid}{''.join(bars)}</svg></div>"


_STYLE = """
:root{--human:#2a78d6;--agent:#eb6834}@media (prefers-color-scheme:dark){:root{--human:#3987e5;--agent:#d95926}}
form{display:inline}select,button{font:inherit;padding:6px 10px;border:1px solid var(--border);border-radius:8px;background:var(--card);color:var(--text);max-width:100%}
.chart{padding:8px}svg{display:block;width:100%;min-width:560px}svg text{fill:var(--text-dim);font-size:11px;font-variant-numeric:tabular-nums}svg .peak{fill:var(--text);font-weight:600}
.grid{stroke:var(--border)}.hit{fill:transparent}g:hover>.hit{fill:var(--border);opacity:.45}path.human,i.human{fill:var(--human);background:var(--human)}path.agent,i.agent{fill:var(--agent);background:var(--agent)}
i{display:inline-block;width:10px;height:10px;border-radius:2px;margin:0 6px 0 0}.legend{margin:.2rem 0 .4rem}.legend span{margin-right:16px}h2 small{color:var(--text-dim);font-weight:400}summary{cursor:pointer;margin:1rem 0 .4rem}"""


def render(data: dict, org: str, days: int) -> str:
    venture = data["venture"] or ""

    def link(n: int) -> str:
        return _e("/activity?" + urlencode({"days": n, **({"venture": venture} if venture else {})}))

    ranges = " &middot; ".join(f"<b>{n} days</b>" if n == days else f"<a href=\"{link(n)}\">{n} days</a>" for n in DAYS)
    names = data["ventures"] if not venture or venture in data["ventures"] else [venture, *data["ventures"]]
    options = "".join(f"<option value=\"{_e(v)}\"{' selected' if v == venture else ''}>{_e(v)}</option>" for v in names)
    form = (f"<form action=/activity method=get><input type=hidden name=days value={days}><label>Venture <select name=venture>"
            f"<option value=''>All ventures</option>{options}</select></label> <button>Show</button></form>")
    blocks, total_rows = [], []
    for key, title, how in SERIES:
        t = data["totals"][key]
        note = "<p class=dim>Messages carry no venture, so this chart always counts all of them.</p>" \
            if key == "messages" and venture and not data["messages_filtered"] else ""
        blocks.append(f"<h2>{title} <small>{how}</small></h2>{note}<p class=legend><span><i class=human></i>People {t['human']:,}</span>"
                      f"<span><i class=agent></i>Agents {t['agent']:,}</span></p>"
                      + chart(data["series"][key], f"{title} per day, last {days} days: people {t['human']:,}, agents {t['agent']:,}"))
        total_rows.append([title, f"{t['human']:,}", f"{t['agent']:,}", f"{t['human'] + t['agent']:,}"])
    per_day = _table(["day (UTC)", *(title for _, title, _ in SERIES)],
                     [[_e(d), *(f"{p['human']:,} / {p['agent']:,}" for p in (data["series"][k][i] for k, _, _ in SERIES))]
                      for i, d in reversed(list(enumerate(data["days"])))])
    title = f"Activity - {_e(org)}"
    body = f"<p class=err>{_e(data['bus_error'])}</p>" if data["bus_error"] else (
        "".join(blocks) + f"<h2>Totals</h2>{_table(['last ' + str(days) + ' days', 'people', 'agents', 'both'], total_rows)}"
        f"<details><summary>Numbers per day (people / agents)</summary>{per_day}</details>")
    return (f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=color-scheme content='light dark'><title>{title}</title><style>{CSS}{_STYLE}</style><body>"
            f"<p><a href=/desk>Desk</a> &middot; <a href=/pub/>Pages</a></p><h1>Activity</h1><p>{ranges}</p><p>{form}</p>"
            f"<p class=dim>Days are UTC, today included. People are the users of this Desk; every other sender counts as an agent. "
            f"A decision is an answered card.</p>{body}</body></html>")
