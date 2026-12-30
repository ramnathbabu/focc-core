"""The published-pages index (/pub/): starred, recently changed, shelves, archive, search. Works without JavaScript, apart from
the star buttons. The caller passes only rows this person may see; nothing here widens that."""
from __future__ import annotations

import json
from urllib.parse import urlencode

from focc_core.web import pub_lib
from focc_core.web.admin_bus import CSS, _e

RECENT = 10
UNSORTED = "unsorted"
_FIELDS = ("title", "bundle", "agent_dir", "summary", "owner")


def changed_at(row: dict) -> float:
    return pub_lib.epoch_of(row.get("published_at")) or pub_lib.epoch_of(row.get("last_checked_at"))


def matches(row: dict, q: str) -> bool:
    """Every word of the search appears somewhere in the title, bundle, agent, summary or owner; case does not matter."""
    text = _haystack(row)
    return all(w in text for w in q.casefold().split())


def _haystack(row: dict) -> str:
    return " ".join(str(row.get(k) or "") for k in _FIELDS).casefold()


def _group(row: dict) -> str:
    """The owner's shelf, or the one its kind maps to (pub_lib.derive_shelf); Unsorted only when there is neither."""
    return row["shelf"] if row["shelf"] in pub_lib.SHELVES else UNSORTED


def build(rows: list[dict], *, stars: set[str] = frozenset(), q: str = "", archived: bool = False, scratch: bool = False) -> dict:
    """Split the visible rows into the sections of the page. `rows` includes archived and scratch pages; the flags show them."""
    hits = [r for r in rows if matches(r, q)]
    starred = sorted((r for r in hits if r["url"] in stars and not r["archived"]), key=lambda r: str(r["title"]).casefold())
    listed = [r for r in hits if (archived or not r["archived"]) and (scratch or r["shelf"] != "scratch")]
    groups: dict[str, list[dict]] = {k: [] for k in (*pub_lib.SHELVES, UNSORTED)}
    for r in listed:
        if not r["archived"]:
            groups[_group(r)].append(r)
    return {"starred": starred, "recent": sorted(listed, key=changed_at, reverse=True)[:RECENT],
            "shelves": [(k, v) for k, v in groups.items() if v], "archived": [r for r in listed if r["archived"]],
            "shown": len(listed), "total": len(rows),
            "hidden_archived": 0 if archived else sum(1 for r in hits if r["archived"]),
            "hidden_scratch": 0 if scratch else sum(1 for r in hits if r["shelf"] == "scratch" and not r["archived"])}


_STYLE = """
body{max-width:56rem}form{display:flex;gap:8px;margin:.6rem 0}input[type=search]{flex:1;min-width:0;font:inherit;padding:8px 10px;border:1px solid var(--border);border-radius:8px;background:var(--card);color:var(--text)}
button{font:inherit;padding:6px 12px;border:1px solid var(--border);border-radius:8px;background:var(--card);color:var(--text);cursor:pointer}
ul{list-style:none;margin:0;padding:0;background:var(--card);border:1px solid var(--border);border-radius:8px}
li{display:flex;gap:8px;align-items:flex-start;padding:8px 10px;border-bottom:1px solid var(--border)}li:last-child{border-bottom:0}
li>div{flex:1;min-width:0}small{color:var(--text-dim)}.star{border:0;background:none;padding:0 4px;font-size:1.2rem;line-height:1.3}.old li{opacity:.6}[hidden]{display:none!important}"""

_LIVE = """
const box=document.querySelector('input[name=q]');
box.addEventListener('input',()=>{const w=box.value.toLowerCase().split(/\\s+/).filter(Boolean);
 document.querySelectorAll('section').forEach(s=>{let n=0;
  s.querySelectorAll('li').forEach(li=>{const ok=w.every(x=>li.dataset.t.includes(x));li.hidden=!ok;if(ok)n++});
  s.hidden=!n;s.querySelector('.n').textContent=n})});"""

_STAR = """
const csrf=%s;
document.querySelectorAll('.star').forEach(b=>b.onclick=async()=>{const on=b.getAttribute('aria-pressed')==='true';b.disabled=true;let ok=false;
 try{ok=(await fetch('/api/pub/'+(on?'unstar':'star'),{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({url:b.dataset.url})})).ok}catch(e){}
 if(ok){location.reload();return}
 b.disabled=false;const m=document.getElementById('msg');m.textContent='The star was not saved. Reload the page and try again.';m.hidden=false});"""


def render(data: dict, org: str, *, stars: set[str] = frozenset(), q: str = "", archived: bool = False, scratch: bool = False,
           csrf: str | None = None, desk_link: bool = True) -> str:
    """`csrf` is None for someone who cannot star (a viewer, or a read-only token): then the page has no star buttons."""
    def link(**change) -> str:
        now = {"q": q, "archived": "1" if archived else "", "scratch": "1" if scratch else "", **change}
        qs = urlencode({k: v for k, v in now.items() if v})
        return _e("/pub/" + ("?" + qs if qs else ""))

    def item(r: dict) -> str:
        star = ""
        if csrf is not None and not r["archived"]:
            on = r["url"] in stars
            star = (f"<button class=star data-url=\"{_e(r['url'])}\" aria-pressed={'true' if on else 'false'} "
                    f"aria-label=\"Star {_e(r['title'] or r['bundle'])}\">{'&#9733;' if on else '&#9734;'}</button>")
        bits = [f"{_e(r['agent_dir'])} / {_e(r['bundle'])}"]
        if r["owner"] and r["owner"] != r["agent_dir"]:
            bits.append(_e(r["owner"]))
        when = str(r["published_at"] or r["last_checked_at"] or "")[:10]
        if when:
            bits.append(_e(when))
        if r["unsorted"] and _group(r) != UNSORTED:
            bits.append("shelf not set, placed by kind")
        if r["freshness"] == "needs-recheck":
            bits.append("needs a re-check")
        summary = f"<br><small>{_e(r['summary'])}</small>" if r["summary"] else ""
        return (f"<li data-t=\"{_e(_haystack(r))}\"><div><a href=\"{_e(r['url'])}\">{_e(r['title'] or r['bundle'])}</a><br>"
                f"<small>{' &middot; '.join(bits)}</small>{summary}</div>{star}</li>")

    def section(name: str, rows: list[dict], cls: str = "") -> str:
        return (f"<section{cls}><h2>{name} <small>(<span class=n>{len(rows)}</span>)</small></h2>"
                f"<ul>{''.join(item(r) for r in rows)}</ul></section>") if rows else ""

    toggles = []
    if archived or data["hidden_archived"]:
        toggles.append(f"<a href=\"{link(archived='')}\">Hide archived</a>" if archived
                       else f"<a href=\"{link(archived='1')}\">Show archived</a> ({data['hidden_archived']})")
    if scratch or data["hidden_scratch"]:
        toggles.append(f"<a href=\"{link(scratch='')}\">Hide scratch</a>" if scratch
                       else f"<a href=\"{link(scratch='1')}\">Show scratch</a> ({data['hidden_scratch']})")
    if q:
        toggles.append(f"<a href=\"{link(q='')}\">Clear search</a>")
    keep = "".join(f"<input type=hidden name={k} value=1>" for k, on in (("archived", archived), ("scratch", scratch)) if on)
    found = f"<p>{data['shown']} page{'' if data['shown'] == 1 else 's'} match <b>{_e(q)}</b>.</p>" if q else ""
    empty = "<p>Nothing published yet.</p>" if not data["total"] else ""
    lists = (section("Starred", data["starred"]) + section("Recently changed", data["recent"])
             + "".join(section(k.capitalize(), v) for k, v in data["shelves"]) + section("Archived", data["archived"], " class=old"))
    script = _LIVE + (_STAR % json.dumps(csrf).replace("<", "\\u003c") if csrf is not None else "")
    return (f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=color-scheme content='light dark'><title>Pages - {_e(org)}</title><style>{CSS}{_STYLE}</style><body>"
            f"{'<p><a href=/desk>Desk</a></p>' if desk_link else ''}<h1>Published pages</h1>"
            f"<form action=/pub/ method=get role=search><input type=search name=q value=\"{_e(q)}\" maxlength=200 "
            f"placeholder='Search title, summary, agent or owner' aria-label='Search pages'>{keep}<button>Search</button></form>"
            f"<p class=dim>{' &middot; '.join(toggles)}</p><p id=msg class=err role=alert hidden></p>{found}{empty}{lists}"
            f"<script>{script}\n</script></body></html>")
