"""Pub v2 serving (FOCC v2.18.0, index/diff/banner 2.19.0): read-only view of the fleet-pub git repo under /pub.

    /pub/<agent>/<bundle>/                 current version's entry page
    /pub/<agent>/<bundle>/<page>           page or asset of the current version
    /pub/<agent>/<bundle>/@<timestamp>/..  an exact version (never changes)
    /pub/<agent>/<bundle>/history          change log + a text diff between consecutive versions

The repo is written only by automation/busd_pub_v2_job.py. This module never writes. Safety:
every segment is checked against a strict charset, version folders must match the generated
<UTC>-r<N> shape AND appear in bundle.json history, an extension allow-list applies, and the
resolved path must stay inside the version folder (symlinks included).
"""
from __future__ import annotations

import difflib
import json
import os
import re
from html.parser import HTMLParser
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path

from focc_core.config import get_settings

FLEET_PUB = Path(os.environ.get("FLEET_PUB_ROOT") or (Path(get_settings().paths.pub_root) / "promoted"))
SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
FOLDER_RE = re.compile(r"^\d{8}T\d{6}Z-r\d+$")
TS_RE = re.compile(r"^\d{8}T\d{6}Z(-r\d+)?$")
MEDIA = {
    ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8", ".json": "application/json; charset=utf-8",
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
    ".svg": "image/svg+xml", ".webp": "image/webp", ".woff": "font/woff", ".woff2": "font/woff2",
    ".md": "text/markdown; charset=utf-8", ".txt": "text/plain; charset=utf-8",
}
from zoneinfo import ZoneInfo
_IST = ZoneInfo(get_settings().org.timezone)


def _safe(seg: str) -> bool:
    return bool(seg) and seg not in (".", "..") and bool(SEG_RE.match(seg)) and ".." not in seg


def _read_json(p: Path) -> dict:
    try:
        if p.is_symlink() or not p.is_file():
            return {}
        d = json.loads(p.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def bundle(agent: str, name: str) -> dict:
    """bundle.json for agent/name, or {} (also {} for any unsafe name)."""
    if not (_safe(agent) and _safe(name)):
        return {}
    base = FLEET_PUB.resolve()
    d = (FLEET_PUB / agent / name).resolve()
    try:
        d.relative_to(base)
    except ValueError:
        return {}
    bj = _read_json(d / "bundle.json")
    return bj if bj.get("current") else {}


def bundle_exists(agent: str, name: str) -> bool:
    return bool(bundle(agent, name))


def version_folder(bj: dict, ts: str) -> str | None:
    """Folder name for '@<ts>' (ts may be the full folder name or just the timestamp part)."""
    if not TS_RE.match(ts):
        return None
    for h in bj.get("history") or []:
        f = h.get("folder", "")
        if FOLDER_RE.match(f) and (f == ts or f.rsplit("-r", 1)[0] == ts):
            return f
    return None


def resolve_file(agent: str, name: str, folder: str, page: str) -> tuple[Path, str] | None:
    """(file, media type) inside the version folder, or None."""
    if not FOLDER_RE.match(folder):
        return None
    segs = [s for s in page.split("/")]
    if not segs or not all(_safe(s) for s in segs):
        return None
    root = (FLEET_PUB / agent / name / folder).resolve()
    try:
        root.relative_to(FLEET_PUB.resolve())
    except ValueError:
        return None
    last = segs[-1]
    cands = [last] if Path(last).suffix.lower() in MEDIA else [last + ".html"]
    for c in cands:
        f = (root.joinpath(*segs[:-1], c)).resolve()
        try:
            f.relative_to(root)
        except ValueError:
            return None
        ext = f.suffix.lower()
        if ext in MEDIA and f.is_file() and f.name != "pub.yaml":
            return f, MEDIA[ext]
    return None


def locate(agent: str, name: str, rest: str) -> tuple[str, object] | None:
    """Map the part after /<bundle>/ to ('file', (Path, media, immutable)) |
    ('history', bj) | ('redirect', url) | None (404)."""
    bj = bundle(agent, name)
    if not bj:
        return None
    base = f"/pub/{agent}/{name}/"
    if rest == "history":
        return "history", bj
    folder, immutable = bj["current"], False
    if rest.startswith("@"):
        ts, slash, page = rest[1:].partition("/")
        folder = version_folder(bj, ts)
        if not folder:
            return None
        if not slash:
            return "redirect", f"{base}@{ts}/"
        immutable = True
    else:
        page = rest
    if page == "" or page.endswith("/"):
        entry = (bj.get("entry") if not immutable else
                 _read_json(FLEET_PUB / agent / name / folder / "pub.yaml").get("entry")) or "index.html"
        page = entry if page == "" else page + "index.html"
    got = resolve_file(agent, name, folder, page)
    if not got:
        return None
    return "file", (got[0], got[1], immutable)


def _ist(iso: str | None) -> str:
    try:
        dt = datetime.fromisoformat((iso or "").replace("Z", "+00:00")).astimezone(_IST)
        return f"{dt.day:02d} {dt:%b %Y}, {dt:%H:%M} {dt:%Z}"
    except ValueError:
        return iso or "-"


def pages_of(agent: str, name: str, folder: str) -> list[str]:
    """HTML page paths of one version folder (from its pub.yaml, else a scan), sorted."""
    if not (_safe(agent) and _safe(name) and FOLDER_RE.match(folder)):
        return []
    root = FLEET_PUB / agent / name / folder
    listed = _read_json(root / "pub.yaml").get("pages")
    if isinstance(listed, list):
        return sorted(p for p in listed if isinstance(p, str) and all(_safe(x) for x in p.split("/")))
    if not root.is_dir() or root.is_symlink():
        return []
    return sorted(str(f.relative_to(root)) for f in root.rglob("*.html") if f.is_file() and not f.is_symlink())


class _Text(HTMLParser):
    _BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article",
              "table", "ul", "ol", "details", "summary", "pre", "blockquote", "figure", "figcaption", "main", "header", "footer"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head", "title"):
            self._skip += 1
        elif tag in self._BLOCK:
            self.out.append("\n")
        elif tag == "img":
            alt = dict(attrs).get("alt")
            if alt:
                self.out.append(f" [image: {alt}] ")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title"):
            self._skip = max(0, self._skip - 1)
        elif tag in self._BLOCK:
            self.out.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.out.append(data)


def visible_text(html: str) -> list[str]:
    p = _Text()
    try:
        p.feed(html)
        p.close()
    except Exception:  # noqa: BLE001 — a malformed page must not break the history view
        pass
    lines = (re.sub(r"[ \t\r\f\v]+", " ", ln).strip() for ln in "".join(p.out).split("\n"))
    return [ln for ln in lines if ln]


def _page_text(agent: str, name: str, folder: str, page: str) -> list[str]:
    got = resolve_file(agent, name, folder, page)
    if not got:
        return []
    try:
        return visible_text(got[0].read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []


MAX_DIFF_LINES = 160
MAX_DIFF_PAGES = 30


def diff_versions(agent: str, name: str, old: str, new: str) -> dict:
    """{added, removed, changed, diffs:[(page, [diff line])]} between two version folders."""
    a, b = set(pages_of(agent, name, old)), set(pages_of(agent, name, new))
    added, removed = sorted(b - a), sorted(a - b)
    changed, diffs = [], []
    for page in sorted(a & b):
        ta, tb = _page_text(agent, name, old, page), _page_text(agent, name, new, page)
        if ta != tb:
            changed.append(page)
            if len(diffs) < MAX_DIFF_PAGES:
                ud = list(difflib.unified_diff(ta, tb, f"{old}/{page}", f"{new}/{page}", n=1, lineterm=""))
                diffs.append((page, ud))
    for page in added[:MAX_DIFF_PAGES]:
        diffs.append((page, [f"+{ln}" for ln in _page_text(agent, name, new, page)]))
    for page in removed[:MAX_DIFF_PAGES]:
        diffs.append((page, [f"-{ln}" for ln in _page_text(agent, name, old, page)]))
    return {"added": added, "removed": removed, "changed": changed, "diffs": diffs}


def _diff_block(page: str, lines: list[str]) -> str:
    shown = lines[:MAX_DIFF_LINES]
    cls = {"+": "da", "-": "dr", "@": "dh"}
    body = "".join(f'<span class="{cls.get(ln[:1], "dc") if not ln.startswith(("+++", "---")) else "dh"}">'
                   f'{escape(ln)}</span>\n' for ln in shown)
    more = f'<span class="dh">... {len(lines) - len(shown)} more line(s) not shown</span>\n' if len(lines) > len(shown) else ""
    return f'<details class="dfp"><summary><code>{escape(page)}</code></summary><pre class="diff">{body}{more}</pre></details>'


def _chips(label: str, pages: list[str], cls: str) -> str:
    if not pages:
        return ""
    return f'<p class="chips"><b>{label}</b> ' + " ".join(
        f'<code class="{cls}">{escape(p)}</code>' for p in pages) + "</p>"


def _diff_section(agent: str, name: str, hist: list[dict]) -> str:
    items = []
    for prev, cur in reversed(list(zip(hist, hist[1:]))):
        fa, fb = prev.get("folder", ""), cur.get("folder", "")
        if not (FOLDER_RE.match(fa) and FOLDER_RE.match(fb)):
            continue
        d = diff_versions(agent, name, fa, fb)
        title = f'r{escape(str(prev.get("rev", "?")))} &rarr; r{escape(str(cur.get("rev", "?")))}'
        if not (d["added"] or d["removed"] or d["changed"]):
            items.append(f'<section class="dv"><h3>{title}</h3><p class="muted">No visible text changed '
                         f'(markup or assets only).</p></section>')
            continue
        blocks = "".join(_diff_block(p, ln) for p, ln in d["diffs"])
        items.append(f'<section class="dv"><h3>{title}</h3>{_chips("Added", d["added"], "ca")}'
                     f'{_chips("Removed", d["removed"], "cr")}{_chips("Changed", d["changed"], "cc")}{blocks}</section>')
    if not items:
        return '<p class="muted">Only one version so far, so there is nothing to compare yet.</p>'
    return "".join(items)


def history_html(agent: str, name: str, bj: dict) -> str:
    rows = []
    cur = bj.get("current")
    hist = bj.get("history") or []
    for h in reversed(hist):
        f = h.get("folder", "")
        ts = f.rsplit("-r", 1)[0]
        badge = ' <span class="pill">current</span>' if f == cur else ""
        rows.append(
            f'<tr><td data-l="Version"><a href="@{escape(ts)}/">r{escape(str(h.get("rev", "?")))}</a>{badge}</td>'
            f'<td data-l="Authored">{escape(_ist(h.get("authored_at")))}</td>'
            f'<td data-l="Published">{escape(_ist(h.get("published_at")))}</td>'
            f'<td data-l="Pages">{escape(str(h.get("pages", "?")))}</td>'
            f'<td data-l="Submission"><code>{escape(h.get("submission_id", ""))}</code></td>'
            f'<td data-l="Publisher">{escape(h.get("publisher", ""))}</td>'
            f'<td data-l="Reviewer">{escape(str(h.get("reviewer") or "-"))}</td></tr>')
    sup = ""
    if bj.get("superseded_by"):
        sup = (f'<p class="note">Superseded by <a href="/pub/{escape(agent)}/{escape(str(bj["superseded_by"]))}/">'
               f'<b>{escape(str(bj["superseded_by"]))}</b></a>.</p>')
    arch = '<p class="note">This bundle is archived (hidden from the index; the files stay).</p>' if bj.get("archived") else ""
    diffs = _diff_section(agent, name, hist)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>History: {escape(name)}</title>
<style>
:root{{--bg:#f6f7fb;--surface:#fff;--text:#1e293b;--muted:#64748b;--border:#e2e8f0;--accent:#4f46e5;--pill:#e0e7ff;--pilltext:#3730a3;--add:#dcfce7;--addt:#166534;--del:#fee2e2;--delt:#991b1b;--hunk:#e0e7ff}}
@media (prefers-color-scheme: dark){{:root{{--bg:#0b1120;--surface:#111827;--text:#e2e8f0;--muted:#94a3b8;--border:#1f2937;--accent:#a5b4fc;--pill:#312e81;--pilltext:#c7d2fe;--add:#052e16;--addt:#86efac;--del:#450a0a;--delt:#fca5a5;--hunk:#1e1b4b}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif}}
main{{max-width:960px;margin:0 auto;padding:16px}}
h1{{font-size:1.25rem;margin:.2rem 0}} h2{{font-size:1.05rem;margin:1.4rem 0 .3rem}} h3{{font-size:.95rem;margin:.2rem 0 .4rem}}
.muted,.note{{color:var(--muted);font-size:.85rem}}
a{{color:var(--accent)}} code{{font-size:.8em;overflow-wrap:anywhere}}
.wrap{{overflow-x:auto;background:var(--surface);border:1px solid var(--border);border-radius:10px;margin-top:12px}}
table{{border-collapse:collapse;width:100%;font-size:.86rem}}
th,td{{text-align:left;padding:.45rem .6rem;border-bottom:1px solid var(--border);white-space:nowrap}}
th{{font-size:.7rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}}
.pill{{background:var(--pill);color:var(--pilltext);border-radius:999px;padding:.05rem .5rem;font-size:.7rem}}
.dv{{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:10px 14px;margin:10px 0}}
.chips{{margin:.2rem 0;font-size:.85rem}} .chips code{{border-radius:6px;padding:.05rem .4rem;margin-right:.2rem;display:inline-block}}
.ca{{background:var(--add);color:var(--addt)}} .cr{{background:var(--del);color:var(--delt)}} .cc{{background:var(--hunk);color:var(--pilltext)}}
details.dfp{{margin:.4rem 0}} details.dfp summary{{cursor:pointer;font-size:.85rem}}
pre.diff{{margin:.3rem 0 0;padding:8px;background:var(--bg);border:1px solid var(--border);border-radius:8px;overflow-x:auto;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}}
.da{{background:var(--add);color:var(--addt)}} .dr{{background:var(--del);color:var(--delt)}} .dh{{background:var(--hunk);color:var(--muted)}}
.legend span{{margin-right:.8rem;border-radius:6px;padding:.05rem .4rem;font-size:.78rem}}
</style></head><body><main>
<p class="muted"><a href="/pub">&larr; Pub index</a> &middot; <a href="./">current version</a></p>
<h1>{escape(name)} <span class="muted">by {escape(agent)}</span></h1>
<p class="muted">{escape(str(bj.get("kind", "")))} &middot; tenant {escape(str(bj.get("tenant", "")))} &middot;
{len(hist)} version(s). Every version stays viewable at its own link.</p>
{sup}{arch}
<div class="wrap"><table><thead><tr><th>Version</th><th>Authored</th><th>Published</th><th>Pages</th>
<th>Submission</th><th>Publisher</th><th>Reviewer</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>
<h2>What changed</h2>
<p class="muted legend"><span class="ca">added</span><span class="cr">removed</span><span class="cc">changed</span>
Visible text only (scripts, styles and markup are ignored). Newest change first.</p>
{diffs}
</main></body></html>"""


# --- superseded banner (injected at serve time; stored files are never modified) ---------------------
_BODY_RE = re.compile(r"<body\b[^>]*>", re.I)


def banner_for(agent: str, bj: dict) -> str:
    sup = bj.get("superseded_by")
    if not sup or not _safe(str(sup)):
        return ""
    url = f"/pub/{escape(agent)}/{escape(str(sup))}/"
    return ('<style>.pubv2-ban{box-sizing:border-box;margin:0;padding:10px 14px;background:#fef3c7;color:#78350f;'
            'border-bottom:1px solid #f59e0b;font:14px/1.4 -apple-system,"Segoe UI",Roboto,sans-serif;'
            'overflow-wrap:anywhere}.pubv2-ban a{color:#78350f;font-weight:600}'
            '@media (prefers-color-scheme: dark){.pubv2-ban{background:#451a03;color:#fde68a;border-color:#b45309}'
            '.pubv2-ban a{color:#fde68a}}</style>'
            f'<div class="pubv2-ban" role="note">This page has been superseded. '
            f'<a href="{url}">Superseded by {escape(str(sup))} &rarr;</a></div>')


def inject_banner(html: str, banner: str) -> str:
    if not banner:
        return html
    m = _BODY_RE.search(html)
    if m:
        return html[:m.end()] + banner + html[m.end():]
    return banner + html


# --- index ------------------------------------------------------------------------------------------
def flag_key(agent: str, name: str) -> str:
    """Key of a v2 bundle in pub_flags.json. The 'v2.' prefix cannot collide with a legacy agent
    directory (those never contain a dot after 'v2' in practice) and still matches KEY_RE."""
    return f"v2.{agent}/{name}"


def review_label(bj: dict) -> tuple[str, str]:
    """(css class, text) for the current version's review status."""
    rv = bj.get("review") or {}
    gate = rv.get("gate")
    if gate == "cos-cleared":
        return "esc", "escalated, coordinator cleared"
    if gate == "approved":
        return ("notes", "editor notes open") if rv.get("suggestions") else ("ok", "reviewed")
    if gate == "review-disabled":
        return "none", "not reviewed"
    return "none", "not reviewed"


def tree_html(agent: str, name: str, bj: dict) -> str:
    pages = pages_of(agent, name, bj.get("current", ""))
    if not pages:
        return ""
    root: dict = {}
    for p in pages:
        node = root
        segs = p.split("/")
        for s in segs[:-1]:
            node = node.setdefault(s + "/", {})
        node[segs[-1]] = None

    def render(node: dict, prefix: str) -> str:
        lis = []
        for k in sorted(node, key=lambda x: (not x.endswith("/"), x)):
            if node[k] is None:
                href = f"/pub/{agent}/{name}/{prefix}{k}"
                lis.append(f'<li><a href="{escape(href)}">{escape(k)}</a></li>')
            else:
                lis.append(f'<li class="d">{escape(k)}{render(node[k], prefix + k)}</li>')
        return "<ul>" + "".join(lis) + "</ul>"
    return render(root, "")


# --- shelves (FOCC 2.27.0). Mirrors busd/pub_checks.derive_shelf + freshness; FOCC cannot import busd. ---
SHELVES = ("service", "runbook", "report", "scratch")
SHELF_OF_KIND = {"report": "report", "scratch": "scratch", "reference": "runbook", "living": "runbook"}
DUE_SOON_DAYS = 14
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _day(s) -> "datetime.date | None":
    try:
        return datetime.strptime(s, "%Y-%m-%d").date() if isinstance(s, str) else None
    except ValueError:
        return None


def derive_shelf(shelf, kind) -> tuple[str | None, bool]:
    if shelf in SHELVES:
        return shelf, False
    return SHELF_OF_KIND.get(kind), True


def freshness_of(shelf, recheck_by, today=None) -> tuple[str, int | None]:
    if shelf not in ("service", "runbook"):
        return "n/a", None
    d = _day(recheck_by)
    if d is None:
        return "unknown", None
    left = (d - (today or datetime.now(timezone.utc).date())).days
    return ("needs-recheck" if left < 0 else "due" if left <= DUE_SOON_DAYS else "fresh"), left


def _title_of(agent: str, name: str, bj: dict) -> str:
    base = FLEET_PUB / agent / name / str(bj.get("current") or "-")
    t = _read_json(base / "pub.yaml").get("title")
    if isinstance(t, str) and t.strip():
        return t.strip()[:200]
    try:
        entry = base / (bj.get("entry") or "index.html")
        if entry.is_file() and not entry.is_symlink():
            m = _TITLE_RE.search(entry.read_text(errors="replace")[:20000])
            if m and m.group(1).strip():
                return " ".join(m.group(1).split())[:200]
    except OSError:
        pass
    return name


def derive_fields(agent: str, name: str, bj: dict, today=None) -> dict:
    """Shelf, owner, summary, freshness for one bundle, computed at read time (bundle.json is never rewritten)."""
    m = _read_json(FLEET_PUB / agent / name / str(bj.get("current") or "-") / "pub.yaml")
    pick = lambda k: bj.get(k) if bj.get(k) is not None else m.get(k)   # noqa: E731
    shelf, unsorted = derive_shelf(pick("shelf"), bj.get("kind"))
    summary = pick("summary") or str((bj.get("context") or {}).get("why") or "")[:240]
    fr, left = freshness_of(shelf, pick("recheck_by"), today)
    return {"shelf": shelf, "unsorted": unsorted, "title": _title_of(agent, name, bj),
            "summary": " ".join(str(summary).split()), "owner": pick("owner") or bj.get("handle"),
            "recheck_by": pick("recheck_by"), "freshness": fr, "days_left": left,
            "last_checked": bj.get("last_checked"), "service": pick("service") or None}


def index_json(include: str = "", today=None) -> list[dict]:
    """Machine-readable service directory (same shape as busd GET /pub/index). Archived and scratch are
    left out unless include=archived,scratch."""
    want = {x.strip() for x in str(include or "").split(",") if x.strip()}
    rows = []
    for i in scan(include_archived=True):
        if (i["archived"] and "archived" not in want) or (i["shelf"] == "scratch" and "scratch" not in want):
            continue
        bj = i["bj"]
        row = {"agent_dir": i["agent"], "bundle": i["name"], "title": i["title"], "shelf": i["shelf"],
               "unsorted": i["unsorted"], "kind": i["kind"], "summary": i["summary"], "owner": i["owner"],
               "current_rev": i["revs"] or None, "published_at": bj.get("published_at"),
               "recheck_by": i["recheck_by"], "last_checked_at": bj.get("last_checked_at"),
               "last_checked": i["last_checked"], "freshness": i["freshness"], "days_left": i["days_left"],
               "archived": i["archived"], "url": i["url"]}
        if i["service"]:
            row["service"] = i["service"]
        if i["unsorted"]:
            row["unsorted_note"] = "unsorted: owner please confirm the shelf"
        rows.append(row)
    rows.sort(key=lambda r: r.get("published_at") or "", reverse=True)
    return rows


def scan(include_archived: bool = False) -> list[dict]:
    """v2 bundles, newest authored first. Archived ones only when asked."""
    out: list[dict] = []
    if not FLEET_PUB.is_dir():
        return out
    for a in sorted(FLEET_PUB.iterdir()):
        if a.name.startswith(".") or a.is_symlink() or not a.is_dir() or not _safe(a.name):
            continue
        for b in sorted(a.iterdir()):
            if b.is_symlink() or not b.is_dir() or not _safe(b.name):
                continue
            bj = _read_json(b / "bundle.json")
            if not bj.get("current") or (bj.get("archived") and not include_archived):
                continue
            out.append({**derive_fields(a.name, b.name, bj),
                        "agent": a.name, "name": b.name, "kind": bj.get("kind", ""), "bj": bj,
                        "pages": bj.get("current_pages", 0), "revs": len(bj.get("history") or []),
                        "authored_at": bj.get("authored_at", ""), "tenant": bj.get("tenant", ""),
                        "archived": bool(bj.get("archived")), "superseded_by": bj.get("superseded_by"),
                        "url": f"/pub/{a.name}/{b.name}/",
                        "history_url": f"/pub/{a.name}/{b.name}/history"})
    out.sort(key=lambda x: x["authored_at"], reverse=True)
    return out


def is_current(url: str) -> bool:
    """Is this the index URL of a page that scan() lists as not archived? Reads one bundle.json instead of the whole tree."""
    parts = url.split("/")
    if len(parts) != 5 or parts[0] or parts[1] != "pub" or parts[4]:
        return False
    agent, name = parts[2], parts[3]
    if agent.startswith(".") or not _safe(agent) or not _safe(name):
        return False
    a = FLEET_PUB / agent
    b = a / name
    if a.is_symlink() or b.is_symlink() or not b.is_dir():
        return False
    bj = _read_json(b / "bundle.json")
    return bool(bj.get("current")) and not bj.get("archived")


def epoch_of(iso: str | None) -> float:
    try:
        return datetime.fromisoformat((iso or "").replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def flag_entries(items: list[dict]) -> dict:
    """{flag key: (display agent, legacy-shaped page dict)} so the Starred section can list v2 bundles."""
    out = {}
    for i in items:
        out[flag_key(i["agent"], i["name"])] = (
            i["agent"], {"slug": i["name"], "title": f'{i["kind"]} bundle (v2)', "mtime": epoch_of(i["authored_at"]),
                         "ist": _ist(i["authored_at"]), "url": i["url"]})
    return out


INDEX_CSS = """
<style>
#pub-v2{--v-surface:#fff;--v-text:#1e293b;--v-muted:#64748b;--v-border:#e2e8f0;--v-accent:#4f46e5;
 --v-chip:#eef2ff;--v-chipt:#3730a3;--v-ok:#dcfce7;--v-okt:#166534;--v-warn:#fef3c7;--v-warnt:#92400e;
 --v-bad:#fee2e2;--v-badt:#991b1b;--v-grey:#e2e8f0;--v-greyt:#475569}
@media (prefers-color-scheme: dark){#pub-v2{--v-surface:#111827;--v-text:#e2e8f0;--v-muted:#94a3b8;
 --v-border:#1f2937;--v-accent:#a5b4fc;--v-chip:#312e81;--v-chipt:#c7d2fe;--v-ok:#052e16;--v-okt:#86efac;
 --v-warn:#451a03;--v-warnt:#fde68a;--v-bad:#450a0a;--v-badt:#fca5a5;--v-grey:#334155;--v-greyt:#cbd5e1}}
#pub-v2 .v2list{list-style:none;margin:0;padding:0}
#pub-v2 .v2b{border-top:1px solid var(--v-border);padding:.65rem 0}
#pub-v2 .v2b:first-child{border-top:0}
#pub-v2 .v2b.archived{display:none}
body.show-archived #pub-v2 .v2b.archived{display:block;opacity:.65}
#pub-v2 .v2top{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem .6rem}
#pub-v2 .v2name{font-weight:600;color:var(--v-accent);text-decoration:none;overflow-wrap:anywhere}
#pub-v2 .v2meta{display:flex;flex-wrap:wrap;align-items:center;gap:.3rem .8rem;margin-top:.3rem;
 font-size:.8rem;color:var(--v-muted)}
#pub-v2 .v2meta a{color:var(--v-accent)}
#pub-v2 .v2act{margin-left:auto;white-space:nowrap}
#pub-v2 .chip{border-radius:999px;padding:.05rem .5rem;font-size:.68rem;text-transform:uppercase;letter-spacing:.04em;
 background:var(--v-chip);color:var(--v-chipt)}
#pub-v2 .chip.ok{background:var(--v-ok);color:var(--v-okt)}
#pub-v2 .chip.notes,#pub-v2 .chip.sup{background:var(--v-warn);color:var(--v-warnt)}
#pub-v2 .chip.esc{background:var(--v-bad);color:var(--v-badt)}
#pub-v2 .chip.none,#pub-v2 .chip.arc{background:var(--v-grey);color:var(--v-greyt)}
#pub-v2 details.v2tree{display:inline-block;vertical-align:top}
#pub-v2 details.v2tree>summary{cursor:pointer;list-style:none;display:inline-block}
#pub-v2 details.v2tree>summary::-webkit-details-marker{display:none}
#pub-v2 .v2bubble{display:inline-block;min-width:1.6em;text-align:center;border-radius:999px;background:var(--v-chip);
 color:var(--v-chipt);font-size:.75rem;font-weight:600;padding:.08rem .5rem}
#pub-v2 details.v2tree[open] .v2bubble{outline:2px solid var(--v-accent)}
#pub-v2 details.v2tree ul{margin:.4rem 0 .2rem;padding-left:1.1rem;font-size:.82rem;line-height:1.6;overflow-wrap:anywhere}
#pub-v2 details.v2tree li.d{list-style:none;color:var(--v-muted)}
#pub-v2 details.v2tree a{color:var(--v-accent)}
.v2shelf{--v-surface:#fff;--v-text:#1e293b;--v-muted:#64748b;--v-border:#e2e8f0;--v-accent:#4f46e5;
 --v-chip:#eef2ff;--v-chipt:#3730a3;--v-ok:#dcfce7;--v-okt:#166534;--v-warn:#fef3c7;--v-warnt:#92400e;
 --v-bad:#fee2e2;--v-badt:#991b1b;--v-grey:#e2e8f0;--v-greyt:#475569}
@media (prefers-color-scheme: dark){.v2shelf{--v-surface:#111827;--v-text:#e2e8f0;--v-muted:#94a3b8;
 --v-border:#1f2937;--v-accent:#a5b4fc;--v-chip:#312e81;--v-chipt:#c7d2fe;--v-ok:#052e16;--v-okt:#86efac;
 --v-warn:#451a03;--v-warnt:#fde68a;--v-bad:#450a0a;--v-badt:#fca5a5;--v-grey:#334155;--v-greyt:#cbd5e1}}
.v2shelf .v2list{list-style:none;margin:0;padding:0}
.v2shelf .v2b{border-top:1px solid var(--v-border);padding:.65rem 0}
.v2shelf .v2b:first-child{border-top:0}
.v2shelf .v2b.archived{display:none}
body.show-archived .v2shelf .v2b.archived{display:block;opacity:.65}
.v2shelf .v2top{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem .6rem}
.v2shelf .v2name{font-weight:600;color:var(--v-accent);text-decoration:none;overflow-wrap:anywhere}
.v2shelf .v2id{font-size:.72rem;color:var(--v-muted);overflow-wrap:anywhere;margin-top:.1rem}
.v2shelf .v2sum{margin:.25rem 0 0;font-size:.84rem;color:var(--v-text)}
.v2shelf .v2card{margin:.3rem 0 0;font-size:.78rem;color:var(--v-muted);overflow-wrap:anywhere}
.v2shelf .v2card code{overflow-wrap:anywhere}
.v2shelf .v2meta{display:flex;flex-wrap:wrap;align-items:center;gap:.3rem .8rem;margin-top:.3rem;font-size:.8rem;color:var(--v-muted)}
.v2shelf .v2meta a{color:var(--v-accent)}
.v2shelf .v2act{margin-left:auto;white-space:nowrap}
.v2shelf .chip{border-radius:999px;padding:.05rem .5rem;font-size:.68rem;text-transform:uppercase;letter-spacing:.04em;
 background:var(--v-chip);color:var(--v-chipt)}
.v2shelf .chip.ok{background:var(--v-ok);color:var(--v-okt)}
.v2shelf .chip.notes,.v2shelf .chip.sup{background:var(--v-warn);color:var(--v-warnt)}
.v2shelf .chip.esc{background:var(--v-bad);color:var(--v-badt)}
.v2shelf .chip.none,.v2shelf .chip.arc{background:var(--v-grey);color:var(--v-greyt)}
.v2shelf details.v2tree{display:inline-block;vertical-align:top}
.v2shelf details.v2tree>summary,.v2shelf details.v2scratch>summary{cursor:pointer}
.v2shelf details.v2tree>summary{list-style:none;display:inline-block}
.v2shelf details.v2tree>summary::-webkit-details-marker{display:none}
.v2shelf .v2bubble{display:inline-block;min-width:1.6em;text-align:center;border-radius:999px;background:var(--v-chip);
 color:var(--v-chipt);font-size:.75rem;font-weight:600;padding:.08rem .5rem}
.v2shelf details.v2tree[open] .v2bubble{outline:2px solid var(--v-accent)}
.v2shelf details.v2tree ul{margin:.4rem 0 .2rem;padding-left:1.1rem;font-size:.82rem;line-height:1.6;overflow-wrap:anywhere}
.v2shelf details.v2tree li.d{list-style:none;color:var(--v-muted)}
.v2shelf details.v2tree a{color:var(--v-accent)}
</style>"""


def _fresh_chip(i: dict) -> str:
    fr, left, rb = i["freshness"], i["days_left"], i["recheck_by"]
    if fr == "needs-recheck":
        return f'<span class="chip esc" title="re-check was due {escape(str(rb))}">needs re-check</span>'
    if fr == "due":
        return f'<span class="chip notes" title="re-check by {escape(str(rb))}">due in {left} day{"s" if left != 1 else ""}</span>'
    if fr == "fresh":
        return f'<span class="chip ok" title="re-check by {escape(str(rb))}">fresh</span>'
    if fr == "unknown":
        return '<span class="chip none">no recheck date</span>'
    return ""


def _row(i: dict, flags: dict, btn) -> str:
    key = flag_key(i["agent"], i["name"])
    r = flags.get(key) or {}
    is_arc = i["archived"] or bool(r.get("archived"))
    is_star = bool(r.get("starred"))
    cls, label = review_label(i["bj"])
    badges = f'<span class="chip">{escape(i["kind"] or "?")}</span>'
    if i["unsorted"]:
        badges += ' <span class="chip esc" title="owner: please confirm the shelf">unsorted</span>'
    if i["superseded_by"]:
        badges += ' <span class="chip sup">superseded</span>'
    if is_arc:
        badges += ' <span class="chip arc">archived</span>'
    acts = btn(key, "unstar" if is_star else "star", "&#9733;" if is_star else "&#9734;",
               "starbtn" + (" on" if is_star else ""))
    if r.get("archived"):
        acts += btn(key, "unarchive", "Unarchive")
    elif not i["archived"]:
        acts += btn(key, "archive", "Archive")
    n = int(i["pages"] or 0)
    tree = tree_html(i["agent"], i["name"], i["bj"])
    bubble = (f'<details class="v2tree"><summary title="Show the pages">'
              f'<span class="v2bubble">{n} page{"s" if n != 1 else ""}</span></summary>{tree}</details>'
              if tree else f'<span class="v2bubble">{n} page{"s" if n != 1 else ""}</span>')
    summary = f'<p class="v2sum">{escape(i["summary"])}</p>' if i["summary"] else ""
    card = ""
    svc = i.get("service")
    if i["shelf"] == "service" and isinstance(svc, dict):
        reach = ", ".join(str(x) for x in (svc.get("reachable_from") or []))
        card = (f'<p class="v2card"><span class="chip {"ok" if svc.get("status") == "live" else "notes"}">'
                f'{escape(str(svc.get("status", "?")))}</span> <code>{escape(str(svc.get("base_url", "")))}</code>'
                f' &middot; reachable from {escape(reach) or "?"}</p>')
    fresh = _fresh_chip(i) if i["shelf"] in ("service", "runbook") else ""
    owner = f'<span>owner {escape(str(i["owner"]))}</span>' if i["shelf"] in ("service", "runbook") and i["owner"] else ""
    return (
        f'<li class="v2b{" archived" if is_arc else ""}" data-bundle="{escape(i["agent"])}/{escape(i["name"])}" '
        f'data-shelf="{escape(str(i["shelf"]))}">'
        f'<div class="v2top"><a class="v2name" href="{escape(i["url"])}">{escape(i["title"])}</a>'
        f'{fresh}{badges}<span class="v2act">{acts}</span></div>'
        f'<div class="v2id">{escape(i["agent"])}/{escape(i["name"])}</div>{summary}{card}'
        f'<div class="v2meta">{bubble}<span>authored {escape(_ist(i["authored_at"]))}</span>'
        f'<span>{i["revs"]} revision{"s" if i["revs"] != 1 else ""}</span>{owner}'
        f'<span class="chip {cls}">{escape(label)}</span>'
        f'<a href="{escape(i["history_url"])}">history</a></div></li>')


SHELF_TITLES = (("service", "Services", "How to use something that runs."),
                ("runbook", "Runbooks", "How something works, and how to operate and recover it."),
                ("report", "Reports", "Point-in-time findings and decisions, newest first."),
                ("scratch", "Scratch", "Tests and drafts."))
_FRESH_ORDER = {"needs-recheck": 0, "due": 1, "unknown": 2, "fresh": 3}


def index_section(flags: dict | None = None, btn=None) -> str:
    """Pub v2 bundles on the /pub index, sorted onto shelves: Services, Runbooks, Reports (newest first),
    Scratch (collapsed). Archived bundles render hidden and appear with the page's own 'Show archived' tick."""
    items = scan(include_archived=True)
    if not items:
        return ""
    flags = flags or {}
    btn = btn or (lambda k, a, label, cls="": "")

    def arc(i):
        return i["archived"] or bool((flags.get(flag_key(i["agent"], i["name"])) or {}).get("archived"))
    out = [INDEX_CSS]
    for shelf, title, blurb in SHELF_TITLES:
        mine = [i for i in items if i["shelf"] == shelf]
        if shelf == "scratch" and not mine:
            continue
        live = [i for i in mine if not arc(i)]
        if shelf in ("service", "runbook"):
            mine.sort(key=lambda i: (_FRESH_ORDER.get(i["freshness"], 9), i["title"].lower()))
        else:
            mine.sort(key=lambda i: i["bj"].get("published_at") or i["authored_at"], reverse=True)
        cnt = f'{len(live)} bundle{"s" if len(live) != 1 else ""}'
        if len(mine) > len(live):
            cnt += f' <span class="arcn">+ {len(mine) - len(live)} archived</span>'
        rows = "".join(_row(i, flags, btn) for i in mine) or '<li class="v2b"><span class="muted">Nothing here yet.</span></li>'
        body = (f'<p class="muted">{blurb}</p><ul class="v2list">{rows}</ul>')
        if shelf == "scratch":
            body = f'<details class="v2scratch"><summary>Show {len(mine)} scratch bundle{"s" if len(mine) != 1 else ""}</summary>{body}</details>'
        out.append(f'<section class="agent v2shelf" id="shelf-{shelf}"><h2>{title}<span class="count">{cnt}</span></h2>{body}</section>')
    return "".join(out)
