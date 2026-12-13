"""Pub v2 automatic checks (busd 1.14.0 -> 1.15.0). Deterministic, in code, no network, no browser.

`run_static(manifest, files)` returns a list of findings:
    {"rule": str, "file": str|None, "message": str, "severity": "error"|"warn"}
Any "error" blocks submit/promote. The 375 px no-sideways-scroll check needs a browser and lives
in automation/busd_pub_v2_job.py (it runs ubuntu-side, not inside busd's sandbox).

Used twice: by busd at stage time, and again by the promote job right before anything is written
to fleet-pub (a staged file edited after the fact still has to pass).
"""
from __future__ import annotations

import hashlib
import posixpath
import re
from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

from focc_core.bus import pub
from focc_core.config import get_settings

KINDS = ("reference", "report", "living", "scratch")
INTENTS = ("new", "revise")
SHELVES = ("service", "runbook", "report", "scratch")
SHELF_OF_KIND = {"report": "report", "scratch": "scratch", "reference": "runbook", "living": "runbook"}
SHELF_ERROR_FROM = date(2020, 1, 1)     # a new instance has no legacy bundles: a missing shelf is always an error
CARD_STATUSES = ("live", "interim", "planned")
DUE_SOON_DAYS = 14
HANDLE_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")


def _tenants() -> tuple[str, ...]:
    return tuple(get_settings().tenants.allowed)


def _hidden_re():
    hidden = [re.escape(h) for h in get_settings().tenants.hidden]
    return re.compile(r"\b(?:" + "|".join(hidden) + r")\b", re.I) if hidden else None

MAX_PAGES = 40
MAX_FILES = 100
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 20 * 1024 * 1024

ASSET_EXT = pub.ASSET_EXT | {".html"}
TEXT_EXT = pub.TEXT_EXT
PATH_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
MAX_DEPTH = 4
CLOCK_SKEW_MIN = 10

_LINK_SKIP_SCHEMES = ("http", "https", "mailto", "tel", "data", "javascript", "blob", "sms")
_VERSION_RE = re.compile(r"\d+\.\d+(\.\d+)?")
_ROOT_VAR_RE = re.compile(r":root[^{]*\{[^}]*--[\w-]+\s*:", re.S)
_DARK_RE = re.compile(r"prefers-color-scheme\s*:\s*dark|\[data-theme\s*=\s*[\"']?dark|data-theme\s*=\s*[\"']?dark", re.I)
_VIEWPORT_RE = re.compile(r"<meta[^>]+name\s*=\s*[\"']viewport[\"'][^>]*>", re.I)
_STYLE_RE = re.compile(r"<style[^>]*>(.*?)</style>", re.I | re.S)
_MONEY_RE = re.compile(r"(?:₹|\bRs\.?|\bINR\b|\bUSD\b|\$)\s?\d[\d,]{3,}")


def finding(rule: str, message: str, file: str | None = None, severity: str = "error") -> dict:
    return {"rule": rule, "file": file, "message": message, "severity": severity}


def has_errors(findings: list[dict]) -> bool:
    return any(f.get("severity") == "error" for f in findings)


def content_hash(entry: str, files: dict[str, bytes]) -> str:
    h = hashlib.sha256()
    h.update(b"entry\0" + entry.encode() + b"\n")
    for p in sorted(files):
        h.update(p.encode() + b"\0" + hashlib.sha256(files[p]).digest() + b"\n")
    return h.hexdigest()


def clean_path(p: object) -> str:
    """Normalised relative bundle path, or raise PubError(422)."""
    if not isinstance(p, str) or not p or p != p.strip() or "\\" in p or "\x00" in p:
        raise pub.PubError(422, f"bad file path: {p!r}")
    if p.startswith("/") or p.endswith("/"):
        raise pub.PubError(422, f"bad file path (absolute or directory): {p!r}")
    segs = p.split("/")
    if len(segs) > MAX_DEPTH:
        raise pub.PubError(422, f"file path nested deeper than {MAX_DEPTH}: {p!r}")
    for s in segs:
        if s in ("", ".", "..") or not PATH_SEG_RE.match(s) or ".." in s:
            raise pub.PubError(422, f"unsafe file path segment {s!r} in {p!r}")
    return p


# ---------------------------------------------------------------------------
# manifest
# ---------------------------------------------------------------------------
def parse_utc(s: object) -> datetime | None:
    if not isinstance(s, str):
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def parse_day(s: object) -> date | None:
    if not isinstance(s, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return None
    try:
        return date.fromisoformat(s)
    except ValueError:
        return None


def derive_shelf(shelf: object, kind: object) -> tuple[str | None, bool]:
    """(shelf, unsorted). A bundle without `shelf` is placed by its kind and flagged unsorted. Computed
    at read time; stored bundles are never rewritten for this."""
    if shelf in SHELVES:
        return shelf, False
    return SHELF_OF_KIND.get(kind), True


def freshness(shelf: str | None, recheck_by: object, today: date | None = None) -> dict:
    """Badge for service/runbook bundles: fresh | due (within DUE_SOON_DAYS) | needs-recheck | n/a."""
    if shelf not in ("service", "runbook"):
        return {"state": "n/a", "days_left": None}
    d = parse_day(recheck_by)
    if d is None:
        return {"state": "unknown", "days_left": None}
    left = (d - (today or datetime.now(timezone.utc).date())).days
    if left < 0:
        return {"state": "needs-recheck", "days_left": left}
    return {"state": "due" if left <= DUE_SOON_DAYS else "fresh", "days_left": left}


def check_card(card: object) -> list[str]:
    """Problems with a service card, as plain sentences (empty when fine)."""
    if not isinstance(card, dict):
        return ["service must be an object: {base_url, auth, endpoints, reachable_from, status}"]
    out = []
    for k in ("base_url", "auth"):
        if not isinstance(card.get(k), str) or not card[k].strip():
            out.append(f"service.{k} must be a non-empty string")
    eps = card.get("endpoints")
    if not isinstance(eps, list) or not eps or not all(
            isinstance(e, dict) and all(isinstance(e.get(k), str) and e[k].strip() for k in ("method", "path", "what"))
            for e in eps):
        out.append("service.endpoints must be a non-empty list of {method, path, what}")
    rf = card.get("reachable_from")
    if not isinstance(rf, list) or not rf or not all(isinstance(x, str) and x.strip() for x in rf):
        out.append("service.reachable_from must be a non-empty list of machine/network names")
    if card.get("status") not in CARD_STATUSES:
        out.append("service.status must be one of " + ", ".join(CARD_STATUSES))
    if "health_url" in card and not isinstance(card["health_url"], str):
        out.append("service.health_url must be a string")
    import json as _json
    blob = _json.dumps(card)
    if any(rx.search(blob) for rx in pub.SECRET_RES):
        out.append("service card looks like it contains a secret; describe the auth scheme in words only")
    return out


def check_manifest(m: object, files: dict[str, bytes]) -> list[dict]:
    out: list[dict] = []
    if not isinstance(m, dict):
        return [finding("manifest.invalid", "manifest must be a JSON object")]

    def bad(msg: str) -> None:
        out.append(finding("manifest.invalid", msg, "pub.yaml"))

    name = m.get("bundle")
    if not isinstance(name, str) or not pub.SLUG_RE.match(name) or ".." in name:
        bad("bundle must match [a-z0-9][a-z0-9._-]{0,80}")
    if m.get("intent") not in INTENTS:
        bad("intent must be 'new' or 'revise'")
    if m.get("kind") not in KINDS:
        bad("kind must be one of " + ", ".join(KINDS))
    entry = m.get("entry")
    if not isinstance(entry, str) or entry not in files or not entry.endswith(".html"):
        bad("entry must name an .html file that is part of the bundle")
    at = parse_utc(m.get("authored_at"))
    if at is None:
        bad("authored_at must be an ISO-8601 UTC timestamp with a timezone, e.g. 2026-10-31T09:15:00Z")
    elif at > datetime.now(timezone.utc) + timedelta(minutes=CLOCK_SKEW_MIN):
        out.append(finding("authored_at.future",
                           f"authored_at {m.get('authored_at')} is in the future (more than {CLOCK_SKEW_MIN} "
                           "minutes ahead of the server clock); use the real UTC time you wrote the page",
                           "pub.yaml"))
    t = m.get("tenant")
    if t not in _tenants():
        bad("tenant must be one of " + ", ".join(_tenants()))
    sup = m.get("supersedes")
    if sup is not None and (not isinstance(sup, str) or not pub.SLUG_RE.match(sup)):
        bad("supersedes must be a bundle name or null")
    ctx = m.get("context")
    if ctx is not None and not isinstance(ctx, dict):
        bad("context must be an object")
    out += check_shelf(m)
    if m.get("kind") == "reference":
        c = ctx if isinstance(ctx, dict) else {}
        missing = [k for k in ("why", "when", "who") if not c.get(k)]
        if missing:
            out.append(finding("context.missing",
                               "reference records need a context block; missing: " + ", ".join(missing),
                               "pub.yaml", "warn"))
    return out


def check_shelf(m: dict) -> list[dict]:
    out: list[dict] = []

    def bad(msg: str) -> None:
        out.append(finding("shelf.invalid", msg, "pub.yaml"))
    shelf = m.get("shelf")
    if shelf is None:
        derived, _ = derive_shelf(None, m.get("kind"))
        sev = "error" if datetime.now(timezone.utc).date() >= SHELF_ERROR_FROM else "warn"
        out.append(finding("shelf.missing", (
            f"manifest has no `shelf` (service | runbook | report | scratch). It would be filed as {derived!r} "
            f"and flagged unsorted. Add `shelf`; from {SHELF_ERROR_FROM.isoformat()} this is an error."),
            "pub.yaml", sev))
        return out
    if shelf not in SHELVES:
        bad("shelf must be one of " + ", ".join(SHELVES))
        return out
    summ = m.get("summary")
    if summ is not None and (not isinstance(summ, str) or len(summ) > 240 or "\n" in summ):
        bad("summary must be a single line of at most 240 characters")
    if shelf not in ("service", "runbook"):
        return out
    if parse_day(m.get("recheck_by")) is None:
        bad(f"shelf {shelf} needs recheck_by as a date, e.g. 2027-02-15")
    elif parse_day(m["recheck_by"]) < datetime.now(timezone.utc).date():
        out.append(finding("recheck_by.past", f"recheck_by {m['recheck_by']} is already in the past; the page will show "
                           "'needs re-check' straight away", "pub.yaml", "warn"))
    if not isinstance(m.get("owner"), str) or not HANDLE_RE.match(m["owner"]):
        bad(f"shelf {shelf} needs owner as a bus handle, e.g. org/review-board")
    if not summ:
        out.append(finding("summary.missing", "add a one-line `summary`; it is what the machine-readable index shows",
                           "pub.yaml", "warn"))
    if shelf == "service":
        for msg in check_card(m.get("service")):
            bad(msg)
    return out


# ---------------------------------------------------------------------------
# html
# ---------------------------------------------------------------------------
class _Refs(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.refs: list[tuple[str, str, str]] = []   # (tag, attr, value)
        self.title = ""
        self._in_title = False
        self.has_title_tag = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
            self.has_title_tag = True
        t = tag + ":" + a["rel"].lower() if tag == "link" and a.get("rel") else tag
        for attr in ("href", "src", "poster", "data"):
            v = a.get(attr)
            if v and tag in ("a", "link", "img", "script", "source", "iframe", "video", "audio",
                             "object", "embed", "image", "use"):
                self.refs.append((t, attr, v.strip()))

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def _resolve(page: str, ref: str, files: dict[str, bytes]) -> tuple[str, str | None]:
    """('ok'|'external'|'skip'|'root'|'broken'|'escape', target)."""
    u = urlsplit(ref)
    if u.scheme.lower() in _LINK_SKIP_SCHEMES or ref.startswith("//"):
        return "external", None
    if not u.path:
        return "skip", None                     # '#frag' or '?q' only
    p = unquote(u.path)
    if p.startswith("/"):
        return "root", None
    target = posixpath.normpath(posixpath.join(posixpath.dirname(page), p))
    if target.startswith(".."):
        return "escape", target
    if p.endswith("/") or target == ".":
        target = posixpath.join(target, "index.html") if target != "." else "index.html"
    if target in files:
        return "ok", target
    return "broken", target


def _script_ok(src: str) -> str | None:
    """None when allowed, else a reason."""
    u = urlsplit("https:" + src if src.startswith("//") else src)
    host, path = (u.hostname or "").lower(), u.path
    if u.scheme != "https":
        return "external scripts must use https"
    if host == "cdnjs.cloudflare.com":
        if path.startswith("/ajax/libs/") and re.search(r"/\d+\.\d+(\.\d+)?/", path):
            return None
        return "cdnjs script needs the form /ajax/libs/<lib>/<exact.version>/<file>"
    if host == "cdn.jsdelivr.net":
        if path.startswith("/npm/") and re.search(r"@\d+\.\d+\.\d+", path):
            return None
        return "jsdelivr script must be /npm/<pkg>@<exact.version>/..."
    if host == "unpkg.com":
        if re.search(r"@\d+\.\d+\.\d+", path):
            return None
        return "unpkg script must be <pkg>@<exact.version>/..."
    return f"script host {host or '?'} is not allowed (cdnjs.cloudflare.com, cdn.jsdelivr.net/npm, unpkg.com)"


def _css_for(page_html: str, page: str, files: dict[str, bytes], refs) -> str:
    css = "\n".join(_STYLE_RE.findall(page_html))
    for tag, attr, v in refs:
        if tag.startswith("link") and "stylesheet" in tag and attr == "href":
            kind, target = _resolve(page, v, files)
            if kind == "ok" and target.endswith(".css"):
                css += "\n" + files[target].decode("utf-8", "replace")
    return css


def check_html(page: str, data: bytes, files: dict[str, bytes]) -> list[dict]:
    out: list[dict] = []
    html = data.decode("utf-8", "replace")
    p = _Refs()
    try:
        p.feed(html)
        p.close()
    except Exception as e:  # noqa: BLE001 — malformed HTML must not crash the checker
        out.append(finding("html.parse", f"could not parse: {type(e).__name__}", page, "warn"))
    if not p.title.strip():
        out.append(finding("title", "page has no non-empty <title>", page))
    if not _VIEWPORT_RE.search(html):
        out.append(finding("viewport", 'missing <meta name="viewport" content="width=device-width, initial-scale=1">', page))
    css = _css_for(html, page, files, p.refs)
    if not _ROOT_VAR_RE.search(css):
        out.append(finding("theme.tokens", "colours must be CSS custom properties on :root (light theme default)", page))
    if not _DARK_RE.search(css) and not _DARK_RE.search(html):
        out.append(finding("theme.dark", "no dark theme: add @media (prefers-color-scheme: dark) or a [data-theme=\"dark\"] override of the :root tokens", page))
    for tag, attr, v in p.refs:
        kind, target = _resolve(page, v, files)
        if kind == "broken":
            out.append(finding("links", f"{tag} {attr}={v!r} does not resolve inside the bundle (looked for {target})", page))
        elif kind == "escape":
            out.append(finding("links", f"{tag} {attr}={v!r} escapes the bundle", page))
        elif kind == "root":
            out.append(finding("links.root", f"{tag} {attr}={v!r} is root-relative; it will not follow the bundle URL. Use a relative path", page, "warn"))
        elif kind == "external":
            if tag == "script" and attr == "src":
                why = _script_ok(v)
                if why:
                    out.append(finding("scripts", why, page))
            elif tag.startswith("link:") and "stylesheet" in tag and not v.startswith("https://fonts.googleapis.com"):
                out.append(finding("styles.external", f"external stylesheet {v!r}; prefer inlining", page, "warn"))
    return out


def check_scans(path: str, data: bytes) -> list[dict]:
    if posixpath.splitext(path)[1].lower() not in TEXT_EXT:
        return []
    text = pub.DATA_URI_RE.sub("data:", data.decode("utf-8", "replace"))
    out: list[dict] = []
    for rx in pub.SECRET_RES:
        if rx.search(text):
            out.append(finding("scan.secret", f"looks like it contains a secret ({rx.pattern[:30]}...)", path))
            break
    ip = pub._public_ip(text)
    if ip:
        out.append(finding("scan.ip", f"contains a public IP address ({ip})", path))
    hre = _hidden_re()
    if hre and hre.search(text):
        out.append(finding("scan.tenant", "mentions a tenant that is never allowed in pub (tenants.hidden)", path))
    if _MONEY_RE.search(text):
        out.append(finding("scan.finance", "looks like a money amount; finance amounts do not belong in pub (editor will review)", path, "warn"))
    return out


def check_limits(files: dict[str, bytes]) -> list[dict]:
    out: list[dict] = []
    pages = [p for p in files if p.endswith(".html")]
    if not files:
        out.append(finding("limits", "bundle has no files"))
    if len(files) > MAX_FILES:
        out.append(finding("limits", f"{len(files)} files; maximum is {MAX_FILES}"))
    if len(pages) > MAX_PAGES:
        out.append(finding("limits", f"{len(pages)} pages; maximum is {MAX_PAGES}"))
    total = sum(len(b) for b in files.values())
    if total > MAX_TOTAL:
        out.append(finding("limits", f"{total} bytes in total; maximum is {MAX_TOTAL}"))
    for p, b in files.items():
        if len(b) > MAX_FILE:
            out.append(finding("limits", f"{len(b)} bytes; maximum per file is {MAX_FILE}", p))
        if posixpath.splitext(p)[1].lower() not in ASSET_EXT:
            out.append(finding("limits", "file extension not allowed", p))
    return out


def run_static(manifest: object, files: dict[str, bytes]) -> list[dict]:
    out = check_manifest(manifest, files) + check_limits(files)
    for path in sorted(files):
        if path.endswith(".html"):
            out += check_html(path, files[path], files)
        out += check_scans(path, files[path])
    return out
