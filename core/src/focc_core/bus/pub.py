"""Authenticated FOCC pub publishing for off-box agents (busd 1.13.0, 2026-10-28).

An agent signed in as <handle> may write pages only into ONE directory:

    agent_dir(handle) = lowercase(handle), '/' -> '-', every char outside [a-z0-9._-] -> '-',
                        leading/trailing '.'/'-' stripped
    e.g. acme/vault-box1           -> acme-vault-box1
         focc/coordinator -> focc-coordinator

Two handles can collapse to the same dir (a/b-c and a-b/c). The dir's _index.json records its
owning handle and a second handle is refused, so a collision can never let one agent overwrite
another's pages.

WHERE FILES LAND. busd runs under systemd ProtectSystem=strict with only coordination/ writable,
so it usually cannot write the real pub tree. When the pub root is not writable it writes the
same layout into the SPOOL (coordination/busd-pub-spool/) and touches spool/.pending; the user
systemd path unit busd-pub-sync.path then runs automation/busd_pub_spool_sync.py as ubuntu, which
re-checks every file and copies it into agent_pub/ (copy-only, never deletes). If the unit ever
gets ReadWritePaths for agent_pub, busd writes direct and the spool goes idle. No code change.

Content checks mirror automation/openclaw_pub_sync.py. One deliberate difference: base64 data: URI
payloads are dropped before the secret scan, because a padded base64 image always matches the
WireGuard-key pattern and the README asks for self-contained pages with embedded images.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from focc_core.config import get_settings

_S = get_settings()
DEFAULT_ROOT = Path(_S.paths.pub_root)
DEFAULT_SPOOL = Path(_S.paths.pub_spool)
DEFAULT_LOG = Path(_S.paths.audit_dir) / "pub.log"
PUBLIC_BASE = _S.urls.base_url.rstrip("/") + "/pub"

MAX_HTML = 2 * 1024 * 1024
MAX_ASSET = 2 * 1024 * 1024
MAX_ASSETS = 10
INDEX = "_index.json"
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,80}$")
ASSET_EXT = {".css", ".png", ".svg", ".jpg", ".jpeg", ".gif", ".webp", ".js", ".json",
             ".woff", ".woff2", ".md", ".txt"}
TEXT_EXT = {".html", ".css", ".js", ".json", ".svg", ".md", ".txt"}
TITLE_RE = re.compile(r"<title[^>]*>\s*([^<]*?)\s*</title>", re.I | re.S)
DATA_URI_RE = re.compile(r"data:[a-z0-9.+/-]+;base64,[A-Za-z0-9+/=\s]+", re.I)
SECRET_RES = [
    re.compile(r"[A-Za-z0-9+/]{43}="),
    re.compile(r"X-Bus-Auth:\s*\S+:\S{20,}", re.I),
    re.compile(r"(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}", re.I),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
]
IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b")


class PubError(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def pub_root() -> Path:
    return Path(os.environ.get("BUSD_PUB_ROOT") or DEFAULT_ROOT)


def pub_spool() -> Path:
    return Path(os.environ.get("BUSD_PUB_SPOOL") or DEFAULT_SPOOL)


def pub_log_path() -> Path:
    return Path(os.environ.get("BUSD_PUB_LOG") or DEFAULT_LOG)


def agent_dir(handle: str) -> str:
    d = re.sub(r"[^a-z0-9._-]", "-", handle.lower().replace("/", "-")).strip(".-")
    if not d or ".." in d:
        raise PubError(422, "handle does not map to a safe pub directory")
    return d


def public_url(adir: str, slug: str) -> str:
    return f"{PUBLIC_BASE}/{adir}/{slug}"


def _public_ip(text: str) -> str | None:
    for m in IPV4.finditer(text):
        a, b = int(m.group(1)), int(m.group(2))
        if not (a in (10, 127) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)
                or (a == 100 and 64 <= b <= 127) or a == 0):
            return m.group(0)
    return None


def scan_text(text: str) -> str | None:
    """Rejection reason for text content, or None."""
    t = DATA_URI_RE.sub("data:", text)
    for rx in SECRET_RES:
        if rx.search(t):
            return f"looks like it contains a secret ({rx.pattern[:30]}...)"
    if _public_ip(t):
        return "contains a public IP address"
    return None


def check_slug(slug: str) -> None:
    if not isinstance(slug, str) or not SLUG_RE.match(slug) or ".." in slug:
        raise PubError(422, "bad slug: must match [a-z0-9][a-z0-9._-]{0,80}")


def check_asset_name(name: str) -> None:
    if not isinstance(name, str) or not SLUG_RE.match(name) or ".." in name:
        raise PubError(422, f"bad asset name: {name!r}")
    if os.path.splitext(name)[1].lower() not in ASSET_EXT:
        raise PubError(422, f"asset extension not allowed: {name!r}")


def title_of(html: str) -> str | None:
    m = TITLE_RE.search(html)
    return m.group(1).strip() if m and m.group(1).strip() else None


def validate(slug: str, html: str, assets: list | None) -> tuple[str, list[tuple[str, bytes]]]:
    """Return (title, [(asset_name, bytes)]) or raise PubError. Writes nothing."""
    check_slug(slug)
    if not isinstance(html, str):
        raise PubError(422, "html must be a string")
    raw = html.encode("utf-8")
    if len(raw) > MAX_HTML:
        raise PubError(413, "html larger than 2 MB")
    title = title_of(html)
    if not title:
        raise PubError(422, "html has no <title>")
    why = scan_text(html)
    if why:
        raise PubError(422, why)
    out: list[tuple[str, bytes]] = []
    assets = assets or []
    if len(assets) > MAX_ASSETS:
        raise PubError(413, f"more than {MAX_ASSETS} assets")
    seen = set()
    for a in assets:
        if not isinstance(a, dict):
            raise PubError(422, "each asset must be {name, b64}")
        name = a.get("name")
        check_asset_name(name)
        if name in seen:
            raise PubError(422, f"duplicate asset name: {name}")
        seen.add(name)
        b64 = a.get("b64") or ""
        if not isinstance(b64, str) or len(b64) > (MAX_ASSET * 4) // 3 + 8:
            raise PubError(413, f"asset {name} larger than 2 MB")
        try:
            data = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError):
            raise PubError(422, f"asset {name} is not valid base64")
        if len(data) > MAX_ASSET:
            raise PubError(413, f"asset {name} larger than 2 MB")
        if os.path.splitext(name)[1].lower() in TEXT_EXT:
            why = scan_text(data.decode("utf-8", errors="replace"))
            if why:
                raise PubError(422, f"asset {name}: {why}")
        out.append((name, data))
    return title, out


def _writable(p: Path) -> bool:
    return p.is_dir() and os.access(p, os.W_OK)


def _safe_dir(base: Path, adir: str, create: bool) -> Path:
    """<base>/<adir>, refused if it is (or resolves through) a symlink or escapes base."""
    base_r = base.resolve()
    d = base / adir
    if d.is_symlink():
        raise PubError(422, "agent pub directory is a symlink — refused")
    if create:
        d.mkdir(mode=0o775, exist_ok=True)
    if d.exists() and (not d.is_dir() or d.resolve().parent != base_r):
        raise PubError(422, "agent pub directory resolves outside the pub root — refused")
    return d


def _safe_target(d: Path, name: str) -> Path:
    t = d / name
    if t.is_symlink():
        raise PubError(422, f"target {name} is a symlink — refused")
    if t.exists() and not t.is_file():
        raise PubError(422, f"target {name} is not a regular file — refused")
    if t.resolve().parent != d.resolve():
        raise PubError(422, f"target {name} resolves outside the agent dir — refused")
    return t


def atomic_write(d: Path, name: str, data: bytes) -> None:
    target = _safe_target(d, name)
    fd, tmp = tempfile.mkstemp(prefix=f".{name}.", suffix=".tmp", dir=str(d))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o664)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_index(d: Path) -> dict:
    p = d / INDEX
    if p.is_symlink() or not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _merged_index(adir: str) -> dict:
    """Index as published plus anything still waiting in the spool (newest per slug wins)."""
    merged: dict = {"handle": None, "agent_dir": adir, "pages": {}}
    for base in (pub_root(), pub_spool()):
        idx = _read_index(base / adir)
        merged["handle"] = merged["handle"] or idx.get("handle")
        for slug, ent in (idx.get("pages") or {}).items():
            cur = merged["pages"].get(slug)
            if not cur or str(ent.get("updated_at", "")) >= str(cur.get("updated_at", "")):
                merged["pages"][slug] = ent
    return merged


def publish(handle: str, slug: str, html: str, assets: list | None) -> dict:
    """Validate and write. Returns {ok,url,agent_dir,delivery,bytes}. Raises PubError."""
    adir = agent_dir(handle)
    title, files = validate(slug, html, assets)
    idx = _merged_index(adir)
    if idx["handle"] and idx["handle"] != handle:
        raise PubError(403, f"pub dir {adir} belongs to another handle")
    root = pub_root()
    if _writable(root):
        base, delivery = root, "direct"
    else:
        base, delivery = pub_spool(), "spooled"
        base.mkdir(mode=0o775, parents=True, exist_ok=True)
    d = _safe_dir(base, adir, create=True)
    for name, data in files:
        atomic_write(d, name, data)
    body = html.encode("utf-8")
    atomic_write(d, f"{slug}.html", body)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    idx["handle"] = handle
    idx["pages"][slug] = {"slug": slug, "title": title, "updated_at": now,
                          "assets": [n for n, _ in files]}
    atomic_write(d, INDEX, json.dumps(idx, indent=1, sort_keys=True).encode())
    if delivery == "spooled":
        (base / ".pending").write_text(now + "\n")
    return {"ok": True, "url": public_url(adir, slug), "agent_dir": adir,
            "delivery": delivery, "bytes": len(body) + sum(len(b) for _, b in files)}


def mine(handle: str) -> dict:
    adir = agent_dir(handle)
    files: dict[str, dict] = {}
    for base, where in ((pub_root(), "published"), (pub_spool(), "spooled")):
        d = base / adir
        if d.is_symlink() or not d.is_dir():
            continue
        for f in d.iterdir():
            if f.name.startswith(".") or f.is_symlink() or not f.is_file():
                continue
            st = f.stat()
            cur = files.get(f.name)
            if cur and cur["mtime"] >= st.st_mtime:
                continue
            files[f.name] = {"name": f.name, "bytes": st.st_size, "where": where,
                             "mtime": st.st_mtime}
    out = [{**r, "mtime": datetime.fromtimestamp(r["mtime"], timezone.utc)
            .isoformat(timespec="seconds")} for r in sorted(files.values(), key=lambda r: r["name"])]
    return {"handle": handle, "agent_dir": adir, "files": out,
            "pages": _merged_index(adir)["pages"]}


def audit(handle: str, slug: str, nbytes: int, result: str, reason: str = "") -> None:
    line = (f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} handle={handle} "
            f"slug={slug} bytes={nbytes} result={result}"
            + (f" reason={reason!r}" if reason else "") + "\n")
    try:
        with open(pub_log_path(), "a") as fh:
            fh.write(line)
    except OSError:
        pass
