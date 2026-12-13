#!/usr/bin/env python3
"""Copy busd's pub spool into FOCC's agent_pub/ (busd 1.13.0, 2026-10-28).

busd runs under ProtectSystem=strict with only coordination/ writable, so POST /pub/publish
writes coordination/busd-pub-spool/<agent-dir>/ and touches spool/.pending. This runs as ubuntu
(user systemd path unit busd-pub-sync.path, plus a cron safety net) and copies each file into
v2/agent_pub/<agent-dir>/. Every file is re-checked here with the same rules busd applied, so a
file dropped into the spool by anything other than busd still has to pass. Copy-only: nothing
is ever deleted from either side.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from focc_core.bus import pub  # noqa: E402

HTML_OK = pub.ASSET_EXT | {".html"}


def _reason(f: Path) -> str | None:
    if f.is_symlink() or not f.is_file():
        return "not a regular file"
    if f.stat().st_size > max(pub.MAX_HTML, pub.MAX_ASSET):
        return "larger than 2 MB"
    if f.name == pub.INDEX:
        try:
            json.loads(f.read_text())
        except (OSError, ValueError):
            return "index is not JSON"
        return None
    if not pub.SLUG_RE.match(f.name) or ".." in f.name:
        return "unsafe file name"
    if f.suffix.lower() not in HTML_OK:
        return f"extension {f.suffix} not allowed"
    if f.suffix.lower() in pub.TEXT_EXT:
        text = f.read_text(errors="replace")
        if f.suffix.lower() == ".html" and not pub.title_of(text):
            return "html has no <title>"
        return pub.scan_text(text)
    return None


def _copy(src: Path, dest_dir: Path) -> None:
    target = dest_dir / src.name
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise OSError("target is not a regular file")
    fd, tmp = tempfile.mkstemp(prefix=f".{src.name}.", suffix=".tmp", dir=str(dest_dir))
    os.close(fd)
    try:
        shutil.copyfile(src, tmp)
        os.chmod(tmp, 0o664)
        os.utime(tmp, (src.stat().st_atime, src.stat().st_mtime))
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main() -> int:
    spool, root = pub.pub_spool(), pub.pub_root()
    if not spool.is_dir() or not root.is_dir():
        return 0
    root_r = root.resolve()
    for sdir in sorted(spool.iterdir()):
        if sdir.name.startswith(".") or sdir.is_symlink() or not sdir.is_dir():
            continue
        if not pub.SLUG_RE.match(sdir.name):
            pub.audit("sync", sdir.name, 0, "SYNC-REJECT", "unsafe agent dir")
            continue
        ddir = root / sdir.name
        if ddir.is_symlink():
            pub.audit("sync", sdir.name, 0, "SYNC-REJECT", "agent dir is a symlink")
            continue
        ddir.mkdir(mode=0o775, exist_ok=True)
        if ddir.resolve().parent != root_r:
            continue
        for f in sorted(sdir.iterdir()):
            if f.name.startswith("."):
                continue
            t = ddir / f.name
            try:
                if t.exists() and not t.is_symlink() and t.stat().st_mtime >= f.stat().st_mtime:
                    continue
                why = _reason(f)
                if why:
                    pub.audit("sync", f"{sdir.name}/{f.name}", 0, "SYNC-REJECT", why)
                    continue
                _copy(f, ddir)
                pub.audit("sync", f"{sdir.name}/{f.name}", f.stat().st_size, "SYNCED")
            except OSError as e:
                pub.audit("sync", f"{sdir.name}/{f.name}", 0, "SYNC-REJECT", type(e).__name__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
