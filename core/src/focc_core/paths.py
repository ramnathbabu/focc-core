"""Filesystem guard: in test mode (FOCC_ENV=test) nothing outside the data root may be touched."""
from __future__ import annotations

import os
from pathlib import Path

from .config import Settings


class PathOutsideRoot(RuntimeError):
    pass


def ensure_dirs(s: Settings) -> None:
    for key in ("data_root", "state_dir", "audit_dir", "pub_root", "pub_spool", "pub_v2", "auth_dir"):
        s.path(key).mkdir(parents=True, exist_ok=True)
    sec = s.path("secrets_dir")
    sec.mkdir(parents=True, exist_ok=True)
    os.chmod(sec, 0o700)


def guard(s: Settings, p: str | os.PathLike) -> Path:
    """Return p resolved; in test env refuse anything outside data_root."""
    rp = Path(p).resolve()
    if os.environ.get("FOCC_ENV") == "test":
        root = s.path("data_root").resolve()
        if rp != root and root not in rp.parents:
            raise PathOutsideRoot(f"{rp} is outside the data root {root}")
    return rp
