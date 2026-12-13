"""Self-service token enrolment (busd 1.16.0).

busd NEVER installs a hash. It only records a *pending* request under busd-auth/pending/ and tells
the coordinator; the ubuntu-side automation/auth_enroll_approve.py (outside the sandbox) installs the hash
into <secrets_dir>/token-hashes.json after the coordinator approves.

busd-auth/config.json (read on every call, no restart):  {"refuse_unhashed": bool}
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from focc_core.config import get_settings

FP_RE = re.compile(r"^[0-9a-f]{64}$")
RATE_PER_HOUR = 5


def root() -> Path:
    return Path(os.environ.get("BUSD_AUTH_DIR") or get_settings().paths.auth_dir)


def pending_dir() -> Path:
    return root() / "pending"


def pending_path(handle: str) -> Path:
    return pending_dir() / (handle.replace("/", "__") + ".json")


def read_json(p: Path) -> dict:
    if p.is_symlink() or not p.is_file():
        return {}
    try:
        d = json.loads(p.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(p: Path, data: dict) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        os.chmod(tmp, 0o664)
        os.replace(tmp, p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def refuse_unhashed() -> bool:
    """Per-call read. Missing/invalid file or non-bool value => False (today's behaviour)."""
    return read_json(root() / "config.json").get("refuse_unhashed") is True


def no_token_detail(handle: str) -> str:
    return (f"no token on file for {handle}: mint a token, then POST /auth/enroll with its sha256 "
            "(see ONBOARDING.md PER-AGENT TOKEN); the coordinator approves")


def record_request(handle: str, fingerprint: str, note: str | None) -> dict:
    p = pending_path(handle)
    old = read_json(p)
    history = list(old.get("history") or [])
    if old.get("fingerprint"):
        history.append({k: old.get(k) for k in
                        ("fingerprint", "note", "requested_at", "status", "decided_at", "reason")})
    entry = {"handle": handle, "fingerprint": fingerprint, "note": note,
             "requested_at": datetime.now(timezone.utc).isoformat(), "status": "pending",
             "history": history[-20:]}
    write_json(p, entry)
    return entry


def enroll_state(handle: str) -> str | None:
    return read_json(pending_path(handle)).get("status")
