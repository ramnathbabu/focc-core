#!/usr/bin/env python3
"""Approve / reject / list busd token-enrolment requests (busd 1.16.0). Run as ubuntu, outside busd's sandbox.

  auth_enroll_approve.py --list
  auth_enroll_approve.py <handle>                  install the pending fingerprint as the handle's hash
  auth_enroll_approve.py --reject <handle> <reason>

Env: BUSD_AUTH_DIR (default coordination/busd-auth), BUSD_TOKEN_HASHES (default <secrets_dir>/token-hashes.json).
Only the sha256 fingerprint is ever handled; it is never printed in full.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from focc_core.config import get_settings

ROOT = Path(os.environ.get("BUSD_AUTH_DIR") or get_settings().paths.auth_dir)
HASHES = Path(os.environ.get("BUSD_TOKEN_HASHES") or get_settings().secret("token-hashes.json"))
FP_RE = re.compile(r"^[0-9a-f]{64}$")


def _pending(handle: str) -> Path:
    return ROOT / "pending" / (handle.replace("/", "__") + ".json")


def _load(p: Path) -> dict:
    return json.loads(p.read_text())


def _save_atomic(p: Path, data: dict, mode: int) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        os.chmod(tmp, mode)
        os.replace(tmp, p)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def cmd_list() -> int:
    d = ROOT / "pending"
    rows = [_load(p) for p in sorted(d.glob("*.json"))] if d.is_dir() else []
    for r in rows:
        print(f"{r.get('status','?'):9} {r.get('handle')}  fp={str(r.get('fingerprint'))[:12]}..  "
              f"{r.get('requested_at','')[:19]}  {r.get('note') or ''}")
    if not rows:
        print("no enrol requests")
    return 0


def cmd_approve(handle: str) -> int:
    pp = _pending(handle)
    if not pp.is_file():
        print(f"no pending request for {handle}", file=sys.stderr)
        return 1
    ent = _load(pp)
    if ent.get("status") != "pending":
        print(f"request for {handle} is {ent.get('status')}, not pending", file=sys.stderr)
        return 1
    fp = ent.get("fingerprint", "")
    if not FP_RE.match(fp):
        print("pending fingerprint is malformed", file=sys.stderr)
        return 1
    hashes = _load(HASHES) if HASHES.is_file() else {}
    if handle in hashes:
        print(f"{handle} already has a hash on file; refusing to overwrite (rotate deliberately)", file=sys.stderr)
        return 1
    if HASHES.is_file():
        bak = HASHES.with_name(HASHES.name + ".bak-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
        shutil.copy2(HASHES, bak)
        os.chmod(bak, 0o600)
    hashes[handle] = fp
    HASHES.parent.mkdir(parents=True, exist_ok=True)
    _save_atomic(HASHES, hashes, 0o600)
    ent.update(status="approved", decided_at=_now())
    _save_atomic(pp, ent, 0o664)
    print(f"approved {handle}: hash installed (fp {fp[:8]}..), {len(hashes)} hashes on file; "
          f"it can now send X-Bus-Auth immediately")
    return 0


def cmd_reject(handle: str, reason: str) -> int:
    pp = _pending(handle)
    if not pp.is_file():
        print(f"no pending request for {handle}", file=sys.stderr)
        return 1
    ent = _load(pp)
    ent.update(status="rejected", decided_at=_now(), reason=reason)
    _save_atomic(pp, ent, 0o664)
    print(f"rejected {handle}: {reason}")
    return 0


def main(argv: list[str]) -> int:
    if argv[:1] == ["--list"]:
        return cmd_list()
    if argv[:1] == ["--reject"] and len(argv) >= 3:
        return cmd_reject(argv[1], " ".join(argv[2:]))
    if len(argv) == 1 and not argv[0].startswith("-"):
        return cmd_approve(argv[0])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
