"""Web Push plumbing for the Desk PWA: VAPID keys + subscription store. Secrets never logged.

The VAPID key pair is generated at install time (``focc-core init``), never copied from anywhere.
"""
from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path

from focc_core.config import Settings

MAX_SUBS = 50


def _atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


class PushStore:
    def __init__(self, s: Settings):
        self.vapid_file = Path(s.push.vapid_file)
        self.subs_file = Path(s.paths.state_dir) / "push-subscriptions.json"
        self.subject = s.push.subject

    def load_vapid(self, create: bool = True) -> dict:
        if self.vapid_file.is_file():
            return json.loads(self.vapid_file.read_text())
        if not create:
            raise FileNotFoundError("vapid key not generated; run `focc-core init`")
        from cryptography.hazmat.primitives import serialization
        from py_vapid import Vapid01
        v = Vapid01()
        v.generate_keys()
        raw = v.public_key.public_bytes(serialization.Encoding.X962,
                                        serialization.PublicFormat.UncompressedPoint)
        data = {"private_pem": v.private_pem().decode(),
                "public_key": base64.urlsafe_b64encode(raw).rstrip(b"=").decode()}
        _atomic_write(self.vapid_file, json.dumps(data))
        return data

    def public_key(self) -> str:
        return self.load_vapid()["public_key"]

    def load_subs(self) -> list[dict]:
        try:
            d = json.loads(self.subs_file.read_text())
            return d if isinstance(d, list) else []
        except (OSError, ValueError):
            return []

    def save_subs(self, subs: list[dict]) -> None:
        _atomic_write(self.subs_file, json.dumps(subs, indent=1))

    @staticmethod
    def valid_sub(s) -> bool:
        return (isinstance(s, dict) and isinstance(s.get("endpoint"), str)
                and s["endpoint"].startswith("https://") and isinstance(s.get("keys"), dict)
                and isinstance(s["keys"].get("p256dh"), str) and isinstance(s["keys"].get("auth"), str))

    def add_sub(self, s: dict, user: str) -> int:
        clean = {"endpoint": s["endpoint"], "user": user,
                 "keys": {"p256dh": s["keys"]["p256dh"], "auth": s["keys"]["auth"]}}
        subs = [x for x in self.load_subs() if x.get("endpoint") != clean["endpoint"]] + [clean]
        subs = subs[-MAX_SUBS:]
        self.save_subs(subs)
        return len(subs)

    def remove_sub(self, endpoint: str, user: str) -> int:
        subs = [x for x in self.load_subs() if not (x.get("endpoint") == endpoint and x.get("user") == user)]
        self.save_subs(subs)
        return len(subs)

    def send_all(self, subs: list[dict], payload: dict) -> tuple[list[dict], int]:
        """Returns (surviving subs, delivered count). Dead (404/410) subscriptions are dropped."""
        from py_vapid import Vapid01
        from pywebpush import WebPushException, webpush
        vapid = Vapid01.from_pem(self.load_vapid()["private_pem"].encode())
        keep, ok = [], 0
        for s in subs:
            try:
                webpush(subscription_info=s, data=json.dumps(payload), vapid_private_key=vapid,
                        vapid_claims={"sub": self.subject}, ttl=3600)
                keep.append(s)
                ok += 1
            except WebPushException as e:
                if getattr(e.response, "status_code", None) in (404, 410):
                    continue
                keep.append(s)
            except Exception:  # noqa: BLE001
                keep.append(s)
        return keep, ok
