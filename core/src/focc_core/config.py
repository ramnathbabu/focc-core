"""Single configuration entry point: acme-os.toml + FOCC_<SECTION>_<KEY> env overrides.

Unknown sections or keys are rejected, so the schema cannot silently grow a key that points at
another organisation's systems. Paths derive from ``paths.data_root``.
"""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

DEFAULTS: dict[str, dict[str, Any]] = {
    "instance": {"name": "", "core_requires": ""},
    "roster": {"users": []},
    "limits": {"max_body_bytes": 1048576, "max_upload_bytes": 16777216, "rate_login_per_min": 20, "rate_register_per_min": 20,
               "rate_token_per_min": 60, "rate_decision_per_min": 30},
    "agents": {"webhook_rate_per_hour": 30, "webhook_timeout_s": 10, "webhook_poll_s": 5, "webhook_dispatch": True},
    "org": {"name": "FOCC", "slug": "focc", "timezone": "UTC", "locale": "en",
            "coordinator_label": "Coordinator"},
    "urls": {"base_url": "http://127.0.0.1:8600", "bus_url": "http://127.0.0.1:8530",
             "cookie_domain": ""},
    "paths": {"data_root": "./data", "db": "${data_root}/bus.db", "pub_root": "${data_root}/pub",
              "pub_spool": "${data_root}/pub-spool", "pub_v2": "${data_root}/pub-v2",
              "state_dir": "${data_root}/state", "audit_dir": "${data_root}/audit",
              "secrets_dir": "${data_root}/secrets", "auth_dir": "${data_root}/busd-auth"},
    "handles": {"coordinator": "focc/coordinator", "desk_sender": "console/desk",
                "pub_editor": "focc/pub-editor", "namespace_enforce": True,
                "blocked_machines": []},
    "tenants": {"allowed": ["default"], "default": "default", "hidden": []},
    "approval": {"approvers": []},
    "desk": {"owners": {}, "functions": {}, "informed": {}},
    "auth": {"session_ttl_hours": 12, "session_idle_minutes": 120, "cookie_secure": True,
             "password_min_len": 12, "login_max_failures": 5, "lockout_minutes": 15,
             "agent_auth": "on", "desk_client_scope": "loopback"},
    "presence": {"places": ["home", "office", "other"], "devices": []},
    "push": {"vapid_file": "${secrets_dir}/vapid.json", "subject": "mailto:ops@example.invalid",
             "poll_seconds": 60},
    "features": {"doctrine": False, "pub_review_via_desk": True, "pub_worker": True, "pub_review_required": True, "browser_check": False,
                 "rate_limit_per_min": 120, "sse_heartbeat_s": 15, "asks_audit": True,
                 "presence_audit": True},
}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Section:
    _d: dict = field(default_factory=dict)

    def __getattr__(self, k: str) -> Any:
        try:
            return self._d[k]
        except KeyError:
            raise AttributeError(k) from None

    def as_dict(self) -> dict:
        return dict(self._d)


@dataclass(frozen=True)
class Settings:
    instance: Section
    roster: Section
    agents: Section
    limits: Section
    org: Section
    urls: Section
    paths: Section
    handles: Section
    tenants: Section
    approval: Section
    desk: Section
    auth: Section
    presence: Section
    push: Section
    features: Section

    def path(self, key: str) -> Path:
        return Path(self.paths._d[key])

    def secret(self, name: str) -> Path:
        return self.path("secrets_dir") / name


def _coerce(raw: str, like: Any) -> Any:
    if isinstance(like, bool):
        return raw.strip().lower() in ("1", "true", "yes", "on")
    if isinstance(like, int):
        return int(raw)
    if isinstance(like, list):
        return [x.strip() for x in raw.split(",") if x.strip()]
    return raw


def build(raw: dict | None = None, env: dict | None = None) -> Settings:
    raw = raw or {}
    env = os.environ if env is None else env
    merged: dict[str, dict] = {s: dict(v) for s, v in DEFAULTS.items()}
    for sec, vals in raw.items():
        if sec not in merged:
            raise ConfigError(f"unknown config section [{sec}]")
        if not isinstance(vals, dict):
            raise ConfigError(f"[{sec}] must be a table")
        for k, v in vals.items():
            if k not in merged[sec]:
                raise ConfigError(f"unknown config key {sec}.{k}")
            merged[sec][k] = v
    for sec, vals in merged.items():
        if sec == "roster":
            continue
        for k in list(vals):
            ev = env.get(f"FOCC_{sec}_{k}".upper())
            if isinstance(DEFAULTS[sec][k], dict):
                continue
            if ev not in (None, ""):                       # an empty variable (as docker compose passes) means "not set"
                vals[k] = _coerce(ev, DEFAULTS[sec][k])
    if merged["auth"]["agent_auth"] not in ("on", "off", "audit", "enforce", "enforce-hashed"):
        raise ConfigError("auth.agent_auth must be on | off | audit | enforce | enforce-hashed")
    for tbl in ("owners", "functions"):
        t = merged["desk"][tbl]
        if not isinstance(t, dict) or not all(isinstance(k, str) and isinstance(v, str) and v.strip() for k, v in t.items()):
            raise ConfigError(f"[desk.{tbl}] must map a key to a user handle (strings)")
        merged["desk"][tbl] = {k.strip().lower(): v.strip() for k, v in t.items()}
    inf = merged["desk"]["informed"]
    if not isinstance(inf, dict) or not all(isinstance(k, str) and isinstance(v, list) and all(isinstance(x, str) and x.strip() for x in v)
                                            for k, v in inf.items()):
        raise ConfigError("[desk.informed] must map a function or venture key to a list of handles")
    merged["desk"]["informed"] = {k.strip().lower(): [x.strip() for x in v] for k, v in inf.items()}
    merged["paths"] = _expand_paths_ordered(merged["paths"])
    for k in ("vapid_file",):
        merged["push"][k] = merged["push"][k].replace("${secrets_dir}", merged["paths"]["secrets_dir"])
    return Settings(**{s: Section(v) for s, v in merged.items()})


def _expand_paths_ordered(p: dict) -> dict:
    root = os.path.abspath(os.path.expanduser(str(p["data_root"])))
    secrets = str(p["secrets_dir"]).replace("${data_root}", root)
    out = {"data_root": root, "secrets_dir": os.path.abspath(os.path.expanduser(secrets))}
    for k, v in p.items():
        if k in out:
            continue
        s = str(v).replace("${data_root}", root).replace("${secrets_dir}", out["secrets_dir"])
        out[k] = os.path.abspath(os.path.expanduser(s))
    return out


def load(path: str | os.PathLike | None = None) -> Settings:
    explicit = path or os.environ.get("FOCC_CONFIG")
    p = Path(explicit or "focc.toml")
    raw: dict = {}
    try:
        present = p.is_file()
    except OSError as e:
        raise ConfigError(f"instance config {p} is not readable ({e.strerror})") from None
    if present:
        try:
            with p.open("rb") as fh:
                raw = tomllib.load(fh)
        except OSError as e:
            raise ConfigError(f"instance config {p} is not readable ({e.strerror})") from None
        except tomllib.TOMLDecodeError as e:
            raise ConfigError(f"instance config {p} is not valid TOML: {e}") from None
    elif explicit and os.environ.get("FOCC_ALLOW_NO_CONFIG") != "1":
        # A named config that is missing means the wrong instance would start on defaults.
        raise ConfigError(f"instance config {p} not found or not readable; refusing to start on defaults "
                          "(set FOCC_ALLOW_NO_CONFIG=1 only for a deliberate env-only deployment)")
    return build(raw)


_cached: Settings | None = None


def get_settings() -> Settings:
    global _cached
    if _cached is None:
        _cached = load()
    return _cached


def set_settings(s: Settings | None) -> None:
    """Install (or clear, with None) the process-wide settings. Used by the run script and tests."""
    global _cached
    _cached = s


def apply_bus_env(s: Settings) -> None:
    """Export settings as the BUSD_* variables the bus modules read at import. Existing env wins."""
    pairs = {
        "BUSD_DB": s.paths.db, "BUSD_PUB_ROOT": s.paths.pub_root, "BUSD_PUB_SPOOL": s.paths.pub_spool,
        "BUSD_PUB_V2": s.paths.pub_v2, "BUSD_AUTH_DIR": s.paths.auth_dir,
        "BUSD_TOKEN_HASHES": str(s.secret("token-hashes.json")),
        "BUSD_TOKEN_ISSUANCE": str(s.secret("token-issuance.json")),
        "BUSD_ENFORCE_HANDLES": str(s.secret("enforce-handles.json")),
        "BUSD_BLOCKED_MACHINES": str(s.secret("blocked-machines.json")),
        "BUSD_DESK_SECRET": str(s.secret("desk-secret")),
        "BUSD_PUB_COS": s.handles.coordinator,
        "BUSD_AGENT_AUTH": {"on": "enforce"}.get(s.auth.agent_auth, s.auth.agent_auth),
        "BUSD_DESK_CLIENT_SCOPE": s.auth.desk_client_scope,
        "BUSD_AGENT_AUTH_LOG": os.path.join(s.paths.audit_dir, "agent-auth.log"),
        "BUSD_ASKS_AUDIT": os.path.join(s.paths.audit_dir, "asks_audit.jsonl"),
        "BUSD_PRESENCE_AUDIT": os.path.join(s.paths.audit_dir, "presence_audit.jsonl"),
        "BUSD_PUB_REVIEW_REQUIRED": "1" if s.features.pub_review_required else "0",
        "BUSD_SSE_HEARTBEAT_S": str(s.features.sse_heartbeat_s),
    }
    for k, v in pairs.items():
        os.environ.setdefault(k, str(v))
    admin = s.secret("admin-secret")
    if admin.is_file():
        os.environ.setdefault("BUSD_ADMIN_SECRET", admin.read_text().strip())


def check_core_version(s: Settings, core_version: str) -> None:
    """An instance pins the core version it was built for ("0.1" matches 0.1.x; "0.1.0" matches exactly)."""
    want = s.instance.core_requires
    if want and not (core_version == want or core_version.startswith(want + ".")):
        raise ConfigError(f"instance requires core {want}, installed core is {core_version}")
