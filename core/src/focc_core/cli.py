"""focc-core command line: init, user/token admin, push check, migrate, new-instance, serve helpers."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import secrets
import shutil
import tempfile
import sys
from datetime import datetime, timezone
from pathlib import Path

from focc_core import __version__
from focc_core.auth.store import ROLES, AuthError, AuthStore
from focc_core.config import ConfigError, Settings, check_core_version, load, set_settings

TEMPLATE = Path(__file__).parent / "templates" / "instance"
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")


def _auth(s: Settings) -> AuthStore:
    return AuthStore(Path(s.paths.data_root) / "auth.db", ttl_hours=s.auth.session_ttl_hours,
                     idle_minutes=s.auth.session_idle_minutes, max_failures=s.auth.login_max_failures,
                     lockout_minutes=s.auth.lockout_minutes, min_pw_len=s.auth.password_min_len)


def _write_secret(p: Path, value: str) -> bool:
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, "w") as fh:
        fh.write(value + "\n")
    return True


def cmd_init(s: Settings, a) -> int:
    from focc_core.paths import ensure_dirs
    from focc_core.web.push import PushStore
    ensure_dirs(s)
    made = []
    if _write_secret(s.secret("desk-secret"), secrets.token_urlsafe(32)):
        made.append("desk-secret")
    if _write_secret(s.secret("admin-secret"), secrets.token_urlsafe(32)):
        made.append("admin-secret")
    if not Path(s.push.vapid_file).exists():
        PushStore(s).load_vapid()
        made.append("vapid key pair")
    _auth(s)
    (Path(s.paths.data_root) / "CORE_VERSION").write_text(__version__ + "\n")
    print(f"initialised {s.paths.data_root}; generated: {', '.join(made) or 'nothing new'}")
    print("next: focc-core roster   (who to create), then focc-core user-add <handle> --role admin|core|viewer")
    return 0


def _password(a) -> str:
    if a.password_file:
        return Path(a.password_file).read_text().strip()
    if os.environ.get("FOCC_PASSWORD"):
        return os.environ["FOCC_PASSWORD"]
    p1, p2 = getpass.getpass("Password: "), getpass.getpass("Again: ")
    if p1 != p2:
        raise AuthError("passwords differ")
    return p1


def _roster(s: Settings) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for u in s.roster.users:
        if not isinstance(u, dict) or set(u) - {"handle", "role", "scopes"} or not u.get("handle") or u.get("role") not in ROLES:
            raise ConfigError(f"roster entry {u!r}: needs handle and role ({'/'.join(ROLES)}), optional scopes; nothing else")
        out[u["handle"]] = {"role": u["role"], "scopes": sorted(u.get("scopes") or [])}
    return out


def cmd_user_add(s: Settings, a) -> int:
    roster = _roster(s)
    entry = roster.get(a.handle)
    if roster and entry is None and not a.off_roster:
        raise AuthError(f"{a.handle} is not in the instance roster; add it to the config or pass --off-roster")
    role = a.role or (entry or {}).get("role")
    scopes = sorted(a.scope or (entry or {}).get("scopes") or [])
    if role is None:
        raise AuthError("--role admin|core|viewer is required (or list the handle in the instance roster)")
    if entry and ((a.role and a.role != entry["role"]) or (a.scope and sorted(a.scope) != entry["scopes"])):
        raise AuthError(f"role/scopes differ from the roster entry for {a.handle} ({entry['role']} {entry['scopes']}); edit the config first")
    _auth(s).add_user(a.handle, a.name or a.handle.title(), role, _password(a), scopes)
    print(f"added {a.handle} ({role}{' ' + ' '.join(scopes) if scopes else ''})")
    return 0


def cmd_roster(s: Settings, a) -> int:
    have = {u["handle"] for u in _auth(s).list_users()}
    for h, e in _roster(s).items():
        print(f"{h:16} {e['role']:7} {' '.join(e['scopes']):24} {'created' if h in have else 'NOT CREATED YET (focc-core user-add ' + h + ')'}")
    return 0


def cmd_user_list(s: Settings, a) -> int:
    for u in _auth(s).list_users():
        print(f"{u['handle']:20} {u['role']:7} {u['status']:9} {u['display_name']} {' '.join(u['scopes'])}")
    return 0


def cmd_user_status(s: Settings, a) -> int:
    _auth(s).set_status(a.handle, a.status)
    print(f"{a.handle}: {a.status}")
    return 0


def cmd_user_passwd(s: Settings, a) -> int:
    _auth(s).set_password(a.handle, _password(a))
    print(f"password changed for {a.handle}; sessions revoked")
    return 0


def cmd_token_issue(s: Settings, a) -> int:
    print(_auth(s).issue_read_token(a.name))
    print("(read-only token, shown once; GET endpoints only)", file=sys.stderr)
    return 0


def cmd_token_revoke(s: Settings, a) -> int:
    print(f"revoked {_auth(s).revoke_read_token(a.name)} token(s)")
    return 0


def cmd_person_token(s: Settings, a) -> int:
    """Host-only: mint an identity-only (fp_) token for an active person and write it to a new private file."""
    auth = _auth(s)
    target = Path(a.token_file)
    if target.exists():
        raise AuthError(f"{target} already exists; refusing to overwrite it")
    target.parent.mkdir(parents=True, exist_ok=True)
    if not os.access(target.parent, os.W_OK):
        raise AuthError(f"{target.parent} is not writable")
    token, info = auth.person_token_issue(a.handle, a.label, a.days, "cli")
    try:
        _write_private(target, token + "\n", overwrite=False)
    except BaseException:
        auth.person_token_revoke(a.handle, "cli:write-failed", token_id=info["id"])
        raise
    print(f"personal token {a.label!r} for {a.handle} written to {target} (mode 600); "
          f"valid for GET /api/whoami only, expires in {a.days or 90:g} days")
    return 0


def cmd_person_token_revoke(s: Settings, a) -> int:
    n = _auth(s).person_token_revoke(a.handle, "cli", label=a.label)
    print("revoked" if n else f"{a.handle} had no live token labelled {a.label!r}")
    return 0


def _service(s: Settings):
    from focc_core.agents import AgentService
    return AgentService(s, _auth(s))


def _scopes_arg(v: str | None) -> list[str] | None:
    return None if v is None else [x.strip() for x in v.split(",") if x.strip()]


def cmd_agent_invite(s: Settings, a) -> int:
    code = _service(s).invite(a.handle, _scopes_arg(a.scopes) or [], "cli", a.ttl_minutes)
    print(code)
    print(f"(one-time join code for {a.handle}, valid {a.ttl_minutes:g} minutes, single use; give it to the agent once)", file=sys.stderr)
    return 0


def _write_private(path: Path, text: str, *, overwrite: bool) -> None:
    """Write a file readable only by its owner, atomically; never echoes content."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        raise AuthError(f"{path} already exists; refusing to overwrite it")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".focc-")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def cmd_agent_provision(s: Settings, a) -> int:
    """One step on the instance host: invite, enrol, approve, and write the token where the agent needs it."""
    if bool(a.write_claude_mcp) == bool(a.token_file):
        raise AuthError("give exactly one of --write-claude-mcp <dir> or --token-file <path>")
    scopes = _scopes_arg(a.scopes) or []
    mcp_path = Path(a.write_claude_mcp) / ".mcp.json" if a.write_claude_mcp else None
    tok_path = Path(a.token_file) if a.token_file else None
    # Preflight everything that can fail BEFORE a token exists, so a token is never minted and then lost.
    target = mcp_path or tok_path
    if not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    if not os.access(target.parent, os.W_OK):
        raise AuthError(f"{target.parent} is not writable")
    doc: dict = {}
    if mcp_path is not None and mcp_path.exists():
        try:
            doc = json.loads(mcp_path.read_text())
            if not isinstance(doc, dict) or not isinstance(doc.get("mcpServers", {}), dict):
                raise ValueError
        except ValueError:
            raise AuthError(f"{mcp_path} exists but is not a valid .mcp.json; not touching it")
        if a.server_name in doc.get("mcpServers", {}) and not a.force:
            raise AuthError(f"{mcp_path} already has a server named {a.server_name!r}; use --force to replace it")
    if tok_path is not None and tok_path.exists():
        raise AuthError(f"{tok_path} already exists; refusing to overwrite it")
    svc = _service(s)
    code = svc.invite(a.handle, scopes, "cli:provision", ttl_minutes=5)
    token = svc.enroll_request(code, "agent-provision")["token"]
    svc.approve(a.handle, "cli:provision")
    try:
        if mcp_path is not None:
            args = ["-m", "focc_core.cli"]
            env = {"FOCC_AGENT_TOKEN": token}
            cfg = a.config or os.environ.get("FOCC_CONFIG")
            if cfg:
                args += ["--config", str(Path(cfg).resolve())]
            # The client starts the server from its own project directory: pin the resolved (absolute) data root, and
            # the bus address when it came from the environment, so a relative data_root or a changed port still works.
            env["FOCC_PATHS_DATA_ROOT"] = str(s.paths.data_root)
            if os.environ.get("FOCC_URLS_BUS_URL"):
                env["FOCC_URLS_BUS_URL"] = os.environ["FOCC_URLS_BUS_URL"]
            doc.setdefault("mcpServers", {})[a.server_name] = {"type": "stdio", "command": sys.executable,
                                                                "args": args + ["mcp-serve"], "env": env}
            _write_private(mcp_path, json.dumps(doc, indent=2) + "\n", overwrite=True)
            where = f"{mcp_path} (mode 600, server '{a.server_name}')"
        else:
            _write_private(tok_path, token + "\n", overwrite=False)
            where = f"{tok_path} (mode 600); use: focc-core mcp-serve --token-file {tok_path}"
    except BaseException:
        svc.revoke(a.handle, "cli:provision")          # do not leave an active agent whose token nobody holds
        raise
    print(f"provisioned {a.handle} with scopes: {', '.join(scopes) or '(none)'}")
    print(f"token written to {where}; it is not shown anywhere else")
    return 0


def cmd_connector_list(s: Settings, a) -> int:
    from focc_core.oauth import OAuthServer
    for c in OAuthServer(s, _auth(s)).connectors():
        last = c["last_used_at"] and datetime.fromtimestamp(c["last_used_at"], timezone.utc).strftime("%Y-%m-%d %H:%MZ") or "never"
        print(f"{c['name']:28} {c['agent'] or '-':36} {c['status']:10} sessions={c['live_sessions']} last={last} scopes={','.join(c['scopes']) or '-'}")
    return 0


def cmd_connector_revoke(s: Settings, a) -> int:
    from focc_core.oauth import OAuthServer
    oauth = OAuthServer(s, _auth(s))
    hit = [c for c in oauth.connectors() if a.which in (c["agent"], c["client_id"])]
    if not hit:
        raise AuthError(f"no connector {a.which!r}; see connector-list")
    for c in hit:
        if c["agent"]:
            _service(s).revoke(c["agent"], "cli")
        oauth.revoke_client(c["client_id"])
    print(f"revoked {len(hit)} connector(s); their tokens stop working at once")
    return 0


def cmd_write_requests(s: Settings, a) -> int:
    for r in _service(s).writes.list(a.status, a.limit):
        print(f"{r['id']:14} {r['status']:9} {r['op']:8} {r['target_kind']}{'/' + r['target_id'] if r['target_id'] else ''} from {r['requester']}")
        if a.full:
            print("   reason:", r["reason"] or "-", "\n   payload:", json.dumps(r["payload"], ensure_ascii=False)[:1000])
    return 0


def cmd_write_request_resolve(s: Settings, a) -> int:
    r = _service(s).writes.resolve(a.id, a.status, a.reply or "", "cli")
    print(f"{r['id']}: {r['status']}")
    return 0


def cmd_agent_approve(s: Settings, a) -> int:
    ag = _service(s).approve(a.handle, "cli", _scopes_arg(a.scopes))
    print(f"approved {ag.handle}: {', '.join(ag.scopes) or '(no scopes)'}")
    return 0


def cmd_agent_scopes(s: Settings, a) -> int:
    ag = _service(s).set_scopes(a.handle, _scopes_arg(a.set) or [], "cli")
    print(f"{ag.handle}: {', '.join(ag.scopes) or '(no scopes)'}")
    return 0


def cmd_agent_notify(s: Settings, a) -> int:
    if a.desk is None:
        raise ConfigError("nothing to set: give --desk on|off")
    from focc_core.bus import db
    conn = db.connect(str(s.paths.db)); db.init_db(conn)
    try:
        conn.execute("INSERT INTO agent_prefs (handle, desk_notify) VALUES (?,?) "
                     "ON CONFLICT(handle) DO UPDATE SET desk_notify=excluded.desk_notify", (a.handle, int(a.desk == "on")))
        conn.commit()
    finally:
        conn.close()
    print(f"{a.handle}: desk notifications {a.desk}")
    return 0


def cmd_agent_revoke(s: Settings, a) -> int:
    print("revoked" if _service(s).revoke(a.handle, "cli") else f"{a.handle} was not active")
    return 0


def cmd_agent_watch_token(s: Settings, a) -> int:
    """Host-only: mint the event-stream-only watch token for an active agent and write it to a new private file."""
    auth = _auth(s)
    target = Path(a.token_file)
    if target.exists():
        raise AuthError(f"{target} already exists; refusing to overwrite it")
    if not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    if not os.access(target.parent, os.W_OK):
        raise AuthError(f"{target.parent} is not writable")
    token = auth.watch_issue(a.handle, "cli")
    try:
        _write_private(target, token + "\n", overwrite=False)
    except BaseException:
        auth.watch_revoke(a.handle, "cli:write-failed")     # never leave a live token nobody holds
        raise
    print(f"watch token for {a.handle} written to {target} (mode 600); it is valid only for GET /api/agent/events")
    return 0


def cmd_agent_watch_revoke(s: Settings, a) -> int:
    print("revoked" if _auth(s).watch_revoke(a.handle, "cli") else f"{a.handle} had no live watch token")
    return 0


def parse_age(text: str) -> float:
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*", text or "")
    if not m:
        raise AuthError(f"bad --max-age {text!r}; use e.g. 90s, 15m, 2h, 1d")
    return float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _fmt_age(sec: float) -> str:
    return f"{int(sec // 86400)}d" if sec >= 86400 else f"{int(sec // 3600)}h" if sec >= 3600 else f"{int(sec // 60)}m"


def cmd_watch_stale(s: Settings, a) -> int:
    """Host-only: list agents whose watch stream has not been seen by the server for --max-age. Exit 1 if any (cron-friendly)."""
    rows = _auth(s).watch_stale(parse_age(a.max_age))
    if a.json:
        print(json.dumps(rows))
    else:
        for r in rows:
            seen = "never connected" if r["never"] else f"last seen {_fmt_age(r['age'])} ago"
            print(f"{r['handle']:28} {seen}")
        if not rows:
            print(f"all watchers seen within {a.max_age}")
    return 1 if rows else 0


def cmd_agent_list(s: Settings, a) -> int:
    auth = _auth(s)
    for ag in auth.agent_list():
        want = f"  requested: {','.join(ag.requested)}" if ag.status == "pending" else ""
        watch = "  watch-token" if auth.watch_exists(ag.handle) else ""
        print(f"{ag.handle:28} {ag.status:8} {','.join(ag.scopes) or '-'}{want}{watch}")
    return 0


def cmd_mcp_serve(s: Settings, a) -> int:
    import asyncio
    from focc_core import agent_api
    from focc_core.mcp_server import serve_stdio
    token = Path(a.token_file).read_text().strip() if a.token_file else os.environ.get("FOCC_AGENT_TOKEN", "")
    if not token:
        raise AuthError("give the agent token via FOCC_AGENT_TOKEN or --token-file")
    auth = _auth(s)
    asyncio.run(serve_stdio(s, auth, _service(s), agent_api.BusClient(s), token))
    return 0


def cmd_agent_run(s: Settings, a) -> int:
    from focc_core import agent_runner
    token = Path(a.token_file).read_text().strip() if a.token_file else os.environ.get("FOCC_AGENT_TOKEN", "")
    if not token:
        raise AuthError("give the agent token via FOCC_AGENT_TOKEN or --token-file")
    template = a.cli or agent_runner.PRESETS.get(a.preset or "")
    if not template:
        raise AuthError("give --cli \"<command template with {prompt}>\" or --preset " + "|".join(agent_runner.PRESETS))
    if "{prompt}" not in template and "{prompt_file}" not in template:
        raise AuthError("the --cli template must contain {prompt} or {prompt_file}")
    instr = Path(a.instructions_file).read_text() if a.instructions_file else None
    return agent_runner.run_agent(base_url=a.url or s.urls.base_url, token=token, handle=a.handle, template=template,
                                  org=s.org.name, instructions=instr, timeout=a.timeout, once=a.once, max_events=a.max_events,
                                  poll=a.poll, state_file=a.state_file,
                                  backoff=(a.backoff_min, a.backoff_max))


def _env_secret(name: str | None, what: str) -> str | None:
    if not name:
        return None
    v = os.environ.get(name)
    if not v:
        raise AuthError(f"environment variable {name} ({what}) is not set")
    return v


def cmd_agent_webhook(s: Settings, a) -> int:
    from focc_core.webhooks import WebhookService
    svc = WebhookService(s, _auth(s))
    if a.remove:
        print("removed" if svc.remove(a.handle, "cli") else "no webhook was configured")
        return 0
    if a.events_only:
        svc.set_events(a.handle, _scopes_arg(a.events) or [], "cli")
        print(f"events for {a.handle} set to {a.events}; the URL, bearer and secret are unchanged")
        return 0
    url = a.url or _env_secret(a.url_from_env, "webhook URL")
    if not url:
        raise AuthError("give --url or --url-from-env")
    svc.configure(a.handle, url, _env_secret(a.bearer_from_env, "bearer") or "", _scopes_arg(a.events) or [], "cli",
                  _env_secret(a.hmac_secret_from_env, "HMAC secret"), backlog=a.backlog, allow_insecure=a.allow_insecure_http)
    print(f"webhook set for {a.handle} (events: {a.events}); the URL and bearer are stored encrypted and cannot be shown again")
    return 0


def cmd_agent_webhook_list(s: Settings, a) -> int:
    from focc_core.webhooks import WebhookService
    svc = WebhookService(s, _auth(s))
    for w in svc.list():
        last = (w["last_delivery"] or {}).get("last_status", "-")
        print(f"{w['handle']:28} events={','.join(w['events'])} dead_letters={w['dead_letters']} last={last}")
    for d in svc.dead_letters():
        print(f"  dead #{d['id']} {d['handle']} {d['key']} after {d['attempts']} tries ({d['last_status']})")
    return 0


def cmd_agent_webhook_retry(s: Settings, a) -> int:
    from focc_core.webhooks import WebhookService
    ok, last = WebhookService(s, _auth(s)).retry_dead(a.id)
    print("delivered" if ok else f"still failing ({last})")
    return 0 if ok else 1


def cmd_agent_webhook_run(s: Settings, a) -> int:
    from focc_core.webhooks import WebhookService
    print(json.dumps(WebhookService(s, _auth(s)).run_once(a.handle)))
    return 0


def cmd_migrate(s: Settings, a) -> int:
    """Idempotent schema upgrade: bus tables, auth tables; records the core version in the data dir."""
    from focc_core.config import apply_bus_env
    apply_bus_env(s)
    from focc_core.bus import db
    c = db.connect(str(s.paths.db))
    db.init_db(c)
    c.close()
    fixed = _service(s).repair_identities()
    if fixed:
        print(f"repaired bus identity for: {', '.join(fixed)}")
    marker = Path(s.paths.data_root) / "CORE_VERSION"
    prev = marker.read_text().strip() if marker.exists() else "none"
    marker.write_text(__version__ + "\n")
    print(f"migrated: core {prev} -> {__version__}")
    return 0


def cmd_push_check(s: Settings, a) -> int:
    """Send Web Push for newly opened Desk cards (run from a timer). First run only records what is open."""
    from focc_core.web.desk_client import BusDesk, DeskError
    from focc_core.web.push import PushStore, _atomic_write
    ps, seen_f = PushStore(s), Path(s.paths.state_dir) / "push-seen.json"
    try:
        d = BusDesk(s).queue()
    except DeskError as e:
        print(f"desk unavailable: {e.detail}", file=sys.stderr)
        return 1
    hidden = set(d.get("hidden_ventures") or [])
    asks = [x for x in d.get("asks") or [] if x.get("venture") not in hidden and x.get("ask_id")]
    ids = {x["ask_id"] for x in asks}
    seen = set(json.loads(seen_f.read_text())) if seen_f.is_file() else None
    new = [] if seen is None else [x for x in asks if x["ask_id"] not in seen]
    subs = ps.load_subs()
    if new and subs:
        payloads = ([{"title": f"{len(new)} new Desk cards", "body": "; ".join((x.get("title") or "")[:40] for x in new[:3]),
                      "url": "/desk", "tag": "desk-batch"}] if len(new) > 5 else
                    [{"title": (x.get("title") or "New Desk card")[:120],
                      "body": " / ".join(v for v in (x.get("venture"), (x.get("from_handle") or "").split("/")[-1]) if v),
                      "url": f"/desk#{x['ask_id']}", "tag": x["ask_id"]} for x in new])
        for p in payloads:
            subs, ok = ps.send_all(subs, p)
            print(f"sent '{p['title'][:50]}' to {ok}")
        ps.save_subs(subs)
    _atomic_write(seen_f, json.dumps(sorted(ids | (seen or set()))[-1000:]))
    print(f"open={len(asks)} new={len(new)}")
    return 0


def cmd_new_instance(a) -> int:
    """Create instances/<name>/ from the template. Core never imports from an instance."""
    if not NAME_RE.match(a.name):
        print("name: lowercase letters, digits, hyphens (2-31 chars)", file=sys.stderr)
        return 2
    dest = Path(a.dest) / a.name
    if dest.exists():
        print(f"{dest} already exists; refusing to overwrite", file=sys.stderr)
        return 2
    dest.mkdir(parents=True)
    subs = {"__NAME__": a.name, "__DISPLAY__": a.display or a.name.replace("-", " ").title(),
            "__CORE_VERSION__": ".".join(__version__.split(".")[:2]),
            "__BASE_URL__": a.base_url or "https://ops.example.invalid"}
    for src in TEMPLATE.rglob("*"):
        if src.is_dir():
            continue
        rel = src.relative_to(TEMPLATE)
        out = dest / str(rel).removesuffix(".tmpl").replace("__NAME__", a.name)
        out.parent.mkdir(parents=True, exist_ok=True)
        text = src.read_text()
        for k, v in subs.items():
            text = text.replace(k, v)
        out.write_text(text)
        if out.suffix == ".sh":
            out.chmod(0o755)
    print(f"created {dest}; edit {dest}/{a.name}-os.toml, then follow {dest}/README.md")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="focc-core")
    ap.add_argument("--config", help="path to the instance TOML (default: $FOCC_CONFIG or ./focc.toml)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("version")
    sub.add_parser("init")
    p = sub.add_parser("user-add"); p.add_argument("handle"); p.add_argument("name", nargs="?")
    p.add_argument("--role", choices=ROLES); p.add_argument("--scope", action="append", help="viewer page scope, e.g. /pub/name/ (repeatable)")
    p.add_argument("--password-file"); p.add_argument("--off-roster", action="store_true")
    sub.add_parser("roster")
    sub.add_parser("user-list")
    p = sub.add_parser("user-status"); p.add_argument("handle"); p.add_argument("status", choices=("active", "disabled"))
    p = sub.add_parser("user-passwd"); p.add_argument("handle"); p.add_argument("--password-file")
    p = sub.add_parser("token-issue-readonly"); p.add_argument("name")
    p = sub.add_parser("token-revoke"); p.add_argument("name")
    p = sub.add_parser("agent-invite"); p.add_argument("handle"); p.add_argument("--scopes", required=True, help="comma list, e.g. bus:read,desk:file")
    p.add_argument("--ttl-minutes", type=float, default=60)
    p = sub.add_parser("agent-provision", help="host-only: invite + enrol + approve in one step and write the token to a private file")
    p.add_argument("handle"); p.add_argument("--scopes", required=True)
    p.add_argument("--write-claude-mcp", metavar="DIR", help="write/merge DIR/.mcp.json (mode 600) with a stdio MCP entry")
    p.add_argument("--token-file", metavar="PATH", help="write only the token to this new file (mode 600)")
    p.add_argument("--server-name", default="focc"); p.add_argument("--force", action="store_true")
    sub.add_parser("connector-list")
    p = sub.add_parser("connector-revoke"); p.add_argument("which", help="connector agent handle or client id")
    p = sub.add_parser("write-requests"); p.add_argument("--status", choices=["pending", "accepted", "rejected", "done"])
    p.add_argument("--limit", type=int, default=50); p.add_argument("--full", action="store_true")
    p = sub.add_parser("write-request-resolve"); p.add_argument("id"); p.add_argument("--status", required=True, choices=["accepted", "rejected", "done"])
    p.add_argument("--reply")
    p = sub.add_parser("agent-approve"); p.add_argument("handle"); p.add_argument("--scopes", help="grant these instead of what was requested")
    p = sub.add_parser("agent-scopes"); p.add_argument("handle"); p.add_argument("--set", required=True)
    p = sub.add_parser("agent-notify", help="per-agent Desk notification preference (default on)")
    p.add_argument("handle"); p.add_argument("--desk", choices=("on", "off"), help="notify the filer when its Desk card is answered")
    p = sub.add_parser("agent-revoke"); p.add_argument("handle")
    p = sub.add_parser("agent-watch-token", help="host-only: mint an event-stream-only token for an active agent, into a new private file")
    p.add_argument("handle"); p.add_argument("--token-file", required=True, metavar="PATH")
    p = sub.add_parser("person-token", help="host-only: mint an identity-only personal token (fp_) for an active person, into a new private file")
    p.add_argument("handle"); p.add_argument("--label", required=True); p.add_argument("--days", type=float, default=None, help="default 90, max 365")
    p.add_argument("--token-file", required=True, metavar="PATH")
    p = sub.add_parser("person-token-revoke"); p.add_argument("handle"); p.add_argument("--label", required=True)
    p = sub.add_parser("agent-watch-revoke"); p.add_argument("handle")
    p = sub.add_parser("watch-stale", help="host-only: list agents whose event-stream watcher has not been seen for --max-age (exit 1 if any)")
    p.add_argument("--max-age", default="15m"); p.add_argument("--json", action="store_true")
    sub.add_parser("agent-list")
    p = sub.add_parser("agent-webhook", help="admin: push events to a cloud bot (URL/bearer stored encrypted, write-only)")
    p.add_argument("handle"); p.add_argument("--url"); p.add_argument("--url-from-env", metavar="VAR")
    p.add_argument("--bearer-from-env", metavar="VAR"); p.add_argument("--hmac-secret-from-env", metavar="VAR")
    p.add_argument("--events", default="message,mention,answer,write_request"); p.add_argument("--backlog", action="store_true", help="also push what is already unread")
    p.add_argument("--allow-insecure-http", action="store_true", help="local testing only")
    p.add_argument("--events-only", action="store_true", help="only change --events for an existing webhook (URL and secrets untouched)"); p.add_argument("--remove", action="store_true")
    sub.add_parser("agent-webhook-list")
    p = sub.add_parser("agent-webhook-retry"); p.add_argument("id", type=int)
    p = sub.add_parser("agent-webhook-run", help="one delivery pass now (the Desk app also does this continuously)"); p.add_argument("--handle")
    p = sub.add_parser("agent-run", help="keep a headless AI CLI alive: listen for events, run the CLI per event")
    p.add_argument("--handle", required=True); p.add_argument("--cli", help="command template; {prompt} or {prompt_file} required")
    p.add_argument("--preset", choices=["grok", "claude", "codex", "gemini"]); p.add_argument("--url", help="Desk base URL (default urls.base_url)")
    p.add_argument("--token-file"); p.add_argument("--instructions-file"); p.add_argument("--state-file")
    p.add_argument("--timeout", type=float, default=600); p.add_argument("--poll", type=float, default=3)
    p.add_argument("--backoff-min", type=float, default=5); p.add_argument("--backoff-max", type=float, default=300)
    p.add_argument("--once", action="store_true", help="drain the current backlog and exit")
    p.add_argument("--max-events", type=int)
    p = sub.add_parser("mcp-serve"); p.add_argument("--token-file")
    sub.add_parser("migrate")
    sub.add_parser("push-check")
    p = sub.add_parser("new-instance"); p.add_argument("name"); p.add_argument("--dest", default="instances")
    p.add_argument("--display"); p.add_argument("--base-url")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "version":
            print(__version__)
            return 0
        if a.cmd == "new-instance":
            return cmd_new_instance(a)
        s = load(a.config)
        set_settings(s)
        check_core_version(s, __version__)
        fn = {"init": cmd_init, "user-add": cmd_user_add, "roster": cmd_roster, "user-list": cmd_user_list, "user-status": cmd_user_status,
              "user-passwd": cmd_user_passwd, "token-issue-readonly": cmd_token_issue, "token-revoke": cmd_token_revoke,
              "migrate": cmd_migrate, "agent-invite": cmd_agent_invite, "agent-approve": cmd_agent_approve, "connector-list": cmd_connector_list, "connector-revoke": cmd_connector_revoke,
              "write-requests": cmd_write_requests, "write-request-resolve": cmd_write_request_resolve, "agent-provision": cmd_agent_provision,
              "agent-scopes": cmd_agent_scopes, "agent-revoke": cmd_agent_revoke, "agent-notify": cmd_agent_notify, "agent-list": cmd_agent_list, "agent-watch-token": cmd_agent_watch_token, "agent-watch-revoke": cmd_agent_watch_revoke, "watch-stale": cmd_watch_stale, "person-token": cmd_person_token, "person-token-revoke": cmd_person_token_revoke, "mcp-serve": cmd_mcp_serve, "agent-run": cmd_agent_run, "agent-webhook": cmd_agent_webhook, "agent-webhook-list": cmd_agent_webhook_list,
              "agent-webhook-retry": cmd_agent_webhook_retry, "agent-webhook-run": cmd_agent_webhook_run, "push-check": cmd_push_check}[a.cmd]
        return fn(s, a)
    except (AuthError, ConfigError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
