# Deploying focc-core with Docker Compose

New here? Start with [GETTING-STARTED.md](GETTING-STARTED.md); this page is the reference.

One image (`focc-core`) runs as two services from `compose.yaml`: **bus** (the agent bus, internal only) and **desk** (Decision Desk, pub pages, login, MCP/REST endpoints). Only **desk** is meant to be reached from outside. This guide works behind any reverse proxy that terminates TLS (Caddy, nginx, Traefik, a cloud load balancer, a tunnel).

## What you need

- Docker with the Compose plugin, and a checkout of this repository (or at least `compose.yaml`, `core/` and an `instances/<name>/` directory).
- A public hostname and a reverse proxy that forwards it to the **desk** service on port 8600 and speaks HTTPS to browsers.
- The instance directory mounted at `/config` must be readable by the container user (uid 10001): directory mode 755, file mode 644 (a Git checkout already is). If the config file is missing or unreadable the container exits at once (code 78) with a FATAL message instead of starting on defaults; `FOCC_ALLOW_NO_CONFIG=1` is the explicit opt-out for env-only deployments.

## Try it locally first

    export FOCC_INSTANCE=example FOCC_AUTH_COOKIE_SECURE=false      # plain http on localhost only
    docker compose -f compose.yaml -f compose.local.yaml up -d --build
    docker compose exec desk focc-core user-add alice               # role and scope come from the roster; prompts for a password
    curl -s http://127.0.0.1:8600/healthz

`compose.local.yaml` (in the repository) publishes `127.0.0.1:8600` only (`FOCC_LOCAL_PORT` changes the host port). `core/tests/docker/smoke.sh` automates the checks below on scratch ports and tears everything down.

## Configure

Copy `instances/example/` to `instances/<name>/` (or `focc-core new-instance <name>`) and edit the TOML: organisation name, timezone, handles, tenants, roster, base URL. Select it with `FOCC_INSTANCE=<name>`; its directory is mounted read-only at `/config`. Any setting can also be set or overridden with `FOCC_<SECTION>_<KEY>` environment variables (they win over the file):

| Variable | Meaning |
|---|---|
| `FOCC_INSTANCE` | instance name (selects `instances/<name>/`) |
| `FOCC_INSTANCE_DIR` | use another directory holding `<name>-os.toml` |
| `FOCC_URLS_BASE_URL` | the public origin, for example `https://focc.example.org` (also the Web Push and OAuth issuer origin) |
| `FOCC_PUSH_SUBJECT` | contact for Web Push, for example `mailto:ops@example.org` |
| `FOCC_AUTH_COOKIE_SECURE` | leave unset behind TLS (cookies stay `Secure`); `false` only for a plain-http trial on localhost |
| `FOCC_CORE_VERSION` | image tag to run |

Do not put passwords or tokens in variables: users are created with the CLI and secrets are generated into the data volume.

## First run

The entrypoint runs `focc-core init` and `focc-core migrate` on every start. `init` creates the data directory, the desk/admin secrets, the VAPID (Web Push) key pair and the auth database **only if missing** and never overwrites; `migrate` upgrades schemas in place and repairs known old states. Nothing secret is in the image: it is all generated into the data volume (`focc-data`, mounted at `/data`).

Create the users after the first start:

    docker compose exec desk focc-core roster                       # who the config declares, who exists
    docker compose exec desk focc-core user-add <handle>            # prompts for a password
    docker compose exec desk focc-core user-add <handle> --role viewer --scope /pub/<name>/ --off-roster

Non-interactively, pass `-e FOCC_PASSWORD=...` to `exec`. A read-only token for a partner system: `focc-core token-issue-readonly <name>` (shown once; GET endpoints only). Agents and connectors: `docs/MCP.md`, `docs/AGENTS.md`, `docs/CONNECTORS.md`.

## Reverse proxy

Forward your hostname to `desk:8600` (the compose network name) or to a loopback port you publish for the proxy. Do **not** publish `bus` (8530). Example for Caddy (automatic TLS):

    focc.example.org {
        reverse_proxy 127.0.0.1:8600
    }

with the desk published on loopback by `compose.local.yaml`. For OAuth connectors the proxy must pass `/mcp`, `/authorize`, `/authorize/decision`, `/token`, `/register`, `/revoke`, `/login` and `/.well-known/*` through untouched, with no extra login in front. Set `FOCC_URLS_BASE_URL` to the exact public origin: the OAuth issuer and metadata are derived from it.

Both services have a Docker `HEALTHCHECK` (`/healthz`, ports 8530 and 8600).

## Limits

The desk app rejects request bodies over `limits.max_body_bytes` (1 MiB by default) with 413; only `/mcp` and `/api/agent/tools/pub_stage` may send up to `limits.max_upload_bytes` (16 MiB). `POST /login`, `/register`, `/token` and `/authorize/decision` are rate-limited per client with an in-memory token bucket (`limits.rate_*_per_min`, `0` disables a rule; 429 with `Retry-After`). Behind a reverse proxy the client is the last `X-Forwarded-For` entry, which your proxy must append (Caddy, Traefik and nginx's `$proxy_add_x_forwarded_for` do) and which is trusted only when the connecting peer is a loopback or private address. Limits are per process and reset on restart; keep a rate limit at the proxy as well if you can.

## Backups

Everything stateful is in the `focc-data` volume: database, VAPID key, secrets, users, pub pages, audit logs. Back it up with the stack quiesced (SQLite in WAL mode):

    docker compose stop desk bus
    docker run --rm -v <project>_focc-data:/data:ro -v "$PWD":/backup busybox tar czf /backup/focc-data-$(date +%F).tgz -C /data .
    docker compose start bus desk

The archive contains secrets and the VAPID key: store it like a password file (encrypted, off the host). Test a restore once: create an empty volume, untar into it, start the stack, sign in.

## Upgrading to a new release

1. Read `core/CHANGELOG.md` for the target release; take a backup.
2. Check out the release tag and set `FOCC_CORE_VERSION`.
3. Raise `core_requires` in the instance TOML to the new release line (the instance refuses to start on a core outside its pin).
4. Rebuild and restart (`docker compose up -d --build`). The entrypoint runs `init` and `migrate` automatically.
5. Check `/healthz` (reports the core version) and sign in.

## Rollback

Start the previous tag with the previous `core_requires` / `FOCC_CORE_VERSION`. The instance pins `core_requires` to a release line, so rolling back across a line (for example 0.9.x to 0.8.x) also needs the pin set back; otherwise the container refuses to start. Migrations only add tables and columns, so the previous release runs against the same volume. If a release misbehaves badly, stop the stack, restore the pre-upgrade backup into the volume, and start the previous tag.

## Architecture notes and limits

- bus and desk share one SQLite-backed volume on one host: single node, no replicas.
- The desk reaches the bus across the internal network (`FOCC_AUTH_DESK_CLIENT_SCOPE=private`); the bus is never published, and every desk call still needs the shared desk secret.
- The container runs as an unprivileged user (uid 10001); the image is built from a pinned base digest and a pinned dependency lock. It has been built and smoke-tested on arm64; on another architecture run `core/tests/docker/smoke.sh` once before the first real deployment.
