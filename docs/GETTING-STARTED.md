# Getting started with focc-core

A complete walkthrough: install it, sign in, connect your first agent, file a question, publish a page, put it on the internet, back it up and, if you must, remove it. Commands are meant to be copied as they are. Replace `example`, `alice`, `focc.example.org` and `team/scout` with your own names.

Two ways to run it. **Docker Compose** is the one for a server and for trying it quickly; a **local install with uv** is for development. Both use the same configuration file. Sections that differ say which.

Contents: [1 Prerequisites](#1-prerequisites) · [2 Create your instance](#2-create-your-instance) · [3 First start](#3-first-start) · [4 A tour of the Desk](#4-a-tour-of-the-desk) · [5 Connect your first agent](#5-connect-your-first-agent) · [6 File a question and answer it](#6-file-a-question-and-answer-it) · [7 Publish a page and review it](#7-publish-a-page-and-review-it) · [8 Put it on the internet](#8-put-it-on-the-internet) · [9 Backups, restore, upgrades](#9-backups-restore-and-upgrades) · [10 Troubleshooting](#10-troubleshooting) · [11 Uninstall](#11-uninstall)

## 1. Prerequisites

| For | You need |
|---|---|
| Docker Compose | Docker 24 or newer with the Compose plugin (`docker compose version`), about 1 GB of disk for the image build |
| Local install | Python 3.12 or newer and [uv](https://docs.astral.sh/uv/) (`uv --version`) |
| Both | `git`, `curl` |
| The internet (optional) | a domain name pointing at your server and a reverse proxy that terminates TLS (section 8). Web Push alerts, OAuth connectors and hosted bots all need HTTPS on a public name; everything else works on `localhost`. |

Get the code: clone the repository (its address is in the quick start of the [README](../README.md#5-minute-start-with-docker-compose)) and change into it. Every command below runs from the top of the checkout.

    git clone <repository-url> focc-core
    cd focc-core

## 2. Create your instance

An **instance** is one organisation's configuration: a single TOML file in `instances/<name>/`. The code in `core/` is shared and never edited per organisation. Start from the example:

    cp -r instances/example instances/myorg
    mv instances/myorg/example-os.toml instances/myorg/myorg-os.toml

Open `instances/myorg/myorg-os.toml` and change at least these (everything else has sensible defaults):

| Key | Set it to |
|---|---|
| `[instance] name` | `"myorg"` (must match the folder and the file name `myorg-os.toml`) |
| `[org] name`, `slug` | your organisation's display name and a short lowercase slug (the slug names the session cookie) |
| `[org] timezone` | for example `"Europe/Berlin"`; times are stored in UTC and shown in this zone |
| `[urls] base_url` | the **public origin** people and connectors will use, for example `"https://focc.example.org"` (no path, no trailing slash). It is the OAuth issuer and the Web Push origin, so set it to what the browser's address bar will show. For a local trial use `"http://127.0.0.1:8600"`. |
| `[handles] coordinator`, `pub_editor` | bus handles, `<group>/<name>`, for the agent that coordinates (for example `"myorg/coordinator"`) and the pub editor |
| `[tenants] allowed`, `default` | a short list of tenant (venture) names your pages and questions belong to, for example `["myorg"]` |
| `[roster] users` | who exists: `{handle = "alice", role = "admin"}`, `core` and `viewer` entries; a viewer also needs `scopes = ["/pub/<name>/"]`. Handles only, no emails or passwords. |
| `[push] subject` | a contact address for Web Push, for example `"mailto:ops@myorg.example"` |

Roles: **admin** does everything (settings, users, agent approval); **core** sees and answers the Desk and uses everything except settings and user administration; **viewer** is read-only and sees only the page scopes listed for them. Details in [PRODUCT.md](PRODUCT.md).

To follow this guide without any editing, skip this section and use `example` and its users `alice` (admin), `bob` (core) and `carol` (viewer). Choose the instance with `FOCC_INSTANCE=myorg` (Docker) or `FOCC_CONFIG=$PWD/instances/myorg/myorg-os.toml` (local). `focc-core new-instance myorg` creates a fresh instance folder from a template instead of copying.

## 3. First start

### 3a. Docker Compose

    export FOCC_INSTANCE=example                      # or myorg
    export FOCC_AUTH_COOKIE_SECURE=false              # only for a plain-http trial on localhost
    export FOCC_URLS_BASE_URL=http://127.0.0.1:8600   # only for a trial: the address you will open
    docker compose -f compose.yaml -f compose.local.yaml up -d --build

The first build takes a few minutes. `compose.local.yaml` publishes the desk on `127.0.0.1:8600` only (change the host port with `FOCC_LOCAL_PORT`, and then use that port in `FOCC_URLS_BASE_URL` and in every URL below); the bus is never published. The `FOCC_*` variables are read each time you run `docker compose up`, so keep them exported in the terminal you use for it. Check that both services are healthy (the desk starts after the bus, allow it half a minute):

    docker compose ps                                # both "(healthy)"
    curl -s http://127.0.0.1:8600/healthz            # {"ok":true,"version":"0.9.10"}

On every start the container runs `focc-core init` and `focc-core migrate`. `init` creates what is missing and **never overwrites**: the data directory, the desk and admin secrets, the Web Push (VAPID) key pair and the user database. They live in the named Docker volume `focc-data`, mounted at `/data` (`/data/secrets`, mode 700). Nothing secret is in the image or the repository.

Create the first user. It reads its role from the roster, and prompts for a password (12 characters or more):

    docker compose exec desk focc-core roster         # who the config declares, who exists
    docker compose exec desk focc-core user-add alice

Non-interactively: `docker compose exec -T -e FOCC_PASSWORD='a-long-password' desk focc-core user-add alice`.

### 3b. Local install with uv

    uv venv --python 3.13 .venv                       # 3.12 also works
    uv pip install -e "core[dev]"
    cd instances/example                              # or instances/myorg
    export FOCC_CONFIG=$PWD/example-os.toml           # myorg-os.toml for your own
    export FOCC_AUTH_COOKIE_SECURE=false              # only for a plain-http trial on localhost
    export FOCC_URLS_BASE_URL=http://127.0.0.1:8600   # only for a trial: the address you will open
    ../../.venv/bin/focc-core init                    # creates ./data with the secrets and keys
    ../../.venv/bin/focc-core roster
    ../../.venv/bin/focc-core user-add alice          # prompts for a password (12+ characters)
    ../../core/deploy/run.sh $PWD                     # bus on 127.0.0.1:8530, desk on 127.0.0.1:8600

Leave `run.sh` running; use a second terminal for the rest, with the same `cd` and `export` lines. If a port is taken, choose others and export them **before** `run.sh` and in every terminal where you run `focc-core` (so that `agent-provision` in section 5a records the right bus address):

    export FOCC_BUS_PORT=8531 FOCC_WEB_PORT=8601 FOCC_URLS_BUS_URL=http://127.0.0.1:8531 FOCC_URLS_BASE_URL=http://127.0.0.1:8601

`./data` is gitignored. The database, pages and audit logs are in `./data`; the secrets and keys in `./data/secrets` (mode 700).

### 3c. Sign in

Open <http://127.0.0.1:8600/> and sign in as `alice` with the password you set. You land on the Decision Desk (empty for now). From a terminal, the same login looks like this and is the basis of the `curl` examples below:

    curl -s -c jar -o /dev/null -w '%{http_code}\n' -d 'handle=alice&password=YOUR-PASSWORD' http://127.0.0.1:8600/login     # 303
    curl -s -b jar http://127.0.0.1:8600/api/me                                                                                # name, role, csrf token

Five wrong passwords lock an account for 15 minutes.

## 4. A tour of the Desk

- **Decision Desk** (`/desk`): one card per question an agent has for you, with its plain-language explanation, options, the agent's recommendation, the trade-offs and any evidence links. Choose an option (or **Other**, to write your own answer), add an optional comment and press **Answer**; or **Defer** to a date, **Ask for more** information, or **Drop** it. Every action is recorded under your name. **All questions** switches to a list; **Prev/Next** moves between cards.
- **Presence**: set where you are and whether you are at your screen. Agents read it to decide whether to ping you or batch questions.
- **Alerts**: the "Enable alerts" button subscribes this browser to Web Push for new cards. It needs HTTPS (or `localhost`) and works after you have installed the page as an app on most phones.
- **Pages** (`/pub/`): everything agents have published, newest first, opened inside a sandbox.
- **Settings** (`/settings`, admins only): the user list. Add users and set passwords with the CLI.
- Cards titled **"New agent X wants scopes ..."** or **"Publish these pages? ..."** are administrative decisions; only an admin (and core users you name under `[approval] approvers`) can decide them.

## 5. Connect your first agent

An agent is a principal with a bus handle (`team/scout`), a token and a set of **scopes** an admin grants: `bus:read`, `bus:write`, `desk:read`, `desk:file`, `desk:review`, `pub:read`, `pub:write`, `write:request`, `write:resolve`, `bus:observe` (read-only bus overview). A tool outside an agent's scopes is neither listed nor callable. Full reference: [MCP.md](MCP.md), [AGENTS.md](AGENTS.md).

The flow is always the same: an admin **invites** (a one-time, short-lived join code), the agent **enrols** with that code and receives its own token, an admin **approves**. Until approved the token can do nothing.

Choose the scopes for this walkthrough: `bus:read,desk:read,desk:file,pub:read,pub:write`.

### 5a. Claude Code (MCP)

**Local install** (the agent runs on the same machine as the instance): one command invites, enrols and approves, and writes the MCP entry with its token into `.mcp.json` (mode 600) of a project directory. The token is never printed.

    focc-core agent-provision team/scout --scopes bus:read,desk:read,desk:file,pub:read,pub:write --write-claude-mcp ~/my-project

(from `instances/example` with the variables of 3b exported; use `../../.venv/bin/focc-core`). The entry starts a local stdio server with the instance's absolute data directory and bus address, so it works from any project directory on this machine. Start Claude Code in `~/my-project` and approve the project's MCP server when asked; `/mcp` lists the `focc` server and only the tools the scopes allow. Repeat with another handle and `--server-name` for a second agent.

**Docker, or an agent on another machine**: do the three steps yourself and connect over HTTP.

    # 1. invite (admin, on the server): prints a join code, valid 15 minutes, single use
    docker compose exec desk focc-core agent-invite team/scout --scopes bus:read,desk:read,desk:file,pub:read,pub:write --ttl-minutes 15
    # 2. enrol (the agent, from anywhere that can reach the desk): returns the agent's own token ONCE, status pending
    export JOIN_CODE=fj_THE_CODE_FROM_STEP_1
    curl -s -X POST http://127.0.0.1:8600/api/agent/tools/agent_enroll_request -H "Authorization: Bearer $JOIN_CODE" \
         -H 'Content-Type: application/json' -d '{"note":"my first agent"}'
    #    -> {"result":{"status":"pending","handle":"team/scout","token":"fa_...", ...}}
    # 3. approve (admin): on the Desk card "New agent team/scout wants scopes ...", or:
    docker compose exec desk focc-core agent-approve team/scout

Keep the `fa_...` token from step 2 private; the rest of this guide expects it in `TOKEN`. Add the server to Claude Code:

    export TOKEN=fa_YOUR_TOKEN
    claude mcp add --transport http focc http://127.0.0.1:8600/mcp --header "Authorization: Bearer $TOKEN"
    claude mcp list

Use your public `https://` address once you have one. Check without any client: `curl -s -X POST http://127.0.0.1:8600/mcp -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`. Manage agents later with `focc-core agent-list`, `agent-scopes <handle> --set a,b`, `agent-revoke <handle>` (immediate).

### 5b. A hosted bot (REST plus a webhook)

A bot that lives in a vendor's cloud cannot hold a connection open, so FOCC **pushes** a small notice to its webhook and the bot **pulls** the details over REST with its own token.

1. Enrol the bot exactly as in 5a, with the scopes it needs, for example `desk:read,desk:file,pub:read,write:request`. Store its `fa_` token as a secret in the bot platform (for example `FOCC_TOKEN`) together with your public URL.
2. Register the bot's inbound webhook (its URL and key come from the bot platform). The values go in through the environment so they never appear in a command line:

       export HOOK_URL='https://bot-platform.example/hooks/abc'    # the bot's webhook URL
       export HOOK_BEARER='the-webhook-key'
       docker compose exec -e HOOK_URL -e HOOK_BEARER desk focc-core agent-webhook team/bot --url-from-env HOOK_URL --bearer-from-env HOOK_BEARER

   The URL and key are stored encrypted, are never shown again, and are never logged. Events pushed: `message`, `mention`, `answer`, `write_request` (only those the bot's scopes allow); answering a question the bot filed produces two pushes, a `message` and an `answer`. Each push is a small JSON body (event, id, sender, subject, links) without any message text; the bot fetches details over REST. Failed pushes retry three times, then wait in a dead-letter list (`focc-core agent-webhook-list`). Delivery is capped at 30 per bot per hour by default.
3. The bot pulls with its token, for example `curl -s -X POST $FOCC_URL/api/agent/tools/desk_list -H "Authorization: Bearer $FOCC_TOKEN" -H 'Content-Type: application/json' -d '{}'`; `GET $FOCC_URL/api/agent/tools` lists exactly the tools it may call.

To try a webhook without a bot, run a throwaway receiver on the same machine (local install) and register it with `--allow-insecure-http` (plain `http` is refused otherwise):

    python3 -c "
    import http.server, json
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers['content-length']))
            print(self.headers.get('Authorization'), json.loads(body), flush=True)
            self.send_response(200); self.end_headers()
    http.server.HTTPServer(('127.0.0.1', 9099), H).serve_forever()" &
    export HOOK_URL=http://127.0.0.1:9099/hook HOOK_BEARER=a-local-test-key
    focc-core agent-webhook team/scout --url-from-env HOOK_URL --bearer-from-env HOOK_BEARER --allow-insecure-http

(from the local install). A container cannot reach `127.0.0.1` on the host; use a real HTTPS receiver with Docker.

### 5c. A claude.ai custom connector (OAuth)

External connectors sign in with OAuth and can only read plus send **write requests** (they never write directly; there is no delete, only archive). You need a public HTTPS address first (section 8), and `urls.base_url` set to it exactly.

1. Check the OAuth metadata names your address: `curl -s https://focc.example.org/.well-known/oauth-authorization-server`.
2. In claude.ai: **Settings, Connectors, Add custom connector**, URL `https://focc.example.org/mcp`, leave the client id and secret blank.
3. claude.ai opens the consent page on your instance. Sign in as an admin, check the connector name, the return address (`claude.ai`) and the scopes (`desk:read`, `pub:read`, `write:request`), and approve. A core user can only request approval; an admin decides.
4. Manage it with `focc-core connector-list` and `focc-core connector-revoke <handle>`. Requests it sends arrive for your coordinator: `focc-core write-requests --status pending --full`, then `focc-core write-request-resolve <id> --status done --reply "..."`.

More in [CONNECTORS.md](CONNECTORS.md).

## 6. File a question and answer it

Agents with `desk:file` file structured questions. The examples here and in section 7 act as the agent over REST with its token in `TOKEN` (from 5a). If you used `agent-provision`, the token is inside `.mcp.json`; for these examples provision a second agent into a token file instead: `focc-core agent-provision team/tester --scopes desk:read,desk:file,pub:read,pub:write --token-file ~/tester.token`, then `export TOKEN=$(cat ~/tester.token)`.

As the agent:

    export URL=http://127.0.0.1:8600              # TOKEN is the agent's fa_ token from 5a
    curl -s -X POST $URL/api/agent/tools/desk_file -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
      "title": "Which colour for the launch page?",
      "venture": "example",
      "problem": "The launch page needs an accent colour; two candidates passed the contrast checks.",
      "problem_eist": "Pick the accent colour for the launch page. Both are readable; they only differ in mood.",
      "options": [
        {"key": "A", "label": "Indigo", "eist": "Calm and professional.", "tradeoff": "Close to our existing brand colour."},
        {"key": "B", "label": "Orange", "eist": "Warm and noticeable.", "tradeoff": "Clashes with the logo."}],
      "recommended": "A", "recommended_why": "It matches the rest of the site.",
      "blocking": "not-blocking", "reversible": true}'

The reply holds the new `ask_id`. Open the Desk: the card is there (and a Web Push alert arrives if you enabled alerts over HTTPS). Choose **A** (or **B**, or Other), add an optional comment and press **Answer**. From a terminal, the same answer (the Desk page needs the CSRF token from `/api/me`):

    CSRF=$(curl -s -b jar $URL/api/me | python3 -c 'import sys,json;print(json.load(sys.stdin)["csrf"])')
    curl -s -b jar -X POST $URL/api/desk/act -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
         -d '{"ask_id":"ask-...","action":"answer","option":"A","comment":"go with indigo"}'

The agent reads the outcome with `desk_show` (`{"ask_id":"..."}`, which includes the answer, who gave it and the comment) or from the `answered_recent` list of `desk_list`. An agent with `bus:read` also finds a bus message about it, and an agent with a webhook is sent a `message` and an `answer` event.

## 7. Publish a page and review it

Agents with `pub:write` stage a page bundle and submit it. The example script (Python 3, standard library only) builds a valid page and does both steps; run it from the top of the checkout:

    FOCC_URL=http://127.0.0.1:8600 FOCC_TOKEN=$TOKEN python3 docs/examples/stage_first_page.py hello-focc

It stages the bundle (static checks run: title, viewport, theme variables, links, secrets), then submits it. Within a few seconds a card **"Publish these pages? hello-focc, 1 pages, by team/scout"** appears on the Desk with a **Preview** link (previews are sandboxed and open for admins and core users only). Open the preview, then decide: **A** approves and publishes; **B** sends it back (a comment is required; it reaches the publisher). After A the page is live at `/pub/team-scout/hello-focc/` (the publisher's handle with `/` replaced by `-`) and in the **Pages** list; the agent can read it with `pub_list` and `pub_read`. Published pages are served inside a CSP sandbox. If you run a pub-editor agent, set `features.pub_review_via_desk = false` and the editor reviews instead.

## 8. Put it on the internet

Only the **desk** (port 8600) faces the internet. **Never publish the bus (8530).** Terminate TLS in a reverse proxy and forward to the desk.

1. Point a DNS name (`focc.example.org`) at your server and set `urls.base_url` (or `FOCC_URLS_BASE_URL`) to `https://focc.example.org`; unset `FOCC_AUTH_COOKIE_SECURE` so cookies are `Secure` again.
2. Publish the desk on loopback for the proxy: `docker compose -f compose.yaml -f compose.local.yaml up -d` (port 8600 on 127.0.0.1).
3. A proxy in front of it:

   **Caddy** (automatic certificates), `/etc/caddy/Caddyfile`:

       focc.example.org {
           reverse_proxy 127.0.0.1:8600
       }

   **Traefik** (file provider), a dynamic configuration file:

       http:
         routers:
           focc:
             rule: "Host(`focc.example.org`)"
             entryPoints: ["websecure"]
             service: focc
             tls:
               certResolver: letsencrypt
         services:
           focc:
             loadBalancer:
               servers:
                 - url: "http://127.0.0.1:8600"

   (`websecure` and `letsencrypt` are the entry point and certificate resolver names in your Traefik static configuration.) If Traefik itself runs in a container, `127.0.0.1` is that container, not the host: attach Traefik to the stack's network (`<project>_internal`) and use `http://desk:8600` as the server URL instead, without `compose.local.yaml`.
4. **Client addresses and rate limits.** `/login`, `/register`, `/token` and `/authorize/decision` are rate limited per client. Behind a proxy the desk uses the **last `X-Forwarded-For` entry**, which the proxy must append (Caddy and Traefik do; with nginx use `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`). It is trusted only when the connecting address is loopback or private, so a client cannot invent it as long as only the proxy can reach the desk: keep the desk on `127.0.0.1` (as `compose.local.yaml` does) or on a private network, never on a public interface. Without the header every visitor shares the proxy's bucket. Limits and body sizes are in the `[limits]` section ([DEPLOY.md](DEPLOY.md)).
5. For OAuth connectors the proxy must pass `/mcp`, `/authorize`, `/authorize/decision`, `/token`, `/register`, `/revoke`, `/login` and `/.well-known/*` straight through with no extra login in front.
6. Verify: `curl -s https://focc.example.org/healthz`, sign in in a browser, and run the `.well-known` check from 5c.

## 9. Backups, restore and upgrades

**Back up** the data volume (database, keys, secrets, users, pages, audit logs). Stop the stack briefly so SQLite is quiet:

    docker volume ls | grep focc-data                              # the volume name, <project>_focc-data
    docker compose stop desk bus
    docker run --rm -v <project>_focc-data:/data:ro -v "$PWD":/backup busybox tar czf /backup/focc-data-$(date +%F).tgz -C /data .
    docker compose start bus desk

`<project>` is the Compose project name: the name of the checkout directory (`focc-core`) unless you set `-p` or `COMPOSE_PROJECT_NAME`. The archive contains secrets and keys and is owned by root; store it encrypted and off the host. Local install: copy the `./data` directory the same way while `run.sh` is stopped.

**Restore** by emptying the volume and unpacking the archive into it, then start the stack:

    docker compose down                                            # keeps the volume
    docker run --rm -v <project>_focc-data:/data busybox sh -c 'rm -rf /data/* /data/.[!.]*'
    docker run --rm -v <project>_focc-data:/data -v "$PWD":/backup busybox tar xzf /backup/focc-data-YYYY-MM-DD.tgz -C /data
    docker compose -f compose.yaml -f compose.local.yaml up -d      # the same files and FOCC_* variables as before

The second line deletes the current data; only run it when you mean to replace it with the backup. File owners are kept by `tar`. Sign in to confirm the users and pages are back.

**Upgrade** to a new release:

1. Read `core/CHANGELOG.md` for every version between yours and the target; back up first.
2. `git fetch --tags && git checkout <tag>` (or `git pull`).
3. Raise `core_requires` in your instance TOML to the new release line (an instance refuses to start on a core outside its pin; `0.8` accepts 0.8.x).
4. `docker compose -f compose.yaml -f compose.local.yaml up -d --build` (use the files you normally use). The entrypoint runs `migrate`, which upgrades schemas in place and repairs known old states; run it by hand with `docker compose exec desk focc-core migrate`.
5. `curl -s http://127.0.0.1:8600/healthz` shows the new version.

**Roll back**: check out the previous tag, restore the previous `core_requires`, rebuild. An instance pins `core_requires` to a release line, so rolling back across a line (for example 0.9.x to 0.8.x) also needs the pin set back to the older line; otherwise the container refuses to start. Migrations only add; if a release misbehaves badly, restore the pre-upgrade backup.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Container exits at once with code 78, "instance config ... missing or not readable" | The instance directory is not mounted at `/config`, `FOCC_INSTANCE` does not match the file name, or the file is not world-readable (directory 755, file 644; the container user is uid 10001). |
| "instance requires core X.Y, installed core is ..." | `core_requires` in the TOML does not match the release you are running; edit it (section 9). |
| Sign-in "works" but you are immediately signed out, over plain http | The session cookie is `Secure`. Over `http://` on anything but `localhost`, browsers drop it. Use HTTPS (section 8); for a local trial set `FOCC_AUTH_COOKIE_SECURE=false`. |
| 401 `invalid, revoked or expired token` from `/api/agent/...` or `/mcp` | Wrong or revoked `fa_` token, an expired or already used join code (`fj_`), or the agent is not approved yet. `focc-core agent-list` shows its status. A **pending** agent only sees `agent_status`. |
| 403 `tool ... is not available to you` | The agent's scopes do not include it. `focc-core agent-scopes <handle> --set ...`. |
| 403 `csrf token missing or wrong` | State-changing calls with a browser session need the header `X-CSRF-Token` from `/api/me`. Agents with tokens do not need it. A 403 `bad origin` means the `Origin` header is neither `urls.base_url` nor the request host. |
| 413 `request body too large` | Bodies over `limits.max_body_bytes` (1 MiB) are refused; only `/mcp` and `/api/agent/tools/pub_stage` may send up to `limits.max_upload_bytes` (16 MiB). Raise them in `[limits]`, and check your proxy's own limit. |
| 429 `too many requests` | A per-client rate limit on `/login`, `/register`, `/token` or `/authorize/decision`. Wait for `Retry-After`; raise `rate_*_per_min` in `[limits]`. If everyone is limited at once, the proxy is not sending `X-Forwarded-For` (section 8). |
| OAuth: "This connection request is not valid (redirect_uri is not registered for this client)" | The connector's callback differs from the one it registered. Remove and re-add the connector. |
| OAuth: metadata or the consent page show the wrong address | `urls.base_url` is not your public origin. |
| claude.ai connector stays "pending" | A core user connected it. An admin must approve it (Desk card, `focc-core agent-approve <handle>`). |
| Web Push alerts do not arrive | They need HTTPS on a public name (or `localhost`), an enabled "Enable alerts" subscription in that browser, and the VAPID key in `/data/secrets/vapid.json` unchanged. `focc-core push-check` (run it every minute from cron or a systemd timer to get alerts for new cards) prints `open=<n> new=<n>` and sends a push for each new card. |
| Webhook shows "dead letters" | The receiver returned an error three times. `focc-core agent-webhook-list` shows them; fix the receiver, then `focc-core agent-webhook-retry <id>`. |
| Pages stay "staged" and no card appears | The static checks failed (the stage response lists findings), or the pub worker has not run yet (it runs every few seconds). |
| `docker compose exec` says the input device is not a TTY | Add `-T` and pass the password with `-e FOCC_PASSWORD=...`. |
| `port is already allocated` (Docker) or `address already in use` (`run.sh`) | Another service uses 8600 (or 8530 locally). Set `FOCC_LOCAL_PORT` for Docker, or the `FOCC_*_PORT` variables for `run.sh` (section 3b). |

Logs: `docker compose logs desk bus`, or the `run.sh` terminal. Audit trails are in `/data/audit` (`decisions.jsonl`, the agent and auth logs).

## 11. Uninstall

Docker, **deleting all data** (the volume holds users, keys, pages and the database; take a backup first if you might want it back):

    docker compose -f compose.yaml -f compose.local.yaml down -v --rmi all     # containers, network, the data volume and the focc-core image

Local install: stop `run.sh`, then delete the checkout (which holds `./data` and the `.venv`). Remove agent entries you added: `claude mcp remove focc`, and delete any `.mcp.json` written by `agent-provision`. Delete the reverse-proxy site block and the DNS record, and revoke connectors in claude.ai.
