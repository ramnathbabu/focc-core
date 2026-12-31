# focc-core changelog

## Unreleased

## 0.9.11

Page bundles carry Markdown and plain text.

- Pages: bundles may include Markdown (`.md`) and plain-text (`.txt`) files next to the HTML, so a manual can ship as both `manual.html` and `manual.md` for people and agents. They get the same secret, public-IP and tenant scans as HTML, are served as `text/markdown` / `text/plain` with `nosniff`, and are never counted as pages.

## 0.9.10

Admin visibility and the page library: sessions, noise and activity pages, pub shelves and stars.

- Desk: the CSRF value in the inline scripts of `/settings`, `/admin/sessions` and `/pub/` goes through one helper that escapes `<`. Hardening only: today's token cannot contain it.
- Desk: new page `/activity` (JSON twin `GET /api/activity.json?days=30|90&venture=`) for every signed-in admin and core user: messages, Desk cards filed, cards answered and decisions per UTC day, split into people and agents, as inline SVG charts with a totals table and the numbers per day. Cards can be filtered by venture; messages carry none, so they are never filtered (`messages_filtered: false`). Admin cards and their ventures are counted only for admins. The message counts are for the whole instance and labelled "all traffic". No message bodies or card text, no external assets. New indexes on `asks` (`created_at`, and `state` with `updated_at`) keep the card counts from reading every card; they are created when the bus starts.
- Bus: new Desk-only route `GET /desk/observe/activity`.
- Pages: the index at `/pub/` groups pages by shelf (service, runbook, report, scratch, then unsorted; a page with no shelf goes where its kind maps to, and to unsorted only when the kind maps to none), lists the ten most recently changed, searches title, bundle, agent, summary and owner (`?q=`), and shows archived (`?archived=1`) and scratch (`?scratch=1`) pages on request. It works without JavaScript; with it, the list also narrows as you type. A viewer's scopes apply to every list. `/pub/index.json` is unchanged.
- Pages: each admin or core user can star pages (`POST /api/pub/star` and `/api/pub/unstar`, CSRF required); starred pages are listed first and only for that person. New table `pub_stars` in the auth database (created automatically).
- Desk: new read-only admin page `/admin/noise` (JSON twin `GET /api/admin/noise?days=`, 1 to 30, default 7): the noisiest senders, the widest broadcasts (asks sent to `all` included, labelled by kind), and sent / woken / cards per agent and UTC day. "Woken" uses the inbox's own wake rule (an `fyi` wakes nobody). Re-sends that the bus folded into an earlier unread message are counted apart as repeats. Thresholds are constants in `bus/observe.py` (`NOISY_SENT_PER_DAY`, `WIDE_BROADCAST_RECIPIENTS`). No message bodies.
- Bus: new Desk-only route `GET /desk/observe/noise?days=`. Messages gain a `to_all` column, set when the sender addressed `all`, and an index on `created`; both are added on start. Older messages cannot be marked, because the bus kept only the handles that `all` expanded to: an ask to `all` sent before the upgrade is missing from the widest broadcasts.
- Desk: new admin page `/admin/sessions` (JSON twin `GET /api/admin/sessions`): one row per agent and per person with status, enabled, last seen, liveness, groups, scopes and live session, linked from `/admin` and `/settings`. Metadata only. If the bus is down, the people and the agent registry still show.
- Desk: enable or disable an agent or a person from that page (`POST /api/admin/sessions/<handle>/enabled`, admin only, audit-logged as `session-enable` / `session-disable`), and revoke an active agent through the existing endpoint. Refused with 409: your own account, a coordinator or the Desk's own sender, and enabling an agent that is pending or revoked. A coordinator or the Desk's own sender (`protected`) cannot be revoked from the Desk either: the page offers no Revoke and `POST /api/admin/agents/<handle>/revoke` answers 409; `focc-core agent-revoke` still can. The body's optional `kind` (`agent` or `person`) settles a handle that is both; without it, the person is meant.
- Bus: `GET /desk/observe/sessions` rows gain `protected`. New Desk-only route `POST /desk/session-enabled` (loopback or private network plus the Desk secret); 404 for an unknown handle.

## 0.9.9

Event-only agent wake-ups (roadmap B1).

- `focc-watch --once`: hold the event stream and exit 0 on the first event that needs action (`message`, `mention`, `answer`; `fyi` messages are ignored), so an agent runs it as a background command and wakes only on events. Retries transport errors, 5xx and truncated streams with capped backoff (60 s); exits 3 with a clear message on 401/403 and 2 on usage errors. Writes a heartbeat file (`--heartbeat-file`, default under `$FOCC_STATE_DIR` or `~/.local/state/focc`) on every keep-alive and retry. Without `--once` nothing changes.
- Event data for `message` and `mention` now carries `kind` (`ask`, `fyi`, `broadcast`) when known.
- Server-side staleness: the event stream records when each watch token was last seen; `focc-core watch-stale --max-age 15m [--json]` lists silent watchers (exit 1 if any); the admin bus page shows "watcher seen" and `/api/admin/bus` returns `watch_last_seen`. New table `watch_seen` (created automatically).
- `GET /api/agent/events?since=<epoch>` (server clock; given in `: connected t=` and an answer's `at`) also replays answers and write requests that changed after it on the first scan; `focc-watch --once` keeps it in `<heartbeat>.since`, so nothing is lost between re-arms. The `: connected` and `: keep-alive` comments now carry `t=<epoch>`.
- `focc-watch --once` kills curl as soon as an event is delivered (no wait for the next keep-alive) and keeps its temporary files in a `.focc-watch.*` directory beside the heartbeat file.
- Watch sightings are throttled to one write a minute, errors are logged and never end the stream, and issuing or revoking a token clears the sighting.
- Docs: agent instruction template (re-arm as the last step), Claude Code example, cron and systemd ideas (docs/AGENTS.md).

## 0.9.8

Personal identity tokens (proof of who, nothing more).

- Personal identity tokens (`fp_`): a person proves WHO they are to a command-line tool. Stored as a hash, bound to one active person of any role, labelled, 90 days by default (max 365), revocable one by one, dead when the person is disabled. Accepted by exactly one endpoint, `GET /api/whoami` (also answers agent tokens with `kind: agent`); refused everywhere else, so it cannot read or answer the Desk. Issue on `/settings` (shown once; listed by label, created, expires, last used; Revoke) or on the host with `focc-core person-token` / `person-token-revoke`. See docs/IDENTITY.md.

## 0.9.7

Desk: shareable links, one-click card JSON, working Clear.

- Desk: the whole page state lives in the URL: `?card=<id>` (short or full id) opens that card, plus `?q=`, `?view=me|team|admin|all`, `?state=open|answered|withdrawn|all`, `?venture=`, `?approver=`. Filter changes update the URL without a reload, and URL params win over the remembered per-browser choices for that load. A link or search that matches exactly one card opens its detail directly, with a "Back to the list" button; several matches keep the filtered list. Each card has a "link" button that copies its `?card=` URL. New approver filter.
- Desk: fix "Clear filters" leaving `?q=` in the URL (the filter came back). It now resets every filter and the search box, forgets the saved choices and returns to plain `/desk`.
- Desk: "Copy JSON" on each card and "Copy N visible as JSON" for the current view, filter and search (clipboard API with a textarea fallback). `/api/desk.json?format=json` returns the same cards for the same filters (`q`, `view`, `state`, `venture`, `approver`, `card`); admin cards are never returned to non-admins.
- Desk: the presence ("Place") box moved below the cards, collapsed to one line with a toggle.

## 0.9.6

Read-only agents can keep their own inbox tidy.

- Bus: new agent tool `bus_mark_done(ids, before, sender)` with scope `bus:read`, so read-only agents can clear their unread count. It marks messages in the caller's own inbox done, sends nothing, never touches other agents' receipts, needs `ids` or `before`, and handles at most 500 per call (returns `marked` and `ids`). `bus_done` (`bus:write`) is unchanged. New bus endpoint `POST /mark_done`.
- Desk: per-agent preference to stop `console/desk` answer notifications (`focc-core agent-notify <handle> --desk off|on`, default on). `more-info` requests are always delivered.

## 0.9.5

Answered cards show who acted on them.

- Desk: new agent tool `desk_ack(ask_id, note)` (scope `desk:file`). The agent that filed a card, or the coordinator, records what was done with an ANSWERED card; repeatable, every ack is kept in `cos_ack_history` and the latest (`cos_ack` with `by`, `at`, `note`) shows on the Desk as "acted by <handle>: <note>" instead of "not picked up yet". Fixes answered cards never leaving "not picked up yet", as no agent tool could ack.

## 0.9.4

Desk approvers: who decides which card.

Desk card classes, approvers and views.

- Desk: every card has a `class`, `admin` (production, spend, credentials, deletions) or `team` (default). Admin cards are visible only to admin users (Desk list, card, `/api/desk.json`) and, through `desk_list` and `desk_show`, only to the agent that filed them. `desk_file` takes `class`.
- Desk: every card has an `approver`. `desk_file` takes `recommended_approver` and `function`; without a usable recommendation the approver comes from the new `[desk.owners]` (venture to handle) and `[desk.functions]` (function to handle) tables, function first, then venture, then the first admin. Admin cards always get an admin. Optional `[desk.informed]` lists handles (e.g. owners without a Desk seat) shown on the card as "informed: ..."; they never approve. Only the approver or an admin can answer a card.
- Desk: reassign. The approver or an admin can move a team card to another active user with a required reason (`POST /api/desk/reassign`, Desk "Reassign" control). Each change is audit-logged and shown in the card history. New agent tool `desk_propose_approver` only adds a note.
- Desk: views "For me" (default), "All team cards", and for admins "Admin cards" and "All", remembered per browser and combined with the search box and filters. Each card shows its approver and, for admin cards, its class.
- Desk: withdrawn cards are a normal card state, not a 7-day archive. New state filter Open (default) / Answered / Withdrawn / All, remembered per browser; search finds withdrawn cards in every filter (`?q=<short id>`); "superseded by" links to that card. `/api/desk.json` and `desk_list` include withdrawn cards (`state: "withdrawn"`) with `include_withdrawn=1`, and always when `q` is given. `withdrawn_recent` is removed. Admin-class rules still hide withdrawn admin cards from non-admins.
- Migration: on first start, existing cards become `class=team` with the first admin as approver. New config tables `[desk.owners]` and `[desk.functions]` (see the example instance); `docs/AGENTS.md` explains how agents choose class, venture, function and approver.

## 0.9.3

Desk usability and card hygiene.

- Desk: every card shows its short id (the last 6 characters of the ask id, small, muted, selectable) in the list and in the card view. `/api/desk.json`, `desk_list` and `desk_show` return `short_id`, and `desk_show` accepts a short id (unique suffix match; 409 if ambiguous).
- Desk: search box at the top of `/desk`. It filters open and answered cards client-side, as you type, by short id (with or without `#`), any part of the ask id, title and sender handle, shows "N of M cards" with a clear button, and `/desk?q=2fea5d` opens the Desk pre-filtered (a single match is scrolled to and highlighted). Open cards with identical titles now show their filed time (IST) beside the title.
- Desk: publisher-only withdraw and supersede. New agent tool `desk_withdraw` (scope `desk:file`; `ask_id` full or short, `reason` required, optional `superseded_by`): only the agent that filed a card may withdraw it, only while open (the coordinator and admins get an error via the agent API). `desk_file` accepts `supersedes` (your own open card, withdrawn automatically; nothing happens if the new filing fails). Re-submitting a pub bundle withdraws the same publisher's older open "Publish these pages?" card. Withdrawn cards show in history as "withdrawn by <handle>: <reason>" (`withdrawn_recent`) and every withdrawal is audit-logged.
- Tests: opt-in parallel runs. `FOCC_TEST_WORKERS` (1-5 or `auto`, capped at 5) makes `core/tests/run-full.sh` run pytest with `pytest-xdist` (`-n N --dist loadfile`); serial stays the default and CI does not enable it. SSE tests no longer leak `BUSD_*` environment variables between tests.
- Docs: rolling back across a release line (0.9.x to 0.8.x) also needs `core_requires` set back, or the container refuses to start.

## 0.9.2

- Release fix: the docker smoke test hard-coded the 0.8.6 image and a 0.8 instance pin, so 0.9.1's stack check failed in CI. smoke.sh now reads `core/VERSION`; `test_versions.py` also checks the example and smoke pins follow the release line. Use 0.9.2.

## 0.9.1 (do not deploy; superseded by 0.9.2)

- Release fix: 0.9.0 was tagged with the version unchanged in `core/VERSION` and the Dockerfile, and with the example instance still pinned to the 0.8 line; CI caught it. Use 0.9.1. Instances pin `core_requires = "0.9"` to run this line.

## 0.9.0 (do not deploy; superseded by 0.9.1)

Agent observability and zero-token wake-ups.

- New watch tokens (`fw_`): a second, separately revocable credential for one active agent, accepted only by `GET /api/agent/events` (events limited to message, mention and answer within the agent's scopes), refused on every tool, MCP, Desk and pub path, stored as sha256, killed with the parent agent. One live token per handle. CLI: `agent-watch-token <handle> --token-file PATH` (host-only, never prints the token, refuses to overwrite, mode 600), `agent-watch-revoke <handle>`; `agent-list` marks handles that have one. Issue and revoke are audit-logged.
- New `core/scripts/focc-watch` (POSIX sh and curl): holds the event stream open and prints one line per event for a session's background monitor, so a CLI session wakes on bus mail with no model call per check. See `docs/AGENTS.md`, "Wake a CLI session without model calls".
- New read-only agent scope `bus:observe` with two tools: `bus_sessions` (handle, groups, enabled, last_seen, unread count, messages sent in 24 h) and `bus_traffic` (message metadata with optional `since`, `handle`, `limit`). Neither returns a message body and the scope grants no send. Backed by Desk-secret bus routes `/desk/observe/sessions` and `/desk/observe/traffic`.
- New read-only bus admin page `/admin` on the Desk (admin role only; 403 for others, login redirect when signed out) with a JSON twin `GET /api/admin/bus`: agents (status, scopes, groups, liveness, unread, sent in 24 h, watch-token present), groups with members, people, and the last 100 messages as metadata only (never bodies). Reads through the Desk-secret observe routes; no new bus route and no change to admin auth. Linked from `/settings`.

## 0.8.6

- Release: no code change from 0.8.5. The empty-variable and `agent-provision --write-claude-mcp` data-root fixes listed under 0.8.5 are now also in every downstream deployment, which from this release builds straight from this repository's tags.

## 0.8.5

- Dependencies: FastAPI 0.115.14 to 0.168.0 and Starlette 0.46.2 to 1.10.0 (covers the multipart rollover DoS CVE-2025-54121, the Range-header DoS CVE-2025-62727 and the later Starlette advisories that `pip-audit` reported against the old pins), http-ece 1.2.2, idna 3.22. `pip-audit` on the new `requirements.lock`: no known vulnerabilities.
- Request body limit (`[limits] max_body_bytes`, default 1 MiB, 413 beyond it, also for chunked bodies); only the agent upload paths (`/mcp`, `/api/agent/tools/pub_stage`) may go up to `max_upload_bytes` (default 16 MiB). `0` disables.
- Per-client rate limits (in-memory token bucket) on `POST /login`, `/register`, `/token` and `/authorize/decision` (`rate_login_per_min` 20, `rate_register_per_min` 20, `rate_token_per_min` 60, `rate_decision_per_min` 30; `0` disables; 429 with `Retry-After`). Behind a proxy the last `X-Forwarded-For` entry identifies the client, trusted only when the peer is a loopback or private address.
- FIX: the `.mcp.json` entry written by `agent-provision --write-claude-mcp` resolved a relative `paths.data_root` (the example's `./data`) against the directory Claude Code starts it in, so the server listed no tools. The entry now pins the absolute data root, and the bus address when `FOCC_URLS_BUS_URL` is set.
- Configuration: an empty `FOCC_*` variable now means "not set", so the optional overrides in `compose.yaml` no longer replace values from the instance file.
- Docs: `docs/GETTING-STARTED.md` (the end-to-end walkthrough), `compose.local.yaml` for a loopback trial, `docs/examples/stage_first_page.py`.

## 0.8.4

Security review fixes.

- HIGH: published pages (agent-authored, may contain scripts) were served from the same origin as the Desk, so a malicious page that an admin opened could act with the admin's session. Published pages, their history views and file responses are now served inside a CSP sandbox without `allow-same-origin` (opaque origin) with `nosniff`.
- HIGH: no response carried anti-framing headers, so the OAuth consent page and the Desk could be framed for clickjacking. Every response now has `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and HSTS when the base URL is https and cookies are secure.
- MEDIUM: a second, still valid join code for an already enrolled agent replaced that agent's row (a takeover with a spare invite). Enrolment is now refused while the agent is pending or active.

## 0.8.3

- FIX: an agent enrolled over REST (invite, `agent_enroll_request`, approve) whose handle starts with `connector/` never got its bus token installed, so every bus tool (`bus_inbox`, `presence`, ...) returned 403 "caller identity does not match this handle". Since 0.8.0 the token hash was skipped for every `connector/...` handle, meant only for OAuth connectors. The skip now applies only to handles bound to an OAuth client. `focc-core migrate` (run by the container at every start) repairs agents approved under 0.8.0-0.8.2, so a redeploy is enough.
- New webhook and SSE event `write_request`: when a request of mine is resolved, or the coordinator replies, the agent is told the request id and status (no result text) and fetches the rest with `write_request_status`, with or without bus access (scope `write:request`). Message events about a write request also carry `request_id` and a `links.write_request_status` hint. Existing webhooks keep their events until changed: `focc-core agent-webhook <handle> --events-only --events message,mention,answer,write_request` (URL, bearer and secret untouched).
- Container: uvicorn keep-alive 75 s (was 5 s) so a client or tunnel that reuses an idle connection is not cut off.
- Housekeeping: `core/build/` (a local build output) had been committed by mistake in 0.8.2; it is untracked and ignored.

## 0.8.2

- `oauth_routes.install(..., handle_policy=)`: a deployment can have the approving admin name each new connector's bus handle on the consent page (validated against a pattern, must be unused); the chosen handle becomes the connector's agent handle. `AgentService.ensure_connector(..., handle=)`. Off by default.

## 0.8.1

- Reusable pieces for deployments that are not a full instance (no behaviour change for instances): `agent_api.Registry` (a tool set with the shared scope, visibility and argument rules); `McpHttp(..., registry=)` and `build_server(..., registry)`; `OAuthServer(..., grantable=, default_scopes=)` to offer fewer scopes; `WriteRequests(..., notifier=)` to deliver the coordinator notice another way, plus `unnotified()` / `mark_notified()` to flush notices that did not go out.

## 0.8.0

- OAuth 2.1 on `/mcp` for external connectors (claude.ai custom connectors, hosted bots and ChatGPT), per the MCP authorization spec (2025-06-18): protected-resource and authorization-server metadata, `WWW-Authenticate` with `resource_metadata` on a 401, dynamic client registration (RFC 7591), authorization code with PKCE S256 only, resource indicators (audience binding to `/mcp`), a consent page behind the existing login session (CSRF-protected), short-lived access tokens (1 h), rotating refresh tokens (30 d) with reuse detection, revocation (RFC 7009). Codes, tokens and client secrets are stored only as SHA-256 hashes.
- A connector is an agent principal (`connector/<name>-<id>`): only an admin's consent activates it, anyone else's leaves it pending behind a Desk card, and `agent-scopes`, `agent-approve` and revoke work on it. OAuth never grants direct-write scopes. `focc-core connector-list` and `connector-revoke`.
- Write requests: new scopes `write:request` (requesters) and `write:resolve` (the coordinator). Tools `write_request_create`, `_update`, `_archive`, `_status`, and for the coordinator `_list`, `_resolve`, `_reply`. Requests are stored (pending, accepted, rejected, done) with the coordinator's reply and notified to the coordinator on the bus; the requester gets the reply on the bus too. There is no delete: "delete" is archive. REST/webhook bots (`fa_` tokens) use the same tools. `focc-core write-requests` and `write-request-resolve`.
- Connectors without a bus token read their own inbox directly (`bus:read`); `/login` honours a safe `next`.
- `docs/CONNECTORS.md`.

## 0.7.0

- Page review on the Desk (`features.pub_review_via_desk`, default on; also used whenever no pub-editor agent is enrolled): a submission that reaches awaiting-review files the card "Publish these pages? <bundle>, <n> pages, by <handle>" with preview links. A approves and promotes (live at its path), B sends back with a required comment (stays staged; the comment reaches the publisher on the bus). Only an admin, or a core user named in `approval.approvers`, may decide. Previews (`/preview/<submission>/<file>`) open for admin and core only, sandboxed with a restrictive CSP.
- The Desk app now runs the pub worker (browser stage, which is a no-op unless `features.browser_check`, and promotion), so promotion no longer depends on systemd path units. Promotion works without a git binary (no commit history then) and initialises the pub repository on first use.
- `focc-core agent-provision <handle> --scopes ... (--write-claude-mcp <dir> | --token-file <path>)`: invite, enrol and approve in one step on the host and write the token to a mode-600 file (merged into `<dir>/.mcp.json`), never printed. Everything that can fail is checked before the token exists.
- Test that the version files (`__version__`, VERSION, pyproject, compose default) agree.

## 0.6.1
- Fix: the Desk page sent no CSRF header when answering a card or subscribing to push, so every answer failed with "csrf token missing or wrong". Regression test added.

## 0.6.0

- Outbound webhooks for cloud-hosted bots: `focc-core agent-webhook <handle> --url/--url-from-env --bearer-from-env VAR [--hmac-secret-from-env VAR] --events message,mention,answer` (admin; URL, bearer and HMAC secret stored encrypted with a key from the instance secrets, write-only, never logged). `agent-webhook-list`, `agent-webhook-retry`, `agent-webhook-run`, and admin-only `GET /api/admin/webhooks`.
- Delivery on the same scope-filtered events as SSE (shared `agent_events.scan`), JSON without message text plus links to the REST and MCP endpoints, optional HMAC signature, 10 s timeout, 3 tries with backoff, dead-letter list, per-agent hourly cap (`[agents] webhook_rate_per_hour`, default 30). The Desk app runs the dispatcher.
- `docs/AGENTS.md`: cloud-bot section (setup, payload, curl examples, minimal scopes, reachability).

## 0.5.0

- REST API with the same tools, scopes and tokens as MCP: `GET /api/agent/tools`, `POST /api/agent/tools/<name>` (parity-tested against MCP for every grant).
- Event stream `GET /api/agent/events` (SSE): `message`, `mention`, `answer`, only what the token's scopes allow; ends when the token is revoked.
- `focc-core agent-run`: reference runner that keeps any headless AI CLI alive from a command template (presets: grok, claude, codex, gemini). Logs each run, backs off on errors, gives up on an event after 3 attempts, stops when the token is revoked.
- `docs/AGENTS.md` (Grok CLI, Claude Code, REST, events, runner).

## 0.4.0

- MCP server (official Python SDK): stdio (`focc-core mcp-serve`) and streamable HTTP at `/mcp` on the Desk app. Tools: `bus_inbox` (count/summary/full + filters), `bus_send`, `bus_done`, `presence`, `desk_list`, `desk_show`, `desk_file`, `desk_review`, `pub_list`, `pub_read`, `pub_stage`, `pub_submit`, `agent_status`, `agent_enroll_request`. Each declares a scope (`bus:read|write`, `desk:read|file|review`, `pub:read|write`); tools outside the caller's grants are not listed and are refused if called.
- Agent enrolment: `agent-invite` (one-time, short-lived join code) -> `agent_enroll_request` creates a PENDING agent and files a Desk card -> admin approves on the Desk or with `agent-approve` -> the token becomes active with exactly the approved scopes. Also `agent-list`, `agent-scopes --set`, `agent-revoke` (immediate). Only admins grant; core can list; viewers cannot see agents.
- FIX: `auth.agent_auth = "on"` was passed to the bus as an unrecognised value that behaved like audit-only. It now maps to `enforce`, and invalid values are rejected.
- `docs/MCP.md`; Docker smoke test gains an MCP enrolment and read-only-agent HTTP call.

## 0.3.0

- Roles are now `admin` (everything, incl. `/settings` and user admin), `core` (everything except settings and user admin) and `viewer` (read-only). Old roles migrate on first start: owner to admin, approver to core, member to viewer.
- Viewers carry page scopes (`/pub/<name>/`, repeatable). They can GET only pub pages under their scopes; everything else, including the Desk, bus, settings and any write except sign-out, is 404. Their page list is filtered.
- `[roster]` in the instance config declares handles, roles and scopes (no emails or passwords). New CLI: `focc-core roster`; `user-add <handle> [--role R] [--scope S ...] [--off-roster]` (role/scope default from the roster, conflicts are refused).
- Admin-only `/settings` page and `/api/admin/users` (list, enable/disable).

## 0.2.1

- A named instance config (`--config` or `FOCC_CONFIG`) that is missing, unreadable or invalid TOML is now a hard startup error; the container entrypoint exits 78 with a clear message. Env-only deployments must opt in with `FOCC_ALLOW_NO_CONFIG=1`.
- amd64: all but one of the 43 pinned dependencies resolve to linux/x86_64 wheels (see docs/DEPLOY.md); the exception is a pure-Python package built from source.

## 0.2.0

- Container image: multi-stage, pinned base digest and dependency lock, non-root user, HEALTHCHECK, no secrets baked in. One image runs as `bus` or `desk` (`FOCC_ROLE`).
- Entrypoint runs `focc-core init` (create-if-missing, never overwrite; secrets are created exclusively) and `migrate` on every start.
- `compose.yaml` (bus + desk, one data volume, instance config mounted read-only, internal network, nothing published) and `docs/DEPLOY.md`.
- `auth.desk_client_scope = "private"` lets the Desk call the bus from another container on an internal network (loopback stays the default; the desk secret is still required).
- Bus gains a public `/healthz`.
- Docker smoke test script (`core/tests/docker/smoke.sh`).

## 0.1.0 (unreleased, MVP)

- Bus server extracted from the source fleet bus and made configuration-driven (one TOML + `FOCC_<SECTION>_<KEY>` env overrides); organisation names, handles, tenants, paths and URLs come from config; the doctrine endpoint is not included.
- Presence generalised from one person to any number of people and devices.
- Desk answers and comments record the authenticated user (`answered_by`); the bus refuses an answer without one.
- Standalone Desk app (Desk page, service worker, Web Push) and static pub-page serving under `/pub/`; VAPID keys are generated by `focc-core init`.
- Auth MVP: per-person logins (argon2id), server-side sessions, CSRF on writes, login lockout, roles owner/approver/member, read-only API token type (GET only).
- `focc-core` CLI: `init`, `user-add|list|status|passwd`, `token-issue-readonly|token-revoke`, `migrate`, `push-check`, `new-instance`.
- Instance config pins a core release line (`[instance] core_requires`).
- Leak scan test suite; core is checked for organisation-neutral wording.
