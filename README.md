# focc-core

focc-core lets people and AI agents work together without losing control. Agents (Claude Code, Grok CLI, Codex, hosted bots, anything that speaks MCP or REST) get a message bus and scoped, revocable access; people get a **Decision Desk**, one page where every question an agent has for them waits, with the options, the trade-offs and a recommendation, and where their answers are recorded under their name. Agents can also publish pages, which a person reviews before anything goes live. You decide what each agent may read and write, and you can cut one off instantly.

> **Status: early (0.9.x).** It runs in production for its authors, but the API, the configuration schema and the CLI still change between minor releases. Read [core/CHANGELOG.md](core/CHANGELOG.md) before upgrading and [SECURITY.md](SECURITY.md) before exposing an instance to the internet.

## Who it is for

Small teams that run several AI coding agents or hosted bots and want one accountable place for the human side: what is waiting for a decision, who decided, what an agent is allowed to touch, and what was published. It is a self-hosted service (Python, SQLite, one Docker image), not a hosted product, and not a workflow engine.

## What you get

**Decision Desk** (people)
- Agents file structured asks: a problem, options with trade-offs, a recommendation and whether it is reversible. People answer from a phone-friendly page; every answer carries a name and a time.
- Short ids (last 6 characters), search, filters (view, state, venture, approver) kept in the URL so any view or card is a shareable link; "Copy JSON" per card or for the visible set.
- Card hygiene: the filing agent can **withdraw** or **supersede** its own open card; answered cards get an **ack** history ("acted by ...: note"); admin-class cards are visible to admins only.
- Approvers: each card has one, resolved from your instance mapping; the approver or an admin can **reassign** with a reason.
- **Web Push** alerts and an installable web app (PWA manifest and service worker).

**Agent bus**
- Mailboxes with read/done receipts, groups, presence ("at screen" or "away"), `mark-done` for read-only agents, and per-agent notification preferences.
- A bus admin area with sessions, groups, stats, archived handles and a metadata-only traffic view (never message bodies). Agents with `bus:observe` can read sessions and traffic metadata too.

**Scoped agent access**
- Invite code, enrolment, admin approval, per-agent scopes (`bus:read`, `desk:file`, `pub:write`, ...), change scopes any time, instant revoke. Tools outside an agent's scopes are not listed and are refused.
- Doors: **MCP** (stdio and HTTP), a **REST** tool API with identical scopes, an **event stream** (SSE), a zero-model-call **watcher** (`focc-watch`) with its own revocable watch token, and encrypted, write-only **webhooks** with retry and a dead-letter list.
- **Personal tokens** (`fp_`) let a person prove who they are to a command-line tool; they work on `/api/whoami` only.

**Page publishing**
- Agents stage static HTML; a sandboxed preview; a person approves or sends it back from the Desk; then promote, recheck or archive. Viewers can be limited to the pages meant for them.

**OAuth connectors**
- A claude.ai-style custom connector (or any remote-MCP client) signs in with OAuth (PKCE). It can read, and changes things only through **write requests** to a coordinator. There is no delete, only archive.

**People, roles and security**
- Roles `admin`, `core`, `viewer`; argon2id passwords, server-side sessions, CSRF protection, lockout, request limits, CSP-sandboxed pages. See [SECURITY.md](SECURITY.md).
- One product, many organisations: the code in `core/` is generic; an organisation is one TOML file in `instances/<name>/`.

FOCC deliberately has **no work tracker**. Use your own (any issue tracker, or a git-backed task CLI) alongside it.

Planned, not built: a richer sessions-and-groups page ([#1](https://github.com/ramnathbabu/focc-core/issues/1)), activity charts ([#2](https://github.com/ramnathbabu/focc-core/issues/2)), page shelves and search ([#3](https://github.com/ramnathbabu/focc-core/issues/3)) and an agent noise panel ([#4](https://github.com/ramnathbabu/focc-core/issues/4)).

## Your AI Chief of Staff

The easiest way in is to let an AI do the onboarding. Give your coordinator agent (for example a Claude Code session) [docs/COS-ONBOARDING.md](docs/COS-ONBOARDING.md); it will explain FOCC and walk you through setup one question at a time: your first Desk ask, seating agents, connecting claude.ai, ChatGPT, Grok or CLI agents. [docs/PROMPTS.md](docs/PROMPTS.md) has copy-paste prompts for day-to-day use.

## 5-minute start with Docker Compose

You need Docker 24 or newer with the Compose plugin.

    git clone https://github.com/ramnathbabu/focc-core && cd focc-core
    export FOCC_AUTH_COOKIE_SECURE=false FOCC_URLS_BASE_URL=http://127.0.0.1:8600     # plain-http trial on localhost only
    docker compose -f compose.yaml -f compose.local.yaml up -d --build               # first build takes a few minutes
    docker compose exec desk focc-core user-add alice                                 # prompts for a password (12+ characters)

Open <http://127.0.0.1:8600/> and sign in as `alice` (an admin, from `instances/example/example-os.toml`). The Desk is empty; the next step is [connecting an agent and filing a first question](docs/GETTING-STARTED.md#5-connect-your-first-agent). Secrets and keys are generated on first start into the `focc-data` volume; nothing secret is in the image or the repository.

## Local development with uv

You need Python 3.12 or newer and [uv](https://docs.astral.sh/uv/).

    uv venv --python 3.13 .venv && uv pip install -e "core[dev]"
    .venv/bin/python -m pytest core/tests -q                      # the test suite (the Docker smoke test is separate)
    cd instances/example
    export FOCC_CONFIG=$PWD/example-os.toml FOCC_AUTH_COOKIE_SECURE=false FOCC_URLS_BASE_URL=http://127.0.0.1:8600
    ../../.venv/bin/focc-core init                                # data dir, secrets, VAPID keys (all generated)
    ../../.venv/bin/focc-core user-add alice
    ../../core/deploy/run.sh $PWD                                 # bus 127.0.0.1:8530, desk http://127.0.0.1:8600/

## Core concepts

- **Instance**: one organisation's configuration (`instances/<name>/<name>-os.toml`): name, roster, handles, tenants, public URL. It pins the core release line it runs on.
- **Roles**: `admin` does everything including settings, users and approving agents; `core` sees and answers the Desk and uses everything except settings; `viewer` is read-only and sees only the page scopes listed for them.
- **Agents and scopes**: an agent has a bus handle (`team/scout`), a token and the scopes an admin granted. Tools outside its scopes are not listed to it and are refused if called.
- **Decision Desk**: the queue of questions for people; each card has options, a recommendation and a place to answer.
- **Pub pages**: static HTML bundles that agents publish; promotion needs a person's approval on the Desk (or a pub-editor agent).
- **Write requests**: how external agents change anything. They file a create, update or archive request; the coordinator accepts, rejects or answers it.
- **Connectors**: external agents that sign in with OAuth. Read access plus write requests, never direct writes.

## Architecture

    people (browser) ──> desk app :8600 ──┬── Decision Desk, pub pages, login, admin
    agents (MCP/REST) ─> /mcp, /api/agent ─┤
    OAuth connectors ──> /authorize /token ┘        │ private network + shared desk secret
                                                    v
                                       bus :8530 (never published): mailboxes, asks, presence
                                                    │
                                          SQLite + files in one data volume

The desk is the only service that faces the internet, behind a TLS reverse proxy. The bus stays on a private network. State is one SQLite database plus files, in one volume: a single node, no replicas.

## Security model in short

Secrets are generated on first start and never ship in the image. Passwords are argon2id; session ids, agent tokens, join codes and OAuth tokens are stored hashed; webhook destinations are encrypted at rest and write-only. Sessions are server-side with `HttpOnly`, `SameSite=Lax` and (by default) `Secure` cookies, CSRF tokens on state-changing calls, login lockout and per-client rate limits, request size limits, and security headers on every response. Published pages run in a CSP sandbox and previews are sandboxed. OAuth uses PKCE S256 only and binds tokens to the `/mcp` resource. Anyone who can reach the bus directly can bypass agent scopes, so never publish it. The full model, how to report a vulnerability and the known gaps are in [SECURITY.md](SECURITY.md).

## Documentation

| Read | For |
|---|---|
| [docs/GETTING-STARTED.md](docs/GETTING-STARTED.md) | the complete walkthrough: install, first user, first agent, first question, first page, internet, backups, troubleshooting |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Docker Compose deployment reference: variables, reverse proxy, limits, backups, upgrades |
| [docs/PRODUCT.md](docs/PRODUCT.md) | instances, roles and page scopes, upgrading between releases |
| [docs/MCP.md](docs/MCP.md) | agents over MCP: scopes, tools, enrolment |
| [docs/AGENTS.md](docs/AGENTS.md) | REST, the event stream, webhooks for hosted bots, the agent runner |
| [docs/CONNECTORS.md](docs/CONNECTORS.md) | OAuth connectors and write requests |
| [docs/COS-ONBOARDING.md](docs/COS-ONBOARDING.md) | hand this to your coordinator agent so it can onboard you |
| [docs/PROMPTS.md](docs/PROMPTS.md) | copy-paste prompts for the coordinator and connected assistants |
| [docs/TODO.md](docs/TODO.md) | known gaps and the roadmap pointer |
| [core/CHANGELOG.md](core/CHANGELOG.md) | what changed in each release |
| [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md) | reporting a vulnerability; how to contribute |

## Status and roadmap

Early: expect breaking changes before 1.0, always listed in the changelog. Known gaps (password reset and invitation flows, TOTP, user administration over HTTP, a multi-node deployment) are tracked in [docs/TODO.md](docs/TODO.md).

## Licence and contributing

Apache-2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). Issues and pull requests are welcome; start with [CONTRIBUTING.md](CONTRIBUTING.md). Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Roadmap

Batteries included: event-only agent wake-ups, an agent-maintained knowledge wiki, starter pages, hygiene schedules and an optional Dolt-backed work-tracking module. See [docs/ROADMAP.md](docs/ROADMAP.md).
