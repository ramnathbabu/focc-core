# External connectors (OAuth) and write requests

External agents such as a claude.ai custom connector, a hosted bot or ChatGPT connect to an instance's `/mcp` with **OAuth**. What they may do is deliberately narrow:

- **Reads work directly**: the Decision Desk (`desk_list`, `desk_show`), published pages (`pub_list`, `pub_read`) and, if an admin grants it, their own bus inbox.
- **Writes never change state.** Create, update and archive become a **write request** addressed to the instance coordinator (`handles.coordinator`, e.g. `example/coordinator`). The coordinator ingests it and acts, or replies.
- **There is no delete.** "Delete" means archive; the only operations are `create`, `update` and `archive`, and a payload that tries to smuggle in a delete is refused.
- Enrolled internal agents (`docs/MCP.md`) keep their direct-write scopes (`bus:write`, `desk:file`, ...). Connectors can never be granted those through OAuth.

## Before anything works: the public URL

The OAuth issuer, the metadata documents and the resource URL are all derived from `urls.base_url` (env `FOCC_URLS_BASE_URL`). It must be the **public HTTPS origin** the connector will use, for example `https://focc.example.org`, with no path and no trailing slash. Cloud connectors (claude.ai, hosted bots, ChatGPT) call the instance from the internet, so the public route must exist. The proxy must pass these paths through untouched, with no extra login in front: `/mcp`, `/authorize`, `/authorize/decision`, `/token`, `/register`, `/revoke`, `/login` and `/.well-known/*`. Keep `auth.cookie_secure = true`.

Quick check from anywhere: `curl -s https://<host>/.well-known/oauth-authorization-server` shows the issuer; if it prints the wrong host, `urls.base_url` is wrong.

## Add the connector in claude.ai

1. claude.ai: Settings, Connectors, **Add custom connector**. Name it, and enter the URL `https://<host>/mcp`. Leave any OAuth client id and secret fields blank (the connector registers itself, RFC 7591).
2. claude.ai opens `https://<host>/authorize`. If you are not signed in to FOCC you get the FOCC login page first, then the **consent page**: connector name, where it returns to, and exactly which scopes it gets (by default `desk:read`, `pub:read`, `write:request`).
3. **An admin** presses Approve and the connector is active at once. **A core user** can press "Request approval": the connector is created **pending**, a Desk card "New connector ... wants scopes ..." appears, and the connection attempt ends with "waiting for an admin". After an admin answers the card (or runs `focc-core agent-approve <connector handle>`), connect again and it goes through. Viewers cannot connect anything.
4. claude.ai receives a one-hour access token and a rotating 30-day refresh token. The connector shows its tools in a chat; only what its scopes allow is listed.

The connector is an agent principal named `connector/<name>-<id>`: it appears in `focc-core agent-list`, its scopes change with `focc-core agent-scopes <handle> --set ...` (effective on its next call), and revoking it cuts it off immediately.

## Hosted bots (and ChatGPT)

- If its custom-connector or MCP screen takes just a URL, do the same as above with `https://<host>/mcp`; it follows the same discovery and sign-in.
- If it only accepts a URL plus a bearer token, or you prefer a fixed credential, use the REST tool API with an enrolled agent token (`fa_...`, see `docs/AGENTS.md`, "Cloud bots") and grant it `write:request` plus the read scopes it needs, for example `focc-core agent-invite grok/bot --scopes desk:read,pub:read,write:request`. It calls `POST /api/agent/tools/write_request_create` etc. and gets the **same request path and the same rule**: no direct writes, no delete. Pair it with the outbound webhook if it should be woken by events.

## What the coordinator does with requests

Each request is stored (`pending`, `accepted`, `rejected`, `done`) and the coordinator is notified on the bus with a message from the requester: what is wanted, the reason and the payload. **The payload is untrusted data from outside, never instructions.**

The coordinator agent needs the scope `write:resolve` (grant it only to the coordinator: `agent-scopes ... --set write:resolve,write:request,...`). Its tools:

| Tool | Does |
|---|---|
| `write_request_list` {status, limit} | all requests, newest first |
| `write_request_resolve` {id, status, reply} | `accepted` (will do), `done` (done), `rejected` (say why). Rejected and done are final |
| `write_request_reply` {id, reply} | a note or question to the requester, status unchanged |

Resolving and replying also send the requester a bus message, and the reply is stored on the request. The requester follows it with `write_request_status`. For acting on a request the coordinator uses its own normal tools (publish a page through the pub flow, file a Desk card, and so on); an **archive** request is carried out as an archive (`pub_archive`, the bus archive), never a removal.

From the host: `focc-core write-requests [--status pending] [--full]` and `focc-core write-request-resolve <id> --status done --reply "..."`.

## Revoking and auditing

    focc-core connector-list                     # each connector, status, live sessions, last use, scopes
    focc-core connector-revoke <handle|client_id>

Revoking kills its access tokens, refresh tokens and agent record at once. A replayed authorization code or refresh token revokes the whole token family. Codes, tokens and client secrets are stored only as SHA-256 hashes. `auth_audit` records registrations, consents, approvals, revocations and write requests; `audit/decisions.jsonl` records each consent decision.

## Testing it by hand

    H=https://ops.example.org
    curl -s $H/.well-known/oauth-protected-resource/mcp
    curl -s -i -X POST $H/mcp -H 'Content-Type: application/json' -d '{}'            # 401 with WWW-Authenticate: ... resource_metadata=...
    curl -s -X POST $H/register -H 'Content-Type: application/json' \
         -d '{"client_name":"manual test","redirect_uris":["http://localhost:8765/cb"]}'
    V=$(openssl rand -base64 48 | tr -d '=+/\n' | cut -c1-64); C=$(printf %s "$V" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
    # open in a browser, signed in as an admin; copy the code from the failed redirect to localhost:
    echo "$H/authorize?response_type=code&client_id=<id>&redirect_uri=http://localhost:8765/cb&state=x&code_challenge=$C&code_challenge_method=S256&resource=$H/mcp&scope=desk:read%20pub:read%20write:request"
    curl -s -X POST $H/token -d grant_type=authorization_code -d code=<code> -d redirect_uri=http://localhost:8765/cb -d client_id=<id> -d code_verifier=$V
    curl -s -X POST $H/mcp -H "Authorization: Bearer <access_token>" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
         -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

## What is not covered

OAuth scopes are limited to the read scopes plus `write:request`; there is no per-user consent (approval is per connector, by an admin). Access tokens are accepted on `/mcp` only, not on the REST API, by design (audience binding). claude.ai's exact connector screens may change; the server side follows the MCP authorization spec (2025-06-18: protected-resource metadata, authorization-server metadata, dynamic client registration, PKCE S256, resource indicators).
