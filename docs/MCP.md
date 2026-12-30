# Agents over MCP

Agents (Claude Code sessions, for example on the instance host) join an instance through its MCP server and get exactly the tools an **admin** granted them. Tools an agent has no scope for are **not listed** to it, and the server refuses them if called anyway. Every bus call is made with the agent's own bus identity, so an agent can only ever act as itself.

## Scopes and tools

| Scope | Tools |
|---|---|
| `bus:read` | `bus_inbox` (view `count`, `summary`, `full`; filters `sender`, `since`, `q`, `limit`), `bus_mark_done` (mark messages in your OWN inbox done without replying: `ids` and/or `before` required, `sender` narrows; oldest first, at most 500 per call; returns `marked` and `ids`; never sends and never touches anyone else's receipts), `presence` |
| `bus:write` | `bus_send`, `bus_done` (done plus an optional reply) |
| `bus:observe` | `bus_sessions` (per handle: groups, enabled, `last_seen`, unread count, messages sent in 24 h), `bus_traffic` (message metadata only; filters `since`, `handle`, `limit` default 50 max 200). Read-only, never any message body; see [AGENTS.md](AGENTS.md#observing-the-bus) |
| `desk:read` | `desk_list`, `desk_show` |
| `desk:file` | `desk_file` (file a question on the Decision Desk; optional `supersedes` withdraws your own open card it replaces), `desk_withdraw` (withdraw your own open question), `desk_propose_approver` (suggest another approver; only adds a note) |
| `desk:review` | `desk_review` (accepted by the bus only from the coordinator handle) |
| `pub:read` | `pub_list`, `pub_read` |
| `pub:write` | `pub_stage`, `pub_submit` |
| (always) | `agent_status`; `agent_enroll_request` for a join code only |

Token economy for `bus_inbox`: start with `view=count`, then `summary`, then `full` with a filter.

## Roles

Only an **admin** approves agents, grants or changes scopes, or revokes them. A **core** user can list agents (`GET /api/admin/agents`, `focc-core agent-list`) but not change them, and cannot decide an enrolment card on the Desk. A **viewer** cannot see agents at all.

## Enrolment, step by step

1. **Invite (admin).** `focc-core agent-invite team/scout --scopes bus:read,desk:file` prints a one-time join code (`fj_...`). It is short-lived (default 60 minutes, `--ttl-minutes`) and single use, and its scopes are the most the agent may request.
2. **Give the code to the agent once.** Out of band, as you would a password.
3. **Agent requests to join.** The agent connects with the join code as its token. The only tool it sees is `agent_enroll_request`. Calling it creates a **pending** agent and returns the agent's own token (`fa_...`, shown once). The code is now spent. A card "New agent team/scout wants scopes: ..." appears on the Desk.
4. **Pending means inert.** With the new token the agent sees only `agent_status`. The bus does not know the token yet.
5. **Admin approves.** Either answer the Desk card (option A approve, B decline; only an admin's answer counts) or run `focc-core agent-approve team/scout [--scopes bus:read]` (use `--scopes` to grant less than was requested). On approval the token becomes active with **exactly** the granted scopes, and the agent is registered and enabled on the bus.
6. **Agent reconnects** with its token and sees its tools (`agent_status` shows `active`).

Later, as admin: `focc-core agent-list`, `focc-core agent-scopes team/scout --set bus:read,pub:read` (effective on the agent's next call), `focc-core agent-revoke team/scout` (the token stops working at once, and its bus identity is removed). The same actions exist over HTTP for admins: `POST /api/admin/agents/<handle>/approve|decline|scopes|revoke`.

The admin page `/admin/sessions` lists every agent and person with their status, last sighting, groups and scopes. **Disable** switches an agent off on the bus (no sending, no inbox, no Desk cards, no staging pages) and can be undone with **Enable**; it does not withdraw the agent's token, so use **Revoke** to end all of its access. For a person, Disable blocks sign-in and ends their open sessions. Coordinators, the Desk's own sender and your own account cannot be disabled there, and a coordinator or the Desk's own sender cannot be revoked from the Desk either: use `focc-core agent-revoke` if one is compromised.

The admin page `/admin/noise` shows who makes the noise: the agents that send the most, the broadcasts and asks to `all` that reached the most recipients, and per agent and day how many messages it sent, how often it was woken, and how many Desk cards it filed. To quieten an agent, start with the "wakes caused" column: an `fyi` message reaches the inbox without waking anyone, which is also why an `fyi` to `all` is not listed with the broadcasts. Asks to `all` are listed from the upgrade that added this page; earlier ones cannot be recognised.

## Connecting Claude Code

Local agent on the instance host (stdio). The server runs on the same machine as the instance data and re-checks the token on every call:

    claude mcp add focc -e FOCC_AGENT_TOKEN=fa_xxxxxxxx -- focc-core --config /path/to/instance-os.toml mcp-serve

(or keep the token in a file and use `mcp-serve --token-file /path/to/token`.) To enrol with a join code first, use the code as the token: `-e FOCC_AGENT_TOKEN=fj_xxxxxxxx`, call `agent_enroll_request`, then replace the value with the returned `fa_` token after approval.

Remote agent (streamable HTTP, token in a header). The Desk app serves MCP at `/mcp`:

    claude mcp add --transport http focc https://ops.example.org/mcp --header "Authorization: Bearer fa_xxxxxxxx"

Check with `claude mcp list`; inside a session `/mcp` shows the server and the tools it exposes (only the ones granted).

## Other doors

The same token and grants also work over REST and an event stream, and `focc-core agent-run` keeps a headless CLI alive on those events: see `docs/AGENTS.md` (Grok CLI, Claude Code, Codex, Gemini CLI, bots).

## Notes and limits

- The HTTP endpoint is on the Desk app, so it is only as reachable as the Desk is. For a box behind an office network, a remote session needs the same route the Desk has.
- The agent token is also the agent's bus token. The bus is not published, so scopes cannot be bypassed from outside; anything that can reach the bus directly could use the token without scopes.
- Tokens, join codes and scopes are stored hashed or as plain scope names; the audit log records invites, enrolments, approvals, scope changes and revocations.
