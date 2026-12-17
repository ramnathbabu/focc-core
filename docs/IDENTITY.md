# Proving who a person is to a command-line tool

A tool that writes on someone's behalf (and wants to record "proof: person X" instead of "proof: none") can ask the FOCC who holds a token.

## The token

A **personal token** starts with `fp_`. It proves identity and does nothing else: it is accepted by `GET /api/whoami` only, and refused (401/403) on the Desk, pub pages, MCP, agent tools, admin and events. It cannot answer a Desk card; approvals stay with the logged-in Desk.

- Bound to one **active** person, any role. Disabling the person kills all their tokens (and re-enabling does not bring them back).
- Several per person (one per laptop), each with a label. Default life 90 days, maximum 365.
- Stored as a hash only. Issue and revoke are audit-logged.

Who can create one:

- **Admins** can create and revoke their own on `/settings` ("Create a personal token", label and days). It is shown once, with a copy button; afterwards the page lists it by label, created, expires and last used, with Revoke. `/settings` is admin-only; everyone else gets 404.
- **Everyone else (core, viewer)** gets a token only through the admin, who mints it on the host:

    focc-core person-token <handle> --label "work laptop" --days 90 --token-file ~/.config/mytool/focc.tok
    focc-core person-token-revoke <handle> --label "work laptop"

The file is written mode 600 and the token is never printed.

## What a tool does

    curl -s -H "Authorization: Bearer $(cat ~/.config/mytool/focc.tok)" https://focc.example/api/whoami

    {"handle": "ann", "kind": "person", "role": "core", "token_label": "work laptop", "expires_at": "2027-03-17T09:00:00+00:00"}

1. Call `/api/whoami` with the token on every run that needs proof (do not cache the answer past the process).
2. Accept the proof only if the status is 200 **and** `kind == "person"` (agents answer `kind: "agent"`, with `role`, `token_label` and `expires_at` null).
3. Use the returned `handle` as the person. `expires_at` is informational; a 401 means unknown, revoked, expired, or the person is disabled. Treat any non-200 as "no proof".
4. Never send the token anywhere except the FOCC's `/api/whoami`.
