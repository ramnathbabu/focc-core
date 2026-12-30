# FOCC as a product

`core/` is **focc-core**: the generic product (bus, Decision Desk, pub pages, auth). Everything that varies per organisation comes from configuration. `instances/<name>/` is one organisation's instance: a TOML file plus its README, no code. Core never imports from instances; an instance pins the core release line it runs on (`[instance] core_requires = "0.1"`, so 0.1.x is accepted and 0.2.0 refuses to start until the instance is upgraded on purpose).

For now both live in one repository; they are meant to be split into two repositories (core, and one per instance) once the layout settles.

## Roles and page scopes

| Role | Desk (see and answer) | Bus and all pages | Settings and user admin | Notes |
|---|---|---|---|---|
| `admin` | yes | yes | yes | `/settings`, `/api/admin/*` |
| `core` | yes | yes | no (403) | everything except settings and user admin |
| `viewer` | no (404) | only pub bundles under their scopes | no (404) | read-only |

A viewer carries one or more page scopes on their user record (`--scope /pub/carol/`, repeatable; a scope is `/pub/<name>/...` ending in a slash). They can GET pages whose path sits under a scope; everything else, including the Desk, the bus, settings, other pages and every write except sign-out, answers **404** (not 403), so the page list does not leak. Their page list, its search and its recently changed list show only their scopes, and they cannot star pages (a star is a write). A viewer without a scope is refused at creation. Read-only API tokens (partner fleets) are separate and see all GET endpoints.

Admin and core users also get `/activity`: how many messages, Desk cards and decisions there were per day, by people and by agents. A core user's numbers leave out admin cards, which that user cannot see on the Desk either. Message counts are for the whole instance, whoever looks (counts only).

The instance config declares the roster (handles, roles, scopes only; no emails or passwords):

    [roster]
    users = [
      {handle = "ada", role = "admin"},
      {handle = "vera", role = "viewer", scopes = ["/pub/vera/"]},
    ]

`focc-core roster` shows who is declared and who is created. `focc-core user-add <handle>` takes role and scopes from the roster and refuses a conflicting `--role/--scope`, or a handle not in the roster unless `--off-roster`. Passwords are set at creation (prompt or `--password-file`). Upgrading from 0.2: old roles are migrated on first start (owner to admin, approver to core, member to viewer; a migrated viewer has no scope until you add one by re-creating the user).

## Publishing pages: review on the Desk

An agent stages pages (`pub_stage`), then submits them. With `features.pub_review_via_desk = true` (default), or whenever no pub-editor agent is enrolled, the submission files a Desk card "Publish these pages? <bundle>, <n> pages, by <handle>" with a preview link for each page (`/preview/...`, admin and core only, sandboxed). **A** approves and publishes: the bundle is live at `/pub/<publisher>/<bundle>/`. **B** sends it back: a comment is required, nothing is published, and the comment reaches the publisher on the bus. Only an admin, or a core user listed in `[approval] approvers`, may decide; with an empty list that means admins only. The Desk app runs the pub worker itself (the browser check is off unless `features.browser_check`).

## Create a new instance

    focc-core new-instance acme --display "Acme Co" --base-url https://ops.acme.example
    # creates instances/acme/acme-os.toml and a README (configuration only)

Then edit the TOML (organisation name, timezone, handles, tenants, base URL, push contact), and bring it up:

    export FOCC_CONFIG=$PWD/instances/acme/acme-os.toml
    focc-core init                                   # data dir, desk/admin secrets, VAPID keys (all generated, never copied)
    focc-core user-add <handle> "<Name>" --role admin   # first admin; prompts for a password
    core/deploy/run.sh instances/acme                # bus 127.0.0.1:8530, Desk 127.0.0.1:8600

Run behind a TLS reverse proxy for the public origin. `core/deploy/focc.service.template` is a systemd `--user` unit template (nothing installs it).

## Upgrade an instance to a new core version

1. Read `core/CHANGELOG.md` for the target release.
2. Pull the tagged core release (`git fetch --tags`, check out the tag, `uv pip install -e core`). Instance files and the instance data directory are not touched.
3. Raise `core_requires` in the instance TOML to the new release line (a deliberate edit; it is the instance's pin).
4. Run `focc-core migrate` (idempotent: creates any new tables, records the core version in the data dir).
5. Restart the services and check `/healthz` (reports the core version).

Rolling back is the reverse: check out the previous tag, restore the previous `core_requires`. Migrations only add; they never drop data.

## Rules

- No organisation names, handles, hosts or tenants in `core/`. `core/tests/leak` fails if the organisation word of any instance appears in core, or if any denylisted personal name, host, path or secret-shaped value appears anywhere in the repo.
- Instance data (databases, secrets, audit logs) lives in the instance's data dir, which is gitignored and never committed.
