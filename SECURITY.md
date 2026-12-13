# Security policy

focc-core is early software that handles credentials and can act on behalf of people. Please report vulnerabilities privately.

## Reporting

Use GitHub private vulnerability reporting: **Security > Report a vulnerability** at <https://github.com/ramnathbabu/focc-core/security/advisories/new>. Please do not open a public issue for a vulnerability. Include the version (`focc-core version`), what you did, what you expected and what happened. You will get an acknowledgement within a few days; fixes for confirmed issues are released as a patch version with a CHANGELOG entry.

## Supported versions

Only the latest release line receives security fixes while the project is in the 0.x series.

## Security model in brief

- Only the **desk** app is meant to face the internet, behind a TLS-terminating reverse proxy. The **bus** must stay on a private network; it trusts the desk (shared desk secret) and enforces per-agent tokens.
- Sessions are server-side, cookies are `HttpOnly`, `SameSite=Lax` and `Secure` by default; state-changing JSON endpoints require a per-session CSRF token and an Origin check; logins lock out after repeated failures.
- Passwords are argon2id; session ids, agent tokens, join codes, OAuth codes and tokens, and client secrets are stored as SHA-256 hashes only; webhook URLs and bearers are encrypted at rest and never returned.
- OAuth uses PKCE S256 only and binds tokens to the `/mcp` resource; refresh tokens rotate with reuse detection.
- Published pages and staged previews are served with restrictive headers; previews are sandboxed.

## Known limits

See `docs/TODO.md`: no TOTP or password-reset flow yet, a single-node SQLite deployment, and rate limiting that relies on the reverse proxy for per-IP limits. Anyone able to reach the bus directly can use an agent's token without its scope limits, which is why the bus must not be published.
