# Known gaps

- **Auth hardening:** invite and password-reset flows, TOTP, session list and "sign out everywhere", multi-approver quorum, user administration over HTTP (CLI only today), a single `authorize()` policy function (role checks are in the routes today), audit export.
- **Bridge:** an inbound digest/package receiver, an outbound digest and an egress allow-list are designed but not built.
- **Bus:** legacy `BUSD_*` environment names are still used internally (set from config by `apply_bus_env`); the bus `/admin` page still uses a single admin secret instead of an owner session.
- **Not included:** a doctrine endpoint, trackers, a pub-editor runner (needs an agent CLI), the Playwright browser check is off by default, and install and backup tooling beyond the Docker guide.
- **Desk UI:** the Pages link and presence panel are minimal.
