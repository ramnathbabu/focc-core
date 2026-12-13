#!/bin/sh
# First-run + serve. `docker run IMAGE serve` starts FOCC_ROLE (bus|desk); anything else runs as a focc-core command.
# init is idempotent: it creates the data dirs, desk/admin secrets, VAPID key and auth DB only when missing, and never
# overwrites. migrate then upgrades schemas in place. No secret is baked into the image.
set -eu
# A missing or unreadable instance config is fatal: running on defaults would look healthy but be the wrong instance.
if [ "${FOCC_ALLOW_NO_CONFIG:-0}" != "1" ] && [ ! -r "${FOCC_CONFIG:-}" ]; then
  echo "FATAL: instance config '${FOCC_CONFIG:-}' is missing or not readable by uid $(id -u)." >&2
  echo "Mount the instance directory at /config (mode 755, files 644) and set FOCC_CONFIG to the file," >&2
  echo "or set FOCC_ALLOW_NO_CONFIG=1 for a deliberate env-only deployment." >&2
  exit 78
fi
if [ ! -r "${FOCC_CONFIG:-}" ]; then unset FOCC_CONFIG; fi
if [ "${1:-serve}" != "serve" ]; then
  exec focc-core "$@"
fi
focc-core init >/dev/null
focc-core migrate
case "${FOCC_ROLE:-desk}" in
  bus)  exec uvicorn --factory focc_core.bus.serve:make_app --host 0.0.0.0 --port 8530 --timeout-keep-alive 75 ;;
  desk) exec uvicorn --factory focc_core.web.serve:make_app --host 0.0.0.0 --port 8600 --timeout-keep-alive 75 ;;
  *)    echo "FOCC_ROLE must be bus or desk" >&2; exit 2 ;;
esac
