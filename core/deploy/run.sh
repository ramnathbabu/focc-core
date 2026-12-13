#!/usr/bin/env bash
# Run the bus and the Desk/pub app for one instance, loopback only.
# usage: deploy/run.sh <instance-dir>   (needs <instance-dir>/<name>-os.toml, or FOCC_CONFIG)
set -euo pipefail
INSTANCE_DIR="$(cd "${1:?usage: run.sh <instance-dir>}" && pwd)"
CORE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -z "${FOCC_CONFIG:-}" ]; then
  FOCC_CONFIG="$(ls "$INSTANCE_DIR"/*-os.toml | head -n1)"
fi
export FOCC_CONFIG
cd "$INSTANCE_DIR"
PY="${FOCC_PYTHON:-$CORE_DIR/../.venv/bin/python}"
[ -x "$PY" ] || PY="$(command -v python3)"
BUS_PORT="${FOCC_BUS_PORT:-8530}"; WEB_PORT="${FOCC_WEB_PORT:-8600}"
"$PY" -m focc_core.cli migrate
"$PY" -m uvicorn --factory focc_core.bus.serve:make_app --host 127.0.0.1 --port "$BUS_PORT" &
BUS_PID=$!
trap 'kill $BUS_PID 2>/dev/null || true' EXIT INT TERM
exec "$PY" -m uvicorn --factory focc_core.web.serve:make_app --host 127.0.0.1 --port "$WEB_PORT"
