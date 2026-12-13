#!/usr/bin/env bash
# Full focc-core check: the pytest suite inside a throwaway python:3.12 container, then the Docker smoke test.
# Needs only docker on the host. Writes a log to ~/focc-test-logs/ and prints one result line at the end.
# usage: core/tests/run-full.sh            (from anywhere; uses the repo this script lives in)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
LOGDIR="$HOME/focc-test-logs"; mkdir -p "$LOGDIR"
LOG="$LOGDIR/full-$(date -u +%Y%m%dT%H%M%SZ).log"
VER=$(cat "$REPO/core/VERSION" 2>/dev/null || git -C "$REPO" describe --always)
SHA=$(git -C "$REPO" rev-parse --short HEAD)

{
  echo "== focc-core $VER ($SHA) full check $(date -u)"
  echo "== pytest (python:3.12 container, repo mounted read-only, copied inside)"
  docker run --rm -v "$REPO":/src:ro python:3.12 sh -c '
    cp -a /src /w && cd /w/core && git config --global --add safe.directory "*" &&
    pip install -q -e ".[dev]" && python -m pytest -q -p no:cacheprovider'
  PY=$?
  echo "== docker smoke"
  SMOKE_DESK_PORT="${SMOKE_DESK_PORT:-28730}" SMOKE_BUS_PORT="${SMOKE_BUS_PORT:-28731}" "$REPO/core/tests/docker/smoke.sh"
  SM=$?
  echo "== RESULT pytest=$PY smoke=$SM"
} 2>&1 | tee "$LOG"

R=$(grep '^== RESULT' "$LOG" | tail -1)
P=$(grep -E '^[0-9]+ (passed|failed)' "$LOG" | tail -1)
echo "focc-core $VER ($SHA): ${P:-pytest summary missing}; ${R#== RESULT }; log $LOG"
case "$R" in *"pytest=0 smoke=0"*) exit 0;; *) exit 1;; esac
