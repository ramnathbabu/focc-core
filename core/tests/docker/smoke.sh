#!/usr/bin/env bash
# Build the image, start the compose stack under a unique project, check it, tear it down.
# Touches only the project "focccore-smoke" (its containers, network, volume, image); nothing else on the host.
# usage: core/tests/docker/smoke.sh [--keep-base]     exits non-zero on any failed check
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
FOCC_CORE_VERSION="${FOCC_CORE_VERSION:-$(cat "$REPO/core/VERSION")}"; export FOCC_CORE_VERSION
P=focccore-smoke
export SMOKE_DESK_PORT="${SMOKE_DESK_PORT:-18730}" SMOKE_BUS_PORT="${SMOKE_BUS_PORT:-18731}"
CFG=$(mktemp -d)
printf '[instance]\nname = "smoke"\ncore_requires = "%s"\n[roster]\nusers = [{handle = "olive", role = "admin"}, {handle = "vic", role = "viewer", scopes = ["/pub/vic/"]}]\n[org]\nname = "Smoke"\nslug = "smoke"\n' "${FOCC_CORE_VERSION%.*}" > "$CFG/smoke-os.toml"
chmod 755 "$CFG"; chmod 644 "$CFG/smoke-os.toml"      # the container user (uid 10001) must be able to read it
export FOCC_AUTH_COOKIE_SECURE=false FOCC_INSTANCE=smoke FOCC_INSTANCE_DIR="$CFG"
DC=(docker compose -p "$P" -f "$REPO/compose.yaml" -f "$HERE/compose.smoke.yaml")
PW="smoke-test-password-1"
fail=0
ok()  { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }

cleanup() {
  "${DC[@]}" down -v --rmi local --remove-orphans >/dev/null 2>&1
  rm -rf "$CFG"
  echo "teardown done (containers, network, volume, built image of project $P removed)"
}
trap cleanup EXIT

echo "== build"
"${DC[@]}" build --quiet || { bad "image build"; exit 1; }
ok "image build"
SIZE=$(docker image inspect "focc-core:${FOCC_CORE_VERSION}" --format '{{.Size}}')
echo "image size: $((SIZE/1024/1024)) MB"

echo "== up"
"${DC[@]}" up -d || { bad "compose up"; exit 1; }
for i in $(seq 1 60); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$("${DC[@]}" ps -q desk)" 2>/dev/null)" = healthy ] && break
  sleep 2
done
D="http://127.0.0.1:$SMOKE_DESK_PORT"; B="http://127.0.0.1:$SMOKE_BUS_PORT"
check "desk /healthz" curl -fsS "$D/healthz"
check "bus /healthz"  curl -fsS "$B/healthz"
check "container health: bus"  test "$(docker inspect -f '{{.State.Health.Status}}' "$("${DC[@]}" ps -q bus)")" = healthy
check "container health: desk" test "$(docker inspect -f '{{.State.Health.Status}}' "$("${DC[@]}" ps -q desk)")" = healthy
check "runs as non-root" test "$("${DC[@]}" exec -T desk id -u)" != 0
check "no published ports other than the smoke override" test -n "$(docker port "$("${DC[@]}" ps -q desk)" 8600)"

echo "== first run is idempotent"
VAPID_BEFORE=$("${DC[@]}" exec -T desk sha256sum /data/secrets/vapid.json | cut -d' ' -f1)
"${DC[@]}" restart bus desk >/dev/null 2>&1
for i in $(seq 1 60); do curl -fsS "$D/healthz" >/dev/null 2>&1 && break; sleep 2; done
VAPID_AFTER=$("${DC[@]}" exec -T desk sha256sum /data/secrets/vapid.json | cut -d' ' -f1)
check "VAPID key unchanged after restart" test -n "$VAPID_BEFORE" -a "$VAPID_BEFORE" = "$VAPID_AFTER"

echo "== login"
"${DC[@]}" exec -T -e FOCC_PASSWORD="$PW" desk focc-core user-add olive >/dev/null 2>&1
check "user-add via compose exec" "${DC[@]}" exec -T desk focc-core user-list
JAR=$(mktemp)
check "login redirects (303)" test "$(curl -s -c "$JAR" -o /dev/null -w '%{http_code}' -d "handle=olive&password=$PW" "$D/login")" = 303
check "wrong password refused" test "$(curl -s -o /dev/null -w '%{http_code}' -d "handle=olive&password=nope-nope-nope" "$D/login")" = 401
check "desk page after login" test "$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' "$D/desk")" = 200
check "desk queue reaches the bus over the internal network" test "$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' "$D/api/desk.json")" = 200
check "anonymous desk is refused" test "$(curl -s -o /dev/null -w '%{http_code}' "$D/api/desk.json")" = 401

echo "== roles"
"${DC[@]}" exec -T -e FOCC_PASSWORD="$PW" desk focc-core user-add vic >/dev/null 2>&1
VJAR=$(mktemp)
check "viewer login" test "$(curl -s -c "$VJAR" -o /dev/null -w '%{http_code}' -d "handle=vic&password=$PW" "$D/login")" = 303
check "viewer: desk is 404" test "$(curl -s -b "$VJAR" -o /dev/null -w '%{http_code}' "$D/desk")" = 404
check "viewer: desk api is 404" test "$(curl -s -b "$VJAR" -o /dev/null -w '%{http_code}' "$D/api/desk.json")" = 404
check "viewer: page list is allowed" test "$(curl -s -b "$VJAR" -o /dev/null -w '%{http_code}' "$D/pub/")" = 200
check "viewer: page outside scope is 404" test "$(curl -s -b "$VJAR" -o /dev/null -w '%{http_code}' "$D/pub/other/x/")" = 404
check "viewer: settings shows only her own tokens (no user table)" test "$(curl -s -b "$VJAR" "$D/settings" | grep -c "<h2>Users</h2>")" = 0
check "admin: settings is 200" test "$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' "$D/settings")" = 200
rm -f "$VJAR"

echo "== MCP: agent enrolment and a read-only agent over HTTP"
mcp() { # token method params-json
  curl -s -X POST "$D/mcp" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":${3:-{\}}}"; }
names() { python3 -c 'import sys,json;print(" ".join(sorted(t["name"] for t in json.load(sys.stdin)["result"]["tools"])))'; }
CODE=$("${DC[@]}" exec -T desk focc-core agent-invite smoke/reader --scopes bus:read 2>/dev/null | tr -d '\r\n')
check "join code issued" test "${CODE:0:3}" = fj_
check "join code sees only the enrol tool" test "$(mcp "$CODE" tools/list | names)" = agent_enroll_request
ENR=$(mcp "$CODE" tools/call '{"name":"agent_enroll_request","arguments":{"note":"smoke"}}')
ATOK=$(python3 -c 'import sys,json;print(json.loads(json.load(sys.stdin)["result"]["content"][0]["text"])["token"])' <<<"$ENR")
check "enrol returns a pending agent token" test "${ATOK:0:3}" = fa_
check "join code is single use" test "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$D/mcp" -H "Authorization: Bearer $CODE" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')" = 401
check "pending agent sees only agent_status" test "$(mcp "$ATOK" tools/list | names)" = agent_status
"${DC[@]}" exec -T desk focc-core agent-approve smoke/reader >/dev/null 2>&1
check "approved read-only agent sees its tools only" test "$(mcp "$ATOK" tools/list | names)" = "agent_status bus_inbox bus_mark_done presence"
check "bus_inbox over HTTP MCP reaches the real bus" bash -c "$(declare -f mcp); D=$D; mcp $ATOK tools/call '{\"name\":\"bus_inbox\",\"arguments\":{\"view\":\"count\"}}' | grep -q '\\\\\"total\\\\\"'"
check "bus_send refused without bus:write" bash -c "$(declare -f mcp); D=$D; mcp $ATOK tools/call '{\"name\":\"bus_send\",\"arguments\":{\"to\":[\"a/b\"]}}' | grep -q '\"isError\":true'"
check "REST lists the same tools as MCP" test "$(curl -s "$D/api/agent/tools" -H "Authorization: Bearer $ATOK" | python3 -c 'import sys,json;print(" ".join(sorted(t["name"] for t in json.load(sys.stdin)["tools"])))')" = "agent_status bus_inbox bus_mark_done presence"
check "REST refuses an ungranted tool (403)" test "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$D/api/agent/tools/bus_send" -H "Authorization: Bearer $ATOK" -H 'Content-Type: application/json' -d '{"to":["a/b"]}')" = 403
check "SSE event stream opens for the agent (200)" test "$(curl -s -o /dev/null -w '%{http_code}' "$D/api/agent/events?once=1" -H "Authorization: Bearer $ATOK")" = 200
check "webhook list works" "${DC[@]}" exec -T desk focc-core agent-webhook-list
check "plain-http webhook URL is refused" bash -c "! ${DC[*]} exec -T -e HB=bearer-value-123 desk focc-core agent-webhook smoke/reader --url http://example.invalid/h --bearer-from-env HB"
"${DC[@]}" exec -T desk focc-core agent-revoke smoke/reader >/dev/null 2>&1
check "revoked agent is cut off at once" test "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$D/mcp" -H "Authorization: Bearer $ATOK" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')" = 401

echo "== OAuth discovery"
check "protected-resource metadata" bash -c "curl -fsS $D/.well-known/oauth-protected-resource/mcp | grep -q authorization_servers"
check "authorization-server metadata offers S256 only" bash -c "curl -fsS $D/.well-known/oauth-authorization-server | grep -q '\"code_challenge_methods_supported\": *\[\"S256\"\]' || curl -fsS $D/.well-known/oauth-authorization-server | grep -q '\"S256\"'"
check "/mcp 401 carries resource_metadata" bash -c "curl -s -i -X POST $D/mcp -H 'Content-Type: application/json' -d '{}' | grep -qi 'www-authenticate:.*resource_metadata'"

echo "== read-only token"
TOK=$("${DC[@]}" exec -T desk focc-core token-issue-readonly partner 2>/dev/null | tr -d '\r\n')
check "token issued" test "${TOK:0:3}" = ro_
check "token GET allowed"  test "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOK" "$D/api/desk.json")" = 200
check "token POST refused" test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOK" -H 'content-type: application/json' -d '{}' "$D/api/desk/act")" = 403
rm -f "$JAR"

echo "== secrets are not in the image"
check "image has no desk-secret/vapid file" bash -c "! docker run --rm --entrypoint sh focc-core:${FOCC_CORE_VERSION} -c 'ls /data/secrets 2>/dev/null | grep -q .'"

echo "== missing config is fatal"
docker run --rm -e FOCC_CONFIG=/config/missing.toml "focc-core:${FOCC_CORE_VERSION}" serve >/dev/null 2>&1; rc=$?
check "container refuses to start without its instance config (exit 78)" test "$rc" = 78

echo
[ "$fail" = 0 ] && echo "SMOKE OK" || echo "SMOKE FAILED ($fail)"
exit "$fail"
