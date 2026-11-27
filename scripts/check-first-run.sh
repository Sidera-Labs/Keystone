#!/usr/bin/env bash
# First-run check (#6/#7): an IdP with no users stays up, prints a setup code,
# and the /setup form creates the first admin, who can then sign in.
#
# Runs its own Rust IdP (IDP_BIN) on a spare port with a scratch data dir and
# no users file, so it does not disturb an instance another check is using.
set -euo pipefail

IDP_BIN="${IDP_BIN:?Set IDP_BIN to the keystone-idp binary}"
PORT="${FIRST_RUN_PORT:-3200}"
ISSUER="http://127.0.0.1:${PORT}"
ADMIN="${FIRST_RUN_ADMIN:-owner}"
ADMIN_PASSWORD="first-run-$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="$(mktemp -d)"
JAR="$(mktemp)"
BODY="$(mktemp)"
HDRS="$(mktemp)"
PID=""

cleanup() {
  [[ -n "$PID" ]] && kill "$PID" 2>/dev/null || true
  rm -rf "$DATA_DIR" "$JAR" "$BODY" "$HDRS"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- IdP log" >&2
  cat "$DATA_DIR/idp.log" >&2 || true
  exit 1
}
field() { grep -o "name=\"$1\" value=\"[^\"]*\"" "$BODY" | head -1 | sed 's/.*value="//; s/"$//'; }

if curl -fsS "$ISSUER/healthz" > /dev/null 2>&1; then
  echo "Something is already listening on ${ISSUER}; refusing to start." >&2
  exit 1
fi

echo "== Boot with no users and no KEYSTONE_DEMO_PASSWORD"
# TRUST_PROXY is on so this script also checks that forwarded headers cannot
# change /setup locality: this process is on loopback, so /setup must still
# be served even when a client sends X-Forwarded-For.
env -u KEYSTONE_DEMO_PASSWORD \
  KEYSTONE_TRUST_PROXY=1 \
  ISSUER="$ISSUER" PORT="$PORT" DATA_DIR="$DATA_DIR" USERS_FILE="$DATA_DIR/users.json" \
  "$IDP_BIN" > "$DATA_DIR/idp.log" 2>&1 &
PID="$!"
for _ in $(seq 1 30); do
  curl -fsS "$ISSUER/healthz" > /dev/null 2>&1 && break
  kill -0 "$PID" 2>/dev/null || fail "IdP exited instead of serving setup"
  sleep 1
done
curl -fsS "$ISSUER/healthz" > /dev/null || fail "IdP did not become healthy"

CODE="$(grep -o 'setup code: [A-Z0-9-]*' "$DATA_DIR/idp.log" | head -1 | sed 's/setup code: //')"
[[ -n "$CODE" ]] || fail "no setup code in the log"
echo "ok: setup code printed in the log"

echo "== / leads to setup"
curl -sS -D "$HDRS" -o /dev/null --max-redirs 0 "$ISSUER/"
grep -qi '^location: /setup' "$HDRS" || fail "/ did not redirect to /setup"

echo "== Forwarded headers do not change /setup locality on loopback"
status="$(curl -sS -o "$BODY" -w '%{http_code}' \
  -H 'X-Forwarded-For: 8.8.8.8' -H 'Forwarded: for=127.0.0.1' "$ISSUER/setup")"
[[ "$status" == 200 ]] || fail "loopback /setup refused because of forwarded headers ($status)"
echo "ok: loopback /setup still served"

echo "== Wrong code is refused"
curl -sS -c "$JAR" -b "$JAR" -o "$BODY" "$ISSUER/setup"
CSRF="$(field csrf_token)"
[[ -n "$CSRF" ]] || fail "setup page carried no csrf_token"
status="$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' -X POST "$ISSUER/setup" \
  --data-urlencode "csrf_token=$CSRF" --data-urlencode "setup_code=WRNG-WRNG-WRNG" \
  --data-urlencode "username=$ADMIN" --data-urlencode "password=$ADMIN_PASSWORD" \
  --data-urlencode "confirm=$ADMIN_PASSWORD")"
[[ "$status" == 401 ]] || fail "wrong code answered $status, expected 401"
echo "ok: 401"

echo "== Create the first admin"
CSRF="$(field csrf_token)"
status="$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' -X POST "$ISSUER/setup" \
  -H 'X-Forwarded-For: 127.0.0.1' \
  --data-urlencode "csrf_token=$CSRF" --data-urlencode "setup_code=$CODE" \
  --data-urlencode "username=$ADMIN" --data-urlencode "password=$ADMIN_PASSWORD" \
  --data-urlencode "confirm=$ADMIN_PASSWORD")"
[[ "$status" == 200 ]] || fail "setup answered $status"
grep -q "Keystone is ready" "$BODY" || fail "no confirmation page"
[[ "$(stat -c %a "$DATA_DIR/users.json")" == 600 ]] || fail "users.json is not 0600"
status="$(curl -sS -o /dev/null -w '%{http_code}' "$ISSUER/setup")"
[[ "$status" == 404 ]] || fail "setup still open after the first admin ($status)"
echo "ok: admin created, users.json 0600, setup closed"

echo "== The new admin signs in (no restart)"
ISSUER="$ISSUER" KEYSTONE_USERNAME="$ADMIN" USERNAME="$ADMIN" \
  KEYSTONE_DEMO_PASSWORD="$ADMIN_PASSWORD" DEMO_CLIENT_SECRET="${DEMO_CLIENT_SECRET:?}" \
  bash "$ROOT/scripts/oidc-walkthrough.sh" > "$DATA_DIR/walkthrough.log" 2>&1 \
  || { cat "$DATA_DIR/walkthrough.log" >&2; fail "sign-in as $ADMIN failed"; }
echo "ok: $ADMIN signed in through the authorization-code flow"

echo "PASS: first run works from the UI alone"
