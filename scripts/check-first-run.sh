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
PID2=""
DATA_DIR2="$(mktemp -d)"
PRISM_LINE="To finish setup from another machine, open an SSH tunnel to this host's loopback port"

cleanup() {
  [[ -n "$PID" ]] && kill "$PID" 2>/dev/null || true
  [[ -n "$PID2" ]] && kill "$PID2" 2>/dev/null || true
  rm -rf "$DATA_DIR" "$DATA_DIR2" "$JAR" "$BODY" "$HDRS"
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
# No proxy configured here, so direct loopback /setup is served. The
# allowlisted-proxy case is checked on its own instance below (#104).
env -u KEYSTONE_DEMO_PASSWORD -u KEYSTONE_SETUP_TRUST_GATEWAY \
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

echo "== Forwarded headers on loopback /setup are refused (#104)"
status="$(curl -sS -o "$BODY" -w '%{http_code}' \
  -H 'X-Forwarded-For: 8.8.8.8' -H 'Forwarded: for=127.0.0.1' "$ISSUER/setup")"
[[ "$status" == 403 ]] || fail "loopback /setup with forwarded headers got $status, expected 403"
echo "ok: loopback /setup with forwarded headers refused"


# #84 spoof repro: reach the IdP from this host's non-loopback address, which
# is a real non-local TCP peer, and claim to be 127.0.0.1.
OTHER_IP="$(ip -4 -o addr show scope global 2>/dev/null | awk '{sub("/.*","",$4); print $4; exit}')"
if [[ -z "$OTHER_IP" ]]; then
  fail "no non-loopback IPv4 address to run the /setup spoof repro from"
fi
spoof() { # spoof <port> <xff> -> status, body in $BODY
  curl -sS -o "$BODY" -w '%{http_code}' -H "X-Forwarded-For: $2" "http://${OTHER_IP}:$1/setup"
}

echo "== Spoofed X-Forwarded-For from a peer not on the allowlist gets 403 (from $OTHER_IP)"
for xff in 127.0.0.1 "1.2.3.4, 127.0.0.1"; do
  status="$(spoof "$PORT" "$xff")"
  [[ "$status" == 403 ]] || fail "non-listed peer with X-Forwarded-For: $xff got $status"
done
grep -qF "$PRISM_LINE" "$BODY" || fail "403 /setup page lacks the SSH-tunnel next step"
grep -qF "<code>keystone-idp user add</code>" "$BODY" || fail "403 /setup page lacks the user add step"
grep -q 'href=' "$BODY" && fail "403 /setup page links somewhere"
echo "ok: 403 with the next-step line; no gateway flag, so no gateway exception either"

echo "== Through an allowlisted proxy, a forwarded 127.0.0.1 still gets 403"
PORT2=$((PORT + 1))
env -u KEYSTONE_DEMO_PASSWORD -u KEYSTONE_SETUP_TRUST_GATEWAY \
  KEYSTONE_TRUST_PROXY=1 KEYSTONE_TRUSTED_PROXIES="127.0.0.1,${OTHER_IP}" \
  ISSUER="http://127.0.0.1:${PORT2}" PORT="$PORT2" DATA_DIR="$DATA_DIR2" \
  USERS_FILE="$DATA_DIR2/users.json" "$IDP_BIN" > "$DATA_DIR2/idp.log" 2>&1 &
PID2="$!"
for _ in $(seq 1 30); do
  curl -fsS "http://127.0.0.1:${PORT2}/healthz" > /dev/null 2>&1 && break
  kill -0 "$PID2" 2>/dev/null || { cat "$DATA_DIR2/idp.log" >&2; fail "allowlisted IdP exited"; }
  sleep 1
done
for xff in 127.0.0.1 "1.2.3.4, 127.0.0.1" "::1"; do
  status="$(spoof "$PORT2" "$xff")"
  [[ "$status" == 403 ]] || fail "allowlisted peer with X-Forwarded-For: $xff got $status"
done
# #104: the loopback peer itself is on the allowlist, so even a request with
# no forwarding headers at all is refused (Tess: TRUST_PROXY bypass).
status="$(curl -sS -o "$BODY" -w '%{http_code}' "http://127.0.0.1:${PORT2}/setup")"
[[ "$status" == 403 ]] || fail "loopback peer on the trusted-proxy allowlist got $status, expected 403"
kill "$PID2" 2>/dev/null || true
wait "$PID2" 2>/dev/null || true
PID2=""
echo "ok: /setup refused for an allowlisted proxy peer, with or without forwarded headers"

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
