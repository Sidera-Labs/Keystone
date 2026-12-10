#!/usr/bin/env bash
# #105: Sophia's /auth flood. 2,000 unauthenticated /auth requests from one
# IP must add at most the per-IP rate-limit allowance of pending sign-in rows,
# and keystone.db (plus its WAL) must grow by less than 1 MB.
#
# IDP_BIN=<keystone-idp executable> scripts/check-auth-flood.sh
# Env: FLOOD_REQUESTS (2000), AUTH_RATE_LIMIT (30, the IdP default),
#      FLOOD_PORT (3105). Starts its own IdP on a scratch data dir.
set -euo pipefail

IDP_BIN="${IDP_BIN:?set IDP_BIN to the keystone-idp executable}"
# Dev defaults so the script runs standalone: an http ISSUER and the demo
# client secret are only accepted in development. A secret set by the caller
# is kept; otherwise a random one is generated. Secret values are never printed.
export KEYSTONE_DEV="${KEYSTONE_DEV:-1}"
if [[ -z "${DEMO_CLIENT_SECRET:-}" ]]; then
  DEMO_CLIENT_SECRET="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
fi
export DEMO_CLIENT_SECRET
# fixtures/users.json has alice without a password_hash, so the IdP also needs
# KEYSTONE_DEMO_PASSWORD to boot.
if [[ -z "${KEYSTONE_DEMO_PASSWORD:-}" ]]; then
  KEYSTONE_DEMO_PASSWORD="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
fi
export KEYSTONE_DEMO_PASSWORD

FLOOD_REQUESTS="${FLOOD_REQUESTS:-2000}"
AUTH_RATE_LIMIT="${AUTH_RATE_LIMIT:-30}"
PORT="${FLOOD_PORT:-3105}"
ISSUER="http://127.0.0.1:${PORT}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="$(mktemp -d)"
PID=""

cleanup() {
  [[ -n "$PID" ]] && kill "$PID" 2>/dev/null || true
  rm -rf "$DATA_DIR"
}
trap cleanup EXIT

if curl -fsS "$ISSUER/healthz" > /dev/null 2>&1; then
  echo "Something is already listening on ${ISSUER}; refusing to start." >&2
  exit 1
fi
ISSUER="$ISSUER" PORT="$PORT" DATA_DIR="$DATA_DIR" \
  USERS_FILE="${USERS_FILE:-$ROOT/fixtures/users.json}" \
  "$IDP_BIN" >> "$DATA_DIR/idp.log" 2>&1 &
PID="$!"
for _ in $(seq 1 30); do
  curl -fsS "$ISSUER/healthz" > /dev/null 2>&1 && break
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "IdP exited during startup" >&2
    cat "$DATA_DIR/idp.log" >&2
    exit 1
  fi
  sleep 1
done

db_bytes() {
  local total=0 f
  for f in "$DATA_DIR/keystone.db" "$DATA_DIR/keystone.db-wal"; do
    [[ -f "$f" ]] && total=$((total + $(stat -c %s "$f")))
  done
  echo "$total"
}

pending_rows() {
  python3 - "$DATA_DIR/keystone.db" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
print(conn.execute("SELECT COUNT(*) FROM oidc_state WHERE kind = 'interaction'").fetchone()[0])
PY
}

AUTH_URL="${ISSUER}/auth?client_id=keystone-demo&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback&response_type=code&scope=openid%20profile%20email&state=flood&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"

before_bytes="$(db_bytes)"
before_rows="$(pending_rows)"
start="$(date +%s)"
declare -A codes=()
for _ in $(seq 1 "$FLOOD_REQUESTS"); do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-redirs 0 "$AUTH_URL" || true)"
  codes[$code]=$(( ${codes[$code]:-0} + 1 ))
done
elapsed=$(( $(date +%s) - start ))
after_bytes="$(db_bytes)"
after_rows="$(pending_rows)"

added=$((after_rows - before_rows))
growth=$((after_bytes - before_bytes))
echo "flood: ${FLOOD_REQUESTS} /auth requests in ${elapsed}s"
for c in "${!codes[@]}"; do echo "  HTTP ${c}: ${codes[$c]}"; done
echo "pending rows: before ${before_rows}, after ${after_rows} (added ${added}; allowance ${AUTH_RATE_LIMIT})"
echo "db bytes: before ${before_bytes}, after ${after_bytes} (growth ${growth})"

fail=0
if (( added > AUTH_RATE_LIMIT )); then
  echo "FAIL: the flood added ${added} pending rows, more than the allowance ${AUTH_RATE_LIMIT}"
  fail=1
fi
if (( growth >= 1024 * 1024 )); then
  echo "FAIL: keystone.db grew by ${growth} bytes (limit 1 MB)"
  fail=1
fi
if (( ${codes[429]:-0} == 0 )); then
  echo "FAIL: no request was answered 429"
  fail=1
fi
if (( fail == 0 )); then
  echo "PASS: /auth flood bounded"
fi
exit "$fail"
