#!/usr/bin/env bash
# Regression check: a signed-in session must survive an IdP restart.
#
# Runs its own IdP on a spare port with a scratch data dir, so it does not
# disturb an instance another check is using. The JS IdP by default; set
# IDP_BIN to an IdP executable (e.g. the Rust build) to check that instead.
set -euo pipefail

PORT="${PERSISTENCE_PORT:-3100}"
ISSUER="http://127.0.0.1:${PORT}"
CLIENT_ID="${CLIENT_ID:-keystone-demo}"
REDIRECT_URI="${REDIRECT_URI:-http://localhost:8080/callback}"
USERNAME="${USERNAME:-michael}"
PASSWORD="${KEYSTONE_DEMO_PASSWORD:-}"

if [[ -z "$PASSWORD" ]]; then
  echo "Set KEYSTONE_DEMO_PASSWORD before this check." >&2
  exit 1
fi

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

start_idp() {
  # Refuse to start on top of something already serving: otherwise the new
  # process fails to bind, the old one keeps answering, and a "restart" that
  # never happened looks like a pass.
  if curl -fsS "$ISSUER/healthz" > /dev/null 2>&1; then
    echo "Something is already listening on ${ISSUER}; refusing to start." >&2
    exit 1
  fi
  # Start node as a simple command so $! is the server's own pid. Wrapping it
  # in `cd x && node ...` makes $! the subshell's, and killing that leaves the
  # server orphaned but still listening.
  if [[ -n "${IDP_BIN:-}" ]]; then
    ISSUER="$ISSUER" PORT="$PORT" DATA_DIR="$DATA_DIR" \
      USERS_FILE="${USERS_FILE:-$ROOT/idp/config/users.json}" \
      "$IDP_BIN" > "$DATA_DIR/idp.log" 2>&1 &
  else
    ISSUER="$ISSUER" PORT="$PORT" DATA_DIR="$DATA_DIR" \
      node "$ROOT/idp/src/index.js" > "$DATA_DIR/idp.log" 2>&1 &
  fi
  PID="$!"
  for _ in $(seq 1 30); do
    if curl -fsS "$ISSUER/healthz" > /dev/null 2>&1; then return 0; fi
    if ! kill -0 "$PID" 2>/dev/null; then
      echo "IdP exited during startup" >&2
      cat "$DATA_DIR/idp.log" >&2
      exit 1
    fi
    sleep 1
  done
  echo "IdP did not become healthy" >&2
  cat "$DATA_DIR/idp.log" >&2
  exit 1
}

# Stops the IdP and does not return until the port is actually dead.
stop_idp() {
  [[ -z "$PID" ]] && return 0
  kill "$PID" 2>/dev/null || true
  for _ in $(seq 1 20); do
    if ! curl -fsS "$ISSUER/healthz" > /dev/null 2>&1; then PID=""; return 0; fi
    sleep 1
  done
  kill -9 "$PID" 2>/dev/null || true
  sleep 2
  if curl -fsS "$ISSUER/healthz" > /dev/null 2>&1; then
    echo "IdP still serving after kill; cannot prove a real restart" >&2
    exit 1
  fi
  PID=""
}

authorize() {
  curl -sS -c "$JAR" -b "$JAR" -D "$HDRS" -o /dev/null --max-redirs 0 \
    "${ISSUER}/auth?client_id=${CLIENT_ID}&redirect_uri=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$REDIRECT_URI")&response_type=code&scope=openid%20profile%20email&state=$1" || true
  python3 - "$HDRS" <<'PY'
from pathlib import Path
import sys
for line in Path(sys.argv[1]).read_text(errors="replace").splitlines():
    if line.lower().startswith("location:"):
        print(line.split(":", 1)[1].strip())
        break
PY
}

echo "== Start IdP"
start_idp

echo "== Sign in"
LOCATION="$(authorize first)"
UID_VALUE="$(printf '%s' "$LOCATION" | sed 's|.*/interaction/||; s|[/?].*||')"
if [[ -z "$UID_VALUE" || "$LOCATION" != *"/interaction/"* ]]; then
  echo "Expected an interaction redirect, got: $LOCATION" >&2
  exit 1
fi
curl -sS -c "$JAR" -b "$JAR" -o "$BODY" "${ISSUER}/interaction/${UID_VALUE}"
CSRF="$(python3 -c 'import sys,re; m=re.search(r"name=\"csrf_token\" value=\"([^\"]*)\"", open(sys.argv[1]).read()); print(m.group(1) if m else "")' "$BODY")"
curl -sS -c "$JAR" -b "$JAR" -D "$HDRS" -o /dev/null --max-redirs 0 \
  -X POST "${ISSUER}/interaction/${UID_VALUE}/login" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode "csrf_token=${CSRF}" \
  --data-urlencode "username=${USERNAME}" \
  --data-urlencode "password=${PASSWORD}"

# The session cookie is only issued once the provider resumes at /auth and
# finishes the request, so follow the chain to the authorization code.
NEXT="$(python3 - "$HDRS" <<'PY_INNER'
from pathlib import Path
import sys
for line in Path(sys.argv[1]).read_text(errors="replace").splitlines():
    if line.lower().startswith("location:"):
        print(line.split(":", 1)[1].strip())
        break
PY_INNER
)"
GOT_CODE=0
for _ in 1 2 3 4 5; do
  [[ -z "$NEXT" ]] && break
  if [[ "$NEXT" == *"code="* ]]; then GOT_CODE=1; break; fi
  case "$NEXT" in
    http*) URL="$NEXT" ;;
    *) URL="${ISSUER}${NEXT}" ;;
  esac
  curl -sS -c "$JAR" -b "$JAR" -D "$HDRS" -o /dev/null --max-redirs 0 "$URL" || true
  NEXT="$(python3 - "$HDRS" <<'PY_INNER'
from pathlib import Path
import sys
for line in Path(sys.argv[1]).read_text(errors="replace").splitlines():
    if line.lower().startswith("location:"):
        print(line.split(":", 1)[1].strip())
        break
PY_INNER
)"
done
if [[ "$GOT_CODE" -ne 1 ]]; then
  echo "Sign-in did not reach an authorization code; cannot test persistence." >&2
  exit 1
fi

echo "== Restart IdP"
stop_idp
start_idp

echo "== Re-authorize with the same cookies"
AFTER="$(authorize second)"
case "$AFTER" in
  *code=*)
    echo "PASS: the session survived the restart, no fresh login needed"
    ;;
  *"/interaction/"*)
    echo "FAIL: the session was lost across the restart (login prompted again)" >&2
    exit 1
    ;;
  *)
    echo "FAIL: unexpected redirect after restart: $AFTER" >&2
    exit 1
    ;;
esac
