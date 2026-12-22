#!/usr/bin/env bash
# Regression check: repeated failed logins must be locked out, not answered
# with an unlimited stream of 401s.
#
# Without IDP_BIN it hammers an already-running IdP at $ISSUER.
#
# With IDP_BIN set to the keystone-idp executable, it runs its own IdP on a
# spare port with a scratch data dir (like check-persistence.sh), and also
# restarts it after the lockout: the lockout must survive the restart (#59).
set -euo pipefail

CLIENT_ID="${CLIENT_ID:-keystone-demo}"
REDIRECT_URI="${REDIRECT_URI:-http://localhost:8080/callback}"
USERNAME="${THROTTLE_USERNAME:-throttle-probe}"
ATTEMPTS="${ATTEMPTS:-12}"
IDP_BIN="${IDP_BIN:-}"

if [[ -n "$IDP_BIN" ]]; then
  PORT="${THROTTLE_PORT:-3101}"
  ISSUER="http://127.0.0.1:${PORT}"
else
  ISSUER="${ISSUER:-http://127.0.0.1:3000}"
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
  # Refuse to start on top of something already serving: a "restart" that
  # never happened would look like a pass.
  if curl -fsS "$ISSUER/healthz" > /dev/null 2>&1; then
    echo "Something is already listening on ${ISSUER}; refusing to start." >&2
    exit 1
  fi
  # A simple command, so $! is the server's own pid.
  ISSUER="$ISSUER" PORT="$PORT" DATA_DIR="$DATA_DIR" \
    USERS_FILE="${USERS_FILE:-$ROOT/fixtures/users.json}" \
    "$IDP_BIN" >> "$DATA_DIR/idp.log" 2>&1 &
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

scrape_csrf() {
  python3 -c 'import sys,re; m=re.search(r"name=\"csrf_token\" value=\"([^\"]*)\"", open(sys.argv[1]).read()); print(m.group(1) if m else "")' "$1"
}

# Starts an interaction and loads its login form: sets UID_VALUE and CSRF.
open_login_form() {
  local auth_url
  auth_url="${ISSUER}/auth?client_id=${CLIENT_ID}&redirect_uri=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$REDIRECT_URI")&response_type=code&scope=openid%20profile%20email&state=throttle&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
  curl -sS -c "$JAR" -b "$JAR" -D "$HDRS" -o /dev/null --max-redirs 0 "$auth_url" || true
  UID_VALUE="$(python3 - "$HDRS" <<'PY'
from pathlib import Path
import re, sys
for line in Path(sys.argv[1]).read_text(errors="replace").splitlines():
    if line.lower().startswith("location:"):
        m = re.search(r"/interaction/([^/?#\s]+)", line)
        print(m.group(1) if m else "")
        break
PY
)"
  if [[ -z "$UID_VALUE" ]]; then
    echo "Could not start an interaction" >&2
    cat "$HDRS" >&2
    exit 1
  fi
  curl -sS -c "$JAR" -b "$JAR" -o "$BODY" "${ISSUER}/interaction/${UID_VALUE}"
  CSRF="$(scrape_csrf "$BODY")"
  if [[ -z "$CSRF" ]]; then
    echo "Login page carried no csrf_token" >&2
    exit 1
  fi
}

# One bad-password POST; prints the status code.
attempt() {
  curl -sS -c "$JAR" -b "$JAR" -D "$HDRS" -o "$BODY" -w '%{http_code}' \
    -X POST "${ISSUER}/interaction/${UID_VALUE}/login" \
    -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode "csrf_token=${CSRF}" \
    --data-urlencode "username=${USERNAME}" \
    --data-urlencode "password=wrong-$1"
}

require_retry_after() {
  if ! grep -qi '^retry-after:' "$HDRS"; then
    echo "429 without a Retry-After header" >&2
    exit 1
  fi
}

if [[ -n "$IDP_BIN" ]]; then
  if [[ ! -x "$IDP_BIN" ]]; then
    echo "IDP_BIN is not an executable: $IDP_BIN" >&2
    exit 1
  fi
  # Say which build is under test: a stale or wrong IDP_BIN (one built before
  # the throttle was persisted) fails the restart step below with a 401.
  echo "== IdP binary: $IDP_BIN"
  echo "   built $(date -r "$IDP_BIN" '+%Y-%m-%d %H:%M:%S %Z'), sha256 $(sha256sum "$IDP_BIN" | cut -c1-12)"
  echo "== Start IdP (${ISSUER})"
  start_idp
fi

open_login_form
echo "Hammering ${ATTEMPTS} bad passwords as '${USERNAME}'..."
saw_429=0
codes=""
for i in $(seq 1 "$ATTEMPTS"); do
  code="$(attempt "$i")"
  codes="${codes}${code} "
  if [[ "$code" == "429" ]]; then
    saw_429=1
    require_retry_after
    break
  fi
  # The token rotates on every re-render; a real client reads the new one.
  CSRF="$(scrape_csrf "$BODY")"
  if [[ -z "$CSRF" ]]; then
    echo "No csrf_token on the re-rendered form (attempt ${i}, status ${code})" >&2
    exit 1
  fi
done

echo "status sequence: ${codes}"
if [[ "$saw_429" -ne 1 ]]; then
  echo "FAIL: ${ATTEMPTS} failed logins never produced a 429 lockout" >&2
  exit 1
fi
echo "PASS: brute-force run was locked out with 429 + Retry-After"

[[ -z "$IDP_BIN" ]] && exit 0

# Before restarting, prove the lock is on disk. Without this a binary that
# keeps the throttle in memory only shows up as a puzzling 401 later.
python3 - "$DATA_DIR/keystone.db" "$USERNAME" <<'PY' || exit 1
import sqlite3, sys, time
db, user = sys.argv[1], sys.argv[2].lower()[:64]
conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
has_table = conn.execute(
    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='login_throttle'"
).fetchone()
if not has_table:
    sys.exit("FAIL: keystone.db has no login_throttle table: IDP_BIN keeps the "
             "throttle in memory (stale or wrong build?)")
now = int(time.time() * 1000)
import re
rows = conn.execute("SELECT key, locked_until FROM login_throttle").fetchall()
if not rows:
    sys.exit("FAIL: login_throttle is empty before the restart")
for k, _ in rows:
    if not re.fullmatch(r"h1:[0-9a-f]{64}", k):
        sys.exit(f"FAIL: login_throttle key is not hashed: {k!r}")
    if user in k.lower() or "127.0.0.1" in k:
        sys.exit(f"FAIL: plaintext ip/username leaked into login_throttle key: {k!r}")
live = [r for r in rows if r[1] and r[1] > now]
if not live:
    sys.exit("FAIL: no live lock in keystone.db before the restart")
print(f"hashed lock is on disk ({len(live)} live row(s), max {(max(r[1] for r in live) - now) // 1000}s more)")
PY

echo "== Restart IdP"
stop_idp
start_idp

echo "== One more attempt after the restart, from a fresh login form"
open_login_form
code="$(attempt after-restart)"
if [[ "$code" != "429" ]]; then
  echo "FAIL: the lockout was forgotten across the restart (got ${code}, want 429)" >&2
  echo "--- IdP log" >&2
  tail -n 40 "$DATA_DIR/idp.log" >&2 || true
  exit 1
fi
require_retry_after
echo "PASS: the lockout survived the IdP restart"
