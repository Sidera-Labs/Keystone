#!/usr/bin/env bash
# Regression check: repeated failed logins must be locked out, not answered
# with an unlimited stream of 401s. Runs against an already-running IdP.
set -euo pipefail

ISSUER="${ISSUER:-http://127.0.0.1:3000}"
CLIENT_ID="${CLIENT_ID:-keystone-demo}"
REDIRECT_URI="${REDIRECT_URI:-http://localhost:8080/callback}"
USERNAME="${THROTTLE_USERNAME:-throttle-probe}"
ATTEMPTS="${ATTEMPTS:-12}"

JAR="$(mktemp)"
BODY="$(mktemp)"
HDRS="$(mktemp)"
trap 'rm -f "$JAR" "$BODY" "$HDRS"' EXIT

scrape_csrf() {
  python3 -c 'import sys,re; m=re.search(r"name=\"csrf_token\" value=\"([^\"]*)\"", open(sys.argv[1]).read()); print(m.group(1) if m else "")' "$1"
}

AUTH_URL="${ISSUER}/auth?client_id=${CLIENT_ID}&redirect_uri=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$REDIRECT_URI")&response_type=code&scope=openid%20profile%20email&state=throttle"

curl -sS -c "$JAR" -b "$JAR" -D "$HDRS" -o /dev/null --max-redirs 0 "$AUTH_URL" || true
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

echo "Hammering ${ATTEMPTS} bad passwords as '${USERNAME}'..."
saw_429=0
codes=""
for i in $(seq 1 "$ATTEMPTS"); do
  code="$(curl -sS -c "$JAR" -b "$JAR" -D "$HDRS" -o "$BODY" -w '%{http_code}' \
    -X POST "${ISSUER}/interaction/${UID_VALUE}/login" \
    -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode "csrf_token=${CSRF}" \
    --data-urlencode "username=${USERNAME}" \
    --data-urlencode "password=wrong-${i}")"
  codes="${codes}${code} "
  if [[ "$code" == "429" ]]; then
    saw_429=1
    if ! grep -qi '^retry-after:' "$HDRS"; then
      echo "429 without a Retry-After header" >&2
      exit 1
    fi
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
