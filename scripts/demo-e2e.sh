#!/usr/bin/env bash
# End-to-end check with the real demo app (openid-client, PKCE) in front of an
# already-running IdP — JS or Rust. Drives a browser-like cookie jar through:
#   sign in → claims shown → SSO on a second sign-in → RP-initiated logout
#   with confirmation → claims gone → IdP session gone.
# Requires curl only. Password comes from env — never a shipped placeholder.
# Needs a running IdP and demo app. Required: KEYSTONE_DEMO_PASSWORD.
# Optional with defaults: ISSUER, DEMO_URL, KEYSTONE_USERNAME, EXPECT_SUB.
# IDP_INTERNAL_URL is not required on this local loopback path (#89).
set -euo pipefail

ISSUER="${ISSUER:-http://localhost:3000}"
DEMO_URL="${DEMO_URL:-http://localhost:8080}"
# Not USERNAME: Windows always sets that to the OS account name.
USERNAME="${KEYSTONE_USERNAME:-alice}"
PASSWORD="${KEYSTONE_DEMO_PASSWORD:-${PASSWORD:-}}"
EXPECT_SUB="${EXPECT_SUB:-usr_alice}"

if [[ -z "$PASSWORD" || "$PASSWORD" == "changeme" ]]; then
  echo "Set KEYSTONE_DEMO_PASSWORD (not changeme) before this check." >&2
  exit 1
fi

JAR="$(mktemp)"
BODY="$(mktemp)"
HDRS="$(mktemp)"
trap 'rm -f "$JAR" "$BODY" "$HDRS"' EXIT

# One request, no redirect following; status and Location read from $HDRS.
hop() { curl -sS -c "$JAR" -b "$JAR" -D "$HDRS" -o "$BODY" --max-redirs 0 "$@"; }
status() { head -1 "$HDRS" | cut -d' ' -f2; }
location() { grep -i '^location:' "$HDRS" | head -1 | cut -d' ' -f2- | tr -d '\r'; }
absolute() { if [[ "$1" == http* ]]; then echo "$1"; else echo "${ISSUER%/}$1"; fi; }
field() { grep -o "name=\"$1\" value=\"[^\"]*\"" "$BODY" | head -1 | sed 's/.*value="//; s/"$//'; }
ok() { echo "ok: $*"; }
fail() {
  echo "FAIL: $*" >&2
  echo "--- last response ($(status))" >&2
  head -c 800 "$BODY" >&2
  echo >&2
  exit 1
}

# Follow redirects that stay on the IdP (oidc-provider resumes through
# /auth/<uid>); stop at the login page or at anything leaving the IdP.
# Prints where we stopped.
follow_idp() {
  local next="$1"
  for _ in 1 2 3 4 5 6 7 8; do
    if [[ "$next" == */interaction/* || ( "$next" == http* && "$next" != "${ISSUER%/}"* ) ]]; then
      echo "$next"
      return
    fi
    hop "$(absolute "$next")"
    next="$(location)"
    [[ -n "$next" ]] || fail "IdP stopped redirecting at $(status)"
  done
  fail "too many redirects at the IdP"
}

# demo /login → IdP /auth; prints where the IdP sent us.
start_sign_in() {
  hop "$DEMO_URL/login"
  local auth
  auth="$(location)"
  [[ -n "$auth" ]] || fail "demo /login did not redirect"
  follow_idp "$auth"
}

# Wait for both from this side, so a stack that is still starting is not
# reported as a failed sign-in.
for url in "${ISSUER%/}/healthz" "${DEMO_URL%/}/healthz"; do
  for _ in $(seq 1 30); do
    curl -fsS "$url" > /dev/null 2>&1 && break
    sleep 1
  done
  curl -fsS "$url" > /dev/null 2>&1 || fail "$url is not answering"
done

echo "== Sign in through the demo app"
next="$(start_sign_in)"
[[ "$next" == */interaction/* ]] || fail "expected the login page, got: $next"
hop "$(absolute "$next")"
csrf="$(field csrf_token)"
[[ -n "$csrf" ]] || fail "login page carried no csrf_token"
hop -X POST "$(absolute "$next")/login" \
  --data-urlencode "csrf_token=$csrf" \
  --data-urlencode "username=$USERNAME" \
  --data-urlencode "password=$PASSWORD"
[[ "$(status)" == 30* ]] || fail "sign-in as $USERNAME was refused"
callback="$(follow_idp "$(location)")"
[[ "$callback" == *code=* ]] || fail "sign-in did not return a code: $callback"
hop "$callback"
[[ "$(status)" == 30* ]] || fail "demo callback failed"
hop "$DEMO_URL/"
grep -q "$EXPECT_SUB" "$BODY" || fail "demo / does not show the signed-in claims"
ok "demo shows claims for $EXPECT_SUB"

echo "== Second sign-in reuses the IdP session (SSO)"
next="$(start_sign_in)"
[[ "$next" == *code=* ]] || fail "expected a code without the form, got: $next"
hop "$next"
ok "no login form the second time"

echo "== Log out through the demo app"
hop "$DEMO_URL/logout"
end_session="$(location)"
[[ "$end_session" == */session/end* ]] || fail "demo /logout did not go to end_session: $end_session"
hop "$(absolute "$end_session")"
[[ "$(status)" == 200 ]] || fail "end_session did not show a confirmation"
xsrf="$(field xsrf)"
[[ -n "$xsrf" ]] || fail "logout page carried no xsrf"
hop -X POST "$(absolute /session/end/confirm)" \
  --data-urlencode "xsrf=$xsrf" \
  --data-urlencode "logout=yes"
back="$(follow_idp "$(location)")"
[[ "$back" == "$DEMO_URL"* ]] || fail "logout did not return to the demo app: $back"
hop "$back"
if grep -q "$EXPECT_SUB" "$BODY"; then fail "demo still shows claims after logout"; fi
ok "demo session cleared"

next="$(start_sign_in)"
[[ "$next" == */interaction/* ]] || fail "IdP session survived logout: $next"
ok "IdP session ended; sign-in asks for credentials again"

echo "Done."
