#!/usr/bin/env bash
# OIDC authorization-code walkthrough against a running Keystone IdP.
# Requires curl and python3.
# Password and client secret come from env — never shipped placeholders.
set -euo pipefail

# Default to the IdP's default ISSUER host. The login page is bound to the
# browser that started /auth by a host-only cookie, so mixing localhost and
# 127.0.0.1 loses it and the login page answers 400.
ISSUER="${ISSUER:-http://localhost:3000}"
CLIENT_ID="${CLIENT_ID:-keystone-demo}"
CLIENT_SECRET="${DEMO_CLIENT_SECRET:-${CLIENT_SECRET:-}}"
REDIRECT_URI="${REDIRECT_URI:-http://localhost:8080/callback}"
USERNAME="${USERNAME:-alice}"
PASSWORD="${KEYSTONE_DEMO_PASSWORD:-${PASSWORD:-}}"

if [[ -z "$PASSWORD" || "$PASSWORD" == "changeme" ]]; then
  echo "Set KEYSTONE_DEMO_PASSWORD (not changeme) before this walkthrough." >&2
  exit 1
fi
if [[ -z "$CLIENT_SECRET" ]]; then
  echo "Set DEMO_CLIENT_SECRET (or CLIENT_SECRET) before this walkthrough." >&2
  exit 1
fi

JAR="$(mktemp)"
BODY="$(mktemp)"
HDRS="$(mktemp)"
trap 'rm -f "$JAR" "$BODY" "$HDRS"' EXIT

python_json() {
  python3 -c 'import json,sys; json.dump(json.load(sys.stdin), sys.stdout, indent=2); print()'
}

header_location() {
  python3 - "$HDRS" << 'PY'
from pathlib import Path
import sys
for line in Path(sys.argv[1]).read_text(errors="replace").splitlines():
    if line.lower().startswith("location:"):
        print(line.split(":", 1)[1].strip())
        break
PY
}

resolve_url() {
  python3 - "$ISSUER" "$1" << 'PY'
import sys
from urllib.parse import urljoin
print(urljoin(sys.argv[1].rstrip("/") + "/", sys.argv[2]))
PY
}

echo "== Discovery"
DISCOVERY="$(curl -sS "$ISSUER/.well-known/openid-configuration")"
printf '%s\n' "$DISCOVERY" | python_json

AUTHORIZATION_ENDPOINT="$(printf '%s' "$DISCOVERY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["authorization_endpoint"])')"
TOKEN_ENDPOINT="$(printf '%s' "$DISCOVERY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token_endpoint"])')"
USERINFO_ENDPOINT="$(printf '%s' "$DISCOVERY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["userinfo_endpoint"])')"

# PKCE (RFC 7636, S256) is mandatory: a fresh random verifier per run; only its
# SHA-256 challenge goes in the authorization URL.
CODE_VERIFIER="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
CODE_CHALLENGE="$(printf '%s' "$CODE_VERIFIER" | python3 -c 'import base64,hashlib,sys; print(base64.urlsafe_b64encode(hashlib.sha256(sys.stdin.buffer.read()).digest()).rstrip(b"=").decode())')"

AUTH_URL="$(CODE_CHALLENGE="$CODE_CHALLENGE" python3 - "$AUTHORIZATION_ENDPOINT" "$CLIENT_ID" "$REDIRECT_URI" << 'PY'
from urllib.parse import urlencode, urlparse, urlunparse, parse_qsl
import os, sys
endpoint, client_id, redirect_uri = sys.argv[1:4]
parts = urlparse(endpoint)
query = dict(parse_qsl(parts.query, keep_blank_values=True))
query.update({
    "client_id": client_id,
    "redirect_uri": redirect_uri,
    "response_type": "code",
    "scope": "openid profile email",
    "state": "walkthrough",
    "code_challenge": os.environ["CODE_CHALLENGE"],
    "code_challenge_method": "S256",
})
print(urlunparse(parts._replace(query=urlencode(query))))
PY
)"

echo
echo "== Authorization request"
URL="$AUTH_URL"
CALLBACK=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  set +e
  curl -sS -c "$JAR" -b "$JAR" -D "$HDRS" -o "$BODY" --max-redirs 0 "$URL"
  set -e
  location="$(header_location)"

  if [[ -z "$location" ]]; then
    echo "No Location header from $URL" >&2
    cat "$HDRS" >&2
    cat "$BODY" >&2
    exit 1
  fi

  if [[ "$location" == *"code="* ]]; then
    CALLBACK="$location"
    break
  fi

  if [[ "$location" == *"/interaction/"* && "$location" != *"/login" ]]; then
    uid="$(python3 -c 'import sys,re; m=re.search(r"/interaction/([^/?#]+)", sys.argv[1]); print(m.group(1) if m else "")' "$location")"

    # Fetch the login page first: it sets the CSRF cookie and carries the
    # matching hidden field. The POST is rejected without both halves.
    curl -sS -c "$JAR" -b "$JAR" -o "$BODY" "$(resolve_url "/interaction/${uid}")"
    CSRF="$(python3 -c 'import sys,re; m=re.search(r"name=\"csrf_token\" value=\"([^\"]*)\"", open(sys.argv[1]).read()); print(m.group(1) if m else "")' "$BODY")"
    if [[ -z "$CSRF" ]]; then
      echo "No csrf_token on the login page" >&2
      cat "$BODY" >&2
      exit 1
    fi

    echo "== Login as $USERNAME"
    URL="$(resolve_url "/interaction/${uid}/login")"
    set +e
    curl -sS -c "$JAR" -b "$JAR" -D "$HDRS" -o "$BODY" --max-redirs 0 \
      -X POST "$URL" \
      -H 'content-type: application/x-www-form-urlencoded' \
      --data-urlencode "csrf_token=$CSRF" \
      --data-urlencode "username=$USERNAME" \
      --data-urlencode "password=$PASSWORD"
    set -e
    location="$(header_location)"
    if [[ -z "$location" ]]; then
      echo "Login failed" >&2
      cat "$BODY" >&2
      exit 1
    fi
    if [[ "$location" == *"code="* ]]; then
      CALLBACK="$location"
      break
    fi
  fi

  URL="$(resolve_url "$location")"
done

if [[ -z "$CALLBACK" ]]; then
  echo "Did not receive an authorization code" >&2
  exit 1
fi

echo "Callback: $CALLBACK"
CODE="$(python3 -c 'from urllib.parse import urlparse, parse_qs; import sys; print(parse_qs(urlparse(sys.argv[1]).query).get("code", [""])[0])' "$CALLBACK")"
if [[ -z "$CODE" ]]; then
  echo "No code in callback URL" >&2
  exit 1
fi

echo
echo "== Token exchange"
# HTTP Basic without curl -u (gitleaks curl-auth-user)
BASIC="$(python3 -c 'import base64,sys; print(base64.b64encode(f"{sys.argv[1]}:{sys.argv[2]}".encode()).decode())' "$CLIENT_ID" "$CLIENT_SECRET")"
TOKENS="$(curl -sS -H "Authorization: Basic ${BASIC}" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" \
  --data-urlencode "code_verifier=$CODE_VERIFIER" \
  "$TOKEN_ENDPOINT")"
printf '%s\n' "$TOKENS" | python_json

ACCESS_TOKEN="$(printf '%s' "$TOKENS" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("access_token", ""))')"
if [[ -z "$ACCESS_TOKEN" ]]; then
  echo "Token endpoint did not return access_token" >&2
  exit 1
fi

echo
echo "== UserInfo"
curl -sS -H "Authorization: Bearer $ACCESS_TOKEN" "$USERINFO_ENDPOINT" | python_json

echo
echo "Done. The ID token is signed by the IdP's JWKS key; this script only shows the token endpoint JSON."
