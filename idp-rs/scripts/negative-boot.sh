#!/usr/bin/env bash
# Negative boot cases for #18 — expect non-zero exit and no listen.
set -euo pipefail
cd "$(dirname "$0")/.."

run_expect_fail() {
  local name="$1"
  local expected="$2"
  shift 2
  echo "== negative boot: $name =="
  set +e
  # Short timeout: must fail before bind; if it hangs listening, we fail the check.
  output=$(timeout 5s env "$@" "$binary" 2>&1)
  status=$?
  set -e
  if [[ "$status" -eq 0 ]]; then
    echo "expected failure for $name, got success" >&2
    echo "$output" >&2
    exit 1
  fi
  if [[ "$status" -eq 124 ]]; then
    echo "timed out (likely bound a socket) for $name" >&2
    echo "$output" >&2
    exit 1
  fi
  if ! grep -qi "boot refused" <<<"$output"; then
    echo "missing clear boot error for $name" >&2
    echo "$output" >&2
    exit 1
  fi
  if ! grep -qF "$expected" <<<"$output"; then
    echo "wrong refusal reason for $name (expected $expected)" >&2
    echo "$output" >&2
    exit 1
  fi
  echo "ok: exited $status with boot refused ($expected)"
}

run_expect_listen() {
  local name="$1"
  shift
  echo "== boots: $name =="
  local port log pid i
  port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
  log=$(mktemp)
  env "$@" PORT="$port" "$binary" >"$log" 2>&1 &
  pid=$!
  for i in $(seq 1 40); do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "exited before listen for $name" >&2
      cat "$log" >&2
      rm -f "$log"
      exit 1
    fi
    if curl -fsS "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      rm -f "$log"
      echo "ok: listened with a valid allowlist"
      return 0
    fi
    sleep 0.2
  done
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  echo "did not become healthy for $name" >&2
  cat "$log" >&2
  rm -f "$log"
  exit 1
}

# Build once
cargo build -q -p keystone-idp
binary="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug/keystone-idp"
# Isolate generated keys/state from the operator and other test runs.
boot_dir=$(mktemp -d)
trap 'rm -rf "$boot_dir"' EXIT
export DATA_DIR="$boot_dir"
export USERS_FILE="$boot_dir/users.json"
strong_secret=0123456789abcdef0123456789abcdef
strong_password=correct-horse-production-password-42

# Production cases need an https ISSUER (#106); the http cases below set their own.
export ISSUER=https://idp.example.test
export PORT=3999

# The demo password is optional (first-run setup needs none), but a user
# without its own password_hash cannot boot without it.
run_expect_fail "empty demo password with a user that needs it" "users:" \
  KEYSTONE_DEMO_PASSWORD= USERS_FILE=../fixtures/users.json \
  DEMO_CLIENT_SECRET="$strong_secret" KEYSTONE_DEV=0

run_expect_fail "denylisted demo password" "KEYSTONE_DEMO_PASSWORD" \
  KEYSTONE_DEMO_PASSWORD=changeme DEMO_CLIENT_SECRET="$strong_secret" KEYSTONE_DEV=0

run_expect_fail "missing client secret" "DEMO_CLIENT_SECRET is required" \
  KEYSTONE_DEMO_PASSWORD="$strong_password" DEMO_CLIENT_SECRET= KEYSTONE_DEV=0

run_expect_fail "placeholder client secret outside KEYSTONE_DEV" "shipped placeholder" \
  KEYSTONE_DEMO_PASSWORD="$strong_password" DEMO_CLIENT_SECRET=local-demo-secret KEYSTONE_DEV=0

run_expect_fail "unset KEYSTONE_DEV rejects known secret" "shipped placeholder" \
  -u KEYSTONE_DEV KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET=local-demo-secret

run_expect_fail "empty KEYSTONE_DEV rejects known secret" "shipped placeholder" \
  KEYSTONE_DEV= KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET=local-demo-secret

run_expect_fail "unset KEYSTONE_DEV rejects short client secret" "DEMO_CLIENT_SECRET is weak" \
  -u KEYSTONE_DEV KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET=short-secret

run_expect_fail "empty KEYSTONE_DEV rejects short client secret" "DEMO_CLIENT_SECRET is weak" \
  KEYSTONE_DEV= KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET=short-secret

run_expect_fail "unset KEYSTONE_DEV rejects low-diversity client secret" "DEMO_CLIENT_SECRET is weak" \
  -u KEYSTONE_DEV KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

run_expect_fail "short production client secret" "DEMO_CLIENT_SECRET is weak" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET=short-secret

run_expect_fail "short production demo password" "KEYSTONE_DEMO_PASSWORD is weak" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD=short-password DEMO_CLIENT_SECRET="$strong_secret"

# #84: forwarded headers need an explicit allowlist, in production and dev.
run_expect_fail "TRUST_PROXY without an allowlist (production)" "KEYSTONE_TRUST_PROXY is set without KEYSTONE_TRUSTED_PROXIES" \
  -u KEYSTONE_TRUSTED_PROXIES KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= \
  DEMO_CLIENT_SECRET="$strong_secret" KEYSTONE_TRUST_PROXY=1

run_expect_fail "TRUST_PROXY with an empty allowlist (production)" "KEYSTONE_TRUST_PROXY is set without KEYSTONE_TRUSTED_PROXIES" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  KEYSTONE_TRUST_PROXY=1 KEYSTONE_TRUSTED_PROXIES=" , "

run_expect_fail "TRUST_PROXY without an allowlist (dev)" "KEYSTONE_TRUST_PROXY is set without KEYSTONE_TRUSTED_PROXIES" \
  -u KEYSTONE_TRUSTED_PROXIES KEYSTONE_DEV=1 KEYSTONE_DEMO_PASSWORD= \
  DEMO_CLIENT_SECRET=local-demo-secret KEYSTONE_TRUST_PROXY=1

run_expect_fail "allowlist that trusts every address" "trusts every address" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  KEYSTONE_TRUST_PROXY=1 KEYSTONE_TRUSTED_PROXIES=0.0.0.0/0

run_expect_fail "malformed allowlist entry" "KEYSTONE_TRUSTED_PROXIES:" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  KEYSTONE_TRUST_PROXY=1 KEYSTONE_TRUSTED_PROXIES=caddy

# #90: a /1 split covers the whole family without a literal /0.
run_expect_fail "IPv4 /1 split covers every address" '`0.0.0.0/1` is broader than /8 (IPv4)' \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  KEYSTONE_TRUST_PROXY=1 KEYSTONE_TRUSTED_PROXIES='0.0.0.0/1,128.0.0.0/1'

run_expect_fail "IPv6 /1 split covers every address" '`::/1` is broader than /32 (IPv6)' \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  KEYSTONE_TRUST_PROXY=1 KEYSTONE_TRUSTED_PROXIES='::/1,8000::/1'

run_expect_fail "mapped IPv6 range broader than IPv4 /8" '`::ffff:0:0/97` is broader than /8 (IPv4)' \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  KEYSTONE_TRUST_PROXY=1 KEYSTONE_TRUSTED_PROXIES='::ffff:0:0/97'

# A legitimate list (compose address plus RFC1918 /8) must still boot.
all_ipv4_slash8=$(seq -s, 0 255 | sed 's/\([0-9]\+\)/\1.0.0.0\/8/g')
run_expect_fail "256 x IPv4 /8 entries cover every IPv4 address" 'allowlist covers every IPv4 address' \
  KEYSTONE_TRUST_PROXY=1 KEYSTONE_TRUSTED_PROXIES="$all_ipv4_slash8"

mapped_ipv4_slash8=$(seq -s, 0 254 | sed 's/\([0-9]\+\)/\1.0.0.0\/8/g'),::ffff:255.0.0.0/104
run_expect_fail "IPv4 /8 + mapped ::ffff:/104 cover every IPv4 address" 'allowlist covers every IPv4 address' \
  KEYSTONE_TRUST_PROXY=1 KEYSTONE_TRUSTED_PROXIES="$mapped_ipv4_slash8"

run_expect_listen "compose address and 10.0.0.0/8 still boot" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  KEYSTONE_TRUST_PROXY=1 KEYSTONE_TRUSTED_PROXIES='172.30.84.2,10.0.0.0/8'

# #85: HSTS max-age must be whole seconds.
run_expect_fail "invalid KEYSTONE_HSTS_MAX_AGE" "KEYSTONE_HSTS_MAX_AGE must be a whole number of seconds" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  KEYSTONE_HSTS_MAX_AGE=1year

# #105: the /auth limits must be whole numbers of 1 or more.
run_expect_fail "invalid KEYSTONE_AUTH_RATE_LIMIT" "KEYSTONE_AUTH_RATE_LIMIT must be a whole number from 1" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  KEYSTONE_AUTH_RATE_LIMIT=0

run_expect_fail "zero KEYSTONE_SESSION_IDLE_SECS" "KEYSTONE_SESSION_IDLE_SECS must be a whole number from 1" \
  KEYSTONE_SESSION_IDLE_SECS=0

run_expect_fail "invalid KEYSTONE_SESSION_IDLE_SECS" "KEYSTONE_SESSION_IDLE_SECS must be a whole number from 1" \
  KEYSTONE_SESSION_IDLE_SECS=8h

run_expect_fail "invalid KEYSTONE_INTERACTION_TTL_SECS" "KEYSTONE_INTERACTION_TTL_SECS must be a whole number from 1" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  KEYSTONE_INTERACTION_TTL_SECS=ten

# #106: production refuses a plain-http ISSUER; dev still allows loopback http.
run_expect_fail "production with an http ISSUER" "ISSUER must be an https:// URL with a host" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  ISSUER=http://example.com

run_expect_fail "production with an uppercase HTTP:// ISSUER" "ISSUER must be an https:// URL with a host" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  ISSUER=HTTP://example.com

run_expect_fail "unset KEYSTONE_DEV with an http ISSUER" "ISSUER must be an https:// URL with a host" \
  -u KEYSTONE_DEV KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  ISSUER=http://localhost:3000

run_expect_fail "production with an uppercase HTTPS:// ISSUER" "ISSUER must be an https:// URL with a host" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  ISSUER=HTTPS://idp.example.test

run_expect_fail "production with a leading space before https://" "ISSUER must be an https:// URL with a host" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  ISSUER=' https://idp.example.test'

run_expect_fail "production with a bare https:// ISSUER (no host)" "ISSUER must be an https:// URL with a host" \
  KEYSTONE_DEV=0 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET="$strong_secret" \
  ISSUER=https://

run_expect_listen "dev with an http loopback ISSUER" \
  KEYSTONE_DEV=1 KEYSTONE_DEMO_PASSWORD= DEMO_CLIENT_SECRET=local-demo-secret \
  ISSUER=http://127.0.0.1

echo "all negative boot cases passed"
