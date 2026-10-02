#!/usr/bin/env bash
# Negative boot cases for #18 — expect non-zero exit and no listen.
set -euo pipefail
cd "$(dirname "$0")/.."

run_expect_fail() {
  local name="$1"
  shift
  echo "== negative boot: $name =="
  set +e
  # Short timeout: must fail before bind; if it hangs listening, we fail the check.
  output=$(timeout 5s env "$@" cargo run -q -p keystone-idp 2>&1)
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
  echo "ok: exited $status with boot refused"
}

# Build once
cargo build -q -p keystone-idp

export ISSUER=http://localhost:3000
export PORT=3999

# The demo password is optional (first-run setup needs none), but a user
# without its own password_hash cannot boot without it.
run_expect_fail "empty demo password with a user that needs it" \
  KEYSTONE_DEMO_PASSWORD= USERS_FILE=../idp/config/users.json \
  DEMO_CLIENT_SECRET=unique-client-secret KEYSTONE_DEV=0

run_expect_fail "denylisted demo password" \
  KEYSTONE_DEMO_PASSWORD=changeme DEMO_CLIENT_SECRET=unique-client-secret KEYSTONE_DEV=0

run_expect_fail "missing client secret" \
  KEYSTONE_DEMO_PASSWORD=correct-horse-lab-only DEMO_CLIENT_SECRET= KEYSTONE_DEV=0

run_expect_fail "placeholder client secret outside KEYSTONE_DEV" \
  KEYSTONE_DEMO_PASSWORD=correct-horse-lab-only DEMO_CLIENT_SECRET=local-demo-secret KEYSTONE_DEV=0

echo "all negative boot cases passed"
