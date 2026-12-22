#!/usr/bin/env bash
# Thin operator wrapper around `keystone-idp backup|restore` (#4).
# WARNING: Backups contain private signing keys and password hashes.
set -euo pipefail

usage() {
  echo "Usage: $0 <backup|restore> <dir> [--force]" >&2
  exit 2
}

[[ $# -ge 2 ]] || usage
CMD="$1"
DIR="$2"
shift 2

BIN="${KEYSTONE_BIN:-keystone-idp}"
if ! command -v "$BIN" >/dev/null 2>&1; then
  if [[ -x "./idp-rs/target/release/keystone-idp" ]]; then
    BIN="./idp-rs/target/release/keystone-idp"
  elif [[ -x "./idp-rs/target/debug/keystone-idp" ]]; then
    BIN="./idp-rs/target/debug/keystone-idp"
  else
    echo "error: keystone-idp binary not found (set KEYSTONE_BIN or run inside the container)" >&2
    exit 1
  fi
fi

case "$CMD" in
  backup)
    exec "$BIN" backup "$DIR"
    ;;
  restore)
    exec "$BIN" restore "$DIR" "$@"
    ;;
  *)
    usage
    ;;
esac
