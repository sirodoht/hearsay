#!/usr/bin/env bash
set -euo pipefail

check() {
  local name="$1"
  local url="$2"
  curl --fail --silent --show-error \
    --retry 30 --retry-all-errors --retry-delay 1 \
    "$url" >/dev/null
  echo "$name: healthy"
}

check "witness-1" "http://127.0.0.1:3232/info"
check "witness-2" "http://127.0.0.1:3233/info"
check "witness-3" "http://127.0.0.1:3234/info"
check "watcher" "http://127.0.0.1:3235/info"
