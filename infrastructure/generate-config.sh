#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_dir="$(cd "$script_dir/.." && pwd)"
output_path="${1:-$project_dir/config/local-network.json}"

for command_name in curl jq; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "Required command not found: $command_name" >&2
    exit 1
  fi
done

fetch_oobi() {
  local url="$1"
  curl --fail --silent --show-error \
    --retry 30 --retry-all-errors --retry-delay 1 \
    "${url}introduce"
}

witness_1="$(fetch_oobi 'http://127.0.0.1:3232/')"

mkdir -p "$(dirname "$output_path")"
jq -n \
  --argjson witness_1 "$witness_1" \
  '{
    schema: "hearsay.network/v2",
    witness_threshold: 1,
    witnesses: [
      {aid: $witness_1.eid, url: $witness_1.url}
    ]
  }' > "$output_path"

echo "Wrote $output_path"
