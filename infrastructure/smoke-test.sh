#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_dir="$(cd "$script_dir/.." && pwd)"

"$script_dir/healthcheck.sh"
"$script_dir/generate-config.sh" "$project_dir/config/local-network.json"

cd "$project_dir"
HEARSAY_NETWORK_CONFIG="$project_dir/config/local-network.json" \
  cargo test \
    --test controller_addition \
    --test infrastructure_smoke \
    --test identity_inception \
    --test individual_attestation \
    --test organization_inception \
    --test organization_attestation \
    --test rotation_challenge \
    -- --ignored --nocapture
