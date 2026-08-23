#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_dir="$(cd "$script_dir/.." && pwd)"
demo_dir="$project_dir/.demo"
network="$demo_dir/network.json"
compose_file="$project_dir/infrastructure/docker-compose.yml"
hearsay_bin="${HEARSAY_BIN:-$project_dir/target/debug/hearsay}"

for command_name in cargo docker jq; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "Required command not found: $command_name" >&2
    exit 1
  fi
done

phase() {
  printf '\n== %s ==\n' "$1"
}

run_json() {
  local home="$1"
  shift
  local result
  local status=0
  result="$("$hearsay_bin" --home "$home" --config "$network" --json "$@")" || status=$?
  if [[ "$status" -ne 0 ]]; then
    printf '%s\n' "$result" >&2
    return "$status"
  fi
  printf '%s\n' "$result"
}

assert_json() {
  local document="$1"
  local expression="$2"
  local message="$3"
  if ! jq -e "$expression" >/dev/null <<<"$document"; then
    echo "Demo assertion failed: $message" >&2
    jq . <<<"$document" >&2
    exit 1
  fi
}

reset_verifier() {
  local verifier="$demo_dir/verifier"
  if [[ -d "$verifier" ]]; then
    mv -- "$verifier" "$demo_dir/verifier-previous-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  fi
  install -d -m 700 "$verifier"
  cp "$network" "$verifier/config.json"
}

run_verifier_json() {
  "$hearsay_bin" --home "$demo_dir/verifier" --json "$@"
}

phase "Phase A: reset and start pinned KERIOX infrastructure"
"$script_dir/reset-demo.sh"
docker compose -f "$compose_file" up -d --build --wait --remove-orphans
"$project_dir/infrastructure/healthcheck.sh"
"$project_dir/infrastructure/generate-config.sh" "$network"
cargo build --locked --manifest-path "$project_dir/Cargo.toml"

phase "Phase B: create Theo, Zarinah, and George"
theo_created="$(run_json "$demo_dir/theo" identity create --alias theo)"
zarinah_created="$(run_json "$demo_dir/zarinah" identity create --alias zarinah)"
george_created="$(run_json "$demo_dir/george" identity create --alias george)"
for created in "$theo_created" "$zarinah_created" "$george_created"; do
  assert_json "$created" '.ok == true and .identity.witness_receipts >= 1' \
    "each individual identity must have the configured witness receipt"
done
theo_aid="$(jq -er '.identity.aid' <<<"$theo_created")"
zarinah_aid="$(jq -er '.identity.aid' <<<"$zarinah_created")"
george_aid="$(jq -er '.identity.aid' <<<"$george_created")"
printf 'Theo: %s\nZarinah: %s\nGeorge: %s\n' "$theo_aid" "$zarinah_aid" "$george_aid"

phase "Phase C: create the distinct Embassy group identity"
embassy_created="$(run_json "$demo_dir/theo" org create embassy --controller theo)"
assert_json "$embassy_created" \
  ".ok == true and .organization.aid != \"$theo_aid\" and .organization.controller_set_version == 1 and .organization.controllers == [\"$theo_aid\"] and .organization.witness_receipts >= 1" \
  "Embassy must be distinct, witnessed, and initially controlled only by Theo"
embassy_aid="$(jq -er '.organization.aid' <<<"$embassy_created")"
printf 'Embassy: %s\n' "$embassy_aid"

phase "Phase D: invite Zarinah and preserve the Embassy AID"
invitation="$demo_dir/zarinah-controller-invite.hsy"
acceptance="$demo_dir/zarinah-controller-acceptance.hsy"
controller_proof="$demo_dir/embassy-controller-addition-proof.hsy"
run_json "$demo_dir/theo" org controller invite embassy \
  --controller "$zarinah_aid" --out "$invitation" >/dev/null
run_json "$demo_dir/zarinah" org controller accept "$invitation" \
  --alias zarinah --out "$acceptance" >/dev/null
controller_finalized="$(run_json "$demo_dir/theo" org controller finalize embassy \
  "$invitation" "$acceptance" --out "$controller_proof")"
assert_json "$controller_finalized" \
  ".ok == true and .controller_change.organization == \"$embassy_aid\" and .controller_change.controller_set_version == 2 and .controller_change.controllers == [\"$theo_aid\", \"$zarinah_aid\"] and .controller_change.hearsay_approval_threshold == 2 and .controller_change.keri_group_threshold == 1 and .controller_change.witness_receipts >= 1" \
  "controller addition must retain Embassy and establish the 2-of-2 Hearsay policy"

phase "Phase E: prove George's current control"
george_contact="$demo_dir/george.contact.hsy"
challenge="$demo_dir/george.challenge.hsy"
response="$demo_dir/george.response.hsy"
run_json "$demo_dir/george" identity export-contact --alias george \
  --out "$george_contact" >/dev/null
run_json "$demo_dir/theo" identity import-contact "$george_contact" >/dev/null
run_json "$demo_dir/theo" challenge create "$george_aid" --out "$challenge" >/dev/null
run_json "$demo_dir/george" challenge respond "$challenge" --alias george \
  --out "$response" >/dev/null
challenge_verified="$(run_json "$demo_dir/theo" challenge verify "$challenge" "$response")"
assert_json "$challenge_verified" '.ok == true and .challenge.valid == true' \
  "George's response must prove current control"

phase "Phase F: anchor Theo's personally-known attestation"
theo_proof="$demo_dir/theo-knows-george.hsy"
theo_issued="$(run_json "$demo_dir/theo" attest knows "$george_aid" \
  --issuer theo --out "$theo_proof")"
assert_json "$theo_issued" \
  ".ok == true and .attestation.issuer == \"$theo_aid\" and .attestation.subject == \"$george_aid\" and .attestation.witness_receipts >= 1" \
  "Theo's attestation must bind the correct AIDs and be witnessed"

phase "Phase G: require both controllers for the Embassy attestation"
org_proposal="$demo_dir/embassy-knows-george.proposal.hsy"
theo_approval="$demo_dir/theo.approval.hsy"
zarinah_approval="$demo_dir/zarinah.approval.hsy"
org_proof="$demo_dir/embassy-knows-george.hsy"
run_json "$demo_dir/theo" org attest propose embassy knows "$george_aid" \
  --proposer theo --out "$org_proposal" >/dev/null
run_json "$demo_dir/theo" proposal approve "$org_proposal" --controller theo \
  --out "$theo_approval" >/dev/null
run_json "$demo_dir/zarinah" proposal approve "$org_proposal" --controller zarinah \
  --out "$zarinah_approval" >/dev/null

pending_status=0
pending_result="$("$hearsay_bin" --home "$demo_dir/zarinah" --config "$network" --json \
  proposal finalize "$org_proposal" "$theo_approval" \
  --finalizer zarinah --out "$demo_dir/pending.hsy")" || pending_status=$?
if [[ "$pending_status" -ne 40 ]]; then
  echo "Demo assertion failed: one approval returned $pending_status instead of 40" >&2
  printf '%s\n' "$pending_result" >&2
  exit 1
fi
assert_json "$pending_result" \
  '.ok == false and .code == "POLICY_INSUFFICIENT_APPROVALS" and .details.valid == 1 and .details.required == 2' \
  "one approval must be reported as pending"
if [[ -e "$demo_dir/pending.hsy" ]]; then
  echo "Demo assertion failed: pending finalization published a proof" >&2
  exit 1
fi

org_finalized="$(run_json "$demo_dir/zarinah" proposal finalize "$org_proposal" \
  "$theo_approval" "$zarinah_approval" --finalizer zarinah --out "$org_proof")"
assert_json "$org_finalized" \
  ".ok == true and .attestation.issuer == \"$embassy_aid\" and .attestation.subject == \"$george_aid\" and .attestation.hearsay_approvals_valid == 2 and .attestation.hearsay_approvals_required == 2 and .attestation.keri_group_threshold == 1" \
  "Embassy issuance must contain both Hearsay approvals"

phase "Phase H: verify every public proof from clean state"
reset_verifier
individual_verified="$(run_verifier_json verify attestation "$theo_proof")"
controller_verified="$(run_verifier_json verify controller-set "$controller_proof")"
organization_verified="$(run_verifier_json verify attestation "$org_proof")"
assert_json "$individual_verified" '.ok == true and .attestation.valid == true' \
  "fresh verifier must validate Theo's attestation"
assert_json "$controller_verified" \
  '.ok == true and .controller_change.controller_set_version == 2 and .controller_change.hearsay_approval_threshold == 2' \
  "fresh verifier must validate controller addition"
assert_json "$organization_verified" \
  '.ok == true and .attestation.valid == true and .attestation.hearsay_approvals_valid == 2' \
  "fresh verifier must validate Embassy issuance"

phase "Phase I: rotate Theo and preserve historical validity"
rotated="$(run_json "$demo_dir/theo" identity rotate --alias theo)"
assert_json "$rotated" ".ok == true and .identity.aid == \"$theo_aid\" and .identity.witness_receipts >= 1" \
  "Theo's rotation must retain his AID and receipt tally"
reset_verifier
historical="$(run_verifier_json verify attestation "$theo_proof")"
assert_json "$historical" '.ok == true and .attestation.valid == true' \
  "Theo's pre-rotation attestation must remain valid"

phase "Phase J: revoke the Embassy attestation with both controllers"
revocation_proposal="$demo_dir/embassy-revocation.proposal.hsy"
theo_revocation_approval="$demo_dir/theo-revocation.approval.hsy"
zarinah_revocation_approval="$demo_dir/zarinah-revocation.approval.hsy"
revocation_proof="$demo_dir/embassy-revokes-george.hsy"
run_json "$demo_dir/theo" org attest revoke-propose embassy "$org_proof" \
  --proposer theo --out "$revocation_proposal" >/dev/null
run_json "$demo_dir/theo" proposal approve "$revocation_proposal" --controller theo \
  --out "$theo_revocation_approval" >/dev/null
run_json "$demo_dir/zarinah" proposal approve "$revocation_proposal" --controller zarinah \
  --out "$zarinah_revocation_approval" >/dev/null
revoked="$(run_json "$demo_dir/zarinah" proposal finalize "$revocation_proposal" \
  "$theo_revocation_approval" "$zarinah_revocation_approval" \
  --finalizer zarinah --out "$revocation_proof")"
assert_json "$revoked" \
  ".ok == true and .revocation.historical_attestation_valid == true and .revocation.lifecycle_status == \"revoked\" and .revocation.issuer == \"$embassy_aid\" and .revocation.hearsay_approvals_valid == 2 and .revocation.hearsay_approvals_required == 2" \
  "Embassy revocation must retain history and contain both approvals"
revocation_verified="$(run_verifier_json verify revocation "$org_proof" "$revocation_proof")"
assert_json "$revocation_verified" \
  ".ok == true and .revocation.historical_attestation_valid == true and .revocation.lifecycle_status == \"revoked\" and .revocation.issuer == \"$embassy_aid\" and .revocation.hearsay_approvals_valid == 2" \
  "fresh verifier must validate the supplied revocation evidence"

"$hearsay_bin" --home "$demo_dir/verifier" verify revocation \
  "$org_proof" "$revocation_proof"

printf '\nComplete Hearsay demonstration passed.\n'
