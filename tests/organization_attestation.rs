use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use hearsay::bundle::{Bundle, BundleBuilder};
use serde_json::Value;

#[test]
#[ignore = "requires local KERIOX witness and watcher containers"]
fn organization_attestation_requires_all_controller_approvals() {
    let config = std::env::var_os("HEARSAY_NETWORK_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config/local-network.json"));
    let root = tempfile::tempdir().unwrap();
    let theo_home = root.path().join("theo");
    let zarinah_home = root.path().join("zarinah");
    let george_home = root.path().join("george");

    let theo = run_json(
        &theo_home,
        &config,
        ["identity", "create", "--alias", "theo"],
    );
    let zarinah = run_json(
        &zarinah_home,
        &config,
        ["identity", "create", "--alias", "zarinah"],
    );
    let george = run_json(
        &george_home,
        &config,
        ["identity", "create", "--alias", "george"],
    );
    let theo_aid = theo["identity"]["aid"].as_str().unwrap();
    let zarinah_aid = zarinah["identity"]["aid"].as_str().unwrap();
    let george_aid = george["identity"]["aid"].as_str().unwrap();

    let created = run_json(
        &theo_home,
        &config,
        ["org", "create", "embassy", "--controller", "theo"],
    );
    let embassy_aid = created["organization"]["aid"].as_str().unwrap();
    let invitation = root.path().join("invite.hsy");
    let acceptance = root.path().join("acceptance.hsy");
    let controller_proof = root.path().join("controller-proof.hsy");
    run_json_owned(
        &theo_home,
        &config,
        vec![
            "org".into(),
            "controller".into(),
            "invite".into(),
            "embassy".into(),
            "--controller".into(),
            zarinah_aid.into(),
            "--out".into(),
            invitation.as_os_str().to_owned(),
        ],
    );
    run_json_owned(
        &zarinah_home,
        &config,
        vec![
            "org".into(),
            "controller".into(),
            "accept".into(),
            invitation.as_os_str().to_owned(),
            "--alias".into(),
            "zarinah".into(),
            "--out".into(),
            acceptance.as_os_str().to_owned(),
        ],
    );
    run_json_owned(
        &theo_home,
        &config,
        vec![
            "org".into(),
            "controller".into(),
            "finalize".into(),
            "embassy".into(),
            invitation.as_os_str().to_owned(),
            acceptance.as_os_str().to_owned(),
            "--out".into(),
            controller_proof.as_os_str().to_owned(),
        ],
    );
    run_json_owned(
        &zarinah_home,
        &config,
        vec![
            "verify".into(),
            "controller-set".into(),
            controller_proof.as_os_str().to_owned(),
        ],
    );

    let george_contact = root.path().join("george.contact.hsy");
    run_json_owned(
        &george_home,
        &config,
        vec![
            "identity".into(),
            "export-contact".into(),
            "--alias".into(),
            "george".into(),
            "--out".into(),
            george_contact.as_os_str().to_owned(),
        ],
    );
    run_json_owned(
        &theo_home,
        &config,
        vec![
            "identity".into(),
            "import-contact".into(),
            george_contact.as_os_str().to_owned(),
        ],
    );

    let proposal = root.path().join("embassy-knows-george.proposal.hsy");
    let proposed = run_json_owned(
        &theo_home,
        &config,
        vec![
            "org".into(),
            "attest".into(),
            "propose".into(),
            "embassy".into(),
            "knows".into(),
            george_aid.into(),
            "--proposer".into(),
            "theo".into(),
            "--out".into(),
            proposal.as_os_str().to_owned(),
        ],
    );
    assert_eq!(proposed["proposal"]["organization"], embassy_aid);
    assert_eq!(proposed["proposal"]["proposer"], theo_aid);
    assert_eq!(proposed["proposal"]["approvals_required"], 2);

    let theo_approval = root.path().join("theo.approval.hsy");
    let zarinah_approval = root.path().join("zarinah.approval.hsy");
    run_json_owned(
        &theo_home,
        &config,
        vec![
            "proposal".into(),
            "approve".into(),
            proposal.as_os_str().to_owned(),
            "--controller".into(),
            "theo".into(),
            "--out".into(),
            theo_approval.as_os_str().to_owned(),
        ],
    );
    run_json_owned(
        &zarinah_home,
        &config,
        vec![
            "proposal".into(),
            "approve".into(),
            proposal.as_os_str().to_owned(),
            "--controller".into(),
            "zarinah".into(),
            "--out".into(),
            zarinah_approval.as_os_str().to_owned(),
        ],
    );

    let non_controller = run_owned(
        &george_home,
        &config,
        vec![
            "proposal".into(),
            "approve".into(),
            proposal.as_os_str().to_owned(),
            "--controller".into(),
            "george".into(),
            "--out".into(),
            root.path().join("george.approval.hsy").into_os_string(),
        ],
    );
    assert_eq!(non_controller.status.code(), Some(20));

    let other_proposal = root.path().join("other.proposal.hsy");
    run_json_owned(
        &theo_home,
        &config,
        vec![
            "org".into(),
            "attest".into(),
            "propose".into(),
            "embassy".into(),
            "knows".into(),
            george_aid.into(),
            "--proposer".into(),
            "theo".into(),
            "--out".into(),
            other_proposal.as_os_str().to_owned(),
        ],
    );
    let other_approval = root.path().join("other.approval.hsy");
    run_json_owned(
        &theo_home,
        &config,
        vec![
            "proposal".into(),
            "approve".into(),
            other_proposal.as_os_str().to_owned(),
            "--controller".into(),
            "theo".into(),
            "--out".into(),
            other_approval.as_os_str().to_owned(),
        ],
    );
    let mismatched_approval = run_owned(
        &zarinah_home,
        &config,
        vec![
            "proposal".into(),
            "finalize".into(),
            proposal.as_os_str().to_owned(),
            other_approval.as_os_str().to_owned(),
            zarinah_approval.as_os_str().to_owned(),
            "--finalizer".into(),
            "zarinah".into(),
            "--out".into(),
            root.path().join("mismatched.hsy").into_os_string(),
        ],
    );
    assert_eq!(mismatched_approval.status.code(), Some(20));

    let pending_output = root.path().join("pending.hsy");
    let pending = run_owned(
        &zarinah_home,
        &config,
        vec![
            "proposal".into(),
            "finalize".into(),
            proposal.as_os_str().to_owned(),
            theo_approval.as_os_str().to_owned(),
            "--finalizer".into(),
            "zarinah".into(),
            "--out".into(),
            pending_output.as_os_str().to_owned(),
        ],
    );
    assert_eq!(pending.status.code(), Some(40));
    assert!(!pending_output.exists());

    let duplicate = run_owned(
        &zarinah_home,
        &config,
        vec![
            "proposal".into(),
            "finalize".into(),
            proposal.as_os_str().to_owned(),
            theo_approval.as_os_str().to_owned(),
            theo_approval.as_os_str().to_owned(),
            "--finalizer".into(),
            "zarinah".into(),
            "--out".into(),
            root.path().join("duplicate.hsy").into_os_string(),
        ],
    );
    assert_eq!(duplicate.status.code(), Some(20));

    let proof = root.path().join("embassy-knows-george.hsy");
    let finalized = run_json_owned(
        &zarinah_home,
        &config,
        vec![
            "proposal".into(),
            "finalize".into(),
            proposal.as_os_str().to_owned(),
            theo_approval.as_os_str().to_owned(),
            zarinah_approval.as_os_str().to_owned(),
            "--finalizer".into(),
            "zarinah".into(),
            "--out".into(),
            proof.as_os_str().to_owned(),
        ],
    );
    let attestation = &finalized["attestation"];
    assert_eq!(attestation["issuer"], embassy_aid);
    assert_eq!(attestation["subject"], george_aid);
    assert_eq!(attestation["hearsay_approvals_valid"], 2);
    assert_eq!(attestation["hearsay_approvals_required"], 2);
    assert_eq!(attestation["keri_group_threshold"], 1);
    assert!(attestation["witness_receipts"].as_u64().unwrap() >= 2);

    let verified = run_json_owned(
        &root.path().join("fresh-verifier"),
        &config,
        vec![
            "verify".into(),
            "attestation".into(),
            proof.as_os_str().to_owned(),
        ],
    );
    assert_eq!(verified["attestation"]["valid"], true);
    assert_eq!(verified["attestation"]["issuer"], embassy_aid);
    assert_eq!(verified["attestation"]["hearsay_approvals_valid"], 2);

    let revocation_proposal = root.path().join("embassy-revocation.proposal.hsy");
    let proposed_revocation = run_json_owned(
        &theo_home,
        &config,
        vec![
            "org".into(),
            "attest".into(),
            "revoke-propose".into(),
            "embassy".into(),
            proof.as_os_str().to_owned(),
            "--proposer".into(),
            "theo".into(),
            "--out".into(),
            revocation_proposal.as_os_str().to_owned(),
        ],
    );
    assert_eq!(
        proposed_revocation["proposal"]["action"],
        "revoke-personally-known"
    );

    let theo_revocation_approval = root.path().join("theo-revocation.approval.hsy");
    let zarinah_revocation_approval = root.path().join("zarinah-revocation.approval.hsy");
    run_json_owned(
        &theo_home,
        &config,
        vec![
            "proposal".into(),
            "approve".into(),
            revocation_proposal.as_os_str().to_owned(),
            "--controller".into(),
            "theo".into(),
            "--out".into(),
            theo_revocation_approval.as_os_str().to_owned(),
        ],
    );
    run_json_owned(
        &zarinah_home,
        &config,
        vec![
            "proposal".into(),
            "approve".into(),
            revocation_proposal.as_os_str().to_owned(),
            "--controller".into(),
            "zarinah".into(),
            "--out".into(),
            zarinah_revocation_approval.as_os_str().to_owned(),
        ],
    );

    let pending_revocation = run_owned(
        &theo_home,
        &config,
        vec![
            "proposal".into(),
            "finalize".into(),
            revocation_proposal.as_os_str().to_owned(),
            theo_revocation_approval.as_os_str().to_owned(),
            "--finalizer".into(),
            "theo".into(),
            "--out".into(),
            root.path().join("pending-revocation.hsy").into_os_string(),
        ],
    );
    assert_eq!(pending_revocation.status.code(), Some(40));

    let revocation_proof = root.path().join("embassy-revokes-attestation.hsy");
    let finalized_revocation = run_json_owned(
        &theo_home,
        &config,
        vec![
            "proposal".into(),
            "finalize".into(),
            revocation_proposal.as_os_str().to_owned(),
            theo_revocation_approval.as_os_str().to_owned(),
            zarinah_revocation_approval.as_os_str().to_owned(),
            "--finalizer".into(),
            "theo".into(),
            "--out".into(),
            revocation_proof.as_os_str().to_owned(),
        ],
    );
    assert_eq!(
        finalized_revocation["revocation"]["historical_attestation_valid"],
        true
    );
    assert_eq!(
        finalized_revocation["revocation"]["lifecycle_status"],
        "revoked"
    );
    assert_eq!(finalized_revocation["revocation"]["issuer"], embassy_aid);
    assert_eq!(
        finalized_revocation["revocation"]["hearsay_approvals_valid"],
        2
    );

    let verified_revocation = run_json_owned(
        &root.path().join("fresh-revocation-verifier"),
        &config,
        vec![
            "verify".into(),
            "revocation".into(),
            proof.as_os_str().to_owned(),
            revocation_proof.as_os_str().to_owned(),
        ],
    );
    assert_eq!(
        verified_revocation["revocation"]["historical_attestation_valid"],
        true
    );
    assert_eq!(
        verified_revocation["revocation"]["lifecycle_status"],
        "revoked"
    );
    assert_eq!(
        verified_revocation["revocation"]["hearsay_approvals_valid"],
        2
    );

    let missing_revocation_approval = root.path().join("missing-revocation-approval.hsy");
    remove_controller_approval_for_action(
        &revocation_proof,
        &missing_revocation_approval,
        "revocation-proof",
        zarinah_aid,
        "revoke-personally-known",
    );
    let missing_revocation_result = run_owned(
        &root.path().join("missing-revocation-verifier"),
        &config,
        vec![
            "verify".into(),
            "revocation".into(),
            proof.as_os_str().to_owned(),
            missing_revocation_approval.as_os_str().to_owned(),
        ],
    );
    assert_eq!(missing_revocation_result.status.code(), Some(40));

    let missing = root.path().join("missing-approval.hsy");
    remove_controller_approval(&proof, &missing, zarinah_aid);
    let missing_result = run_owned(
        &root.path().join("missing-verifier"),
        &config,
        vec![
            "verify".into(),
            "attestation".into(),
            missing.as_os_str().to_owned(),
        ],
    );
    assert_eq!(missing_result.status.code(), Some(40));

    let tampered = root.path().join("tampered-proposal.hsy");
    tamper_proposal_and_rehash(&proposal, &tampered);
    let tampered_result = run_owned(
        &root.path().join("tampered-home"),
        &config,
        vec![
            "proposal".into(),
            "approve".into(),
            tampered.as_os_str().to_owned(),
            "--controller".into(),
            "nobody".into(),
            "--out".into(),
            root.path().join("tampered.approval.hsy").into_os_string(),
        ],
    );
    assert_eq!(tampered_result.status.code(), Some(20));
}

fn remove_controller_approval(source: &Path, destination: &Path, controller: &str) {
    remove_controller_approval_for_action(
        source,
        destination,
        "organization-attestation-proof",
        controller,
        "issue-personally-known",
    );
}

fn remove_controller_approval_for_action(
    source: &Path,
    destination: &Path,
    bundle_kind: &str,
    controller: &str,
    action: &str,
) {
    let bundle = Bundle::read(source, bundle_kind).unwrap();
    let proposal_said = bundle
        .files()
        .filter_map(|(path, bytes)| {
            path.starts_with("records/")
                .then_some(bytes)
                .and_then(|bytes| {
                    let value: Value = serde_json::from_slice(bytes).ok()?;
                    (value["schema"] == "hearsay.organization-action-proposal/v1"
                        && value["action"]["kind"] == action)
                        .then(|| value["said"].as_str().unwrap().to_owned())
                })
        })
        .next()
        .unwrap();
    let mut removed_said = None;
    for (path, bytes) in bundle.files() {
        if !path.starts_with("records/") {
            continue;
        }
        let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
            continue;
        };
        if value["schema"] == "hearsay.controller-approval/v1"
            && value["controller"] == controller
            && value["proposal"] == proposal_said
        {
            removed_said = value["said"].as_str().map(str::to_owned);
        }
    }
    let removed_said = removed_said.unwrap();
    let mut builder = BundleBuilder::new(bundle_kind, bundle.manifest.root_record.clone());
    for (path, bytes) in bundle.files() {
        if path == format!("records/{removed_said}.json")
            || path == format!("envelopes/{removed_said}.cesr")
        {
            continue;
        }
        builder = builder.add(path, bytes.to_vec()).unwrap();
    }
    builder.write(destination).unwrap();
}

fn tamper_proposal_and_rehash(source: &Path, destination: &Path) {
    let bundle = Bundle::read(source, "organization-action-proposal").unwrap();
    let root = bundle.manifest.root_record.clone();
    let path_to_change = format!("records/{root}.json");
    let mut builder = BundleBuilder::new("organization-action-proposal", root);
    for (path, bytes) in bundle.files() {
        let bytes = if path == path_to_change {
            let mut value: Value = serde_json::from_slice(bytes).unwrap();
            value["nonce"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
            serde_json::to_vec(&value).unwrap()
        } else {
            bytes.to_vec()
        };
        builder = builder.add(path, bytes).unwrap();
    }
    builder.write(destination).unwrap();
}

fn run_json<const N: usize>(home: &Path, config: &Path, args: [&str; N]) -> Value {
    run_json_owned(home, config, args.into_iter().map(Into::into).collect())
}

fn run_json_owned(home: &Path, config: &Path, args: Vec<OsString>) -> Value {
    let command = args
        .iter()
        .map(|value| value.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    let output = run_owned(home, config, args);
    assert!(
        output.status.success(),
        "CLI {command} failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn run_owned(home: &Path, config: &Path, args: Vec<OsString>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hearsay"))
        .arg("--home")
        .arg(home)
        .arg("--config")
        .arg(config)
        .arg("--json")
        .args(args)
        .output()
        .expect("run hearsay CLI")
}
