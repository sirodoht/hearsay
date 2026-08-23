use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use hearsay::{
    bundle::{Bundle, BundleBuilder},
    domain::{KnowsV1, KNOWS_SCHEMA},
};
use serde_json::Value;

#[test]
#[ignore = "requires local KERIOX witness and watcher containers"]
fn individual_knows_proof_verifies_fresh_and_after_rotation() {
    let config = std::env::var_os("HEARSAY_NETWORK_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config/local-network.json"));
    let root = tempfile::tempdir().unwrap();
    let theo_home = root.path().join("theo");
    let george_home = root.path().join("george");
    let proof = root.path().join("theo-knows-george.hsy");
    let contact = root.path().join("george.contact.hsy");

    let theo = run_json(
        &theo_home,
        &config,
        ["identity", "create", "--alias", "theo"],
    );
    let george = run_json(
        &george_home,
        &config,
        ["identity", "create", "--alias", "george"],
    );
    let theo_aid = theo["identity"]["aid"].as_str().unwrap();
    let george_aid = george["identity"]["aid"].as_str().unwrap();
    run_json_owned(
        &george_home,
        &config,
        vec![
            "identity".into(),
            "export-contact".into(),
            "--alias".into(),
            "george".into(),
            "--out".into(),
            contact.as_os_str().to_owned(),
        ],
    );
    run_json_owned(
        &theo_home,
        &config,
        vec![
            "identity".into(),
            "import-contact".into(),
            contact.as_os_str().to_owned(),
        ],
    );
    let issued = run_json_owned(
        &theo_home,
        &config,
        vec![
            "attest".into(),
            "knows".into(),
            george_aid.into(),
            "--issuer".into(),
            "theo".into(),
            "--out".into(),
            proof.as_os_str().to_owned(),
        ],
    );
    assert_eq!(issued["attestation"]["issuer"], theo_aid);
    assert_eq!(issued["attestation"]["subject"], george_aid);
    assert!(issued["attestation"]["witness_receipts"].as_u64().unwrap() >= 2);
    assert_public_bundle_excludes_private_seeds(
        &proof,
        &[
            theo_home.join("keri/theo/priv_key"),
            theo_home.join("keri/theo/next_priv_key"),
            george_home.join("keri/george/priv_key"),
            george_home.join("keri/george/next_priv_key"),
        ],
    );

    for verifier in ["verifier-before", "verifier-after"] {
        if verifier == "verifier-after" {
            let rotated = run_json(
                &theo_home,
                &config,
                ["identity", "rotate", "--alias", "theo"],
            );
            assert_eq!(rotated["identity"]["aid"], theo_aid);
        }
        let verified = run_json_owned(
            &root.path().join(verifier),
            &config,
            vec![
                "verify".into(),
                "attestation".into(),
                proof.as_os_str().to_owned(),
            ],
        );
        assert_eq!(verified["attestation"]["valid"], true);
        assert!(verified["attestation"]["lifecycle_status"]
            .as_str()
            .unwrap()
            .contains("not established"));
    }

    let invalid_kel = root.path().join("invalid-kel.hsy");
    replace_issuer_kel_with_invalid_bytes(&proof, &invalid_kel);
    let invalid_kel_result = run(
        &root.path().join("verifier-before"),
        &config,
        vec![
            "verify".into(),
            "attestation".into(),
            invalid_kel.as_os_str().to_owned(),
        ],
    );
    assert_eq!(invalid_kel_result.status.code(), Some(20));

    let unauthorized = run(
        &george_home,
        &config,
        vec![
            "attest".into(),
            "revoke".into(),
            proof.as_os_str().to_owned(),
            "--issuer".into(),
            "george".into(),
            "--out".into(),
            root.path()
                .join("unauthorized-revocation.hsy")
                .into_os_string(),
        ],
    );
    assert_eq!(unauthorized.status.code(), Some(20));

    let revocation_proof = root.path().join("theo-revokes-attestation.hsy");
    let revoked = run_json_owned(
        &theo_home,
        &config,
        vec![
            "attest".into(),
            "revoke".into(),
            proof.as_os_str().to_owned(),
            "--issuer".into(),
            "theo".into(),
            "--out".into(),
            revocation_proof.as_os_str().to_owned(),
        ],
    );
    assert_eq!(revoked["revocation"]["historical_attestation_valid"], true);
    assert_eq!(revoked["revocation"]["lifecycle_status"], "revoked");
    assert_eq!(revoked["revocation"]["issuer"], theo_aid);
    assert!(revoked["revocation"]["witness_receipts"].as_u64().unwrap() >= 2);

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
    assert_eq!(verified_revocation["revocation"]["issuer"], theo_aid);

    let tampered = root.path().join("tampered.hsy");
    tamper_record_and_rehash(&proof, &tampered);
    let rejected = run(
        &root.path().join("tampered-verifier"),
        &config,
        vec![
            "verify".into(),
            "attestation".into(),
            tampered.as_os_str().to_owned(),
        ],
    );
    assert_eq!(rejected.status.code(), Some(20));

    let unanchored = root.path().join("valid-but-unanchored.hsy");
    replace_with_valid_unanchored_record(&proof, &unanchored, false);
    let unanchored_result = run(
        &root.path().join("unanchored-verifier"),
        &config,
        vec![
            "verify".into(),
            "attestation".into(),
            unanchored.as_os_str().to_owned(),
        ],
    );
    assert_eq!(unanchored_result.status.code(), Some(20));

    let wrong_issuer = root.path().join("wrong-issuer.hsy");
    replace_with_valid_unanchored_record(&proof, &wrong_issuer, true);
    let wrong_issuer_result = run(
        &root.path().join("wrong-issuer-verifier"),
        &config,
        vec![
            "verify".into(),
            "attestation".into(),
            wrong_issuer.as_os_str().to_owned(),
        ],
    );
    assert_eq!(wrong_issuer_result.status.code(), Some(20));

    let duplicated_kel = root.path().join("duplicated-kel.hsy");
    duplicate_issuer_kel(&proof, &duplicated_kel);
    let duplicated_kel_result = run(
        &root.path().join("duplicated-kel-verifier"),
        &config,
        vec![
            "verify".into(),
            "attestation".into(),
            duplicated_kel.as_os_str().to_owned(),
        ],
    );
    assert_eq!(duplicated_kel_result.status.code(), Some(20));
}

fn assert_public_bundle_excludes_private_seeds(bundle_path: &Path, seed_paths: &[PathBuf]) {
    let bundle = Bundle::read_any(bundle_path).unwrap();
    let secrets = seed_paths
        .iter()
        .map(|path| fs::read_to_string(path).unwrap().trim().as_bytes().to_vec())
        .collect::<Vec<_>>();
    for (path, bytes) in bundle.files() {
        for secret in &secrets {
            assert!(
                !bytes.windows(secret.len()).any(|window| window == secret),
                "public bundle file {path} contains a private seed"
            );
        }
    }
}

fn tamper_record_and_rehash(source: &Path, destination: &Path) {
    let bundle = Bundle::read(source, "individual-attestation-proof").unwrap();
    let root = bundle.manifest.root_record.clone();
    let record_path = format!("records/{root}.json");
    let mut builder = BundleBuilder::new("individual-attestation-proof", root);
    for (path, bytes) in bundle.files() {
        let bytes = if path == record_path {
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

fn replace_with_valid_unanchored_record(source: &Path, destination: &Path, swap_aids: bool) {
    let bundle = Bundle::read(source, "individual-attestation-proof").unwrap();
    let old_root = bundle.manifest.root_record.clone();
    let old: KnowsV1 =
        serde_json::from_slice(bundle.file(&format!("records/{old_root}.json")).unwrap()).unwrap();
    let mut replacement = KnowsV1::new(
        if swap_aids {
            old.subject.clone()
        } else {
            old.issuer.clone()
        },
        if swap_aids {
            old.issuer.clone()
        } else {
            old.subject.clone()
        },
    )
    .unwrap();
    assert_eq!(replacement.schema, KNOWS_SCHEMA);
    let replacement_said = replacement.said.take().unwrap();
    replacement.said = Some(replacement_said.clone());
    let mut builder =
        BundleBuilder::new("individual-attestation-proof", replacement_said.to_string());
    for (path, bytes) in bundle.files() {
        if path != format!("records/{old_root}.json") {
            builder = builder.add(path, bytes.to_vec()).unwrap();
        }
    }
    builder
        .add(
            format!("records/{replacement_said}.json"),
            replacement.canonical_json().unwrap(),
        )
        .unwrap()
        .write(destination)
        .unwrap();
}

fn duplicate_issuer_kel(source: &Path, destination: &Path) {
    let bundle = Bundle::read(source, "individual-attestation-proof").unwrap();
    let root = bundle.manifest.root_record.clone();
    let record: KnowsV1 =
        serde_json::from_slice(bundle.file(&format!("records/{root}.json")).unwrap()).unwrap();
    let issuer_kel_path = format!("keri/events/{}.cesr", record.issuer);
    let mut builder = BundleBuilder::new("individual-attestation-proof", root);
    for (path, bytes) in bundle.files() {
        let bytes = if path == issuer_kel_path {
            [bytes, bytes].concat()
        } else {
            bytes.to_vec()
        };
        builder = builder.add(path, bytes).unwrap();
    }
    builder.write(destination).unwrap();
}

fn replace_issuer_kel_with_invalid_bytes(source: &Path, destination: &Path) {
    let bundle = Bundle::read(source, "individual-attestation-proof").unwrap();
    let root = bundle.manifest.root_record.clone();
    let record: KnowsV1 =
        serde_json::from_slice(bundle.file(&format!("records/{root}.json")).unwrap()).unwrap();
    let issuer_kel_path = format!("keri/events/{}.cesr", record.issuer);
    let mut builder = BundleBuilder::new("individual-attestation-proof", root);
    for (path, bytes) in bundle.files() {
        let bytes = if path == issuer_kel_path {
            b"not a KERI event stream".to_vec()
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
    let output = run(home, config, args);
    assert!(
        output.status.success(),
        "CLI failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn run(home: &Path, config: &Path, args: Vec<OsString>) -> Output {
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
