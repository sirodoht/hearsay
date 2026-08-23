use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

#[test]
#[ignore = "requires local KERIOX witness and watcher containers"]
fn creates_distinct_witnessed_organization_and_controller_set() {
    let config = std::env::var_os("HEARSAY_NETWORK_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config/local-network.json"));
    let root = tempfile::tempdir().unwrap();
    let theo_home = root.path().join("theo");

    let theo = run_json(
        &theo_home,
        &config,
        ["identity", "create", "--alias", "theo"],
    );
    let theo_aid = theo["identity"]["aid"].as_str().unwrap();
    let created = run_json(
        &theo_home,
        &config,
        ["org", "create", "embassy", "--controller", "theo"],
    );
    let organization = &created["organization"];
    let organization_aid = organization["aid"].as_str().unwrap();

    assert_ne!(organization_aid, theo_aid);
    assert_eq!(organization["controllers"], serde_json::json!([theo_aid]));
    assert_eq!(organization["controller_set_version"], 1);
    assert_eq!(organization["hearsay_approval_threshold"], 1);
    assert_eq!(organization["keri_group_threshold"], 1);
    assert!(organization["witness_receipts"].as_u64().unwrap() >= 2);

    let loaded = run_json(&theo_home, &config, ["org", "show", "embassy"]);
    assert_eq!(loaded["organization"], *organization);

    let verified = run_json(
        &root.path().join("fresh-verifier"),
        &config,
        ["identity", "verify", organization_aid],
    );
    assert_eq!(verified["identity"]["aid"], organization_aid);
    assert!(verified["identity"]["witness_receipts"].as_u64().unwrap() >= 2);

    let duplicate = run(
        &theo_home,
        &config,
        vec![
            "org".into(),
            "create".into(),
            "embassy".into(),
            "--controller".into(),
            "theo".into(),
        ],
    );
    assert_eq!(duplicate.status.code(), Some(10));
}

fn run_json<const N: usize>(home: &Path, config: &Path, args: [&str; N]) -> Value {
    let output = run(home, config, args.into_iter().map(Into::into).collect());
    assert!(
        output.status.success(),
        "CLI failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "CLI did not emit one JSON document: {error}: {:?}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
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
