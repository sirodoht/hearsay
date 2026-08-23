use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

/// Requires the local KERIOX Compose services. This acceptance test proves
/// that independent CLI homes never share private state, survive process
/// restarts, and let a fresh verifier reconstruct a KEL from witness data.
#[test]
#[ignore = "requires local KERIOX witness and watcher containers"]
fn creates_three_isolated_transferable_identities() {
    let config = std::env::var_os("HEARSAY_NETWORK_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config/local-network.json"));
    let root = tempfile::tempdir().expect("create isolated acceptance root");
    let mut identities = Vec::new();

    for alias in ["theo", "zarinah", "george"] {
        let participant_home = root.path().join(alias);
        let created = run_json(
            &participant_home,
            &config,
            ["identity", "create", "--alias", alias],
        );
        let loaded = run_json(
            &participant_home,
            &config,
            ["identity", "show", "--alias", alias],
        );
        assert_eq!(created["identity"]["aid"], loaded["identity"]["aid"]);
        assert_eq!(created["identity"]["next_key_committed"], true);
        assert!(created["identity"]["witness_receipts"].as_u64().unwrap() >= 2);
        identities.push(created);
    }

    assert_ne!(
        identities[0]["identity"]["aid"],
        identities[1]["identity"]["aid"]
    );
    assert_ne!(
        identities[1]["identity"]["aid"],
        identities[2]["identity"]["aid"]
    );
    assert_ne!(
        identities[0]["identity"]["aid"],
        identities[2]["identity"]["aid"]
    );

    let george = identities[2]["identity"]["aid"].as_str().unwrap();
    let verified = run_json(
        &root.path().join("verifier"),
        &config,
        ["identity", "verify", george],
    );
    assert_eq!(verified["identity"]["aid"], george);
    assert!(verified["identity"]["witness_receipts"].as_u64().unwrap() >= 2);
}

fn run_json<const N: usize>(home: &Path, config: &Path, args: [&str; N]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_hearsay"))
        .arg("--home")
        .arg(home)
        .arg("--config")
        .arg(config)
        .arg("--json")
        .args(args)
        .output()
        .expect("run hearsay CLI");
    assert!(
        output.status.success(),
        "CLI failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "CLI did not emit one JSON document: {error}: {:?}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}
