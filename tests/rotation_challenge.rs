use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

#[test]
#[ignore = "requires local KERIOX witness and watcher containers"]
fn rotation_contacts_and_live_challenge_survive_process_restarts() {
    let config = std::env::var_os("HEARSAY_NETWORK_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config/local-network.json"));
    let root = tempfile::tempdir().unwrap();
    let theo_home = root.path().join("theo");
    let george_home = root.path().join("george");
    let verifier_home = root.path().join("verifier");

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
    let contact = root.path().join("george.contact.hsy");
    let first_challenge = root.path().join("first.challenge.hsy");
    let second_challenge = root.path().join("second.challenge.hsy");
    let response = root.path().join("george.response.hsy");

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
    for challenge in [&first_challenge, &second_challenge] {
        run_json_owned(
            &theo_home,
            &config,
            vec![
                "challenge".into(),
                "create".into(),
                george_aid.into(),
                "--out".into(),
                challenge.as_os_str().to_owned(),
            ],
        );
    }
    run_json_owned(
        &george_home,
        &config,
        vec![
            "challenge".into(),
            "respond".into(),
            first_challenge.as_os_str().to_owned(),
            "--alias".into(),
            "george".into(),
            "--out".into(),
            response.as_os_str().to_owned(),
        ],
    );
    let verified = run_json_owned(
        &theo_home,
        &config,
        vec![
            "challenge".into(),
            "verify".into(),
            first_challenge.as_os_str().to_owned(),
            response.as_os_str().to_owned(),
        ],
    );
    assert_eq!(verified["challenge"]["valid"], true);

    let wrong_challenge = run(
        &theo_home,
        &config,
        vec![
            "challenge".into(),
            "verify".into(),
            second_challenge.as_os_str().to_owned(),
            response.as_os_str().to_owned(),
        ],
    );
    assert_eq!(wrong_challenge.status.code(), Some(20));

    let previous_next = fs::read(theo_home.join("keri/theo/next_priv_key")).unwrap();
    let rotated = run_json(
        &theo_home,
        &config,
        ["identity", "rotate", "--alias", "theo"],
    );
    assert_eq!(rotated["identity"]["aid"], theo_aid);
    assert_eq!(rotated["identity"]["sequence"], 1);
    assert!(rotated["identity"]["witness_receipts"].as_u64().unwrap() >= 2);
    assert_eq!(
        fs::read(theo_home.join("keri/theo/priv_key")).unwrap(),
        previous_next
    );
    assert_ne!(
        fs::read(theo_home.join("keri/theo/next_priv_key")).unwrap(),
        previous_next
    );
    assert!(!theo_home.join("keri/theo/rotation-journal.json").exists());

    let fresh = run_json_owned(
        &verifier_home,
        &config,
        vec!["identity".into(), "verify".into(), theo_aid.into()],
    );
    assert_eq!(fresh["identity"]["aid"], theo_aid);
    assert_eq!(fresh["identity"]["sequence"], 1);
}

fn run_json<const N: usize>(home: &Path, config: &Path, args: [&str; N]) -> Value {
    run_json_owned(home, config, args.into_iter().map(Into::into).collect())
}

fn run_json_owned(home: &Path, config: &Path, args: Vec<std::ffi::OsString>) -> Value {
    let output = run(home, config, args);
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

fn run(home: &Path, config: &Path, args: Vec<std::ffi::OsString>) -> Output {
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
