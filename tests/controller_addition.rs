use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use hearsay::bundle::{Bundle, BundleBuilder};
use serde_json::Value;

#[test]
#[ignore = "requires local KERIOX witness and watcher containers"]
fn signed_consent_adds_controller_without_changing_organization_aid() {
    let config = std::env::var_os("HEARSAY_NETWORK_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config/local-network.json"));
    let root = tempfile::tempdir().unwrap();
    let theo_home = root.path().join("theo");
    let zarinah_home = root.path().join("zarinah");
    let invitation = root.path().join("zarinah-controller-invite.hsy");
    let acceptance = root.path().join("zarinah-controller-acceptance.hsy");
    let proof = root.path().join("embassy-controller-addition-proof.hsy");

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
    let theo_aid = theo["identity"]["aid"].as_str().unwrap();
    let zarinah_aid = zarinah["identity"]["aid"].as_str().unwrap();
    let created = run_json(
        &theo_home,
        &config,
        ["org", "create", "embassy", "--controller", "theo"],
    );
    let embassy_aid = created["organization"]["aid"].as_str().unwrap();

    let invited = run_json_owned(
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
    assert_eq!(invited["controller_change"]["organization"], embassy_aid);
    assert_eq!(invited["controller_change"]["controller_set_version"], 1);

    let wrong_acceptor = run_owned(
        &theo_home,
        &config,
        vec![
            "org".into(),
            "controller".into(),
            "accept".into(),
            invitation.as_os_str().to_owned(),
            "--alias".into(),
            "theo".into(),
            "--out".into(),
            root.path().join("wrong.hsy").into_os_string(),
        ],
    );
    assert_eq!(wrong_acceptor.status.code(), Some(20));

    let accepted = run_json_owned(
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
    assert!(accepted["controller_change"]["acceptance_said"].is_string());

    let finalized = run_json_owned(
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
            proof.as_os_str().to_owned(),
        ],
    );
    let change = &finalized["controller_change"];
    assert_eq!(change["organization"], embassy_aid);
    assert_ne!(change["organization"], theo_aid);
    assert_ne!(change["organization"], zarinah_aid);
    assert_eq!(change["controller_set_version"], 2);
    assert_eq!(
        change["controllers"],
        serde_json::json!([theo_aid, zarinah_aid])
    );
    assert_eq!(change["hearsay_approval_threshold"], 2);
    assert_eq!(change["keri_group_threshold"], 1);
    assert!(change["effective_group_sequence"].as_u64().unwrap() > 1);
    assert!(change["witness_receipts"].as_u64().unwrap() >= 2);

    let replay = run_owned(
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
            root.path().join("replay.hsy").into_os_string(),
        ],
    );
    assert_eq!(replay.status.code(), Some(50));

    for verifier_home in [root.path().join("fresh-verifier"), zarinah_home.clone()] {
        let verified = run_json_owned(
            &verifier_home,
            &config,
            vec![
                "verify".into(),
                "controller-set".into(),
                proof.as_os_str().to_owned(),
            ],
        );
        assert_eq!(verified["controller_change"]["valid"], true);
        assert_eq!(verified["controller_change"]["organization"], embassy_aid);
    }
    let zarinah_copy = run_json(&zarinah_home, &config, ["org", "show", "embassy"]);
    assert_eq!(zarinah_copy["organization"]["controller_set_version"], 2);
    assert_eq!(zarinah_copy["organization"]["aid"], embassy_aid);

    let tampered = root.path().join("tampered-controller-set.hsy");
    tamper_current_record_and_rehash(&proof, &tampered);
    let rejected = run_owned(
        &root.path().join("tampered-verifier"),
        &config,
        vec![
            "verify".into(),
            "controller-set".into(),
            tampered.as_os_str().to_owned(),
        ],
    );
    assert_eq!(rejected.status.code(), Some(20));
}

fn tamper_current_record_and_rehash(source: &Path, destination: &Path) {
    let bundle = Bundle::read(source, "controller-addition-proof").unwrap();
    let root = bundle.manifest.root_record.clone();
    let record_path = format!("records/{root}.json");
    let mut builder = BundleBuilder::new("controller-addition-proof", root);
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
