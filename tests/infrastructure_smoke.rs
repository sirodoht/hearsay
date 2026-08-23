use std::{env, path::PathBuf};

use hearsay::keriox::run_inception_smoke;

/// Requires `docker compose -f infrastructure/docker-compose.yml up -d` and
/// a generated `config/local-network.json`.
#[async_std::test]
#[ignore = "requires local KERIOX witness and watcher containers"]
async fn identifier_inception_obtains_two_witness_receipts() {
    let network_path = env::var_os("HEARSAY_NETWORK_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config/local-network.json"));
    let store = tempfile::tempdir().expect("create isolated KERIOX store");

    let result = run_inception_smoke(&network_path, store.path())
        .await
        .expect("incept an identifier against the local network");

    println!(
        "incepted {} with {} witness receipts ({} required)",
        result.aid, result.witness_receipts, result.required_receipts
    );

    assert_eq!(result.required_receipts, 2);
    assert!(result.witness_receipts >= 2, "{result:?}");
    assert!(
        store.path().read_dir().unwrap().next().is_some(),
        "released KERIOX controller did not persist its Redb state"
    );
}
