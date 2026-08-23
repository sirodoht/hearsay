use std::path::Path;

use keri_controller::IdentifierPrefix;
use serde::Serialize;

use crate::{
    keriox::{self, SmokeError},
    network::{NetworkConfig, NetworkConfigError},
    store::{Home, StoreError},
};

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Keriox(#[from] SmokeError),
}

impl From<NetworkConfigError> for IdentityError {
    fn from(error: NetworkConfigError) -> Self {
        Self::Keriox(SmokeError::Network(error))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct IdentityView {
    pub alias: Option<String>,
    pub aid: String,
    pub sequence: u64,
    pub event_digest: String,
    pub witness_receipts: usize,
    pub required_receipts: usize,
    pub transferable: bool,
    pub next_key_committed: bool,
}

pub async fn create(
    home: &Home,
    config_path: &Path,
    alias: &str,
) -> Result<(IdentityView, bool), IdentityError> {
    let network = NetworkConfig::load(config_path)?;
    let staging = home.begin_identity(alias)?;
    let current_seed = keriox::generate_seed();
    let next_seed = keriox::generate_seed();
    let result =
        keriox::incept_identity(&network, &staging.db_path(), &current_seed, &next_seed).await?;
    let aid: IdentifierPrefix = result.aid.parse().map_err(|error| {
        StoreError::Other(format!("KERIOX returned an invalid identifier: {error}"))
    })?;
    staging.commit(
        alias,
        &aid,
        &current_seed,
        &next_seed,
        result.witness_receipts,
    )?;
    let warn_plaintext = home.mark_key_warning_shown()?;
    Ok((view(Some(alias.to_owned()), result), warn_plaintext))
}

pub fn show(home: &Home, config_path: &Path, alias: &str) -> Result<IdentityView, IdentityError> {
    let network = NetworkConfig::load(config_path)?;
    let stored = home.load_identity(alias)?;
    let result = keriox::describe_stored_identity(&stored.db_path, stored.metadata.aid, &network)?;
    Ok(view(Some(alias.to_owned()), result))
}

pub async fn rotate(
    home: &Home,
    config_path: &Path,
    alias: &str,
) -> Result<IdentityView, IdentityError> {
    let network = NetworkConfig::load(config_path)?;
    let (stored, existing_journal) = home.load_identity_for_rotation(alias)?;
    let journal = match existing_journal {
        Some(journal) => journal,
        None => home.prepare_rotation(
            alias,
            stored.metadata.aid.clone(),
            stored.next_seed.clone(),
            keriox::generate_seed(),
        )?,
    };
    if journal.aid != stored.metadata.aid {
        return Err(StoreError::Other(
            "rotation journal AID does not match stored identity".to_owned(),
        )
        .into());
    }
    let result = keriox::rotate_identity(
        &network,
        &stored.db_path,
        stored.metadata.aid,
        &journal.new_current_seed,
        &journal.new_next_seed,
    )
    .await?;
    home.finish_rotation(alias, &journal, result.witness_receipts)?;
    Ok(view(Some(alias.to_owned()), result))
}

pub async fn verify(
    home: &Home,
    config_path: &Path,
    aid: IdentifierPrefix,
) -> Result<IdentityView, IdentityError> {
    let network = NetworkConfig::load(config_path)?;
    let result =
        keriox::resolve_and_verify_identity(&network, &home.verification_db()?, aid).await?;
    Ok(view(None, result))
}

fn view(alias: Option<String>, result: keriox::SmokeResult) -> IdentityView {
    IdentityView {
        alias,
        aid: result.aid,
        sequence: result.sequence,
        event_digest: result.event_digest,
        witness_receipts: result.witness_receipts,
        required_receipts: result.required_receipts,
        transferable: true,
        next_key_committed: true,
    }
}
