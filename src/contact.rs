use std::path::Path;

use keri_controller::{CesrPrimitive, IdentifierPrefix};
use serde::{Deserialize, Serialize};

use crate::{
    bundle::{Bundle, BundleBuilder, BundleError},
    identity::IdentityView,
    keriox::{self, SmokeError},
    network::{NetworkConfig, NetworkEndpoint},
    store::{Home, StoreError},
};

const CONTACT_SCHEMA: &str = "hearsay.contact/v1";

#[derive(Debug, thiserror::Error)]
pub enum ContactError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Bundle(#[from] BundleError),
    #[error(transparent)]
    Keriox(#[from] SmokeError),
    #[error("Schema error: invalid contact JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Schema error: unsupported contact schema {0:?}")]
    Schema(String),
    #[error("Schema error: bundle root does not match contact AID")]
    RootMismatch,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContactRecord {
    pub schema: String,
    pub aid: IdentifierPrefix,
    pub witness_threshold: u64,
    pub witnesses: Vec<NetworkEndpoint>,
    pub watcher: NetworkEndpoint,
}

impl ContactRecord {
    pub fn from_network(aid: IdentifierPrefix, network: &NetworkConfig) -> Self {
        Self {
            schema: CONTACT_SCHEMA.to_owned(),
            aid,
            witness_threshold: network.witness_threshold,
            witnesses: network.witnesses.clone(),
            watcher: network.watcher.clone(),
        }
    }

    pub fn validate(&self, configured: &NetworkConfig) -> Result<(), ContactError> {
        if self.schema != CONTACT_SCHEMA {
            return Err(ContactError::Schema(self.schema.clone()));
        }
        let contact_network = NetworkConfig {
            schema: configured.schema.clone(),
            witness_threshold: self.witness_threshold,
            witnesses: self.witnesses.clone(),
            watcher: self.watcher.clone(),
        };
        contact_network.validate().map_err(SmokeError::from)?;
        if serde_json::to_value(&contact_network)? != serde_json::to_value(configured)? {
            return Err(ContactError::Schema(
                "contact endpoints do not match configured network".to_owned(),
            ));
        }
        Ok(())
    }
}

pub fn export(
    home: &Home,
    config_path: &Path,
    alias: &str,
    output: &Path,
) -> Result<IdentityView, ContactError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let stored = home.load_identity(alias)?;
    let (kel, result) = keriox::export_kel(&stored.db_path, stored.metadata.aid.clone(), &network)?;
    let record = ContactRecord::from_network(stored.metadata.aid.clone(), &network);
    let contact_json = serde_json::to_vec_pretty(&record)?;
    let aid = record.aid.to_str();
    BundleBuilder::new("contact", &aid)
        .add(format!("contacts/{aid}.json"), contact_json)?
        .add(format!("keri/events/{aid}.cesr"), kel)?
        .write(output)?;

    Ok(to_view(Some(alias.to_owned()), result))
}

pub fn import(home: &Home, config_path: &Path, input: &Path) -> Result<IdentityView, ContactError> {
    let configured_network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let bundle = Bundle::read(input, "contact")?;
    let contact_path = bundle
        .files()
        .find_map(|(path, _)| path.starts_with("contacts/").then_some(path))
        .ok_or_else(|| BundleError::MissingFile("contacts/<aid>.json".to_owned()))?;
    let record: ContactRecord = serde_json::from_slice(bundle.file(contact_path)?)?;
    record.validate(&configured_network)?;
    if bundle.manifest.root_record != record.aid.to_str() {
        return Err(ContactError::RootMismatch);
    }
    let aid = record.aid.clone();
    let kel_path = format!("keri/events/{}.cesr", aid.to_str());
    let kel = bundle.file(&kel_path)?;
    let result = keriox::import_and_verify_kel(
        &configured_network,
        &home.verification_db()?,
        aid.clone(),
        kel,
    )?;
    home.save_contact(&aid, bundle.file(contact_path)?, kel)?;
    Ok(to_view(None, result))
}

fn to_view(alias: Option<String>, result: keriox::SmokeResult) -> IdentityView {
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
