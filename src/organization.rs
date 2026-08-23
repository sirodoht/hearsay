use std::path::Path;

use keri_controller::{CesrPrimitive, IdentifierPrefix};
use serde::{Deserialize, Serialize};

use crate::{
    domain::{ControllerSetV1, DomainError},
    keriox::{self, SmokeError},
    network::NetworkConfig,
    store::{Home, StoreError},
};

const ORGANIZATION_SCHEMA: &str = "hearsay.organization/v1";

#[derive(Debug, thiserror::Error)]
pub enum OrganizationError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Keriox(#[from] SmokeError),
    #[error("Schema error: invalid organization JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Policy error: organization AID must differ from its controller AID")]
    IdentityCollision,
    #[error("Schema error: unsupported organization schema {0:?}")]
    Schema(String),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationMetadata {
    pub schema: String,
    pub alias: String,
    pub aid: IdentifierPrefix,
    pub founder: IdentifierPrefix,
    pub controller_set: ControllerSetV1,
    pub keri_group_threshold: u64,
    pub latest_sequence: u64,
    pub latest_event_digest: String,
    pub witness_receipts: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct OrganizationView {
    pub alias: String,
    pub aid: String,
    pub controllers: Vec<String>,
    pub controller_set_version: u64,
    pub controller_set_said: String,
    pub hearsay_approval_threshold: u64,
    pub keri_group_threshold: u64,
    pub latest_sequence: u64,
    pub latest_event_digest: String,
    pub witness_receipts: usize,
    pub required_receipts: usize,
}

pub async fn create(
    home: &Home,
    config_path: &Path,
    alias: &str,
    controller_alias: &str,
) -> Result<OrganizationView, OrganizationError> {
    home.ensure_organization_absent(alias)?;
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let controller = home.load_identity(controller_alias)?;
    let (group, controller_set) = keriox::incept_single_controller_group(
        &network,
        &controller.db_path,
        controller.metadata.aid.clone(),
        &controller.current_seed,
        |organization, sequence, digest| {
            let record = ControllerSetV1::initial(
                organization.clone(),
                controller.metadata.aid.clone(),
                sequence,
                digest.clone(),
            )
            .map_err(|error| SmokeError::Keriox(error.to_string()))?;
            Ok((record.said().clone(), record))
        },
    )
    .await?;
    if group.organization == controller.metadata.aid {
        return Err(OrganizationError::IdentityCollision);
    }
    let canonical = controller_set.canonical_json()?;
    home.save_record(&controller_set.said().to_string(), &canonical)?;
    let metadata = OrganizationMetadata {
        schema: ORGANIZATION_SCHEMA.to_owned(),
        alias: alias.to_owned(),
        aid: group.organization,
        founder: controller.metadata.aid,
        controller_set,
        keri_group_threshold: group.keri_threshold,
        latest_sequence: group.controller_set_anchor_sequence,
        latest_event_digest: group.controller_set_anchor_digest,
        witness_receipts: group.witness_receipts,
    };
    home.save_organization(alias, &serde_json::to_vec_pretty(&metadata)?, &group.kel)?;
    to_view(&metadata, network.witness_threshold as usize)
}

pub fn show(
    home: &Home,
    config_path: &Path,
    alias: &str,
) -> Result<OrganizationView, OrganizationError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let metadata: OrganizationMetadata = serde_json::from_slice(&home.load_organization(alias)?)?;
    to_view(&metadata, network.witness_threshold as usize)
}

fn to_view(
    metadata: &OrganizationMetadata,
    required_receipts: usize,
) -> Result<OrganizationView, OrganizationError> {
    if metadata.schema != ORGANIZATION_SCHEMA {
        return Err(OrganizationError::Schema(metadata.schema.clone()));
    }
    if metadata.aid == metadata.founder {
        return Err(OrganizationError::IdentityCollision);
    }
    metadata.controller_set.validate()?;
    if metadata.controller_set.organization != metadata.aid {
        return Err(OrganizationError::Schema(
            "controller set refers to another organization".to_owned(),
        ));
    }
    Ok(OrganizationView {
        alias: metadata.alias.clone(),
        aid: metadata.aid.to_str(),
        controllers: metadata
            .controller_set
            .controllers
            .iter()
            .map(CesrPrimitive::to_str)
            .collect(),
        controller_set_version: metadata.controller_set.version,
        controller_set_said: metadata.controller_set.said().to_string(),
        hearsay_approval_threshold: metadata.controller_set.approval_threshold,
        keri_group_threshold: metadata.keri_group_threshold,
        latest_sequence: metadata.latest_sequence,
        latest_event_digest: metadata.latest_event_digest.clone(),
        witness_receipts: metadata.witness_receipts,
        required_receipts,
    })
}
