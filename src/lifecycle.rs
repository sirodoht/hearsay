use std::path::Path;

use keri_controller::CesrPrimitive;

use crate::{
    attestation::{self, AttestationError},
    bundle::{Bundle, BundleBuilder, BundleError},
    contact::ContactRecord,
    domain::{DomainError, KnowsV1, RevocationV1},
    keriox::{self, SmokeError},
    network::NetworkConfig,
    proposal::{self, ProposalError, RevocationView},
    store::{Home, StoreError},
};

#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Bundle(#[from] BundleError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Keriox(#[from] SmokeError),
    #[error(transparent)]
    Attestation(#[from] AttestationError),
    #[error(transparent)]
    Proposal(#[from] ProposalError),
    #[error("Schema error: invalid lifecycle JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Verification error: {0}")]
    Verification(String),
}

pub async fn revoke_individual(
    home: &Home,
    config_path: &Path,
    target_proof: &Path,
    issuer_alias: &str,
    output: &Path,
) -> Result<RevocationView, LifecycleError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let target_view = attestation::verify(home, config_path, target_proof)?;
    let target_bundle = Bundle::read_any(target_proof)?;
    let target_said = target_bundle.manifest.root_record.clone();
    let target: KnowsV1 =
        serde_json::from_slice(target_bundle.file(&format!("records/{target_said}.json"))?)?;
    target.validate()?;
    let issuer = home.load_identity(issuer_alias)?;
    if target.said().to_string() != target_said
        || target_view.issuer != issuer.metadata.aid.to_str()
        || target.issuer != issuer.metadata.aid
    {
        return Err(LifecycleError::Verification(
            "only the original individual issuer may revoke this attestation".to_owned(),
        ));
    }
    let revocation = RevocationV1::new(issuer.metadata.aid.clone(), target.said().clone())?;
    let canonical = revocation.canonical_json()?;
    let anchored = keriox::anchor_record(
        &network,
        &issuer.db_path,
        issuer.metadata.aid.clone(),
        &issuer.current_seed,
        revocation.said(),
    )
    .await?;
    let revocation_said = revocation.said().to_string();
    let issuer_aid = issuer.metadata.aid.to_str();
    let contact = ContactRecord::from_network(issuer.metadata.aid.clone(), &network);
    BundleBuilder::new("revocation-proof", &revocation_said)
        .add(format!("records/{revocation_said}.json"), canonical.clone())?
        .add(
            format!("records/{target_said}.json"),
            target.canonical_json()?,
        )?
        .add(
            format!("contacts/{issuer_aid}.json"),
            serde_json::to_vec_pretty(&contact)?,
        )?
        .add(format!("keri/events/{issuer_aid}.cesr"), anchored.kel)?
        .write(output)?;
    home.save_record(&revocation_said, &canonical)?;
    Ok(RevocationView {
        historical_attestation_valid: true,
        lifecycle_status: "revoked",
        target_said,
        revocation_said,
        issuer: issuer_aid,
        anchor_sequence: anchored.anchor_sequence,
        anchor_event_digest: anchored.anchor_event_digest,
        witness_receipts: anchored.anchor_receipts,
        required_receipts: network.witness_threshold as usize,
        hearsay_approvals_valid: None,
        hearsay_approvals_required: None,
    })
}

pub fn verify_revocation(
    home: &Home,
    config_path: &Path,
    target_proof: &Path,
    revocation_proof: &Path,
) -> Result<RevocationView, LifecycleError> {
    let target_view = attestation::verify(home, config_path, target_proof)?;
    let target_bundle = Bundle::read_any(target_proof)?;
    let target_said = target_bundle.manifest.root_record.clone();
    let target: KnowsV1 =
        serde_json::from_slice(target_bundle.file(&format!("records/{target_said}.json"))?)?;
    target.validate()?;
    let bundle = Bundle::read(revocation_proof, "revocation-proof")?;
    let root = bundle.manifest.root_record.clone();
    let revocation: RevocationV1 =
        serde_json::from_slice(bundle.file(&format!("records/{root}.json"))?)?;
    revocation.validate()?;
    if revocation.said().to_string() != root
        || revocation.target != *target.said()
        || revocation.issuer != target.issuer
        || target_view.issuer != revocation.issuer.to_str()
    {
        return Err(LifecycleError::Verification(
            "revocation does not match the independently verified target and issuer".to_owned(),
        ));
    }
    if contains_organization_proposal(&bundle)? {
        return Ok(proposal::verify_organization_revocation(
            home,
            config_path,
            revocation_proof,
            target.said(),
        )?);
    }

    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let issuer_aid = revocation.issuer.to_str();
    let issuer_kel = bundle.file(&format!("keri/events/{issuer_aid}.cesr"))?;
    let verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    let controller = keriox::verification_controller(verification.path())?;
    keriox::import_and_verify_kel_into(
        &network,
        &controller,
        revocation.issuer.clone(),
        issuer_kel,
    )?;
    let (sequence, digest, receipts) =
        keriox::find_anchor_from(&controller, revocation.issuer.clone(), revocation.said())?;
    if receipts < network.witness_threshold as usize {
        return Err(SmokeError::InsufficientReceipts {
            found: receipts,
            required: network.witness_threshold as usize,
        }
        .into());
    }
    Ok(RevocationView {
        historical_attestation_valid: true,
        lifecycle_status: "revoked",
        target_said,
        revocation_said: revocation.said().to_string(),
        issuer: issuer_aid,
        anchor_sequence: sequence,
        anchor_event_digest: digest,
        witness_receipts: receipts,
        required_receipts: network.witness_threshold as usize,
        hearsay_approvals_valid: None,
        hearsay_approvals_required: None,
    })
}

fn contains_organization_proposal(bundle: &Bundle) -> Result<bool, LifecycleError> {
    for (path, bytes) in bundle.files() {
        if !path.starts_with("records/") || !path.ends_with(".json") {
            continue;
        }
        let value: serde_json::Value = serde_json::from_slice(bytes)?;
        if value.get("schema").and_then(serde_json::Value::as_str)
            == Some("hearsay.organization-action-proposal/v1")
        {
            return Ok(true);
        }
    }
    Ok(false)
}
