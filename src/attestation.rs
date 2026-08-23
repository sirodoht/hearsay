use std::{collections::HashSet, path::Path};

use keri_controller::{
    config::ControllerConfig, controller::Controller, identifier::Identifier, CesrPrimitive,
    IdentifierPrefix,
};
use keri_core::{
    actor::parse_event_stream,
    event_message::signed_event_message::{Message, Notice},
};
use serde::Serialize;

use crate::{
    bundle::{Bundle, BundleBuilder, BundleError},
    contact::{ContactError, ContactRecord},
    domain::{DomainError, KnowsV1},
    keriox::{self, SmokeError},
    network::NetworkConfig,
    store::{Home, StoreError},
};

#[derive(Debug, thiserror::Error)]
pub enum AttestationError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Bundle(#[from] BundleError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Contact(#[from] ContactError),
    #[error(transparent)]
    Keriox(#[from] SmokeError),
    #[error(transparent)]
    Proposal(#[from] crate::proposal::ProposalError),
    #[error("Schema error: invalid attestation JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Verification error: {0}")]
    Verification(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct AttestationView {
    pub valid: bool,
    pub relationship: &'static str,
    pub issuer: String,
    pub subject: String,
    pub record_said: String,
    pub anchor_sequence: u64,
    pub anchor_event_digest: String,
    pub witness_receipts: usize,
    pub required_receipts: usize,
    pub lifecycle_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hearsay_approvals_valid: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hearsay_approvals_required: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keri_group_threshold: Option<u64>,
}

pub async fn issue_knows(
    home: &Home,
    config_path: &Path,
    issuer_alias: &str,
    subject: IdentifierPrefix,
    output: &Path,
) -> Result<AttestationView, AttestationError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let stored = home.load_identity(issuer_alias)?;
    let subject_contact_json = home.load_contact_json(&subject)?;
    let subject_contact: ContactRecord = serde_json::from_slice(&subject_contact_json)?;
    subject_contact.validate(&network)?;
    if subject_contact.aid != subject {
        return Err(AttestationError::Verification(
            "stored contact AID does not match attestation subject".to_owned(),
        ));
    }
    let subject_kel = home.load_contact_kel(&subject)?;
    let record = KnowsV1::new(stored.metadata.aid.clone(), subject.clone())?;
    let canonical = record.canonical_json()?;
    let said = record.said().to_string();
    home.save_record(&said, &canonical)?;
    let anchored = keriox::anchor_record(
        &network,
        &stored.db_path,
        stored.metadata.aid.clone(),
        &stored.current_seed,
        record.said(),
    )
    .await?;
    let issuer_contact = serde_json::to_vec_pretty(&ContactRecord::from_network(
        stored.metadata.aid.clone(),
        &network,
    ))?;
    let issuer = stored.metadata.aid.to_str();
    let subject_text = subject.to_str();
    BundleBuilder::new("individual-attestation-proof", &said)
        .add(format!("records/{said}.json"), canonical)?
        .add(format!("contacts/{issuer}.json"), issuer_contact)?
        .add(
            format!("contacts/{subject_text}.json"),
            subject_contact_json,
        )?
        .add(format!("keri/events/{issuer}.cesr"), anchored.kel)?
        .add(format!("keri/events/{subject_text}.cesr"), subject_kel)?
        .write(output)?;

    Ok(AttestationView {
        valid: true,
        relationship: "knows",
        issuer,
        subject: subject_text,
        record_said: said,
        anchor_sequence: anchored.anchor_sequence,
        anchor_event_digest: anchored.anchor_event_digest,
        witness_receipts: anchored.anchor_receipts,
        required_receipts: network.witness_threshold as usize,
        lifecycle_status: "revocation status not established by supplied evidence",
        hearsay_approvals_valid: None,
        hearsay_approvals_required: None,
        keri_group_threshold: None,
    })
}

pub fn verify(
    home: &Home,
    config_path: &Path,
    proof_path: &Path,
) -> Result<AttestationView, AttestationError> {
    let kind = Bundle::read_any(proof_path)?.manifest.kind;
    if kind == "organization-attestation-proof" {
        return Ok(crate::proposal::verify_attestation(
            home,
            config_path,
            proof_path,
        )?);
    }
    if kind != "individual-attestation-proof" {
        return Err(AttestationError::Verification(format!(
            "unsupported attestation proof kind {kind:?}"
        )));
    }
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let bundle = Bundle::read(proof_path, "individual-attestation-proof")?;
    let root = bundle.manifest.root_record.clone();
    let record: KnowsV1 = serde_json::from_slice(bundle.file(&format!("records/{root}.json"))?)?;
    record.validate()?;
    if record.said().to_string() != root {
        return Err(AttestationError::Verification(
            "proof root does not match attestation SAID".to_owned(),
        ));
    }

    let issuer = record.issuer.to_str();
    let subject = record.subject.to_str();
    let issuer_contact: ContactRecord =
        serde_json::from_slice(bundle.file(&format!("contacts/{issuer}.json"))?)?;
    let subject_contact: ContactRecord =
        serde_json::from_slice(bundle.file(&format!("contacts/{subject}.json"))?)?;
    issuer_contact.validate(&network)?;
    subject_contact.validate(&network)?;
    if issuer_contact.aid != record.issuer || subject_contact.aid != record.subject {
        return Err(AttestationError::Verification(
            "contact evidence does not match record AIDs".to_owned(),
        ));
    }

    let verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    let controller = Controller::new(ControllerConfig {
        db_path: verification.path().to_path_buf(),
        ..Default::default()
    })
    .map_err(|error| SmokeError::Keriox(error.to_string()))?;
    import_kel(
        &controller,
        &record.issuer,
        bundle.file(&format!("keri/events/{issuer}.cesr"))?,
    )?;
    import_kel(
        &controller,
        &record.subject,
        bundle.file(&format!("keri/events/{subject}.cesr"))?,
    )?;
    let issuer_identifier = Identifier::new(
        record.issuer.clone(),
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    let subject_identifier = Identifier::new(
        record.subject.clone(),
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    keriox::describe_identifier(&issuer_identifier, &network)?;
    keriox::describe_identifier(&subject_identifier, &network)?;
    let (anchor_sequence, anchor_event_digest, witness_receipts) =
        keriox::find_anchor(&issuer_identifier, record.said())?;
    if witness_receipts < network.witness_threshold as usize {
        return Err(SmokeError::InsufficientReceipts {
            found: witness_receipts,
            required: network.witness_threshold as usize,
        }
        .into());
    }

    Ok(AttestationView {
        valid: true,
        relationship: "knows",
        issuer,
        subject,
        record_said: root,
        anchor_sequence,
        anchor_event_digest,
        witness_receipts,
        required_receipts: network.witness_threshold as usize,
        lifecycle_status: "revocation status not established by supplied evidence",
        hearsay_approvals_valid: None,
        hearsay_approvals_required: None,
        keri_group_threshold: None,
    })
}

fn import_kel(
    controller: &Controller,
    aid: &IdentifierPrefix,
    kel: &[u8],
) -> Result<(), AttestationError> {
    let messages = parse_event_stream(kel)
        .map_err(|error| AttestationError::Verification(error.to_string()))?;
    if messages.is_empty() {
        return Err(AttestationError::Verification(format!(
            "KEL for {} is empty",
            aid.to_str()
        )));
    }
    let mut seen_sequences = HashSet::new();
    for message in messages {
        let Message::Notice(notice) = &message else {
            return Err(AttestationError::Verification(
                "proof KEL contains a non-notice message".to_owned(),
            ));
        };
        if let Notice::Event(incoming) = notice {
            let event = &incoming.event_message;
            if event.data.get_prefix() != *aid {
                return Err(AttestationError::Verification(
                    "proof KEL contains an event for a different identifier".to_owned(),
                ));
            }
            if !seen_sequences.insert(event.data.get_sn()) {
                return Err(AttestationError::Verification(format!(
                    "proof KEL contains a duplicated event at sequence {}",
                    event.data.get_sn()
                )));
            }
        }
        controller
            .known_events
            .process(&message)
            .map_err(|error| AttestationError::Verification(error.to_string()))?;
    }
    Ok(())
}
