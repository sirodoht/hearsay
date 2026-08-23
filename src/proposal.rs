use std::{collections::BTreeMap, path::Path};

use keri_controller::{CesrPrimitive, IdentifierPrefix};
use serde::Serialize;

use crate::{
    attestation::AttestationView,
    bundle::{Bundle, BundleBuilder, BundleError},
    domain::{
        ControllerApprovalV1, ControllerSetV1, DomainError, KnowsV1, OrganizationAction,
        OrganizationActionKind, OrganizationActionProposalV1, RevocationV1,
        ORGANIZATION_ACTION_PROPOSAL_SCHEMA,
    },
    keriox::{self, SmokeError},
    network::NetworkConfig,
    organization::{self, GovernanceEnvelope, OrganizationError, OrganizationMetadata},
    store::{Home, StoreError},
};

#[derive(Debug, thiserror::Error)]
pub enum ProposalError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Bundle(#[from] BundleError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Keriox(#[from] SmokeError),
    #[error(transparent)]
    Organization(#[from] OrganizationError),
    #[error("Schema error: invalid governance JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Verification error: {0}")]
    Verification(String),
    #[error("Pending approvals: {found} valid; {required} required")]
    Pending { found: usize, required: usize },
    #[error("Replay error: {0}")]
    Replay(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct ProposalView {
    pub proposal_said: String,
    pub organization: String,
    pub controller_set: String,
    pub record_said: String,
    pub action: &'static str,
    pub proposer: String,
    pub candidate_event_digest: String,
    pub approvals_valid: usize,
    pub approvals_required: usize,
    pub finalized: bool,
    pub witness_receipts: usize,
    pub required_receipts: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct RevocationView {
    pub historical_attestation_valid: bool,
    pub lifecycle_status: &'static str,
    pub target_said: String,
    pub revocation_said: String,
    pub issuer: String,
    pub anchor_sequence: u64,
    pub anchor_event_digest: String,
    pub witness_receipts: usize,
    pub required_receipts: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hearsay_approvals_valid: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hearsay_approvals_required: Option<usize>,
}

pub enum FinalizationView {
    Attestation(AttestationView),
    Revocation(RevocationView),
}

struct ProposalEvidence {
    bundle: Bundle,
    proposal: OrganizationActionProposalV1,
    record: ApplicationRecord,
    candidate: Vec<u8>,
    metadata: OrganizationMetadata,
    prior_organization_kel: Vec<u8>,
}

enum ApplicationRecord {
    Issue(KnowsV1),
    Revoke {
        revocation: RevocationV1,
        target: Box<KnowsV1>,
    },
}

impl ApplicationRecord {
    fn said(&self) -> &said::SelfAddressingIdentifier {
        match self {
            Self::Issue(record) => record.said(),
            Self::Revoke { revocation, .. } => revocation.said(),
        }
    }

    fn issuer(&self) -> &IdentifierPrefix {
        match self {
            Self::Issue(record) => &record.issuer,
            Self::Revoke { revocation, .. } => &revocation.issuer,
        }
    }

    fn subject(&self) -> &IdentifierPrefix {
        match self {
            Self::Issue(record) => &record.subject,
            Self::Revoke { target, .. } => &target.subject,
        }
    }
}

struct ApprovalEvidence {
    record: ControllerApprovalV1,
    envelope: GovernanceEnvelope,
}

pub fn propose_knows(
    home: &Home,
    config_path: &Path,
    organization_alias: &str,
    subject: IdentifierPrefix,
    proposer_alias: &str,
    output: &Path,
) -> Result<ProposalView, ProposalError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    organization::show(home, config_path, organization_alias)?;
    let metadata: OrganizationMetadata =
        serde_json::from_slice(&home.load_organization(organization_alias)?)?;
    if metadata.controller_set.version != 2 || metadata.controller_set.approval_threshold != 2 {
        return Err(ProposalError::Verification(
            "organization attestations require controller-set version 2 and Hearsay threshold 2"
                .to_owned(),
        ));
    }
    let proposer = home.load_identity(proposer_alias)?;
    if !metadata
        .controller_set
        .controllers
        .contains(&proposer.metadata.aid)
    {
        return Err(ProposalError::Verification(
            "proposer is not a current organization controller".to_owned(),
        ));
    }
    let subject_kel = home.load_contact_kel(&subject).map_err(|_| {
        ProposalError::Verification(
            "subject contact is not imported; validate the subject KEL first".to_owned(),
        )
    })?;
    let record = KnowsV1::new(metadata.aid.clone(), subject.clone())?;
    let record_said = record.said().to_string();
    let organization_kel = home.load_organization_kel(organization_alias)?;
    let candidate = keriox::prepare_group_anchor(
        &network,
        &proposer.db_path,
        proposer.metadata.aid.clone(),
        metadata.aid.clone(),
        &organization_kel,
        record.said(),
    )?;
    let proposal = OrganizationActionProposalV1::new(
        metadata.aid.clone(),
        metadata.controller_set.said().clone(),
        OrganizationAction {
            kind: OrganizationActionKind::IssuePersonallyKnown,
            record: record.said().clone(),
        },
        candidate.digest.clone(),
        proposer.metadata.aid.clone(),
    )?;
    let proposal_bytes = proposal.canonical_json()?;
    let envelope = organization::sign_envelope(
        &proposer,
        &proposal_bytes,
        candidate.participant_establishment.clone(),
    )?;
    let proposal_said = proposal.said().to_string();
    let candidate_digest = candidate.digest.to_string();
    let mut builder = BundleBuilder::new("organization-action-proposal", &proposal_said)
        .add(
            format!("records/{proposal_said}.json"),
            proposal_bytes.clone(),
        )?
        .add(
            format!("records/{record_said}.json"),
            record.canonical_json()?,
        )?
        .add(
            format!("envelopes/{proposal_said}.cesr"),
            serde_json::to_vec(&envelope)?,
        )?
        .add(
            format!("keri/candidates/{candidate_digest}.cesr"),
            candidate.bytes,
        )?
        .add(
            format!("keri/candidates/{candidate_digest}.prior.cesr"),
            candidate.organization_kel.clone(),
        )?
        .add(
            format!("keri/events/{}.cesr", subject.to_str()),
            subject_kel,
        )?;
    builder = add_controller_evidence(
        builder,
        home,
        &metadata,
        &candidate.organization_kel,
        &proposer.metadata.aid,
        &candidate.participant_kel,
    )?;
    builder.write(output)?;
    home.save_record(&record_said, &record.canonical_json()?)?;
    home.save_record(&proposal_said, &proposal_bytes)?;
    home.save_envelope(&proposal_said, &serde_json::to_vec(&envelope)?)?;
    Ok(proposal_view(
        &proposal,
        0,
        metadata.controller_set.approval_threshold as usize,
        false,
        0,
        network.witness_threshold as usize,
    ))
}

pub fn propose_revocation(
    home: &Home,
    config_path: &Path,
    organization_alias: &str,
    target_proof: &Path,
    proposer_alias: &str,
    output: &Path,
) -> Result<ProposalView, ProposalError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let target_view = verify_attestation(home, config_path, target_proof)?;
    let target_bundle = Bundle::read(target_proof, "organization-attestation-proof")?;
    let target_said = target_bundle.manifest.root_record.clone();
    let target: KnowsV1 =
        serde_json::from_slice(target_bundle.file(&format!("records/{target_said}.json"))?)?;
    target.validate()?;
    if target.said().to_string() != target_said || !target_view.valid {
        return Err(ProposalError::Verification(
            "revocation target is not a valid organization attestation".to_owned(),
        ));
    }
    organization::show(home, config_path, organization_alias)?;
    let metadata: OrganizationMetadata =
        serde_json::from_slice(&home.load_organization(organization_alias)?)?;
    if metadata.aid != target.issuer {
        return Err(ProposalError::Verification(
            "organization cannot revoke another issuer's attestation".to_owned(),
        ));
    }
    let proposer = home.load_identity(proposer_alias)?;
    if !metadata
        .controller_set
        .controllers
        .contains(&proposer.metadata.aid)
    {
        return Err(ProposalError::Verification(
            "revocation proposer is not a current organization controller".to_owned(),
        ));
    }
    let revocation = RevocationV1::new(metadata.aid.clone(), target.said().clone())?;
    let organization_kel = home.load_organization_kel(organization_alias)?;
    let candidate = keriox::prepare_group_anchor(
        &network,
        &proposer.db_path,
        proposer.metadata.aid.clone(),
        metadata.aid.clone(),
        &organization_kel,
        revocation.said(),
    )?;
    let proposal = OrganizationActionProposalV1::new(
        metadata.aid.clone(),
        metadata.controller_set.said().clone(),
        OrganizationAction {
            kind: OrganizationActionKind::RevokePersonallyKnown,
            record: revocation.said().clone(),
        },
        candidate.digest.clone(),
        proposer.metadata.aid.clone(),
    )?;
    let proposal_bytes = proposal.canonical_json()?;
    let envelope = organization::sign_envelope(
        &proposer,
        &proposal_bytes,
        candidate.participant_establishment,
    )?;
    let proposal_said = proposal.said().to_string();
    let revocation_said = revocation.said().to_string();
    let candidate_digest = candidate.digest.to_string();
    let proposer_aid = proposer.metadata.aid.to_str();
    let mut builder = BundleBuilder::new("organization-action-proposal", &proposal_said);
    for (path, bytes) in target_bundle.files() {
        if path == format!("keri/events/{proposer_aid}.cesr") {
            continue;
        }
        builder = builder.add(path, bytes.to_vec())?;
    }
    builder = builder
        .add(
            format!("records/{revocation_said}.json"),
            revocation.canonical_json()?,
        )?
        .add(
            format!("records/{proposal_said}.json"),
            proposal_bytes.clone(),
        )?
        .add(
            format!("envelopes/{proposal_said}.cesr"),
            serde_json::to_vec(&envelope)?,
        )?
        .add(
            format!("keri/candidates/{candidate_digest}.cesr"),
            candidate.bytes,
        )?
        .add(
            format!("keri/candidates/{candidate_digest}.prior.cesr"),
            candidate.organization_kel,
        )?
        .add(
            format!("keri/events/{proposer_aid}.cesr"),
            candidate.participant_kel,
        )?;
    builder.write(output)?;
    home.save_record(&revocation_said, &revocation.canonical_json()?)?;
    home.save_record(&proposal_said, &proposal_bytes)?;
    home.save_envelope(&proposal_said, &serde_json::to_vec(&envelope)?)?;
    Ok(proposal_view(
        &proposal,
        0,
        metadata.controller_set.approval_threshold as usize,
        false,
        0,
        network.witness_threshold as usize,
    ))
}

pub fn approve(
    home: &Home,
    config_path: &Path,
    proposal_path: &Path,
    controller_alias: &str,
    output: &Path,
) -> Result<ProposalView, ProposalError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let bundle = Bundle::read(proposal_path, "organization-action-proposal")?;
    let root = bundle.manifest.root_record.clone();
    let evidence = verify_proposal_bundle(home, &network, bundle, &root)?;
    let controller = home.load_identity(controller_alias)?;
    if !evidence
        .metadata
        .controller_set
        .controllers
        .contains(&controller.metadata.aid)
    {
        return Err(ProposalError::Verification(
            "approval signer is not in the referenced controller set".to_owned(),
        ));
    }
    let approval = ControllerApprovalV1::new(&evidence.proposal, controller.metadata.aid.clone())?;
    let approval_bytes = approval.canonical_json()?;
    let (controller_kel, _, establishment) = keriox::export_kel_with_establishment(
        &controller.db_path,
        controller.metadata.aid.clone(),
        &network,
    )?;
    let envelope = organization::sign_envelope(&controller, &approval_bytes, establishment)?;
    let approval_said = approval.said().to_string();
    BundleBuilder::new("controller-approval", &approval_said)
        .add(
            format!("records/{approval_said}.json"),
            approval_bytes.clone(),
        )?
        .add(
            format!("envelopes/{approval_said}.cesr"),
            serde_json::to_vec(&envelope)?,
        )?
        .add(
            format!("keri/events/{}.cesr", controller.metadata.aid.to_str()),
            controller_kel,
        )?
        .write(output)?;
    home.save_record(&approval_said, &approval_bytes)?;
    home.save_envelope(&approval_said, &serde_json::to_vec(&envelope)?)?;
    Ok(proposal_view(
        &evidence.proposal,
        1,
        evidence.metadata.controller_set.approval_threshold as usize,
        false,
        0,
        network.witness_threshold as usize,
    ))
}

pub async fn finalize(
    home: &Home,
    config_path: &Path,
    proposal_path: &Path,
    approval_paths: &[std::path::PathBuf],
    finalizer_alias: &str,
    output: &Path,
) -> Result<FinalizationView, ProposalError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let proposal_bundle = Bundle::read(proposal_path, "organization-action-proposal")?;
    let proposal_root = proposal_bundle.manifest.root_record.clone();
    let evidence = verify_proposal_bundle(home, &network, proposal_bundle, &proposal_root)?;
    let mut approvals = BTreeMap::new();
    for path in approval_paths {
        let bundle = Bundle::read(path, "controller-approval")?;
        let root = bundle.manifest.root_record.clone();
        let approval = verify_approval_bundle(
            home,
            &network,
            &bundle,
            &evidence.proposal,
            &evidence.metadata.controller_set,
            &root,
        )?;
        let controller = approval.record.controller.to_str();
        if approvals.insert(controller.clone(), approval).is_some() {
            return Err(ProposalError::Verification(format!(
                "duplicate approval from controller {controller}"
            )));
        }
    }
    let required = evidence.metadata.controller_set.approval_threshold as usize;
    if approvals.len() < required {
        return Err(ProposalError::Pending {
            found: approvals.len(),
            required,
        });
    }
    if approvals.len() != evidence.metadata.controller_set.controllers.len() {
        return Err(ProposalError::Verification(
            "approval set does not exactly match the current controllers".to_owned(),
        ));
    }
    let finalizer = home.load_identity(finalizer_alias)?;
    if !evidence
        .metadata
        .controller_set
        .controllers
        .contains(&finalizer.metadata.aid)
    {
        return Err(ProposalError::Verification(
            "finalizer is not a current organization controller".to_owned(),
        ));
    }
    let result = keriox::finalize_group_candidate(
        &network,
        &finalizer.db_path,
        keriox::GroupCandidateFinalization {
            participant_aid: finalizer.metadata.aid.clone(),
            current_seed: &finalizer.current_seed,
            group_id: evidence.proposal.organization.clone(),
            group_kel: &evidence.prior_organization_kel,
            candidate_bytes: &evidence.candidate,
            record_said: evidence.record.said(),
        },
    )
    .await?;
    if result.event_digest != evidence.proposal.candidate_event_digest.to_string()
        || result.organization != evidence.proposal.organization
    {
        return Err(ProposalError::Verification(
            "executed KERI event differs from the fully approved proposal".to_owned(),
        ));
    }
    let mut updated = evidence.metadata.clone();
    updated.latest_sequence = result.sequence;
    updated.latest_event_digest = result.event_digest.clone();
    updated.witness_receipts = result.witness_receipts;
    updated.keri_group_threshold = result.keri_threshold;
    home.save_organization(
        &updated.alias,
        &serde_json::to_vec_pretty(&updated)?,
        &result.kel,
    )?;

    let organization_aid = updated.aid.to_str();
    let proof_kind = match &evidence.record {
        ApplicationRecord::Issue(_) => "organization-attestation-proof",
        ApplicationRecord::Revoke { .. } => "revocation-proof",
    };
    let mut builder = BundleBuilder::new(proof_kind, evidence.record.said().to_string());
    for (path, bytes) in evidence.bundle.files() {
        if path == format!("organizations/{organization_aid}.json")
            || path == format!("keri/events/{organization_aid}.cesr")
        {
            continue;
        }
        builder = builder.add(path, bytes.to_vec())?;
    }
    builder = builder
        .add(
            format!("organizations/{organization_aid}.json"),
            serde_json::to_vec_pretty(&updated)?,
        )?
        .add(format!("keri/events/{organization_aid}.cesr"), result.kel)?;
    for approval in approvals.into_values() {
        let said = approval.record.said().to_string();
        builder = builder
            .add(
                format!("records/{said}.json"),
                approval.record.canonical_json()?,
            )?
            .add(
                format!("envelopes/{said}.cesr"),
                serde_json::to_vec(&approval.envelope)?,
            )?;
    }
    builder.write(output)?;
    match &evidence.record {
        ApplicationRecord::Issue(_) => Ok(FinalizationView::Attestation(verify_attestation(
            home,
            config_path,
            output,
        )?)),
        ApplicationRecord::Revoke { target, .. } => Ok(FinalizationView::Revocation(
            verify_organization_revocation(home, config_path, output, target.said())?,
        )),
    }
}

pub fn verify_attestation(
    home: &Home,
    config_path: &Path,
    proof_path: &Path,
) -> Result<AttestationView, ProposalError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let bundle = Bundle::read(proof_path, "organization-attestation-proof")?;
    let target_said = bundle.manifest.root_record.clone();
    verify_attestation_bundle(home, &network, bundle, &target_said)
}

pub(crate) fn verify_attestation_bundle(
    home: &Home,
    network: &NetworkConfig,
    bundle: Bundle,
    target_said: &str,
) -> Result<AttestationView, ProposalError> {
    let proposal_said = find_action_proposal(
        &bundle,
        OrganizationActionKind::IssuePersonallyKnown,
        target_said,
    )?;
    let evidence = verify_proposal_bundle(home, network, bundle, &proposal_said)?;
    let ApplicationRecord::Issue(issued_record) = &evidence.record else {
        return Err(ProposalError::Verification(
            "attestation proof contains a revocation proposal".to_owned(),
        ));
    };
    let approval_saids = approvals_for_proposal(&evidence.bundle, evidence.proposal.said())?;
    let required = evidence.metadata.controller_set.approval_threshold as usize;
    let mut approvals = BTreeMap::new();
    for said in approval_saids {
        let approval = verify_approval_bundle(
            home,
            network,
            &evidence.bundle,
            &evidence.proposal,
            &evidence.metadata.controller_set,
            &said,
        )?;
        let controller = approval.record.controller.to_str();
        if approvals.insert(controller, approval).is_some() {
            return Err(ProposalError::Verification(
                "proof contains duplicate controller approvals".to_owned(),
            ));
        }
    }
    if approvals.len() != required
        || !evidence
            .metadata
            .controller_set
            .controllers
            .iter()
            .all(|controller| approvals.contains_key(&controller.to_str()))
    {
        return Err(ProposalError::Pending {
            found: approvals.len(),
            required,
        });
    }
    let organization_aid = evidence.proposal.organization.to_str();
    let organization_kel = evidence
        .bundle
        .file(&format!("keri/events/{organization_aid}.cesr"))?;
    let verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    let controller = keriox::verification_controller(verification.path())?;
    keriox::import_and_verify_kel_into(
        network,
        &controller,
        evidence.proposal.organization.clone(),
        organization_kel,
    )?;
    let (sequence, digest, receipts) = keriox::find_anchor_from(
        &controller,
        evidence.proposal.organization.clone(),
        issued_record.said(),
    )?;
    if digest != evidence.proposal.candidate_event_digest.to_string()
        || receipts < network.witness_threshold as usize
    {
        return Err(ProposalError::Verification(
            "executed organization event does not match the approved candidate with sufficient receipts"
                .to_owned(),
        ));
    }
    Ok(AttestationView {
        valid: true,
        relationship: "knows",
        issuer: organization_aid,
        subject: issued_record.subject.to_str(),
        record_said: issued_record.said().to_string(),
        anchor_sequence: sequence,
        anchor_event_digest: digest,
        witness_receipts: receipts,
        required_receipts: network.witness_threshold as usize,
        lifecycle_status: "revocation status not established by supplied evidence",
        hearsay_approvals_valid: Some(approvals.len()),
        hearsay_approvals_required: Some(required),
        keri_group_threshold: Some(evidence.metadata.keri_group_threshold),
    })
}

pub fn verify_organization_revocation(
    home: &Home,
    config_path: &Path,
    proof_path: &Path,
    expected_target: &said::SelfAddressingIdentifier,
) -> Result<RevocationView, ProposalError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let bundle = Bundle::read(proof_path, "revocation-proof")?;
    let root = bundle.manifest.root_record.clone();
    let revocation: RevocationV1 =
        serde_json::from_slice(bundle.file(&format!("records/{root}.json"))?)?;
    revocation.validate()?;
    if revocation.said().to_string() != root || revocation.target != *expected_target {
        return Err(ProposalError::Verification(
            "revocation proof root or target does not match".to_owned(),
        ));
    }
    let historical = verify_attestation_bundle(
        home,
        &network,
        bundle.clone(),
        &revocation.target.to_string(),
    )?;
    if historical.issuer != revocation.issuer.to_str() {
        return Err(ProposalError::Verification(
            "revocation issuer differs from the historical attestation issuer".to_owned(),
        ));
    }
    let proposal_said = find_action_proposal(
        &bundle,
        OrganizationActionKind::RevokePersonallyKnown,
        &root,
    )?;
    let evidence = verify_proposal_bundle(home, &network, bundle, &proposal_said)?;
    let ApplicationRecord::Revoke {
        revocation: verified_revocation,
        ..
    } = &evidence.record
    else {
        return Err(ProposalError::Verification(
            "revocation proof contains an issuance proposal".to_owned(),
        ));
    };
    if verified_revocation.said() != revocation.said() {
        return Err(ProposalError::Verification(
            "proposal revocation differs from the proof root".to_owned(),
        ));
    }
    let required = evidence.metadata.controller_set.approval_threshold as usize;
    let approval_saids = approvals_for_proposal(&evidence.bundle, evidence.proposal.said())?;
    let mut approvals = BTreeMap::new();
    for said in approval_saids {
        let approval = verify_approval_bundle(
            home,
            &network,
            &evidence.bundle,
            &evidence.proposal,
            &evidence.metadata.controller_set,
            &said,
        )?;
        let controller = approval.record.controller.to_str();
        if approvals.insert(controller, approval).is_some() {
            return Err(ProposalError::Verification(
                "revocation proof contains duplicate controller approvals".to_owned(),
            ));
        }
    }
    if approvals.len() != required
        || !evidence
            .metadata
            .controller_set
            .controllers
            .iter()
            .all(|controller| approvals.contains_key(&controller.to_str()))
    {
        return Err(ProposalError::Pending {
            found: approvals.len(),
            required,
        });
    }
    let organization_kel = evidence
        .bundle
        .file(&format!("keri/events/{}.cesr", revocation.issuer.to_str()))?;
    let verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    let controller = keriox::verification_controller(verification.path())?;
    keriox::import_and_verify_kel_into(
        &network,
        &controller,
        revocation.issuer.clone(),
        organization_kel,
    )?;
    let (sequence, digest, receipts) =
        keriox::find_anchor_from(&controller, revocation.issuer.clone(), revocation.said())?;
    if digest != evidence.proposal.candidate_event_digest.to_string()
        || receipts < network.witness_threshold as usize
    {
        return Err(ProposalError::Verification(
            "executed revocation event does not match the approved candidate with sufficient receipts"
                .to_owned(),
        ));
    }
    Ok(RevocationView {
        historical_attestation_valid: true,
        lifecycle_status: "revoked",
        target_said: revocation.target.to_string(),
        revocation_said: revocation.said().to_string(),
        issuer: revocation.issuer.to_str(),
        anchor_sequence: sequence,
        anchor_event_digest: digest,
        witness_receipts: receipts,
        required_receipts: network.witness_threshold as usize,
        hearsay_approvals_valid: Some(approvals.len()),
        hearsay_approvals_required: Some(required),
    })
}

fn verify_proposal_bundle(
    home: &Home,
    network: &NetworkConfig,
    bundle: Bundle,
    proposal_said: &str,
) -> Result<ProposalEvidence, ProposalError> {
    let proposal: OrganizationActionProposalV1 =
        serde_json::from_slice(bundle.file(&format!("records/{proposal_said}.json"))?)?;
    proposal.validate()?;
    if proposal.said().to_string() != proposal_said {
        return Err(ProposalError::Verification(
            "proposal path does not match its SAID".to_owned(),
        ));
    }
    let record_said = proposal.action.record.to_string();
    let record = match proposal.action.kind {
        OrganizationActionKind::IssuePersonallyKnown => {
            let record: KnowsV1 =
                serde_json::from_slice(bundle.file(&format!("records/{record_said}.json"))?)?;
            record.validate()?;
            ApplicationRecord::Issue(record)
        }
        OrganizationActionKind::RevokePersonallyKnown => {
            let revocation: RevocationV1 =
                serde_json::from_slice(bundle.file(&format!("records/{record_said}.json"))?)?;
            revocation.validate()?;
            let target_said = revocation.target.to_string();
            let target: KnowsV1 =
                serde_json::from_slice(bundle.file(&format!("records/{target_said}.json"))?)?;
            target.validate()?;
            if target.said() != &revocation.target || target.issuer != revocation.issuer {
                return Err(ProposalError::Verification(
                    "revocation issuer and target attestation do not match".to_owned(),
                ));
            }
            ApplicationRecord::Revoke {
                revocation,
                target: Box::new(target),
            }
        }
    };
    if record.said() != &proposal.action.record || record.issuer() != &proposal.organization {
        return Err(ProposalError::Verification(
            "proposal action does not bind the exact organization-issued application record"
                .to_owned(),
        ));
    }
    if let ApplicationRecord::Revoke { target, .. } = &record {
        verify_attestation_bundle(home, network, bundle.clone(), &target.said().to_string())?;
    }
    let envelope: GovernanceEnvelope =
        serde_json::from_slice(bundle.file(&format!("envelopes/{proposal_said}.cesr"))?)?;
    let controller_set_said = proposal.controller_set.to_string();
    organization::verify_controller_set_bundle(home, network, &bundle, &controller_set_said)?;
    let organization_aid = proposal.organization.to_str();
    let metadata: OrganizationMetadata =
        serde_json::from_slice(bundle.file(&format!("organizations/{organization_aid}.json"))?)?;
    if metadata.controller_set.said() != &proposal.controller_set
        || !metadata
            .controller_set
            .controllers
            .contains(&proposal.proposer)
    {
        return Err(ProposalError::Verification(
            "proposal references a stale controller set or a non-controller proposer".to_owned(),
        ));
    }
    let candidate_digest = proposal.candidate_event_digest.to_string();
    let candidate = bundle
        .file(&format!("keri/candidates/{candidate_digest}.cesr"))?
        .to_vec();
    let prior_organization_kel = bundle
        .file(&format!("keri/candidates/{candidate_digest}.prior.cesr"))?
        .to_vec();
    let proposer_kel = bundle.file(&format!("keri/events/{}.cesr", proposal.proposer.to_str()))?;
    let subject_kel = bundle.file(&format!("keri/events/{}.cesr", record.subject().to_str()))?;
    let verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    let controller = keriox::verification_controller(verification.path())?;
    keriox::import_and_verify_kel_into(
        network,
        &controller,
        proposal.organization.clone(),
        &prior_organization_kel,
    )?;
    keriox::import_and_verify_kel_into(
        network,
        &controller,
        proposal.proposer.clone(),
        proposer_kel,
    )?;
    keriox::import_and_verify_kel_into(
        network,
        &controller,
        record.subject().clone(),
        subject_kel,
    )?;
    organization::verify_envelope(
        &controller,
        &envelope,
        &proposal.proposer,
        &proposal.canonical_json()?,
    )?;
    let (found_digest, _sequence) = keriox::verify_group_candidate_from(
        &controller,
        &proposal.organization,
        &candidate,
        record.said(),
    )?;
    if found_digest != proposal.candidate_event_digest {
        return Err(ProposalError::Verification(
            "proposal candidate digest does not match the exact candidate bytes".to_owned(),
        ));
    }
    Ok(ProposalEvidence {
        bundle,
        proposal,
        record,
        candidate,
        metadata,
        prior_organization_kel,
    })
}

fn verify_approval_bundle(
    home: &Home,
    network: &NetworkConfig,
    bundle: &Bundle,
    proposal: &OrganizationActionProposalV1,
    controller_set: &ControllerSetV1,
    approval_said: &str,
) -> Result<ApprovalEvidence, ProposalError> {
    let record: ControllerApprovalV1 =
        serde_json::from_slice(bundle.file(&format!("records/{approval_said}.json"))?)?;
    record.validate()?;
    if record.said().to_string() != approval_said
        || record.proposal != *proposal.said()
        || record.organization != proposal.organization
        || record.controller_set != proposal.controller_set
        || !controller_set.controllers.contains(&record.controller)
    {
        return Err(ProposalError::Verification(
            "approval does not bind the exact proposal, controller set, and authorized controller"
                .to_owned(),
        ));
    }
    let envelope: GovernanceEnvelope =
        serde_json::from_slice(bundle.file(&format!("envelopes/{approval_said}.cesr"))?)?;
    let kel = bundle.file(&format!("keri/events/{}.cesr", record.controller.to_str()))?;
    let verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    let verifier = keriox::verification_controller(verification.path())?;
    keriox::import_and_verify_kel_into(network, &verifier, record.controller.clone(), kel)?;
    organization::verify_envelope(
        &verifier,
        &envelope,
        &record.controller,
        &record.canonical_json()?,
    )?;
    Ok(ApprovalEvidence { record, envelope })
}

fn add_controller_evidence(
    mut builder: BundleBuilder,
    home: &Home,
    metadata: &OrganizationMetadata,
    organization_kel: &[u8],
    participant: &IdentifierPrefix,
    participant_kel: &[u8],
) -> Result<BundleBuilder, ProposalError> {
    let current = &metadata.controller_set;
    let previous = current
        .previous
        .as_ref()
        .ok_or_else(|| ProposalError::Verification("controller set lacks previous".into()))?
        .to_string();
    let invitation = current
        .invitation
        .as_ref()
        .ok_or_else(|| ProposalError::Verification("controller set lacks invitation".into()))?
        .to_string();
    let acceptance = current
        .acceptance
        .as_ref()
        .ok_or_else(|| ProposalError::Verification("controller set lacks acceptance".into()))?
        .to_string();
    let organization = metadata.aid.to_str();
    builder = builder
        .add(
            format!("records/{}.json", current.said()),
            current.canonical_json()?,
        )?
        .add(
            format!("records/{previous}.json"),
            home.load_record(&previous)?,
        )?
        .add(
            format!("records/{invitation}.json"),
            home.load_record(&invitation)?,
        )?
        .add(
            format!("envelopes/{invitation}.cesr"),
            home.load_envelope(&invitation)?,
        )?
        .add(
            format!("records/{acceptance}.json"),
            home.load_record(&acceptance)?,
        )?
        .add(
            format!("envelopes/{acceptance}.cesr"),
            home.load_envelope(&acceptance)?,
        )?
        .add(
            format!("organizations/{organization}.json"),
            serde_json::to_vec_pretty(metadata)?,
        )?
        .add(
            format!("keri/events/{organization}.cesr"),
            organization_kel.to_vec(),
        )?;
    for controller in &current.controllers {
        let kel = if controller == participant {
            participant_kel.to_vec()
        } else {
            home.load_contact_kel(controller)?
        };
        builder = builder.add(format!("keri/events/{}.cesr", controller.to_str()), kel)?;
    }
    Ok(builder)
}

fn find_action_proposal(
    bundle: &Bundle,
    kind: OrganizationActionKind,
    record_said: &str,
) -> Result<String, ProposalError> {
    let found = find_records(bundle, ORGANIZATION_ACTION_PROPOSAL_SCHEMA)?
        .into_iter()
        .filter_map(|said| {
            let bytes = bundle.file(&format!("records/{said}.json")).ok()?;
            let proposal: OrganizationActionProposalV1 = serde_json::from_slice(bytes).ok()?;
            (proposal.action.kind == kind && proposal.action.record.to_string() == record_said)
                .then_some(said)
        })
        .collect::<Vec<_>>();
    if found.len() != 1 {
        return Err(ProposalError::Verification(
            "bundle must contain exactly one matching organization action proposal".to_owned(),
        ));
    }
    Ok(found[0].clone())
}

fn approvals_for_proposal(
    bundle: &Bundle,
    proposal_said: &said::SelfAddressingIdentifier,
) -> Result<Vec<String>, ProposalError> {
    Ok(find_records(bundle, "hearsay.controller-approval/v1")?
        .into_iter()
        .filter_map(|said| {
            let bytes = bundle.file(&format!("records/{said}.json")).ok()?;
            let approval: ControllerApprovalV1 = serde_json::from_slice(bytes).ok()?;
            (approval.proposal == *proposal_said).then_some(said)
        })
        .collect())
}

fn find_records(bundle: &Bundle, schema: &str) -> Result<Vec<String>, ProposalError> {
    let mut found = Vec::new();
    for (path, bytes) in bundle.files() {
        if !path.starts_with("records/") || !path.ends_with(".json") {
            continue;
        }
        let value: serde_json::Value = serde_json::from_slice(bytes)?;
        if value.get("schema").and_then(serde_json::Value::as_str) == Some(schema) {
            let said = value
                .get("said")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    ProposalError::Verification(format!("{schema} record has no SAID"))
                })?;
            if path != format!("records/{said}.json") {
                return Err(ProposalError::Verification(format!(
                    "{schema} record path does not match its SAID"
                )));
            }
            found.push(said.to_owned());
        }
    }
    found.sort();
    Ok(found)
}

fn proposal_view(
    proposal: &OrganizationActionProposalV1,
    approvals_valid: usize,
    approvals_required: usize,
    finalized: bool,
    witness_receipts: usize,
    required_receipts: usize,
) -> ProposalView {
    ProposalView {
        proposal_said: proposal.said().to_string(),
        organization: proposal.organization.to_str(),
        controller_set: proposal.controller_set.to_string(),
        record_said: proposal.action.record.to_string(),
        action: match proposal.action.kind {
            OrganizationActionKind::IssuePersonallyKnown => "issue-personally-known",
            OrganizationActionKind::RevokePersonallyKnown => "revoke-personally-known",
        },
        proposer: proposal.proposer.to_str(),
        candidate_event_digest: proposal.candidate_event_digest.to_string(),
        approvals_valid,
        approvals_required,
        finalized,
        witness_receipts,
        required_receipts,
    }
}
