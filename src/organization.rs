use std::path::Path;

use keri_controller::{controller::Controller, CesrPrimitive, IdentifierPrefix, SelfSigningPrefix};
use keri_core::{
    event::sections::seal::EventSeal,
    event_message::signature::{Signature, SignerData},
    prefix::IndexedSignature,
    signer::Signer,
};
use serde::{Deserialize, Serialize};

use crate::{
    bundle::{Bundle, BundleBuilder, BundleError},
    contact::ContactRecord,
    domain::{
        ControllerAcceptanceV1, ControllerInvitationV1, ControllerSetV1, DomainError,
        KeyStateReference,
    },
    keriox::{self, SmokeError},
    network::NetworkConfig,
    store::{Home, StoreError, StoredIdentity},
};

const ORGANIZATION_SCHEMA: &str = "hearsay.organization/v1";
const ENVELOPE_SCHEMA: &str = "hearsay.signed-envelope/v1";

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
    #[error(transparent)]
    Bundle(#[from] BundleError),
    #[error("Verification error: {0}")]
    Verification(String),
    #[error("Replay error: {0}")]
    Replay(String),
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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceEnvelope {
    pub schema: String,
    pub signer: IdentifierPrefix,
    pub establishment: EventSeal,
    pub payload: String,
    pub signature: SelfSigningPrefix,
}

#[derive(Clone, Debug, Serialize)]
pub struct ControllerOperationView {
    pub organization: String,
    pub invitation_said: String,
    pub acceptance_said: Option<String>,
    pub controller_set_said: Option<String>,
    pub controller_set_version: u64,
    pub controllers: Vec<String>,
    pub hearsay_approval_threshold: u64,
    pub keri_group_threshold: u64,
    pub effective_group_sequence: Option<u64>,
    pub witness_receipts: usize,
    pub required_receipts: usize,
    pub valid: bool,
}

struct InvitationEvidence {
    invitation: ControllerInvitationV1,
    envelope: GovernanceEnvelope,
    previous: ControllerSetV1,
    metadata: OrganizationMetadata,
    organization_kel: Vec<u8>,
    inviter_kel: Vec<u8>,
    invitee_kel: Vec<u8>,
}

struct AcceptanceEvidence {
    acceptance: ControllerAcceptanceV1,
    envelope: GovernanceEnvelope,
    controller_kel: Vec<u8>,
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

pub async fn invite_controller(
    home: &Home,
    config_path: &Path,
    alias: &str,
    invitee: IdentifierPrefix,
    output: &Path,
) -> Result<ControllerOperationView, OrganizationError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let metadata = load_metadata(home, alias)?;
    to_view(&metadata, network.witness_threshold as usize)?;
    if metadata.controller_set.version != 1
        || metadata.controller_set.controllers != [metadata.founder.clone()]
    {
        return Err(OrganizationError::Replay(
            "organization no longer has a single founding controller".to_owned(),
        ));
    }
    let inviter_alias = local_alias_for_aid(home, &metadata.founder)?;
    let inviter = home.load_identity(&inviter_alias)?;
    let invitation = ControllerInvitationV1::new(
        metadata.aid.clone(),
        metadata.founder.clone(),
        invitee.clone(),
        metadata.controller_set.said().clone(),
    )?;
    let invitation_bytes = invitation.canonical_json()?;
    let (inviter_kel, _, inviter_establishment) = keriox::export_kel_with_establishment(
        &inviter.db_path,
        inviter.metadata.aid.clone(),
        &network,
    )?;
    let envelope = sign_envelope(&inviter, &invitation_bytes, inviter_establishment)?;

    let verification_db = home.verification_db()?;
    let (invitee_kel, _) =
        keriox::resolve_and_export_identity(&network, &verification_db, invitee.clone()).await?;
    let contact = ContactRecord::from_network(invitee.clone(), &network);
    home.save_contact(
        &invitee,
        &serde_json::to_vec_pretty(&contact)?,
        &invitee_kel,
    )?;
    let organization_kel = home.load_organization_kel(alias)?;
    let invitation_said = invitation.said().to_string();
    let previous_said = metadata.controller_set.said().to_string();
    let organization_aid = metadata.aid.to_str();
    let inviter_aid = metadata.founder.to_str();
    let invitee_aid = invitee.to_str();
    BundleBuilder::new("controller-invitation", &invitation_said)
        .add(format!("records/{invitation_said}.json"), invitation_bytes)?
        .add(
            format!("envelopes/{invitation_said}.cesr"),
            serde_json::to_vec(&envelope)?,
        )?
        .add(
            format!("records/{previous_said}.json"),
            metadata.controller_set.canonical_json()?,
        )?
        .add(
            format!("organizations/{organization_aid}.json"),
            serde_json::to_vec_pretty(&metadata)?,
        )?
        .add(
            format!("keri/events/{organization_aid}.cesr"),
            organization_kel,
        )?
        .add(format!("keri/events/{inviter_aid}.cesr"), inviter_kel)?
        .add(format!("keri/events/{invitee_aid}.cesr"), invitee_kel)?
        .write(output)?;
    Ok(operation_view(
        &metadata,
        &invitation,
        None,
        network.witness_threshold as usize,
        true,
    ))
}

pub fn accept_controller(
    home: &Home,
    config_path: &Path,
    invitation_path: &Path,
    controller_alias: &str,
    output: &Path,
) -> Result<ControllerOperationView, OrganizationError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let invitation_evidence = read_invitation(invitation_path)?;
    let verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    verify_invitation_evidence(&network, verification.path(), &invitation_evidence)?;
    let controller = home.load_identity(controller_alias)?;
    if controller.metadata.aid != invitation_evidence.invitation.invitee {
        return Err(OrganizationError::Verification(
            "accepting identity is not the invitation invitee".to_owned(),
        ));
    }
    let (controller_kel, result, establishment) = keriox::export_kel_with_establishment(
        &controller.db_path,
        controller.metadata.aid.clone(),
        &network,
    )?;
    let acceptance = ControllerAcceptanceV1::new(
        &invitation_evidence.invitation,
        controller.metadata.aid.clone(),
        KeyStateReference {
            sequence: establishment.sn,
            event_digest: establishment.event_digest(),
        },
    )?;
    let acceptance_bytes = acceptance.canonical_json()?;
    let envelope = sign_envelope(&controller, &acceptance_bytes, establishment.clone())?;
    if envelope.establishment != establishment {
        return Err(OrganizationError::Verification(
            "acceptance key-state reference is not the signing establishment event".to_owned(),
        ));
    }
    persist_received_organization(
        home,
        &invitation_evidence.metadata,
        &invitation_evidence.organization_kel,
    )?;
    home.save_record(acceptance.said().to_string().as_str(), &acceptance_bytes)?;
    let acceptance_said = acceptance.said().to_string();
    BundleBuilder::new("controller-acceptance", &acceptance_said)
        .add(format!("records/{acceptance_said}.json"), acceptance_bytes)?
        .add(
            format!("envelopes/{acceptance_said}.cesr"),
            serde_json::to_vec(&envelope)?,
        )?
        .add(
            format!("keri/events/{}.cesr", controller.metadata.aid.to_str()),
            controller_kel,
        )?
        .write(output)?;
    let mut view = operation_view(
        &invitation_evidence.metadata,
        &invitation_evidence.invitation,
        Some(&acceptance),
        network.witness_threshold as usize,
        true,
    );
    view.witness_receipts = result.witness_receipts;
    Ok(view)
}

pub async fn finalize_controller(
    home: &Home,
    config_path: &Path,
    alias: &str,
    invitation_path: &Path,
    acceptance_path: &Path,
    output: &Path,
) -> Result<ControllerOperationView, OrganizationError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let invitation_evidence = read_invitation(invitation_path)?;
    let acceptance_evidence = read_acceptance(acceptance_path)?;
    let invitation_verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    verify_invitation_evidence(
        &network,
        invitation_verification.path(),
        &invitation_evidence,
    )?;
    verify_acceptance_evidence(
        &network,
        home,
        &invitation_evidence.invitation,
        &acceptance_evidence,
    )?;
    let metadata = load_metadata(home, alias)?;
    if metadata.aid != invitation_evidence.metadata.aid
        || metadata.controller_set.said() != invitation_evidence.previous.said()
        || metadata.controller_set.version != 1
    {
        return Err(OrganizationError::Replay(
            "invitation refers to a stale or conflicting controller set".to_owned(),
        ));
    }
    let acceptance_said = acceptance_evidence.acceptance.said().to_string();
    if home.acceptance_was_used(&acceptance_said)? {
        return Err(OrganizationError::Replay(
            "controller acceptance has already been used".to_owned(),
        ));
    }

    let acceptance_verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    let acceptance_controller = keriox::verification_controller(acceptance_verification.path())?;
    keriox::import_and_verify_kel_into(
        &network,
        &acceptance_controller,
        acceptance_evidence.acceptance.controller.clone(),
        &acceptance_evidence.controller_kel,
    )?;
    let controller_seal = acceptance_seal(&acceptance_evidence.acceptance);
    let new_controller_key =
        keriox::establishment_key_from(&acceptance_controller, &controller_seal)?;
    let founder_alias = local_alias_for_aid(home, &metadata.founder)?;
    let founder = home.load_identity(&founder_alias)?;
    let previous = metadata.controller_set.clone();
    let invitation = invitation_evidence.invitation.clone();
    let acceptance = acceptance_evidence.acceptance.clone();
    let (transition, controller_set) = keriox::add_group_controller(
        &network,
        &founder.db_path,
        keriox::GroupControllerAddition {
            group_id: metadata.aid.clone(),
            founder_aid: metadata.founder.clone(),
            founder_current_seed: &founder.current_seed,
            founder_next_seed: &founder.next_seed,
            new_controller_key,
        },
        |sequence, digest| {
            let record = ControllerSetV1::transition(
                &previous,
                &invitation,
                &acceptance,
                sequence,
                digest.clone(),
            )
            .map_err(|error| SmokeError::Keriox(error.to_string()))?;
            Ok((record.said().clone(), record))
        },
    )
    .await?;
    if transition.organization != metadata.aid {
        return Err(OrganizationError::Verification(
            "controller transition changed the organization AID".to_owned(),
        ));
    }
    if transition.witness_receipts < network.witness_threshold as usize {
        return Err(OrganizationError::Keriox(
            SmokeError::InsufficientReceipts {
                found: transition.witness_receipts,
                required: network.witness_threshold as usize,
            },
        ));
    }
    let mut updated = metadata;
    updated.controller_set = controller_set.clone();
    updated.keri_group_threshold = transition.keri_threshold;
    updated.latest_sequence = transition.controller_set_anchor_sequence;
    updated.latest_event_digest = transition.controller_set_anchor_digest.clone();
    updated.witness_receipts = transition.witness_receipts;
    home.save_record(
        controller_set.said().to_string().as_str(),
        &controller_set.canonical_json()?,
    )?;
    home.save_record(
        invitation_evidence.invitation.said().to_string().as_str(),
        &invitation_evidence.invitation.canonical_json()?,
    )?;
    home.save_envelope(
        invitation_evidence.invitation.said().to_string().as_str(),
        &serde_json::to_vec(&invitation_evidence.envelope)?,
    )?;
    home.save_record(
        acceptance_evidence.acceptance.said().to_string().as_str(),
        &acceptance_evidence.acceptance.canonical_json()?,
    )?;
    home.save_envelope(
        acceptance_evidence.acceptance.said().to_string().as_str(),
        &serde_json::to_vec(&acceptance_evidence.envelope)?,
    )?;
    home.save_organization(
        alias,
        &serde_json::to_vec_pretty(&updated)?,
        &transition.kel,
    )?;
    home.mark_acceptance_used(&acceptance_said)?;

    let root = controller_set.said().to_string();
    let previous_said = controller_set
        .previous
        .as_ref()
        .expect("version 2 has previous")
        .to_string();
    let invitation_said = invitation_evidence.invitation.said().to_string();
    let organization_aid = updated.aid.to_str();
    BundleBuilder::new("controller-addition-proof", &root)
        .add(
            format!("records/{root}.json"),
            controller_set.canonical_json()?,
        )?
        .add(
            format!("records/{previous_said}.json"),
            invitation_evidence.previous.canonical_json()?,
        )?
        .add(
            format!("records/{invitation_said}.json"),
            invitation_evidence.invitation.canonical_json()?,
        )?
        .add(
            format!("envelopes/{invitation_said}.cesr"),
            serde_json::to_vec(&invitation_evidence.envelope)?,
        )?
        .add(
            format!("records/{acceptance_said}.json"),
            acceptance_evidence.acceptance.canonical_json()?,
        )?
        .add(
            format!("envelopes/{acceptance_said}.cesr"),
            serde_json::to_vec(&acceptance_evidence.envelope)?,
        )?
        .add(
            format!("organizations/{organization_aid}.json"),
            serde_json::to_vec_pretty(&updated)?,
        )?
        .add(
            format!("keri/events/{organization_aid}.cesr"),
            transition.kel,
        )?
        .add(
            format!("keri/events/{}.cesr", updated.founder.to_str()),
            transition.founder_kel,
        )?
        .add(
            format!(
                "keri/events/{}.cesr",
                acceptance_evidence.acceptance.controller.to_str()
            ),
            acceptance_evidence.controller_kel,
        )?
        .write(output)?;

    verify_controller_set(home, config_path, output)
}

pub fn verify_controller_set(
    home: &Home,
    config_path: &Path,
    proof_path: &Path,
) -> Result<ControllerOperationView, OrganizationError> {
    let network = NetworkConfig::load(config_path).map_err(SmokeError::from)?;
    let bundle = Bundle::read(proof_path, "controller-addition-proof")?;
    let root = bundle.manifest.root_record.clone();
    verify_controller_set_bundle(home, &network, &bundle, &root)
}

pub(crate) fn verify_controller_set_bundle(
    home: &Home,
    network: &NetworkConfig,
    bundle: &Bundle,
    controller_set_said: &str,
) -> Result<ControllerOperationView, OrganizationError> {
    let root = controller_set_said.to_owned();
    let current: ControllerSetV1 =
        serde_json::from_slice(bundle.file(&format!("records/{root}.json"))?)?;
    current.validate()?;
    if current.said().to_string() != root || current.version != 2 {
        return Err(OrganizationError::Verification(
            "proof root is not its controller-set version 2 SAID".to_owned(),
        ));
    }
    let previous_said = current
        .previous
        .as_ref()
        .ok_or_else(|| OrganizationError::Verification("missing previous controller set".into()))?
        .to_string();
    let invitation_said = current
        .invitation
        .as_ref()
        .ok_or_else(|| OrganizationError::Verification("missing invitation reference".into()))?
        .to_string();
    let acceptance_said = current
        .acceptance
        .as_ref()
        .ok_or_else(|| OrganizationError::Verification("missing acceptance reference".into()))?
        .to_string();
    let previous: ControllerSetV1 =
        serde_json::from_slice(bundle.file(&format!("records/{previous_said}.json"))?)?;
    let invitation: ControllerInvitationV1 =
        serde_json::from_slice(bundle.file(&format!("records/{invitation_said}.json"))?)?;
    let acceptance: ControllerAcceptanceV1 =
        serde_json::from_slice(bundle.file(&format!("records/{acceptance_said}.json"))?)?;
    let invitation_envelope: GovernanceEnvelope =
        serde_json::from_slice(bundle.file(&format!("envelopes/{invitation_said}.cesr"))?)?;
    let acceptance_envelope: GovernanceEnvelope =
        serde_json::from_slice(bundle.file(&format!("envelopes/{acceptance_said}.cesr"))?)?;
    previous.validate()?;
    invitation.validate()?;
    acceptance.validate()?;
    validate_transition_links(&previous, &invitation, &acceptance, &current)?;

    let organization_aid = current.organization.to_str();
    let metadata: OrganizationMetadata =
        serde_json::from_slice(bundle.file(&format!("organizations/{organization_aid}.json"))?)?;
    if metadata.controller_set.said() != current.said()
        || metadata.aid != current.organization
        || metadata.controller_set.canonical_json()? != current.canonical_json()?
    {
        return Err(OrganizationError::Verification(
            "organization metadata does not contain the proof's current controller set".to_owned(),
        ));
    }
    let organization_kel = bundle.file(&format!("keri/events/{organization_aid}.cesr"))?;
    let inviter_kel = bundle.file(&format!("keri/events/{}.cesr", invitation.inviter.to_str()))?;
    let controller_kel = bundle.file(&format!(
        "keri/events/{}.cesr",
        acceptance.controller.to_str()
    ))?;
    let verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    let db = verification.path();
    let controller = keriox::verification_controller(db)?;
    let organization_state = keriox::import_and_verify_kel_into(
        network,
        &controller,
        current.organization.clone(),
        organization_kel,
    )?;
    keriox::import_and_verify_kel_into(
        network,
        &controller,
        invitation.inviter.clone(),
        inviter_kel,
    )?;
    keriox::import_and_verify_kel_into(
        network,
        &controller,
        acceptance.controller.clone(),
        controller_kel,
    )?;
    verify_envelope(
        &controller,
        &invitation_envelope,
        &invitation.inviter,
        &invitation.canonical_json()?,
    )?;
    verify_envelope(
        &controller,
        &acceptance_envelope,
        &acceptance.controller,
        &acceptance.canonical_json()?,
    )?;
    if acceptance_envelope.establishment != acceptance_seal(&acceptance) {
        return Err(OrganizationError::Verification(
            "acceptance key-state reference does not match its signature envelope".to_owned(),
        ));
    }

    let founder_keys = keriox::current_public_keys_from(&controller, invitation.inviter.clone())?;
    let controller_key =
        keriox::establishment_key_from(&controller, &acceptance_envelope.establishment)?;
    let rotation = keriox::inspect_group_rotation_from(
        &controller,
        current.organization.clone(),
        current.effective_group_event.sequence,
        &current.effective_group_event.event_digest,
    )?;
    if founder_keys.len() != 1
        || rotation.public_keys != [founder_keys[0].clone(), controller_key]
        || rotation.signature_threshold != 1
    {
        return Err(OrganizationError::Verification(
            "effective group rotation does not match the authoritative controller key map and KERIOX threshold 1"
                .to_owned(),
        ));
    }
    if rotation.witness_receipts < network.witness_threshold as usize {
        return Err(OrganizationError::Keriox(
            SmokeError::InsufficientReceipts {
                found: rotation.witness_receipts,
                required: network.witness_threshold as usize,
            },
        ));
    }
    keriox::find_anchor_from(&controller, current.organization.clone(), previous.said())?;
    let (anchor_sequence, _anchor_digest, anchor_receipts) =
        keriox::find_anchor_from(&controller, current.organization.clone(), current.said())?;
    if anchor_sequence <= current.effective_group_event.sequence
        || anchor_sequence > metadata.latest_sequence
        || anchor_receipts < network.witness_threshold as usize
        || organization_state.sequence != metadata.latest_sequence
        || organization_state.event_digest != metadata.latest_event_digest
    {
        return Err(OrganizationError::Verification(
            "current controller set lacks a consistent later witnessed organization anchor"
                .to_owned(),
        ));
    }
    let mut verified_metadata = metadata;
    verified_metadata.witness_receipts = anchor_receipts;
    persist_received_organization(home, &verified_metadata, organization_kel)?;
    for (said, record) in [
        (previous.said().to_string(), previous.canonical_json()?),
        (invitation.said().to_string(), invitation.canonical_json()?),
        (acceptance.said().to_string(), acceptance.canonical_json()?),
        (current.said().to_string(), current.canonical_json()?),
    ] {
        home.save_record(&said, &record)?;
    }
    home.save_envelope(
        &invitation_said,
        serde_json::to_vec(&invitation_envelope)?.as_slice(),
    )?;
    home.save_envelope(
        &acceptance_said,
        serde_json::to_vec(&acceptance_envelope)?.as_slice(),
    )?;
    for (aid, kel) in [
        (&invitation.inviter, inviter_kel),
        (&acceptance.controller, controller_kel),
    ] {
        let contact = ContactRecord::from_network(aid.clone(), network);
        home.save_contact(aid, &serde_json::to_vec_pretty(&contact)?, kel)?;
    }
    let mut view = operation_view(
        &verified_metadata,
        &invitation,
        Some(&acceptance),
        network.witness_threshold as usize,
        true,
    );
    view.effective_group_sequence = Some(current.effective_group_event.sequence);
    Ok(view)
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

fn load_metadata(home: &Home, alias: &str) -> Result<OrganizationMetadata, OrganizationError> {
    let metadata: OrganizationMetadata = serde_json::from_slice(&home.load_organization(alias)?)?;
    if metadata.alias != alias {
        return Err(OrganizationError::Schema(
            "organization alias does not match its storage name".to_owned(),
        ));
    }
    to_view(&metadata, 0)?;
    Ok(metadata)
}

fn local_alias_for_aid(home: &Home, aid: &IdentifierPrefix) -> Result<String, OrganizationError> {
    for alias in home.identity_aliases()? {
        if home.load_identity(&alias)?.metadata.aid == *aid {
            return Ok(alias);
        }
    }
    Err(OrganizationError::Verification(format!(
        "no local private identity controls {}",
        aid.to_str()
    )))
}

pub(crate) fn sign_envelope(
    identity: &StoredIdentity,
    payload: &[u8],
    establishment: EventSeal,
) -> Result<GovernanceEnvelope, OrganizationError> {
    let signer = Signer::new_with_seed(&identity.current_seed)
        .map_err(|error| SmokeError::Keriox(error.to_string()))?;
    Ok(GovernanceEnvelope {
        schema: ENVELOPE_SCHEMA.to_owned(),
        signer: identity.metadata.aid.clone(),
        establishment,
        payload: String::from_utf8(payload.to_vec()).map_err(|error| {
            OrganizationError::Schema(format!("canonical record is not UTF-8: {error}"))
        })?,
        signature: SelfSigningPrefix::Ed25519Sha512(
            signer
                .sign(payload)
                .map_err(|error| SmokeError::Keriox(error.to_string()))?,
        ),
    })
}

pub(crate) fn verify_envelope(
    controller: &Controller,
    envelope: &GovernanceEnvelope,
    expected_signer: &IdentifierPrefix,
    expected_payload: &[u8],
) -> Result<(), OrganizationError> {
    if envelope.schema != ENVELOPE_SCHEMA
        || envelope.signer != *expected_signer
        || envelope.establishment.prefix != *expected_signer
        || envelope.payload.as_bytes() != expected_payload
    {
        return Err(OrganizationError::Verification(
            "signature envelope does not bind the expected signer and canonical payload".to_owned(),
        ));
    }
    keriox::establishment_key_from(controller, &envelope.establishment)?;
    let signature = Signature::Transferable(
        SignerData::EventSeal(envelope.establishment.clone()),
        vec![IndexedSignature::new_both_same(
            envelope.signature.clone(),
            0,
        )],
    );
    controller
        .verify(envelope.payload.as_bytes(), &signature)
        .map_err(|error| OrganizationError::Verification(error.to_string()))
}

fn read_invitation(path: &Path) -> Result<InvitationEvidence, OrganizationError> {
    let bundle = Bundle::read(path, "controller-invitation")?;
    let root = bundle.manifest.root_record.clone();
    let invitation: ControllerInvitationV1 =
        serde_json::from_slice(bundle.file(&format!("records/{root}.json"))?)?;
    invitation.validate()?;
    if invitation.said().to_string() != root {
        return Err(OrganizationError::Verification(
            "invitation bundle root does not match its SAID".to_owned(),
        ));
    }
    let envelope: GovernanceEnvelope =
        serde_json::from_slice(bundle.file(&format!("envelopes/{root}.cesr"))?)?;
    let previous_said = invitation.current_controller_set.to_string();
    let previous: ControllerSetV1 =
        serde_json::from_slice(bundle.file(&format!("records/{previous_said}.json"))?)?;
    previous.validate()?;
    let organization_aid = invitation.organization.to_str();
    let metadata: OrganizationMetadata =
        serde_json::from_slice(bundle.file(&format!("organizations/{organization_aid}.json"))?)?;
    if previous.version != 1
        || previous.organization != invitation.organization
        || previous.said() != &invitation.current_controller_set
        || previous.controllers != [invitation.inviter.clone()]
        || metadata.aid != invitation.organization
        || metadata.controller_set.said() != previous.said()
        || metadata.controller_set.canonical_json()? != previous.canonical_json()?
    {
        return Err(OrganizationError::Verification(
            "invitation does not extend the organization's current one-controller policy"
                .to_owned(),
        ));
    }
    Ok(InvitationEvidence {
        organization_kel: bundle
            .file(&format!("keri/events/{organization_aid}.cesr"))?
            .to_vec(),
        inviter_kel: bundle
            .file(&format!("keri/events/{}.cesr", invitation.inviter.to_str()))?
            .to_vec(),
        invitee_kel: bundle
            .file(&format!("keri/events/{}.cesr", invitation.invitee.to_str()))?
            .to_vec(),
        invitation,
        envelope,
        previous,
        metadata,
    })
}

fn read_acceptance(path: &Path) -> Result<AcceptanceEvidence, OrganizationError> {
    let bundle = Bundle::read(path, "controller-acceptance")?;
    let root = bundle.manifest.root_record.clone();
    let acceptance: ControllerAcceptanceV1 =
        serde_json::from_slice(bundle.file(&format!("records/{root}.json"))?)?;
    acceptance.validate()?;
    if acceptance.said().to_string() != root {
        return Err(OrganizationError::Verification(
            "acceptance bundle root does not match its SAID".to_owned(),
        ));
    }
    let envelope = serde_json::from_slice(bundle.file(&format!("envelopes/{root}.cesr"))?)?;
    let controller_kel = bundle
        .file(&format!(
            "keri/events/{}.cesr",
            acceptance.controller.to_str()
        ))?
        .to_vec();
    Ok(AcceptanceEvidence {
        acceptance,
        envelope,
        controller_kel,
    })
}

fn verify_invitation_evidence(
    network: &NetworkConfig,
    db: &Path,
    evidence: &InvitationEvidence,
) -> Result<(), OrganizationError> {
    let controller = keriox::verification_controller(db)?;
    keriox::import_and_verify_kel_into(
        network,
        &controller,
        evidence.invitation.organization.clone(),
        &evidence.organization_kel,
    )?;
    keriox::import_and_verify_kel_into(
        network,
        &controller,
        evidence.invitation.inviter.clone(),
        &evidence.inviter_kel,
    )?;
    keriox::import_and_verify_kel_into(
        network,
        &controller,
        evidence.invitation.invitee.clone(),
        &evidence.invitee_kel,
    )?;
    verify_envelope(
        &controller,
        &evidence.envelope,
        &evidence.invitation.inviter,
        &evidence.invitation.canonical_json()?,
    )?;
    let (_sequence, _digest, receipts) = keriox::find_anchor_from(
        &controller,
        evidence.invitation.organization.clone(),
        evidence.previous.said(),
    )?;
    if receipts < network.witness_threshold as usize {
        return Err(OrganizationError::Keriox(
            SmokeError::InsufficientReceipts {
                found: receipts,
                required: network.witness_threshold as usize,
            },
        ));
    }
    Ok(())
}

fn verify_acceptance_evidence(
    network: &NetworkConfig,
    home: &Home,
    invitation: &ControllerInvitationV1,
    evidence: &AcceptanceEvidence,
) -> Result<(), OrganizationError> {
    if evidence.acceptance.invitation != *invitation.said()
        || evidence.acceptance.organization != invitation.organization
        || evidence.acceptance.controller != invitation.invitee
    {
        return Err(OrganizationError::Verification(
            "acceptance does not match the exact invitation, organization, and invitee".to_owned(),
        ));
    }
    let verification = tempfile::tempdir_in(home.root()).map_err(|error| {
        StoreError::Other(format!("cannot create verification directory: {error}"))
    })?;
    let controller = keriox::verification_controller(verification.path())?;
    keriox::import_and_verify_kel_into(
        network,
        &controller,
        evidence.acceptance.controller.clone(),
        &evidence.controller_kel,
    )?;
    verify_envelope(
        &controller,
        &evidence.envelope,
        &evidence.acceptance.controller,
        &evidence.acceptance.canonical_json()?,
    )?;
    if evidence.envelope.establishment != acceptance_seal(&evidence.acceptance) {
        return Err(OrganizationError::Verification(
            "acceptance key-state reference does not match its signature envelope".to_owned(),
        ));
    }
    Ok(())
}

fn validate_transition_links(
    previous: &ControllerSetV1,
    invitation: &ControllerInvitationV1,
    acceptance: &ControllerAcceptanceV1,
    current: &ControllerSetV1,
) -> Result<(), OrganizationError> {
    if previous.version != 1
        || current.version != 2
        || current.organization != previous.organization
        || current.previous.as_ref() != Some(previous.said())
        || invitation.organization != previous.organization
        || invitation.current_controller_set != *previous.said()
        || acceptance.invitation != *invitation.said()
        || acceptance.organization != invitation.organization
        || acceptance.controller != invitation.invitee
        || current.invitation.as_ref() != Some(invitation.said())
        || current.acceptance.as_ref() != Some(acceptance.said())
        || current.controllers != invitation.proposed_controllers
        || current.approval_threshold != 2
    {
        return Err(OrganizationError::Verification(
            "controller-set records do not form one consistent, consented transition".to_owned(),
        ));
    }
    Ok(())
}

fn acceptance_seal(acceptance: &ControllerAcceptanceV1) -> EventSeal {
    EventSeal::new(
        acceptance.controller.clone(),
        acceptance.controller_key_state.sequence,
        acceptance.controller_key_state.event_digest.clone(),
    )
}

fn persist_received_organization(
    home: &Home,
    metadata: &OrganizationMetadata,
    kel: &[u8],
) -> Result<(), OrganizationError> {
    let path = home
        .root()
        .join("organizations")
        .join(format!("{}.json", metadata.alias));
    if path.exists() {
        let existing: OrganizationMetadata =
            serde_json::from_slice(&home.load_organization(&metadata.alias)?)?;
        if existing.aid != metadata.aid {
            return Err(OrganizationError::Replay(
                "local organization alias already names another AID".to_owned(),
            ));
        }
        if existing.controller_set.version > metadata.controller_set.version {
            return Ok(());
        }
    }
    home.save_organization(&metadata.alias, &serde_json::to_vec_pretty(metadata)?, kel)?;
    home.save_record(
        metadata.controller_set.said().to_string().as_str(),
        &metadata.controller_set.canonical_json()?,
    )?;
    Ok(())
}

fn operation_view(
    metadata: &OrganizationMetadata,
    invitation: &ControllerInvitationV1,
    acceptance: Option<&ControllerAcceptanceV1>,
    required_receipts: usize,
    valid: bool,
) -> ControllerOperationView {
    ControllerOperationView {
        organization: metadata.aid.to_str(),
        invitation_said: invitation.said().to_string(),
        acceptance_said: acceptance.map(|record| record.said().to_string()),
        controller_set_said: Some(metadata.controller_set.said().to_string()),
        controller_set_version: metadata.controller_set.version,
        controllers: metadata
            .controller_set
            .controllers
            .iter()
            .map(CesrPrimitive::to_str)
            .collect(),
        hearsay_approval_threshold: metadata.controller_set.approval_threshold,
        keri_group_threshold: metadata.keri_group_threshold,
        effective_group_sequence: (metadata.controller_set.version == 2)
            .then_some(metadata.controller_set.effective_group_event.sequence),
        witness_receipts: metadata.witness_receipts,
        required_receipts,
        valid,
    }
}
