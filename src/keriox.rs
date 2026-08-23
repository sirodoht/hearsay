use std::{collections::HashSet, path::Path};

use cesrox::primitives::codes::seed::SeedCode;
use keri_controller::{
    config::ControllerConfig,
    controller::Controller,
    identifier::{nontransferable::NontransferableIdentifier, Identifier},
    BasicPrefix, CesrPrimitive, IdentifierPrefix, Oobi, SeedPrefix, SelfSigningPrefix,
};
use keri_core::{
    actor::{event_generator, parse_event_stream, possible_response::PossibleResponse},
    event::{
        event_data::EventData,
        sections::{
            seal::{DigestSeal, EventSeal, Seal},
            threshold::SignatureThreshold,
        },
    },
    event_message::{
        cesr_adapter::{parse_event_type, EventType},
        msg::KeriEvent,
        signed_event_message::{Message, Notice},
    },
    prefix::IndexedSignature,
    signer::Signer,
};
use rand::{rngs::OsRng, RngCore};

use crate::network::{NetworkConfig, NetworkConfigError};

#[derive(Debug, thiserror::Error)]
pub enum SmokeError {
    #[error(transparent)]
    Network(#[from] NetworkConfigError),
    #[error("KERIOX error: {0}")]
    Keriox(String),
    #[error("KERI error: identifier {0} has no accepted KEL")]
    MissingKel(String),
    #[error("KERI error: witness receipt tally is {found}; required tally is {required}")]
    InsufficientReceipts { found: usize, required: usize },
    #[error("KERI infrastructure unavailable: {0}")]
    InfrastructureUnavailable(String),
    #[error("KERI error: identifier witnesses do not match the configured network")]
    WitnessSetMismatch,
    #[error("KERI error: identifier witness threshold is {0}; expected 2")]
    WitnessThreshold(u64),
    #[error("KERI error: transferable identifier has no next-key commitment")]
    MissingNextCommitment,
    #[error("KERI error: stored next seed does not match the KEL pre-rotation commitment")]
    PreRotationMismatch,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct SmokeResult {
    pub aid: String,
    pub witness_receipts: usize,
    pub required_receipts: usize,
    pub sequence: u64,
    pub event_digest: String,
}

#[derive(Clone, Debug)]
pub struct AnchorResult {
    pub identity: SmokeResult,
    pub kel: Vec<u8>,
    pub anchor_sequence: u64,
    pub anchor_event_digest: String,
    pub anchor_receipts: usize,
}

#[derive(Clone, Debug)]
pub struct GroupResult {
    pub organization: IdentifierPrefix,
    pub inception_sequence: u64,
    pub inception_event_digest: said::SelfAddressingIdentifier,
    pub controller_set_anchor_sequence: u64,
    pub controller_set_anchor_digest: String,
    pub witness_receipts: usize,
    pub kel: Vec<u8>,
    pub keri_threshold: u64,
}

#[derive(Clone, Debug)]
pub struct GroupTransitionResult {
    pub organization: IdentifierPrefix,
    pub preparation_sequence: u64,
    pub preparation_digest: String,
    pub effective_sequence: u64,
    pub effective_digest: said::SelfAddressingIdentifier,
    pub controller_set_anchor_sequence: u64,
    pub controller_set_anchor_digest: String,
    pub witness_receipts: usize,
    pub kel: Vec<u8>,
    pub founder_kel: Vec<u8>,
    pub keri_threshold: u64,
}

#[derive(Clone, Debug)]
pub struct GroupEventEvidence {
    pub public_keys: Vec<BasicPrefix>,
    pub signature_threshold: u64,
    pub witness_receipts: usize,
}

pub struct GroupControllerAddition<'a> {
    pub group_id: IdentifierPrefix,
    pub founder_aid: IdentifierPrefix,
    pub founder_current_seed: &'a SeedPrefix,
    pub founder_next_seed: &'a SeedPrefix,
    pub new_controller_key: BasicPrefix,
}

#[derive(Clone, Debug)]
pub struct CandidateGroupEvent {
    pub organization: IdentifierPrefix,
    pub bytes: Vec<u8>,
    pub digest: said::SelfAddressingIdentifier,
    pub sequence: u64,
    pub organization_kel: Vec<u8>,
    pub participant_kel: Vec<u8>,
    pub participant_establishment: EventSeal,
}

#[derive(Clone, Debug)]
pub struct GroupActionResult {
    pub organization: IdentifierPrefix,
    pub sequence: u64,
    pub event_digest: String,
    pub witness_receipts: usize,
    pub kel: Vec<u8>,
    pub keri_threshold: u64,
}

pub struct GroupCandidateFinalization<'a> {
    pub participant_aid: IdentifierPrefix,
    pub current_seed: &'a SeedPrefix,
    pub group_id: IdentifierPrefix,
    pub group_kel: &'a [u8],
    pub candidate_bytes: &'a [u8],
    pub record_said: &'a said::SelfAddressingIdentifier,
}

pub fn generate_seed() -> SeedPrefix {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    SeedPrefix::new(SeedCode::RandomSeed256Ed25519, bytes.to_vec())
}

/// Incept one persisted transferable identifier against the configured local
/// KERIOX network and prove the accepted inception contains the receipt tally.
pub async fn incept_identity(
    network: &NetworkConfig,
    store_path: &Path,
    current_seed: &SeedPrefix,
    next_seed: &SeedPrefix,
) -> Result<SmokeResult, SmokeError> {
    network.validate()?;
    let required_receipts = network.witness_threshold as usize;
    let controller = new_controller(store_path)?;
    let signer = Signer::new_with_seed(current_seed).map_err(keriox_error)?;
    let next_signer = Signer::new_with_seed(next_seed).map_err(keriox_error)?;

    let current_key = BasicPrefix::Ed25519(signer.public_key());
    let next_key = BasicPrefix::Ed25519(next_signer.public_key());
    let inception = controller
        .incept(
            vec![current_key],
            vec![next_key],
            network.witness_oobis(),
            network.witness_threshold,
        )
        .await
        .map_err(keriox_error)?;
    let signature =
        SelfSigningPrefix::Ed25519Sha512(signer.sign(inception.as_bytes()).map_err(keriox_error)?);
    let mut identifier = controller
        .finalize_incept(inception.as_bytes(), &signature)
        .map_err(keriox_error)?;

    identifier.notify_witnesses().await.map_err(keriox_error)?;
    collect_receipts(&mut identifier, &signer, network, required_receipts).await?;
    register_watcher(&identifier, &signer, network).await?;
    describe_identifier(&identifier, network)
}

pub fn load_identifier(
    store_path: &Path,
    aid: IdentifierPrefix,
) -> Result<(Controller, Identifier), SmokeError> {
    let controller = new_controller(store_path)?;
    let identifier = Identifier::new(
        aid,
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    Ok((controller, identifier))
}

pub fn describe_stored_identity(
    store_path: &Path,
    aid: IdentifierPrefix,
    network: &NetworkConfig,
) -> Result<SmokeResult, SmokeError> {
    let (_controller, identifier) = load_identifier(store_path, aid)?;
    describe_identifier(&identifier, network)
}

pub fn export_kel(
    store_path: &Path,
    aid: IdentifierPrefix,
    network: &NetworkConfig,
) -> Result<(Vec<u8>, SmokeResult), SmokeError> {
    let (_controller, identifier) = load_identifier(store_path, aid.clone())?;
    let bytes = export_identifier_kel(&identifier)?;
    let result = describe_identifier(&identifier, network)?;
    Ok((bytes, result))
}

pub fn export_kel_with_establishment(
    store_path: &Path,
    aid: IdentifierPrefix,
    network: &NetworkConfig,
) -> Result<(Vec<u8>, SmokeResult, EventSeal), SmokeError> {
    let (_controller, identifier) = load_identifier(store_path, aid)?;
    let bytes = export_identifier_kel(&identifier)?;
    let result = describe_identifier(&identifier, network)?;
    let establishment = identifier
        .get_last_establishment_event_seal()
        .map_err(keriox_error)?;
    Ok((bytes, result, establishment))
}

pub fn last_establishment_seal(
    store_path: &Path,
    aid: IdentifierPrefix,
) -> Result<EventSeal, SmokeError> {
    let (_controller, identifier) = load_identifier(store_path, aid)?;
    identifier
        .get_last_establishment_event_seal()
        .map_err(keriox_error)
}

pub fn current_public_keys(
    store_path: &Path,
    aid: IdentifierPrefix,
) -> Result<Vec<BasicPrefix>, SmokeError> {
    let (_controller, identifier) = load_identifier(store_path, aid)?;
    identifier.current_public_keys().map_err(keriox_error)
}

pub fn verification_controller(store_path: &Path) -> Result<Controller, SmokeError> {
    new_controller(store_path)
}

pub fn current_public_keys_from(
    controller: &Controller,
    aid: IdentifierPrefix,
) -> Result<Vec<BasicPrefix>, SmokeError> {
    let identifier = Identifier::new(
        aid,
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    identifier.current_public_keys().map_err(keriox_error)
}

pub fn establishment_key(store_path: &Path, seal: &EventSeal) -> Result<BasicPrefix, SmokeError> {
    let controller = new_controller(store_path)?;
    establishment_key_from(&controller, seal)
}

pub fn establishment_key_from(
    controller: &Controller,
    seal: &EventSeal,
) -> Result<BasicPrefix, SmokeError> {
    let timestamped = controller
        .known_events
        .storage
        .get_event_at_sn(&seal.prefix, seal.sn)
        .ok_or_else(|| SmokeError::MissingKel(seal.prefix.to_str()))?;
    let event = timestamped.signed_event_message.event_message;
    if event.digest().map_err(keriox_error)? != seal.event_digest() {
        return Err(SmokeError::Keriox(
            "establishment reference digest does not match its KEL event".to_owned(),
        ));
    }
    let keys = match event.data.event_data {
        EventData::Icp(value) => value.key_config.public_keys,
        EventData::Rot(value) => value.key_config.public_keys,
        EventData::Dip(value) => value.inception_data.key_config.public_keys,
        EventData::Drt(value) => value.key_config.public_keys,
        EventData::Ixn(_) => {
            return Err(SmokeError::Keriox(
                "referenced key state is not an establishment event".to_owned(),
            ));
        }
    };
    if keys.len() != 1 {
        return Err(SmokeError::Keriox(
            "individual establishment event must contain exactly one key".to_owned(),
        ));
    }
    Ok(keys[0].clone())
}

pub fn inspect_group_rotation(
    store_path: &Path,
    group_id: IdentifierPrefix,
    sequence: u64,
    digest: &said::SelfAddressingIdentifier,
) -> Result<GroupEventEvidence, SmokeError> {
    let controller = new_controller(store_path)?;
    inspect_group_rotation_from(&controller, group_id, sequence, digest)
}

pub fn inspect_group_rotation_from(
    controller: &Controller,
    group_id: IdentifierPrefix,
    sequence: u64,
    digest: &said::SelfAddressingIdentifier,
) -> Result<GroupEventEvidence, SmokeError> {
    let identifier = Identifier::new(
        group_id.clone(),
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    let kel = identifier
        .get_own_kel()
        .ok_or_else(|| SmokeError::MissingKel(group_id.to_str()))?;
    kel.into_iter()
        .find_map(|notice| match notice {
            Notice::Event(event)
                if event.event_message.data.get_sn() == sequence
                    && event
                        .event_message
                        .digest()
                        .map(|found| found == *digest)
                        .unwrap_or(false) =>
            {
                match &event.event_message.data.event_data {
                    EventData::Rot(rotation) => {
                        let signature_threshold = match rotation.key_config.threshold {
                            SignatureThreshold::Simple(value) => value,
                            SignatureThreshold::Weighted(_) => return None,
                        };
                        Some(Ok(GroupEventEvidence {
                            public_keys: rotation.key_config.public_keys.clone(),
                            signature_threshold,
                            witness_receipts: event
                                .witness_receipts
                                .as_ref()
                                .map(Vec::len)
                                .unwrap_or(0),
                        }))
                    }
                    _ => Some(Err(SmokeError::Keriox(
                        "controller set references a non-rotation group event".to_owned(),
                    ))),
                }
            }
            _ => None,
        })
        .transpose()?
        .ok_or_else(|| {
            SmokeError::Keriox(
                "controller set effective rotation is absent from the organization KEL".to_owned(),
            )
        })
}

pub async fn anchor_record(
    network: &NetworkConfig,
    store_path: &Path,
    aid: IdentifierPrefix,
    current_seed: &SeedPrefix,
    record_said: &said::SelfAddressingIdentifier,
) -> Result<AnchorResult, SmokeError> {
    network.validate()?;
    let (_controller, mut identifier) = load_identifier(store_path, aid)?;
    let signer = Signer::new_with_seed(current_seed).map_err(keriox_error)?;
    let current_key = BasicPrefix::Ed25519(signer.public_key());
    if identifier.current_public_keys().map_err(keriox_error)? != [current_key] {
        return Err(SmokeError::PreRotationMismatch);
    }
    let event = identifier
        .anchor(std::slice::from_ref(record_said))
        .map_err(keriox_error)?;
    let signature =
        SelfSigningPrefix::Ed25519Sha512(signer.sign(event.as_bytes()).map_err(keriox_error)?);
    identifier
        .finalize_anchor(event.as_bytes(), signature)
        .await
        .map_err(keriox_error)?;
    identifier.notify_witnesses().await.map_err(keriox_error)?;
    collect_receipts(
        &mut identifier,
        &signer,
        network,
        network.witness_threshold as usize,
    )
    .await?;
    let (anchor_sequence, anchor_event_digest, anchor_receipts) =
        find_anchor(&identifier, record_said)?;
    let kel = export_identifier_kel(&identifier)?;
    let identity = describe_identifier(&identifier, network)?;
    Ok(AnchorResult {
        identity,
        kel,
        anchor_sequence,
        anchor_event_digest,
        anchor_receipts,
    })
}

pub async fn incept_single_controller_group<T, F>(
    network: &NetworkConfig,
    store_path: &Path,
    controller_aid: IdentifierPrefix,
    current_seed: &SeedPrefix,
    make_controller_set: F,
) -> Result<(GroupResult, T), SmokeError>
where
    F: FnOnce(
        &IdentifierPrefix,
        u64,
        &said::SelfAddressingIdentifier,
    ) -> Result<(said::SelfAddressingIdentifier, T), SmokeError>,
{
    network.validate()?;
    let (controller, mut participant) = load_identifier(store_path, controller_aid)?;
    let signer = Signer::new_with_seed(current_seed).map_err(keriox_error)?;
    let participant_key = BasicPrefix::Ed25519(signer.public_key());
    if participant.current_public_keys().map_err(keriox_error)? != [participant_key] {
        return Err(SmokeError::PreRotationMismatch);
    }
    let mut witnesses = network
        .witnesses
        .iter()
        .map(|endpoint| match &endpoint.aid {
            IdentifierPrefix::Basic(aid) => Ok(aid.clone()),
            _ => Err(SmokeError::WitnessSetMismatch),
        })
        .collect::<Result<Vec<_>, _>>()?;
    // A one-participant group otherwise has the same keys, thresholds, and
    // witnesses as its founder and would serialize to the founder's exact
    // inception event. Reverse the equivalent witness ordering to give the
    // group inception its own self-addressing prefix while preserving the
    // configured witness set and receipt policy.
    witnesses.reverse();
    let (inception, exchanges) = participant
        .incept_group(
            Vec::new(),
            1,
            Some(1),
            Some(witnesses),
            Some(network.witness_threshold),
            None,
        )
        .map_err(keriox_error)?;
    if !exchanges.is_empty() {
        return Err(SmokeError::Keriox(
            "single-controller group unexpectedly created multisig exchanges".to_owned(),
        ));
    }
    let signature =
        SelfSigningPrefix::Ed25519Sha512(signer.sign(inception.as_bytes()).map_err(keriox_error)?);
    let group_id = participant
        .finalize_group_incept(inception.as_bytes(), signature, Vec::new())
        .await
        .map_err(keriox_error)?;
    participant.notify_witnesses().await.map_err(keriox_error)?;
    collect_receipts_for(
        &mut participant,
        &group_id,
        &signer,
        network,
        network.witness_threshold as usize,
    )
    .await?;
    let inception_state = participant.find_state(&group_id).map_err(keriox_error)?;
    let (controller_set_said, value) = make_controller_set(
        &group_id,
        inception_state.sn,
        &inception_state.last_event_digest.said,
    )?;

    let seal = Seal::Digest(DigestSeal::new(controller_set_said.clone()));
    let anchor = participant
        .known_events
        .anchor_with_seal(&group_id, &[seal])
        .map_err(keriox_error)?;
    let anchor_bytes = anchor.encode().map_err(keriox_error)?;
    let signature =
        SelfSigningPrefix::Ed25519Sha512(signer.sign(&anchor_bytes).map_err(keriox_error)?);
    participant
        .finalize_group_event(&anchor_bytes, signature, Vec::new())
        .await
        .map_err(keriox_error)?;
    participant.notify_witnesses().await.map_err(keriox_error)?;
    collect_receipts_for(
        &mut participant,
        &group_id,
        &signer,
        network,
        network.witness_threshold as usize,
    )
    .await?;

    let group_identifier = Identifier::new(
        group_id.clone(),
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    let (anchor_sequence, anchor_digest, anchor_receipts) =
        find_anchor(&group_identifier, &controller_set_said)?;
    if anchor_receipts < network.witness_threshold as usize {
        return Err(SmokeError::InsufficientReceipts {
            found: anchor_receipts,
            required: network.witness_threshold as usize,
        });
    }
    let state = group_identifier
        .find_state(&group_id)
        .map_err(keriox_error)?;
    let keri_threshold = match state.current.threshold {
        SignatureThreshold::Simple(value) => value,
        SignatureThreshold::Weighted(_) => {
            return Err(SmokeError::Keriox(
                "weighted group thresholds are outside the MVP".to_owned(),
            ));
        }
    };
    let kel = export_kel_for(&participant, &group_id)?;
    Ok((
        GroupResult {
            organization: group_id,
            inception_sequence: inception_state.sn,
            inception_event_digest: inception_state.last_event_digest.said,
            controller_set_anchor_sequence: anchor_sequence,
            controller_set_anchor_digest: anchor_digest,
            witness_receipts: anchor_receipts,
            kel,
            keri_threshold,
        },
        value,
    ))
}

pub async fn add_group_controller<T, F>(
    network: &NetworkConfig,
    store_path: &Path,
    addition: GroupControllerAddition<'_>,
    make_controller_set: F,
) -> Result<(GroupTransitionResult, T), SmokeError>
where
    F: FnOnce(
        u64,
        &said::SelfAddressingIdentifier,
    ) -> Result<(said::SelfAddressingIdentifier, T), SmokeError>,
{
    network.validate()?;
    let group_id = addition.group_id;
    let (controller, mut participant) = load_identifier(store_path, addition.founder_aid)?;
    let current_signer =
        Signer::new_with_seed(addition.founder_current_seed).map_err(keriox_error)?;
    let next_signer = Signer::new_with_seed(addition.founder_next_seed).map_err(keriox_error)?;
    let current_key = BasicPrefix::Ed25519(current_signer.public_key());
    let next_key = BasicPrefix::Ed25519(next_signer.public_key());
    let initial_state = participant.find_state(&group_id).map_err(keriox_error)?;
    let initial_next = initial_state.current.next_keys_data.next_keys_hashes();
    if initial_next.len() != 1 {
        return Err(SmokeError::PreRotationMismatch);
    }
    let (preparation_key, preparation_signer) =
        if initial_next[0].verify_binding(current_key.to_str().as_bytes()) {
            (current_key.clone(), &current_signer)
        } else if initial_next[0].verify_binding(next_key.to_str().as_bytes()) {
            (next_key.clone(), &next_signer)
        } else {
            return Err(SmokeError::PreRotationMismatch);
        };

    // KERI requires every rotation's current key list to reveal the exact
    // commitments from the preceding establishment event. The initial group
    // committed only the founder's next key, so first reveal that key and
    // commit the authoritative two-controller ordering for the next event.
    let preparation = parse_key_event(
        event_generator::rotate(
            initial_state,
            vec![preparation_key],
            vec![current_key.clone(), addition.new_controller_key.clone()],
            1,
            Vec::new(),
            Vec::new(),
            network.witness_threshold,
        )
        .map_err(keriox_error)?
        .as_bytes(),
    )?;
    publish_group_event(
        &controller,
        &mut participant,
        &group_id,
        &preparation,
        (preparation_signer, 0),
        (&current_signer, network),
    )
    .await?;
    let preparation_digest = preparation.digest().map_err(keriox_error)?.to_string();

    // The effective rotation reveals Theo and Zarinah at indexes 0 and 1.
    // It retains KERIOX threshold 1 while the separately anchored Hearsay
    // controller set raises application approval policy to 2-of-2.
    let effective = parse_key_event(
        event_generator::rotate(
            participant.find_state(&group_id).map_err(keriox_error)?,
            vec![current_key.clone(), addition.new_controller_key.clone()],
            vec![next_key, addition.new_controller_key],
            1,
            Vec::new(),
            Vec::new(),
            network.witness_threshold,
        )
        .map_err(keriox_error)?
        .as_bytes(),
    )?;
    publish_group_event(
        &controller,
        &mut participant,
        &group_id,
        &effective,
        (&current_signer, 0),
        (&current_signer, network),
    )
    .await?;
    let effective_digest = effective.digest().map_err(keriox_error)?;
    let effective_sequence = effective.data.get_sn();
    let (controller_set_said, value) = make_controller_set(effective_sequence, &effective_digest)?;

    let anchor = participant
        .known_events
        .anchor_with_seal(
            &group_id,
            &[Seal::Digest(DigestSeal::new(controller_set_said.clone()))],
        )
        .map_err(keriox_error)?;
    publish_group_event(
        &controller,
        &mut participant,
        &group_id,
        &anchor,
        (&current_signer, 0),
        (&current_signer, network),
    )
    .await?;

    let group_identifier = Identifier::new(
        group_id.clone(),
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    let (anchor_sequence, anchor_digest, anchor_receipts) =
        find_anchor(&group_identifier, &controller_set_said)?;
    let state = group_identifier
        .find_state(&group_id)
        .map_err(keriox_error)?;
    let keri_threshold = match state.current.threshold {
        SignatureThreshold::Simple(value) => value,
        SignatureThreshold::Weighted(_) => {
            return Err(SmokeError::Keriox(
                "weighted group thresholds are outside the MVP".to_owned(),
            ));
        }
    };
    Ok((
        GroupTransitionResult {
            organization: group_id.clone(),
            preparation_sequence: preparation.data.get_sn(),
            preparation_digest,
            effective_sequence,
            effective_digest,
            controller_set_anchor_sequence: anchor_sequence,
            controller_set_anchor_digest: anchor_digest,
            witness_receipts: anchor_receipts,
            kel: export_kel_for(&participant, &group_id)?,
            founder_kel: export_identifier_kel(&participant)?,
            keri_threshold,
        },
        value,
    ))
}

pub fn prepare_group_anchor(
    network: &NetworkConfig,
    store_path: &Path,
    participant_aid: IdentifierPrefix,
    group_id: IdentifierPrefix,
    group_kel: &[u8],
    record_said: &said::SelfAddressingIdentifier,
) -> Result<CandidateGroupEvent, SmokeError> {
    network.validate()?;
    let (controller, participant) = load_identifier(store_path, participant_aid)?;
    merge_and_verify_kel_into(network, &controller, group_id.clone(), group_kel)?;
    let candidate = controller
        .known_events
        .anchor_with_seal(
            &group_id,
            &[Seal::Digest(DigestSeal::new(record_said.clone()))],
        )
        .map_err(keriox_error)?;
    let bytes = candidate.encode().map_err(keriox_error)?;
    let digest = candidate.digest().map_err(keriox_error)?;
    let sequence = candidate.data.get_sn();
    Ok(CandidateGroupEvent {
        organization: group_id.clone(),
        bytes,
        digest,
        sequence,
        organization_kel: export_kel_for(&participant, &group_id)?,
        participant_kel: export_identifier_kel(&participant)?,
        participant_establishment: participant
            .get_last_establishment_event_seal()
            .map_err(keriox_error)?,
    })
}

pub fn verify_group_candidate_from(
    controller: &Controller,
    group_id: &IdentifierPrefix,
    candidate_bytes: &[u8],
    record_said: &said::SelfAddressingIdentifier,
) -> Result<(said::SelfAddressingIdentifier, u64), SmokeError> {
    let event = parse_key_event(candidate_bytes)?;
    if event.data.get_prefix() != *group_id {
        return Err(SmokeError::Keriox(
            "candidate interaction event has the wrong organization prefix".to_owned(),
        ));
    }
    let expected_seal = Seal::Digest(DigestSeal::new(record_said.clone()));
    match &event.data.event_data {
        EventData::Ixn(interaction) if interaction.data.contains(&expected_seal) => {}
        EventData::Ixn(_) => {
            return Err(SmokeError::Keriox(
                "candidate interaction event anchors a different record".to_owned(),
            ));
        }
        _ => {
            return Err(SmokeError::Keriox(
                "organization action candidate is not an interaction event".to_owned(),
            ));
        }
    }
    let state = controller
        .known_events
        .storage
        .get_state(group_id)
        .ok_or_else(|| SmokeError::MissingKel(group_id.to_str()))?;
    state.apply(&event).map_err(keriox_error)?;
    Ok((event.digest().map_err(keriox_error)?, event.data.get_sn()))
}

pub async fn finalize_group_candidate(
    network: &NetworkConfig,
    store_path: &Path,
    finalization: GroupCandidateFinalization<'_>,
) -> Result<GroupActionResult, SmokeError> {
    network.validate()?;
    let participant_aid = finalization.participant_aid;
    let group_id = finalization.group_id;
    let (controller, mut participant) = load_identifier(store_path, participant_aid.clone())?;
    merge_and_verify_kel_into(
        network,
        &controller,
        group_id.clone(),
        finalization.group_kel,
    )?;
    let (digest, sequence) = verify_group_candidate_from(
        &controller,
        &group_id,
        finalization.candidate_bytes,
        finalization.record_said,
    )?;
    let event = parse_key_event(finalization.candidate_bytes)?;
    let signer = Signer::new_with_seed(finalization.current_seed).map_err(keriox_error)?;
    let participant_key = BasicPrefix::Ed25519(signer.public_key());
    if participant.current_public_keys().map_err(keriox_error)? != [participant_key.clone()] {
        return Err(SmokeError::PreRotationMismatch);
    }
    let group_keys = controller
        .known_events
        .storage
        .get_state(&group_id)
        .ok_or_else(|| SmokeError::MissingKel(group_id.to_str()))?
        .current
        .public_keys;
    let signer_index = group_keys
        .iter()
        .position(|key| key == &participant_key)
        .ok_or_else(|| {
            SmokeError::Keriox(format!(
                "finalizer {} is not a current group key",
                participant_aid.to_str()
            ))
        })?;
    publish_group_event(
        &controller,
        &mut participant,
        &group_id,
        &event,
        (&signer, signer_index),
        (&signer, network),
    )
    .await?;
    let group = Identifier::new(
        group_id.clone(),
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    let (found_sequence, event_digest, receipts) = find_anchor(&group, finalization.record_said)?;
    if found_sequence != sequence || event_digest != digest.to_string() {
        return Err(SmokeError::Keriox(
            "executed group event does not match the approved candidate".to_owned(),
        ));
    }
    let state = group.find_state(&group_id).map_err(keriox_error)?;
    let keri_threshold = match state.current.threshold {
        SignatureThreshold::Simple(value) => value,
        SignatureThreshold::Weighted(_) => {
            return Err(SmokeError::Keriox(
                "weighted group thresholds are outside the MVP".to_owned(),
            ));
        }
    };
    Ok(GroupActionResult {
        organization: group_id.clone(),
        sequence,
        event_digest,
        witness_receipts: receipts,
        kel: export_kel_for(&participant, &group_id)?,
        keri_threshold,
    })
}

async fn publish_group_event(
    controller: &Controller,
    participant: &mut Identifier,
    group_id: &IdentifierPrefix,
    event: &KeriEvent<keri_core::event::KeyEvent>,
    authorization: (&Signer, usize),
    mailbox: (&Signer, &NetworkConfig),
) -> Result<(), SmokeError> {
    let (event_signer, signer_index) = authorization;
    let (mailbox_signer, network) = mailbox;
    let signature = SelfSigningPrefix::Ed25519Sha512(
        event_signer
            .sign(&event.encode().map_err(keriox_error)?)
            .map_err(keriox_error)?,
    );
    controller
        .known_events
        .finalize_key_event(event, &signature, signer_index)
        .map_err(keriox_error)?;
    let signed = event.sign(
        vec![IndexedSignature::new_both_same(
            signature,
            signer_index as u16,
        )],
        None,
        None,
    );
    let witnesses = controller
        .known_events
        .get_current_witness_list(group_id)
        .map_err(keriox_error)?;
    controller
        .communication
        .publish(witnesses, &signed)
        .await
        .map_err(keriox_error)?;
    collect_receipts_for(
        participant,
        group_id,
        mailbox_signer,
        network,
        network.witness_threshold as usize,
    )
    .await
}

fn parse_key_event(bytes: &[u8]) -> Result<KeriEvent<keri_core::event::KeyEvent>, SmokeError> {
    match parse_event_type(bytes).map_err(keriox_error)? {
        EventType::KeyEvent(event) => Ok(event),
        _ => Err(SmokeError::Keriox(
            "generated group event was not a KERI key event".to_owned(),
        )),
    }
}

fn export_identifier_kel(identifier: &Identifier) -> Result<Vec<u8>, SmokeError> {
    let kel = identifier
        .get_own_kel()
        .ok_or_else(|| SmokeError::MissingKel(identifier.id().to_str()))?;
    kel.into_iter().try_fold(
        Vec::new(),
        |mut bytes, notice| -> Result<Vec<u8>, SmokeError> {
            bytes.extend(Message::Notice(notice).to_cesr().map_err(keriox_error)?);
            Ok(bytes)
        },
    )
}

fn export_kel_for(
    identifier: &Identifier,
    about: &IdentifierPrefix,
) -> Result<Vec<u8>, SmokeError> {
    let kel = identifier
        .get_kel(about)
        .ok_or_else(|| SmokeError::MissingKel(about.to_str()))?;
    kel.into_iter().try_fold(
        Vec::new(),
        |mut bytes, notice| -> Result<Vec<u8>, SmokeError> {
            bytes.extend(Message::Notice(notice).to_cesr().map_err(keriox_error)?);
            Ok(bytes)
        },
    )
}

pub(crate) fn find_anchor(
    identifier: &Identifier,
    record_said: &said::SelfAddressingIdentifier,
) -> Result<(u64, String, usize), SmokeError> {
    let expected_seal = Seal::Digest(DigestSeal::new(record_said.clone()));
    let kel = identifier
        .get_own_kel()
        .ok_or_else(|| SmokeError::MissingKel(identifier.id().to_str()))?;
    kel.into_iter()
        .find_map(|notice| match notice {
            Notice::Event(event) => match &event.event_message.data.event_data {
                EventData::Ixn(interaction) if interaction.data.contains(&expected_seal) => Some(
                    event
                        .event_message
                        .digest()
                        .map_err(keriox_error)
                        .map(|digest| {
                            (
                                event.event_message.data.get_sn(),
                                digest.to_string(),
                                event.witness_receipts.as_ref().map(Vec::len).unwrap_or(0),
                            )
                        }),
                ),
                _ => None,
            },
            _ => None,
        })
        .transpose()?
        .ok_or_else(|| {
            SmokeError::Keriox(format!(
                "identifier {} does not anchor record {record_said}",
                identifier.id().to_str()
            ))
        })
}

pub fn import_and_verify_kel(
    network: &NetworkConfig,
    store_path: &Path,
    aid: IdentifierPrefix,
    kel: &[u8],
) -> Result<SmokeResult, SmokeError> {
    let controller = new_controller(store_path)?;
    import_and_verify_kel_into(network, &controller, aid, kel)
}

pub fn import_and_verify_kel_into(
    network: &NetworkConfig,
    controller: &Controller,
    aid: IdentifierPrefix,
    kel: &[u8],
) -> Result<SmokeResult, SmokeError> {
    network.validate()?;
    let messages = parse_event_stream(kel).map_err(keriox_error)?;
    if messages.is_empty() {
        return Err(SmokeError::MissingKel(aid.to_str()));
    }
    let mut seen_sequences = HashSet::new();
    for message in messages {
        let Message::Notice(notice) = &message else {
            return Err(SmokeError::Keriox(
                "contact KEL contains a non-notice message".to_owned(),
            ));
        };
        if let Notice::Event(incoming) = notice {
            let event = &incoming.event_message;
            if event.data.get_prefix() != aid {
                return Err(SmokeError::Keriox(
                    "KEL contains an event for a different identifier".to_owned(),
                ));
            }
            if !seen_sequences.insert(event.data.get_sn()) {
                return Err(SmokeError::Keriox(format!(
                    "duplicated KEL event at sequence {}",
                    event.data.get_sn()
                )));
            }
        }
        controller
            .known_events
            .process(&message)
            .map_err(keriox_error)?;
    }
    let identifier = Identifier::new(
        aid,
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    describe_identifier(&identifier, network)
}

pub fn merge_and_verify_kel_into(
    network: &NetworkConfig,
    controller: &Controller,
    aid: IdentifierPrefix,
    kel: &[u8],
) -> Result<SmokeResult, SmokeError> {
    network.validate()?;
    let messages = parse_event_stream(kel).map_err(keriox_error)?;
    if messages.is_empty() {
        return Err(SmokeError::MissingKel(aid.to_str()));
    }
    let mut seen_sequences = HashSet::new();
    for message in messages {
        let Message::Notice(notice) = &message else {
            return Err(SmokeError::Keriox(
                "contact KEL contains a non-notice message".to_owned(),
            ));
        };
        if let Notice::Event(incoming) = notice {
            let event = &incoming.event_message;
            if event.data.get_prefix() != aid {
                return Err(SmokeError::Keriox(
                    "KEL contains an event for a different identifier".to_owned(),
                ));
            }
            if !seen_sequences.insert(event.data.get_sn()) {
                return Err(SmokeError::Keriox(format!(
                    "duplicated KEL event at sequence {}",
                    event.data.get_sn()
                )));
            }
            if let Some(existing) = controller
                .known_events
                .storage
                .get_event_at_sn(&aid, event.data.get_sn())
            {
                let existing_digest = existing
                    .signed_event_message
                    .event_message
                    .digest()
                    .map_err(keriox_error)?;
                let incoming_digest = event.digest().map_err(keriox_error)?;
                if existing_digest != incoming_digest {
                    return Err(SmokeError::Keriox(format!(
                        "conflicting KEL event at sequence {}",
                        event.data.get_sn()
                    )));
                }
                continue;
            }
        }
        controller
            .known_events
            .process(&message)
            .map_err(keriox_error)?;
    }
    let identifier = Identifier::new(
        aid,
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    describe_identifier(&identifier, network)
}

pub fn find_anchor_from(
    controller: &Controller,
    aid: IdentifierPrefix,
    record_said: &said::SelfAddressingIdentifier,
) -> Result<(u64, String, usize), SmokeError> {
    let identifier = Identifier::new(
        aid,
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    find_anchor(&identifier, record_said)
}

pub async fn rotate_identity(
    network: &NetworkConfig,
    store_path: &Path,
    aid: IdentifierPrefix,
    new_current_seed: &SeedPrefix,
    new_next_seed: &SeedPrefix,
) -> Result<SmokeResult, SmokeError> {
    network.validate()?;
    let (_controller, mut identifier) = load_identifier(store_path, aid)?;
    let current_signer = Signer::new_with_seed(new_current_seed).map_err(keriox_error)?;
    let next_signer = Signer::new_with_seed(new_next_seed).map_err(keriox_error)?;
    let current_key = BasicPrefix::Ed25519(current_signer.public_key());
    let next_key = BasicPrefix::Ed25519(next_signer.public_key());
    let state = identifier
        .find_state(identifier.id())
        .map_err(keriox_error)?;
    let next_hashes = state.current.next_keys_data.next_keys_hashes();

    // Recovery path: the KERI event committed successfully, but the process
    // stopped before the two seed files were promoted.
    if state.current.public_keys == [current_key.clone()]
        && next_hashes.len() == 1
        && next_hashes[0].verify_binding(next_key.to_str().as_bytes())
    {
        return describe_identifier(&identifier, network);
    }
    if next_hashes.len() != 1 || !next_hashes[0].verify_binding(current_key.to_str().as_bytes()) {
        return Err(SmokeError::PreRotationMismatch);
    }

    let event = identifier
        .rotate(
            vec![current_key],
            vec![next_key],
            1,
            Vec::new(),
            Vec::new(),
            network.witness_threshold,
        )
        .await
        .map_err(keriox_error)?;
    let signature = SelfSigningPrefix::Ed25519Sha512(
        current_signer
            .sign(event.as_bytes())
            .map_err(keriox_error)?,
    );
    identifier
        .finalize_rotate(event.as_bytes(), signature)
        .await
        .map_err(keriox_error)?;
    identifier.notify_witnesses().await.map_err(keriox_error)?;
    collect_receipts(
        &mut identifier,
        &current_signer,
        network,
        network.witness_threshold as usize,
    )
    .await?;
    describe_identifier(&identifier, network)
}

/// Resolve a transferable KEL from the configured witnesses into an otherwise
/// empty Redb store, validating each event and the configured receipt policy.
pub async fn resolve_and_verify_identity(
    network: &NetworkConfig,
    store_path: &Path,
    aid: IdentifierPrefix,
) -> Result<SmokeResult, SmokeError> {
    network.validate()?;
    let controller = new_controller(store_path)?;
    resolve_identity_into(network, &controller, aid).await
}

pub async fn resolve_and_export_identity(
    network: &NetworkConfig,
    store_path: &Path,
    aid: IdentifierPrefix,
) -> Result<(Vec<u8>, SmokeResult), SmokeError> {
    network.validate()?;
    let controller = new_controller(store_path)?;
    let result = resolve_identity_into(network, &controller, aid.clone()).await?;
    let identifier = Identifier::new(
        aid,
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    Ok((export_identifier_kel(&identifier)?, result))
}

async fn resolve_identity_into(
    network: &NetworkConfig,
    controller: &Controller,
    aid: IdentifierPrefix,
) -> Result<SmokeResult, SmokeError> {
    let query_signer = Signer::new();
    let query_identity = NontransferableIdentifier::new(
        BasicPrefix::Ed25519NT(query_signer.public_key()),
        controller.communication.clone(),
    );
    let mut errors = Vec::new();

    for endpoint in &network.witnesses {
        let witness = match &endpoint.aid {
            IdentifierPrefix::Basic(witness) => witness.clone(),
            _ => return Err(SmokeError::WitnessSetMismatch),
        };
        let query = query_identity.query_log(aid.clone(), 0, 1_024, witness);
        let signature = query_identity.sign(
            query_signer
                .sign(query.encode().map_err(keriox_error)?)
                .map_err(keriox_error)?,
        );
        match query_identity
            .finalize_query(endpoint.oobi(), query, signature)
            .await
        {
            Ok(PossibleResponse::Kel(events)) => {
                for event in events {
                    if let Err(error) = controller.known_events.process(&event) {
                        // Queries to multiple witnesses overlap. A duplicate is
                        // harmless if the resulting validated state is intact.
                        errors.push(error.to_string());
                    }
                }
            }
            Ok(_) => errors.push("witness returned a non-KEL response".to_owned()),
            Err(error) => errors.push(error.to_string()),
        }
    }

    let identifier = Identifier::new(
        aid.clone(),
        None,
        controller.known_events.clone(),
        controller.communication.clone(),
    );
    describe_identifier(&identifier, network).map_err(|error| match error {
        SmokeError::MissingKel(_) if !errors.is_empty() => SmokeError::InfrastructureUnavailable(
            format!("could not resolve {aid}; {}", errors.join("; ")),
        ),
        other => other,
    })
}

pub async fn run_inception_smoke(
    network_path: &Path,
    store_path: &Path,
) -> Result<SmokeResult, SmokeError> {
    let network = NetworkConfig::load(network_path)?;
    incept_identity(&network, store_path, &generate_seed(), &generate_seed()).await
}

async fn collect_receipts(
    identifier: &mut Identifier,
    signer: &Signer,
    network: &NetworkConfig,
    required_receipts: usize,
) -> Result<(), SmokeError> {
    let about = identifier.id().clone();
    collect_receipts_for(identifier, &about, signer, network, required_receipts).await
}

async fn collect_receipts_for(
    identifier: &mut Identifier,
    about: &IdentifierPrefix,
    signer: &Signer,
    network: &NetworkConfig,
    required_receipts: usize,
) -> Result<(), SmokeError> {
    let witness_ids: Vec<BasicPrefix> = network
        .witnesses
        .iter()
        .filter_map(|endpoint| match &endpoint.aid {
            IdentifierPrefix::Basic(aid) => Some(aid.clone()),
            _ => None,
        })
        .collect();

    // Mailbox delivery is asynchronous. Repeating the query is safe and
    // allows slower local witnesses to return and cross-broadcast receipts.
    for _ in 0..5 {
        for query in identifier
            .query_mailbox(about, &witness_ids)
            .map_err(keriox_error)?
        {
            let query_signature = SelfSigningPrefix::Ed25519Sha512(
                signer
                    .sign(&query.encode().map_err(keriox_error)?)
                    .map_err(keriox_error)?,
            );
            identifier
                .finalize_query_mailbox(vec![(query, query_signature)])
                .await
                .map_err(keriox_error)?;
        }

        if receipt_count_for(identifier, about)? >= required_receipts {
            return Ok(());
        }
    }

    Err(SmokeError::InsufficientReceipts {
        found: receipt_count_for(identifier, about)?,
        required: required_receipts,
    })
}

async fn register_watcher(
    identifier: &Identifier,
    signer: &Signer,
    network: &NetworkConfig,
) -> Result<(), SmokeError> {
    identifier
        .resolve_oobi(&Oobi::Location(network.watcher.oobi()))
        .await
        .map_err(keriox_error)?;
    let watcher_event = identifier
        .add_watcher(network.watcher.aid.clone())
        .map_err(keriox_error)?;
    let watcher_signature = SelfSigningPrefix::Ed25519Sha512(
        signer
            .sign(watcher_event.as_bytes())
            .map_err(keriox_error)?,
    );
    identifier
        .finalize_add_watcher(watcher_event.as_bytes(), watcher_signature)
        .await
        .map_err(keriox_error)
}

pub(crate) fn describe_identifier(
    identifier: &Identifier,
    network: &NetworkConfig,
) -> Result<SmokeResult, SmokeError> {
    let state = identifier
        .find_state(identifier.id())
        .map_err(|_| SmokeError::MissingKel(identifier.id().to_str()))?;
    let configured: HashSet<_> = network
        .witnesses
        .iter()
        .map(|endpoint| endpoint.aid.to_str())
        .collect();
    let witnessed: HashSet<_> = state
        .witness_config
        .witnesses
        .iter()
        .map(CesrPrimitive::to_str)
        .collect();
    if configured != witnessed {
        return Err(SmokeError::WitnessSetMismatch);
    }
    match state.witness_config.tally {
        SignatureThreshold::Simple(2) => {}
        SignatureThreshold::Simple(other) => return Err(SmokeError::WitnessThreshold(other)),
        SignatureThreshold::Weighted(_) => return Err(SmokeError::WitnessThreshold(0)),
    }
    if state.current.next_keys_data.next_keys_hashes().is_empty() {
        return Err(SmokeError::MissingNextCommitment);
    }
    let witness_receipts = receipt_count(identifier)?;
    let required_receipts = network.witness_threshold as usize;
    if witness_receipts < required_receipts {
        return Err(SmokeError::InsufficientReceipts {
            found: witness_receipts,
            required: required_receipts,
        });
    }
    Ok(SmokeResult {
        aid: identifier.id().to_str(),
        witness_receipts,
        required_receipts,
        sequence: state.sn,
        event_digest: state.last_event_digest.said.to_string(),
    })
}

fn receipt_count(identifier: &Identifier) -> Result<usize, SmokeError> {
    receipt_count_for(identifier, identifier.id())
}

fn receipt_count_for(
    identifier: &Identifier,
    about: &IdentifierPrefix,
) -> Result<usize, SmokeError> {
    let kel = identifier
        .get_kel(about)
        .ok_or_else(|| SmokeError::MissingKel(about.to_str()))?;
    Ok(kel
        .iter()
        .filter_map(|notice| match notice {
            Notice::Event(event) => event.witness_receipts.as_ref().map(Vec::len),
            _ => None,
        })
        .max()
        .unwrap_or(0))
}

fn new_controller(store_path: &Path) -> Result<Controller, SmokeError> {
    Controller::new(ControllerConfig {
        db_path: store_path.to_path_buf(),
        ..Default::default()
    })
    .map_err(keriox_error)
}

fn keriox_error(error: impl std::fmt::Display) -> SmokeError {
    let message = error.to_string();
    let normalized = message.to_ascii_lowercase();
    if [
        "connection refused",
        "connection reset",
        "error sending request",
        "tcp connect",
        "timed out",
        "dns error",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
    {
        SmokeError::InfrastructureUnavailable(message)
    } else {
        SmokeError::Keriox(message)
    }
}
