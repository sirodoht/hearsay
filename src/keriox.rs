use std::{collections::HashSet, path::Path};

use cesrox::primitives::codes::seed::SeedCode;
use keri_controller::{
    config::ControllerConfig,
    controller::Controller,
    identifier::{nontransferable::NontransferableIdentifier, Identifier},
    BasicPrefix, CesrPrimitive, IdentifierPrefix, Oobi, SeedPrefix, SelfSigningPrefix,
};
use keri_core::{
    actor::{parse_event_stream, possible_response::PossibleResponse},
    event::{
        event_data::EventData,
        sections::{
            seal::{DigestSeal, Seal},
            threshold::SignatureThreshold,
        },
    },
    event_message::signed_event_message::{Message, Notice},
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
    network.validate()?;
    let controller = new_controller(store_path)?;
    let messages = parse_event_stream(kel).map_err(keriox_error)?;
    if messages.is_empty() {
        return Err(SmokeError::MissingKel(aid.to_str()));
    }
    for message in messages {
        if !matches!(message, Message::Notice(_)) {
            return Err(SmokeError::Keriox(
                "contact KEL contains a non-notice message".to_owned(),
            ));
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
        SmokeError::MissingKel(_) if !errors.is_empty() => {
            SmokeError::Keriox(format!("could not resolve {aid}; {}", errors.join("; ")))
        }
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
    SmokeError::Keriox(error.to_string())
}
