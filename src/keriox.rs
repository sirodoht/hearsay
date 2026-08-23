use std::path::Path;

use keri_controller::{
    config::ControllerConfig, controller::Controller, BasicPrefix, CesrPrimitive, CryptoBox,
    IdentifierPrefix, KeyManager, Oobi, SelfSigningPrefix,
};
use keri_core::event_message::signed_event_message::Notice;

use crate::network::{NetworkConfig, NetworkConfigError};

#[derive(Debug, thiserror::Error)]
pub enum SmokeError {
    #[error(transparent)]
    Network(#[from] NetworkConfigError),
    #[error("KERIOX inception failed: {0}")]
    Keriox(String),
    #[error("the incepted identifier has no accepted KEL")]
    MissingKel,
    #[error("accepted inception has {found} witness receipts; {required} required")]
    InsufficientReceipts { found: usize, required: usize },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmokeResult {
    pub aid: String,
    pub witness_receipts: usize,
    pub required_receipts: usize,
}

/// Incept one persisted transferable identifier against the configured local
/// KERIOX network and prove the accepted inception contains the receipt tally.
pub async fn run_inception_smoke(
    network_path: &Path,
    store_path: &Path,
) -> Result<SmokeResult, SmokeError> {
    let network = NetworkConfig::load(network_path)?;
    let required_receipts = network.witness_threshold as usize;
    let controller = Controller::new(ControllerConfig {
        db_path: store_path.to_path_buf(),
        ..Default::default()
    })
    .map_err(keriox_error)?;
    let key_manager = CryptoBox::new().map_err(keriox_error)?;

    let current_key = BasicPrefix::Ed25519(key_manager.public_key());
    let next_key = BasicPrefix::Ed25519(key_manager.next_public_key());
    let inception = controller
        .incept(
            vec![current_key],
            vec![next_key],
            network.witness_oobis(),
            network.witness_threshold,
        )
        .await
        .map_err(keriox_error)?;
    let signature = SelfSigningPrefix::Ed25519Sha512(
        key_manager
            .sign(inception.as_bytes())
            .map_err(keriox_error)?,
    );
    let mut identifier = controller
        .finalize_incept(inception.as_bytes(), &signature)
        .map_err(keriox_error)?;

    identifier.notify_witnesses().await.map_err(keriox_error)?;

    let witness_ids: Vec<BasicPrefix> = network
        .witnesses
        .iter()
        .filter_map(|endpoint| match &endpoint.aid {
            IdentifierPrefix::Basic(aid) => Some(aid.clone()),
            _ => None,
        })
        .collect();

    // Mailbox delivery is asynchronous. Repeating the query is safe and
    // allows slower local witnesses to return their receipts.
    for _ in 0..3 {
        for query in identifier
            .query_mailbox(identifier.id(), &witness_ids)
            .map_err(keriox_error)?
        {
            let query_signature = SelfSigningPrefix::Ed25519Sha512(
                key_manager
                    .sign(&query.encode().map_err(keriox_error)?)
                    .map_err(keriox_error)?,
            );
            identifier
                .finalize_query_mailbox(vec![(query, query_signature)])
                .await
                .map_err(keriox_error)?;
        }

        if receipt_count(&identifier)? >= required_receipts {
            break;
        }
    }

    // Exercise the released watcher's OOBI and end-role registration path too.
    identifier
        .resolve_oobi(&Oobi::Location(network.watcher.oobi()))
        .await
        .map_err(keriox_error)?;
    let watcher_event = identifier
        .add_watcher(network.watcher.aid.clone())
        .map_err(keriox_error)?;
    let watcher_signature = SelfSigningPrefix::Ed25519Sha512(
        key_manager
            .sign(watcher_event.as_bytes())
            .map_err(keriox_error)?,
    );
    identifier
        .finalize_add_watcher(watcher_event.as_bytes(), watcher_signature)
        .await
        .map_err(keriox_error)?;

    let witness_receipts = receipt_count(&identifier)?;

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
    })
}

fn receipt_count(
    identifier: &keri_controller::identifier::Identifier,
) -> Result<usize, SmokeError> {
    let kel = identifier.get_own_kel().ok_or(SmokeError::MissingKel)?;
    Ok(kel
        .iter()
        .filter_map(|notice| match notice {
            Notice::Event(event) => event.witness_receipts.as_ref().map(Vec::len),
            _ => None,
        })
        .max()
        .unwrap_or(0))
}

fn keriox_error(error: impl std::fmt::Display) -> SmokeError {
    SmokeError::Keriox(error.to_string())
}
