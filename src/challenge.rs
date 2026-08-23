use std::path::Path;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use keri_controller::{CesrPrimitive, IdentifierPrefix, SelfSigningPrefix};
use keri_core::{
    event::sections::seal::EventSeal,
    event_message::signature::{Signature, SignerData},
    prefix::IndexedSignature,
    signer::Signer,
};
use rand::{rngs::OsRng, RngCore};
use said::{
    derivation::HashFunctionCode,
    sad::{SerializationFormats, SAD},
    SelfAddressingIdentifier,
};
use serde::{Deserialize, Serialize};

use crate::{
    bundle::{Bundle, BundleBuilder, BundleError},
    keriox::{self, SmokeError},
    store::{Home, StoreError},
};

const CHALLENGE_SCHEMA: &str = "hearsay.challenge/v1";
const RESPONSE_SCHEMA: &str = "hearsay.challenge-response/v1";
const ENVELOPE_SCHEMA: &str = "hearsay.signed-envelope/v1";

#[derive(Debug, thiserror::Error)]
pub enum ChallengeError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Bundle(#[from] BundleError),
    #[error(transparent)]
    Keriox(#[from] SmokeError),
    #[error("Schema error: invalid challenge JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Schema error: {0}")]
    Schema(String),
    #[error("Verification error: {0}")]
    Verification(String),
}

#[derive(Clone, Debug, Deserialize, Serialize, SAD)]
#[serde(deny_unknown_fields)]
pub struct ChallengeV1 {
    pub schema: String,
    #[said]
    pub said: Option<SelfAddressingIdentifier>,
    pub challenger: IdentifierPrefix,
    pub expected_responder: IdentifierPrefix,
    pub nonce: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, SAD)]
#[serde(deny_unknown_fields)]
pub struct ChallengeResponseV1 {
    pub schema: String,
    #[said]
    pub said: Option<SelfAddressingIdentifier>,
    pub challenge: SelfAddressingIdentifier,
    pub nonce: String,
    pub responder: IdentifierPrefix,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEnvelope {
    pub schema: String,
    pub signer: IdentifierPrefix,
    pub establishment: EventSeal,
    pub payload: String,
    pub signature: SelfSigningPrefix,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChallengeView {
    pub challenge_said: String,
    pub challenger: String,
    pub responder: String,
    pub response_said: Option<String>,
    pub valid: bool,
}

pub fn create(
    home: &Home,
    responder: IdentifierPrefix,
    output: &Path,
) -> Result<ChallengeView, ChallengeError> {
    let alias = sole_identity_alias(home)?;
    let stored = home.load_identity(&alias)?;
    if stored.metadata.aid == responder {
        return Err(ChallengeError::Schema(
            "challenger and expected responder must differ".to_owned(),
        ));
    }
    let mut nonce = [0_u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let mut challenge = ChallengeV1 {
        schema: CHALLENGE_SCHEMA.to_owned(),
        said: None,
        challenger: stored.metadata.aid,
        expected_responder: responder,
        nonce: URL_SAFE_NO_PAD.encode(nonce),
    };
    challenge.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
    validate_challenge(&challenge)?;
    let said = challenge.said.as_ref().unwrap().to_string();
    BundleBuilder::new("challenge", &said)
        .add(
            format!("records/{said}.json"),
            serde_json::to_vec(&challenge)?,
        )?
        .write(output)?;
    Ok(view(&challenge, None, false))
}

pub fn respond(
    home: &Home,
    challenge_path: &Path,
    alias: &str,
    output: &Path,
) -> Result<ChallengeView, ChallengeError> {
    let bundle = Bundle::read(challenge_path, "challenge")?;
    let challenge = read_challenge(&bundle)?;
    let stored = home.load_identity(alias)?;
    if stored.metadata.aid != challenge.expected_responder {
        return Err(ChallengeError::Verification(
            "challenge expects a different responder AID".to_owned(),
        ));
    }
    let mut response = ChallengeResponseV1 {
        schema: RESPONSE_SCHEMA.to_owned(),
        said: None,
        challenge: challenge.said.clone().unwrap(),
        nonce: challenge.nonce.clone(),
        responder: stored.metadata.aid.clone(),
    };
    response.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
    validate_response(&response)?;
    let payload = serde_json::to_string(&response)?;
    let signer = Signer::new_with_seed(&stored.current_seed)
        .map_err(|error| SmokeError::Keriox(error.to_string()))?;
    let (_controller, identifier) =
        keriox::load_identifier(&stored.db_path, stored.metadata.aid.clone())?;
    let establishment = identifier
        .get_last_establishment_event_seal()
        .map_err(|error| SmokeError::Keriox(error.to_string()))?;
    let envelope = SignedEnvelope {
        schema: ENVELOPE_SCHEMA.to_owned(),
        signer: stored.metadata.aid,
        establishment,
        signature: SelfSigningPrefix::Ed25519Sha512(
            signer
                .sign(payload.as_bytes())
                .map_err(|error| SmokeError::Keriox(error.to_string()))?,
        ),
        payload,
    };
    let response_said = response.said.as_ref().unwrap().to_string();
    BundleBuilder::new("challenge-response", &response_said)
        .add(
            format!("records/{response_said}.json"),
            serde_json::to_vec(&response)?,
        )?
        .add(
            format!("envelopes/{response_said}.cesr"),
            serde_json::to_vec(&envelope)?,
        )?
        .write(output)?;
    Ok(view(&challenge, Some(&response), true))
}

pub fn verify(
    home: &Home,
    challenge_path: &Path,
    response_path: &Path,
) -> Result<ChallengeView, ChallengeError> {
    let challenge_bundle = Bundle::read(challenge_path, "challenge")?;
    let challenge = read_challenge(&challenge_bundle)?;
    let response_bundle = Bundle::read(response_path, "challenge-response")?;
    let response_said = response_bundle.manifest.root_record.clone();
    let response: ChallengeResponseV1 =
        serde_json::from_slice(response_bundle.file(&format!("records/{response_said}.json"))?)?;
    validate_response(&response)?;
    if response.challenge != challenge.said.clone().unwrap()
        || response.nonce != challenge.nonce
        || response.responder != challenge.expected_responder
    {
        return Err(ChallengeError::Verification(
            "response does not match the exact challenge nonce, SAID, and responder".to_owned(),
        ));
    }
    let envelope: SignedEnvelope =
        serde_json::from_slice(response_bundle.file(&format!("envelopes/{response_said}.cesr"))?)?;
    if envelope.schema != ENVELOPE_SCHEMA
        || envelope.signer != response.responder
        || envelope.payload.as_bytes() != serde_json::to_vec(&response)?.as_slice()
        || envelope.establishment.prefix != response.responder
    {
        return Err(ChallengeError::Verification(
            "signed response envelope does not match its canonical record".to_owned(),
        ));
    }

    let controller =
        keri_controller::controller::Controller::new(keri_controller::config::ControllerConfig {
            db_path: home.verification_db()?,
            ..Default::default()
        })
        .map_err(|error| SmokeError::Keriox(error.to_string()))?;
    let current_establishment = controller
        .known_events
        .storage
        .get_last_establishment_event_seal(&response.responder)
        .ok_or_else(|| {
            ChallengeError::Verification(
                "responder KEL is not imported; import its contact first".to_owned(),
            )
        })?;
    if current_establishment != envelope.establishment {
        return Err(ChallengeError::Verification(
            "response was not signed by the responder's current establishment key".to_owned(),
        ));
    }
    let signature = Signature::Transferable(
        SignerData::EventSeal(envelope.establishment),
        vec![IndexedSignature::new_both_same(envelope.signature, 0)],
    );
    controller
        .verify(envelope.payload.as_bytes(), &signature)
        .map_err(|error| ChallengeError::Verification(error.to_string()))?;
    Ok(view(&challenge, Some(&response), true))
}

fn read_challenge(bundle: &Bundle) -> Result<ChallengeV1, ChallengeError> {
    let root = &bundle.manifest.root_record;
    let challenge: ChallengeV1 =
        serde_json::from_slice(bundle.file(&format!("records/{root}.json"))?)?;
    validate_challenge(&challenge)?;
    if challenge.said.as_ref().unwrap().to_string() != *root {
        return Err(ChallengeError::Verification(
            "challenge bundle root does not match record SAID".to_owned(),
        ));
    }
    Ok(challenge)
}

fn validate_challenge(challenge: &ChallengeV1) -> Result<(), ChallengeError> {
    if challenge.schema != CHALLENGE_SCHEMA {
        return Err(ChallengeError::Schema(challenge.schema.clone()));
    }
    validate_nonce(&challenge.nonce)?;
    validate_said(
        challenge.said.as_ref(),
        challenge.derivation_data(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON),
    )
}

fn validate_response(response: &ChallengeResponseV1) -> Result<(), ChallengeError> {
    if response.schema != RESPONSE_SCHEMA {
        return Err(ChallengeError::Schema(response.schema.clone()));
    }
    validate_nonce(&response.nonce)?;
    validate_said(
        response.said.as_ref(),
        response.derivation_data(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON),
    )
}

fn validate_said(
    said: Option<&SelfAddressingIdentifier>,
    derivation_data: Vec<u8>,
) -> Result<(), ChallengeError> {
    match said {
        Some(said) if said.verify_binding(&derivation_data) => Ok(()),
        _ => Err(ChallengeError::Verification(
            "record SAID does not match its canonical bytes".to_owned(),
        )),
    }
}

fn validate_nonce(nonce: &str) -> Result<(), ChallengeError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(nonce)
        .map_err(|_| ChallengeError::Schema("nonce is not base64url-no-pad".to_owned()))?;
    if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != nonce {
        return Err(ChallengeError::Schema(
            "nonce must encode exactly 32 bytes using base64url without padding".to_owned(),
        ));
    }
    Ok(())
}

fn sole_identity_alias(home: &Home) -> Result<String, ChallengeError> {
    let aliases = home.identity_aliases()?;
    if aliases.len() != 1 {
        return Err(ChallengeError::Schema(format!(
            "challenge creation requires exactly one local identity; found {}",
            aliases.len()
        )));
    }
    Ok(aliases[0].clone())
}

fn view(
    challenge: &ChallengeV1,
    response: Option<&ChallengeResponseV1>,
    valid: bool,
) -> ChallengeView {
    ChallengeView {
        challenge_said: challenge.said.as_ref().unwrap().to_string(),
        challenger: challenge.challenger.to_str(),
        responder: challenge.expected_responder.to_str(),
        response_said: response.map(|record| record.said.as_ref().unwrap().to_string()),
        valid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_validation_is_strict() {
        validate_nonce(&URL_SAFE_NO_PAD.encode([7_u8; 32])).unwrap();
        assert!(validate_nonce("short").is_err());
        assert!(validate_nonce(&format!("{}=", URL_SAFE_NO_PAD.encode([7_u8; 32]))).is_err());
    }

    #[test]
    fn mutation_breaks_challenge_said() {
        let mut record = ChallengeV1 {
            schema: CHALLENGE_SCHEMA.to_owned(),
            said: None,
            challenger: "EDe97LT2jAfzZVorE1rnEHvBc064wWnGelgCY2o5hGSb"
                .parse()
                .unwrap(),
            expected_responder: "EO4QMbnknbi7Lq8f6yzO1jbuwfiBrNT98GEFg-nK0sXI"
                .parse()
                .unwrap(),
            nonce: URL_SAFE_NO_PAD.encode([9_u8; 32]),
        };
        record.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        validate_challenge(&record).unwrap();
        record.nonce = URL_SAFE_NO_PAD.encode([8_u8; 32]);
        assert!(validate_challenge(&record).is_err());
    }
}
