use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use keri_controller::IdentifierPrefix;
use rand::{rngs::OsRng, RngCore};
use said::{
    derivation::HashFunctionCode,
    sad::{SerializationFormats, SAD},
    SelfAddressingIdentifier,
};
use serde::{Deserialize, Serialize};

pub const KNOWS_SCHEMA: &str = "hearsay.knows/v1";

#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    #[error("Schema error: unsupported schema {0:?}")]
    Schema(String),
    #[error("Schema error: issuer and subject must be different AIDs")]
    SelfAttestation,
    #[error("Schema error: knows subject must be a transferable individual AID")]
    SubjectNotTransferable,
    #[error("Schema error: nonce must be 32 bytes encoded as base64url without padding")]
    Nonce,
    #[error("Schema error: record SAID does not match its canonical bytes")]
    Said,
    #[error("Schema error: cannot serialize record: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Debug, Deserialize, Serialize, SAD)]
#[serde(deny_unknown_fields)]
pub struct KnowsV1 {
    pub schema: String,
    #[said]
    pub said: Option<SelfAddressingIdentifier>,
    pub issuer: IdentifierPrefix,
    pub subject: IdentifierPrefix,
    pub nonce: String,
}

impl KnowsV1 {
    pub fn new(issuer: IdentifierPrefix, subject: IdentifierPrefix) -> Result<Self, DomainError> {
        let mut record = Self {
            schema: KNOWS_SCHEMA.to_owned(),
            said: None,
            issuer,
            subject,
            nonce: random_nonce(),
        };
        record.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.schema != KNOWS_SCHEMA {
            return Err(DomainError::Schema(self.schema.clone()));
        }
        if self.issuer == self.subject {
            return Err(DomainError::SelfAttestation);
        }
        if !matches!(self.subject, IdentifierPrefix::SelfAddressing(_)) {
            return Err(DomainError::SubjectNotTransferable);
        }
        validate_nonce(&self.nonce)?;
        let derivation =
            self.derivation_data(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        if !matches!(&self.said, Some(said) if said.verify_binding(&derivation)) {
            return Err(DomainError::Said);
        }
        Ok(())
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, DomainError> {
        self.validate()?;
        Ok(serde_json::to_vec(self)?)
    }

    pub fn said(&self) -> &SelfAddressingIdentifier {
        self.said.as_ref().expect("validated records have a SAID")
    }
}

pub fn random_nonce() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn validate_nonce(nonce: &str) -> Result<(), DomainError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(nonce)
        .map_err(|_| DomainError::Nonce)?;
    if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != nonce {
        return Err(DomainError::Nonce);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aid(value: &str) -> IdentifierPrefix {
        value.parse().unwrap()
    }

    #[test]
    fn knows_is_strict_and_self_addressed() {
        let mut record = KnowsV1 {
            schema: KNOWS_SCHEMA.to_owned(),
            said: None,
            issuer: aid("EDe97LT2jAfzZVorE1rnEHvBc064wWnGelgCY2o5hGSb"),
            subject: aid("EO4QMbnknbi7Lq8f6yzO1jbuwfiBrNT98GEFg-nK0sXI"),
            nonce: URL_SAFE_NO_PAD.encode([0_u8; 32]),
        };
        record.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        record.validate().unwrap();
        assert_eq!(
            record.said().to_string(),
            "EL_zd3eUYyqLREPc6K7ds3NZ2k6VYi8UwPTZkFb_f5f0"
        );
        let canonical = record.canonical_json().unwrap();
        assert!(serde_json::from_slice::<KnowsV1>(&canonical).is_ok());
        let mut value: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
        value["extra"] = true.into();
        assert!(serde_json::from_value::<KnowsV1>(value).is_err());
        record.nonce = URL_SAFE_NO_PAD.encode([1_u8; 32]);
        assert!(matches!(record.validate(), Err(DomainError::Said)));
    }

    #[test]
    fn checked_in_knows_vector_is_canonical() {
        let bytes = include_bytes!("../test-vectors/records/knows-v1.json");
        let record: KnowsV1 = serde_json::from_slice(bytes).unwrap();
        record.validate().unwrap();
        assert_eq!(
            record.said().to_string(),
            "EL_zd3eUYyqLREPc6K7ds3NZ2k6VYi8UwPTZkFb_f5f0"
        );
        assert_eq!(
            record.canonical_json().unwrap(),
            bytes.strip_suffix(b"\n").unwrap()
        );
    }

    #[test]
    fn knows_rejects_self_attestation() {
        let theo = aid("EDe97LT2jAfzZVorE1rnEHvBc064wWnGelgCY2o5hGSb");
        assert!(matches!(
            KnowsV1::new(theo.clone(), theo),
            Err(DomainError::SelfAttestation)
        ));
    }
}
