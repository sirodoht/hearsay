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
pub const CONTROLLER_SET_SCHEMA: &str = "hearsay.controller-set/v1";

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
    #[error("Policy error: {0}")]
    Policy(String),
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupKeyMapEntry {
    pub index: usize,
    pub controller: IdentifierPrefix,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveGroupEvent {
    pub sequence: u64,
    pub event_digest: SelfAddressingIdentifier,
}

#[derive(Clone, Debug, Deserialize, Serialize, SAD)]
#[serde(deny_unknown_fields)]
pub struct ControllerSetV1 {
    pub schema: String,
    #[said]
    pub said: Option<SelfAddressingIdentifier>,
    pub organization: IdentifierPrefix,
    pub version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<SelfAddressingIdentifier>,
    pub controllers: Vec<IdentifierPrefix>,
    pub approval_threshold: u64,
    pub group_key_map: Vec<GroupKeyMapEntry>,
    pub effective_group_event: EffectiveGroupEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invitation: Option<SelfAddressingIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acceptance: Option<SelfAddressingIdentifier>,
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

impl ControllerSetV1 {
    pub fn initial(
        organization: IdentifierPrefix,
        controller: IdentifierPrefix,
        sequence: u64,
        event_digest: SelfAddressingIdentifier,
    ) -> Result<Self, DomainError> {
        let mut record = Self {
            schema: CONTROLLER_SET_SCHEMA.to_owned(),
            said: None,
            organization,
            version: 1,
            previous: None,
            controllers: vec![controller.clone()],
            approval_threshold: 1,
            group_key_map: vec![GroupKeyMapEntry {
                index: 0,
                controller,
            }],
            effective_group_event: EffectiveGroupEvent {
                sequence,
                event_digest,
            },
            invitation: None,
            acceptance: None,
            nonce: random_nonce(),
        };
        record.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.schema != CONTROLLER_SET_SCHEMA {
            return Err(DomainError::Schema(self.schema.clone()));
        }
        validate_nonce(&self.nonce)?;
        if self.version == 1 {
            if self.controllers.len() != 1
                || self.approval_threshold != 1
                || self.previous.is_some()
                || self.invitation.is_some()
                || self.acceptance.is_some()
            {
                return Err(DomainError::Policy(
                    "controller-set version 1 must contain exactly one controller and threshold 1"
                        .to_owned(),
                ));
            }
        } else if self.version == 2 {
            if self.controllers.len() != 2
                || self.approval_threshold != 2
                || self.previous.is_none()
                || self.invitation.is_none()
                || self.acceptance.is_none()
                || self.controllers[0] == self.controllers[1]
            {
                return Err(DomainError::Policy(
                    "controller-set version 2 requires two distinct controllers, threshold 2, and transition evidence"
                        .to_owned(),
                ));
            }
        } else {
            return Err(DomainError::Policy(
                "only controller-set versions 1 and 2 are supported".to_owned(),
            ));
        }
        if self.group_key_map.len() != self.controllers.len()
            || self.group_key_map.iter().enumerate().any(|(index, entry)| {
                entry.index != index || entry.controller != self.controllers[index]
            })
        {
            return Err(DomainError::Policy(
                "group key map must match authoritative controller ordering".to_owned(),
            ));
        }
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

    #[test]
    fn initial_controller_set_is_strict_and_self_addressed() {
        let organization = aid("EDe97LT2jAfzZVorE1rnEHvBc064wWnGelgCY2o5hGSb");
        let controller = aid("EO4QMbnknbi7Lq8f6yzO1jbuwfiBrNT98GEFg-nK0sXI");
        let event_digest = "EL_zd3eUYyqLREPc6K7ds3NZ2k6VYi8UwPTZkFb_f5f0"
            .parse()
            .unwrap();
        let mut record =
            ControllerSetV1::initial(organization.clone(), controller.clone(), 0, event_digest)
                .unwrap();

        assert_eq!(record.version, 1);
        assert_eq!(
            record.controllers.as_slice(),
            std::slice::from_ref(&controller)
        );
        assert_eq!(record.approval_threshold, 1);
        assert_eq!(record.group_key_map[0].controller, controller);
        record.validate().unwrap();

        let canonical = record.canonical_json().unwrap();
        let decoded: ControllerSetV1 = serde_json::from_slice(&canonical).unwrap();
        assert_eq!(decoded.organization, organization);
        let mut value: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
        value["extra"] = true.into();
        assert!(serde_json::from_value::<ControllerSetV1>(value).is_err());

        record.approval_threshold = 2;
        assert!(matches!(record.validate(), Err(DomainError::Policy(_))));
    }
}
