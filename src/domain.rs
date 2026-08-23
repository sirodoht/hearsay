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
pub const REVOCATION_SCHEMA: &str = "hearsay.revocation/v1";
pub const CONTROLLER_SET_SCHEMA: &str = "hearsay.controller-set/v1";
pub const CONTROLLER_INVITATION_SCHEMA: &str = "hearsay.controller-invitation/v1";
pub const CONTROLLER_ACCEPTANCE_SCHEMA: &str = "hearsay.controller-acceptance/v1";
pub const ORGANIZATION_ACTION_PROPOSAL_SCHEMA: &str = "hearsay.organization-action-proposal/v1";
pub const CONTROLLER_APPROVAL_SCHEMA: &str = "hearsay.controller-approval/v1";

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

#[derive(Clone, Debug, Deserialize, Serialize, SAD)]
#[serde(deny_unknown_fields)]
pub struct RevocationV1 {
    pub schema: String,
    #[said]
    pub said: Option<SelfAddressingIdentifier>,
    pub issuer: IdentifierPrefix,
    pub target: SelfAddressingIdentifier,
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyStateReference {
    pub sequence: u64,
    pub event_digest: SelfAddressingIdentifier,
}

#[derive(Clone, Debug, Deserialize, Serialize, SAD)]
#[serde(deny_unknown_fields)]
pub struct ControllerInvitationV1 {
    pub schema: String,
    #[said]
    pub said: Option<SelfAddressingIdentifier>,
    pub organization: IdentifierPrefix,
    pub inviter: IdentifierPrefix,
    pub invitee: IdentifierPrefix,
    pub current_controller_set: SelfAddressingIdentifier,
    pub proposed_controllers: Vec<IdentifierPrefix>,
    pub approval_threshold: u64,
    pub nonce: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, SAD)]
#[serde(deny_unknown_fields)]
pub struct ControllerAcceptanceV1 {
    pub schema: String,
    #[said]
    pub said: Option<SelfAddressingIdentifier>,
    pub invitation: SelfAddressingIdentifier,
    pub organization: IdentifierPrefix,
    pub controller: IdentifierPrefix,
    pub controller_key_state: KeyStateReference,
    pub nonce: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OrganizationActionKind {
    IssuePersonallyKnown,
    RevokePersonallyKnown,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationAction {
    pub kind: OrganizationActionKind,
    pub record: SelfAddressingIdentifier,
}

#[derive(Clone, Debug, Deserialize, Serialize, SAD)]
#[serde(deny_unknown_fields)]
pub struct OrganizationActionProposalV1 {
    pub schema: String,
    #[said]
    pub said: Option<SelfAddressingIdentifier>,
    pub organization: IdentifierPrefix,
    pub controller_set: SelfAddressingIdentifier,
    pub action: OrganizationAction,
    pub candidate_event_digest: SelfAddressingIdentifier,
    pub proposer: IdentifierPrefix,
    pub nonce: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalDecision {
    Approve,
}

#[derive(Clone, Debug, Deserialize, Serialize, SAD)]
#[serde(deny_unknown_fields)]
pub struct ControllerApprovalV1 {
    pub schema: String,
    #[said]
    pub said: Option<SelfAddressingIdentifier>,
    pub proposal: SelfAddressingIdentifier,
    pub organization: IdentifierPrefix,
    pub controller_set: SelfAddressingIdentifier,
    pub controller: IdentifierPrefix,
    pub decision: ApprovalDecision,
    pub nonce: String,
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

impl RevocationV1 {
    pub fn new(
        issuer: IdentifierPrefix,
        target: SelfAddressingIdentifier,
    ) -> Result<Self, DomainError> {
        let mut record = Self {
            schema: REVOCATION_SCHEMA.to_owned(),
            said: None,
            issuer,
            target,
            nonce: random_nonce(),
        };
        record.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.schema != REVOCATION_SCHEMA {
            return Err(DomainError::Schema(self.schema.clone()));
        }
        validate_nonce(&self.nonce)?;
        validate_record_said(
            self.said.as_ref(),
            self.derivation_data(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON),
        )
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

    pub fn transition(
        previous: &ControllerSetV1,
        invitation: &ControllerInvitationV1,
        acceptance: &ControllerAcceptanceV1,
        sequence: u64,
        event_digest: SelfAddressingIdentifier,
    ) -> Result<Self, DomainError> {
        previous.validate()?;
        invitation.validate()?;
        acceptance.validate()?;
        if previous.version != 1
            || invitation.organization != previous.organization
            || invitation.current_controller_set != *previous.said()
            || acceptance.invitation != *invitation.said()
            || acceptance.organization != previous.organization
            || acceptance.controller != invitation.invitee
        {
            return Err(DomainError::Policy(
                "controller transition records do not form one version-1 to version-2 change"
                    .to_owned(),
            ));
        }
        let mut record = Self {
            schema: CONTROLLER_SET_SCHEMA.to_owned(),
            said: None,
            organization: previous.organization.clone(),
            version: 2,
            previous: Some(previous.said().clone()),
            controllers: invitation.proposed_controllers.clone(),
            approval_threshold: invitation.approval_threshold,
            group_key_map: invitation
                .proposed_controllers
                .iter()
                .cloned()
                .enumerate()
                .map(|(index, controller)| GroupKeyMapEntry { index, controller })
                .collect(),
            effective_group_event: EffectiveGroupEvent {
                sequence,
                event_digest,
            },
            invitation: Some(invitation.said().clone()),
            acceptance: Some(acceptance.said().clone()),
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

impl ControllerInvitationV1 {
    pub fn new(
        organization: IdentifierPrefix,
        inviter: IdentifierPrefix,
        invitee: IdentifierPrefix,
        current_controller_set: SelfAddressingIdentifier,
    ) -> Result<Self, DomainError> {
        let mut record = Self {
            schema: CONTROLLER_INVITATION_SCHEMA.to_owned(),
            said: None,
            organization,
            inviter: inviter.clone(),
            invitee: invitee.clone(),
            current_controller_set,
            proposed_controllers: vec![inviter, invitee],
            approval_threshold: 2,
            nonce: random_nonce(),
        };
        record.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.schema != CONTROLLER_INVITATION_SCHEMA {
            return Err(DomainError::Schema(self.schema.clone()));
        }
        validate_nonce(&self.nonce)?;
        if self.inviter == self.invitee
            || self.proposed_controllers != [self.inviter.clone(), self.invitee.clone()]
            || self.approval_threshold != 2
        {
            return Err(DomainError::Policy(
                "controller invitation requires one distinct invitee, authoritative inviter/invitee ordering, and threshold 2"
                    .to_owned(),
            ));
        }
        validate_record_said(
            self.said.as_ref(),
            self.derivation_data(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON),
        )
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, DomainError> {
        self.validate()?;
        Ok(serde_json::to_vec(self)?)
    }

    pub fn said(&self) -> &SelfAddressingIdentifier {
        self.said.as_ref().expect("validated records have a SAID")
    }
}

impl ControllerAcceptanceV1 {
    pub fn new(
        invitation: &ControllerInvitationV1,
        controller: IdentifierPrefix,
        controller_key_state: KeyStateReference,
    ) -> Result<Self, DomainError> {
        invitation.validate()?;
        if controller != invitation.invitee {
            return Err(DomainError::Policy(
                "controller acceptance signer must be the invitation invitee".to_owned(),
            ));
        }
        let mut record = Self {
            schema: CONTROLLER_ACCEPTANCE_SCHEMA.to_owned(),
            said: None,
            invitation: invitation.said().clone(),
            organization: invitation.organization.clone(),
            controller,
            controller_key_state,
            nonce: random_nonce(),
        };
        record.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.schema != CONTROLLER_ACCEPTANCE_SCHEMA {
            return Err(DomainError::Schema(self.schema.clone()));
        }
        validate_nonce(&self.nonce)?;
        validate_record_said(
            self.said.as_ref(),
            self.derivation_data(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON),
        )
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, DomainError> {
        self.validate()?;
        Ok(serde_json::to_vec(self)?)
    }

    pub fn said(&self) -> &SelfAddressingIdentifier {
        self.said.as_ref().expect("validated records have a SAID")
    }
}

impl OrganizationActionProposalV1 {
    pub fn new(
        organization: IdentifierPrefix,
        controller_set: SelfAddressingIdentifier,
        action: OrganizationAction,
        candidate_event_digest: SelfAddressingIdentifier,
        proposer: IdentifierPrefix,
    ) -> Result<Self, DomainError> {
        let mut record = Self {
            schema: ORGANIZATION_ACTION_PROPOSAL_SCHEMA.to_owned(),
            said: None,
            organization,
            controller_set,
            action,
            candidate_event_digest,
            proposer,
            nonce: random_nonce(),
        };
        record.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.schema != ORGANIZATION_ACTION_PROPOSAL_SCHEMA {
            return Err(DomainError::Schema(self.schema.clone()));
        }
        validate_nonce(&self.nonce)?;
        validate_record_said(
            self.said.as_ref(),
            self.derivation_data(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON),
        )
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, DomainError> {
        self.validate()?;
        Ok(serde_json::to_vec(self)?)
    }

    pub fn said(&self) -> &SelfAddressingIdentifier {
        self.said.as_ref().expect("validated records have a SAID")
    }
}

impl ControllerApprovalV1 {
    pub fn new(
        proposal: &OrganizationActionProposalV1,
        controller: IdentifierPrefix,
    ) -> Result<Self, DomainError> {
        proposal.validate()?;
        let mut record = Self {
            schema: CONTROLLER_APPROVAL_SCHEMA.to_owned(),
            said: None,
            proposal: proposal.said().clone(),
            organization: proposal.organization.clone(),
            controller_set: proposal.controller_set.clone(),
            controller,
            decision: ApprovalDecision::Approve,
            nonce: random_nonce(),
        };
        record.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.schema != CONTROLLER_APPROVAL_SCHEMA {
            return Err(DomainError::Schema(self.schema.clone()));
        }
        validate_nonce(&self.nonce)?;
        validate_record_said(
            self.said.as_ref(),
            self.derivation_data(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON),
        )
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

fn validate_record_said(
    said: Option<&SelfAddressingIdentifier>,
    derivation_data: Vec<u8>,
) -> Result<(), DomainError> {
    if matches!(said, Some(said) if said.verify_binding(&derivation_data)) {
        Ok(())
    } else {
        Err(DomainError::Said)
    }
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
    fn revocation_is_strict_and_binds_issuer_and_target() {
        let issuer = aid("EDe97LT2jAfzZVorE1rnEHvBc064wWnGelgCY2o5hGSb");
        let target = "EL_zd3eUYyqLREPc6K7ds3NZ2k6VYi8UwPTZkFb_f5f0"
            .parse()
            .unwrap();
        let mut record = RevocationV1 {
            schema: REVOCATION_SCHEMA.to_owned(),
            said: None,
            issuer,
            target,
            nonce: URL_SAFE_NO_PAD.encode([0_u8; 32]),
        };
        record.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);
        record.validate().unwrap();
        assert_eq!(
            record.said().to_string(),
            "EFEbS6UtRUpqTUmZxHHN35pAb6SO2MU4d2JrqZAaSxaN"
        );

        let canonical = record.canonical_json().unwrap();
        let mut decoded: RevocationV1 = serde_json::from_slice(&canonical).unwrap();
        decoded.target = "EPDK2JV7T_7IpgL-bFV_qD52q3WmYoiCjCkU_LZ6RbJx"
            .parse()
            .unwrap();
        assert!(matches!(decoded.validate(), Err(DomainError::Said)));

        let mut value: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
        value["extra"] = true.into();
        assert!(serde_json::from_value::<RevocationV1>(value).is_err());
    }

    #[test]
    fn checked_in_revocation_vector_is_canonical() {
        let bytes = include_bytes!("../test-vectors/records/revocation-v1.json");
        let record: RevocationV1 = serde_json::from_slice(bytes).unwrap();
        record.validate().unwrap();
        assert_eq!(
            record.said().to_string(),
            "EFEbS6UtRUpqTUmZxHHN35pAb6SO2MU4d2JrqZAaSxaN"
        );
        assert_eq!(
            record.canonical_json().unwrap(),
            bytes.strip_suffix(b"\n").unwrap()
        );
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

    #[test]
    fn controller_transition_requires_invitation_acceptance_and_exact_ordering() {
        let organization = aid("EDe97LT2jAfzZVorE1rnEHvBc064wWnGelgCY2o5hGSb");
        let theo = aid("EO4QMbnknbi7Lq8f6yzO1jbuwfiBrNT98GEFg-nK0sXI");
        let zarinah = aid("EBaTj8rG8VZSmO6UHFGxtLJ5xGwk9nOlD4YbG7T8xv7N");
        let digest: SelfAddressingIdentifier = "EL_zd3eUYyqLREPc6K7ds3NZ2k6VYi8UwPTZkFb_f5f0"
            .parse()
            .unwrap();
        let previous =
            ControllerSetV1::initial(organization.clone(), theo.clone(), 0, digest.clone())
                .unwrap();
        let invitation = ControllerInvitationV1::new(
            organization,
            theo,
            zarinah.clone(),
            previous.said().clone(),
        )
        .unwrap();
        let acceptance = ControllerAcceptanceV1::new(
            &invitation,
            zarinah,
            KeyStateReference {
                sequence: 0,
                event_digest: digest.clone(),
            },
        )
        .unwrap();
        let current =
            ControllerSetV1::transition(&previous, &invitation, &acceptance, 3, digest).unwrap();

        current.validate().unwrap();
        assert_eq!(current.version, 2);
        assert_eq!(current.approval_threshold, 2);
        assert_eq!(current.controllers, invitation.proposed_controllers);
        assert_eq!(current.previous.as_ref(), Some(previous.said()));
        assert_eq!(current.invitation.as_ref(), Some(invitation.said()));
        assert_eq!(current.acceptance.as_ref(), Some(acceptance.said()));

        let mut invalid = invitation;
        invalid.proposed_controllers.swap(0, 1);
        assert!(matches!(invalid.validate(), Err(DomainError::Policy(_))));
    }

    #[test]
    fn proposal_and_approval_bind_the_exact_action() {
        let organization = aid("EDe97LT2jAfzZVorE1rnEHvBc064wWnGelgCY2o5hGSb");
        let controller = aid("EO4QMbnknbi7Lq8f6yzO1jbuwfiBrNT98GEFg-nK0sXI");
        let record: SelfAddressingIdentifier = "EL_zd3eUYyqLREPc6K7ds3NZ2k6VYi8UwPTZkFb_f5f0"
            .parse()
            .unwrap();
        let controller_set: SelfAddressingIdentifier =
            "EPDK2JV7T_7IpgL-bFV_qD52q3WmYoiCjCkU_LZ6RbJx"
                .parse()
                .unwrap();
        let candidate: SelfAddressingIdentifier = "EBf11G4J7l5WvBzqY6Uhi0nT6dhgG09dWmPjFQFz4TgP"
            .parse()
            .unwrap();
        let mut proposal = OrganizationActionProposalV1::new(
            organization,
            controller_set,
            OrganizationAction {
                kind: OrganizationActionKind::IssuePersonallyKnown,
                record,
            },
            candidate,
            controller.clone(),
        )
        .unwrap();
        let approval = ControllerApprovalV1::new(&proposal, controller).unwrap();
        proposal.validate().unwrap();
        approval.validate().unwrap();
        assert_eq!(approval.proposal, *proposal.said());
        assert_eq!(approval.controller_set, proposal.controller_set);

        proposal.action.kind = OrganizationActionKind::RevokePersonallyKnown;
        assert!(matches!(proposal.validate(), Err(DomainError::Said)));
    }

    #[test]
    fn workflow_golden_vectors_are_canonical() {
        let organization = aid("EDe97LT2jAfzZVorE1rnEHvBc064wWnGelgCY2o5hGSb");
        let theo = aid("EO4QMbnknbi7Lq8f6yzO1jbuwfiBrNT98GEFg-nK0sXI");
        let zarinah = aid("EBaTj8rG8VZSmO6UHFGxtLJ5xGwk9nOlD4YbG7T8xv7N");
        let digest: SelfAddressingIdentifier = "EL_zd3eUYyqLREPc6K7ds3NZ2k6VYi8UwPTZkFb_f5f0"
            .parse()
            .unwrap();
        let nonce = URL_SAFE_NO_PAD.encode([0_u8; 32]);

        let mut initial =
            ControllerSetV1::initial(organization.clone(), theo.clone(), 0, digest.clone())
                .unwrap();
        initial.said = None;
        initial.nonce.clone_from(&nonce);
        initial.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);

        let mut invitation = ControllerInvitationV1::new(
            organization.clone(),
            theo.clone(),
            zarinah.clone(),
            initial.said().clone(),
        )
        .unwrap();
        invitation.said = None;
        invitation.nonce.clone_from(&nonce);
        invitation.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);

        let mut acceptance = ControllerAcceptanceV1::new(
            &invitation,
            zarinah.clone(),
            KeyStateReference {
                sequence: 0,
                event_digest: digest.clone(),
            },
        )
        .unwrap();
        acceptance.said = None;
        acceptance.nonce.clone_from(&nonce);
        acceptance.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);

        let mut current =
            ControllerSetV1::transition(&initial, &invitation, &acceptance, 2, digest.clone())
                .unwrap();
        current.said = None;
        current.nonce.clone_from(&nonce);
        current.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);

        let mut proposal = OrganizationActionProposalV1::new(
            organization,
            current.said().clone(),
            OrganizationAction {
                kind: OrganizationActionKind::IssuePersonallyKnown,
                record: digest.clone(),
            },
            digest,
            theo.clone(),
        )
        .unwrap();
        proposal.said = None;
        proposal.nonce.clone_from(&nonce);
        proposal.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);

        let mut approval = ControllerApprovalV1::new(&proposal, theo).unwrap();
        approval.said = None;
        approval.nonce = nonce;
        approval.compute_digest(&HashFunctionCode::Blake3_256, &SerializationFormats::JSON);

        for (actual, expected) in [
            (
                initial.canonical_json().unwrap(),
                include_bytes!("../test-vectors/records/controller-set-v1.json").as_slice(),
            ),
            (
                invitation.canonical_json().unwrap(),
                include_bytes!("../test-vectors/records/controller-invitation-v1.json").as_slice(),
            ),
            (
                acceptance.canonical_json().unwrap(),
                include_bytes!("../test-vectors/records/controller-acceptance-v1.json").as_slice(),
            ),
            (
                current.canonical_json().unwrap(),
                include_bytes!("../test-vectors/records/controller-set-v2.json").as_slice(),
            ),
            (
                proposal.canonical_json().unwrap(),
                include_bytes!("../test-vectors/records/organization-action-proposal-v1.json")
                    .as_slice(),
            ),
            (
                approval.canonical_json().unwrap(),
                include_bytes!("../test-vectors/records/controller-approval-v1.json").as_slice(),
            ),
        ] {
            assert_eq!(actual, expected.strip_suffix(b"\n").unwrap());
        }
    }
}
