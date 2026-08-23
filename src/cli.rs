use std::{env, path::PathBuf};

use clap::{Args, Parser, Subcommand};
use keri_controller::IdentifierPrefix;
use serde::Serialize;

use crate::{
    attestation::{self, AttestationError, AttestationView},
    challenge::{self, ChallengeError, ChallengeView},
    contact::{self, ContactError},
    identity::{self, IdentityError, IdentityView},
    lifecycle::{self, LifecycleError},
    organization::{self, ControllerOperationView, OrganizationError, OrganizationView},
    proposal::{self, FinalizationView, ProposalError, ProposalView, RevocationView},
    store::{Home, StoreError},
};

#[derive(Debug, Parser)]
#[command(
    name = "hearsay",
    version,
    about = "Local KERI identity and attestation prototype"
)]
pub struct Cli {
    /// Participant state directory.
    #[arg(long, global = true, env = "HEARSAY_HOME")]
    pub home: Option<PathBuf>,
    /// Network configuration (defaults to <home>/config.json).
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    /// Emit stable machine-readable JSON.
    #[arg(long, global = true)]
    pub json: bool,
    /// Include KERI sequence, digest, receipt, and policy detail.
    #[arg(long, global = true)]
    pub verbose: bool,
    /// Permit group/world-readable prototype key files.
    #[arg(long, global = true)]
    pub allow_insecure_permissions: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create, inspect, rotate, export, import, or verify identities.
    Identity(IdentityArgs),
    /// Create, answer, or verify a live control challenge.
    Challenge(ChallengeArgs),
    /// Issue an individual personally-known attestation.
    Attest(AttestArgs),
    /// Create or inspect organization identities and governance.
    Org(OrgArgs),
    /// Approve or finalize an organization action proposal.
    Proposal(ProposalArgs),
    /// Verify proof bundles from public evidence.
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
struct IdentityArgs {
    #[command(subcommand)]
    command: IdentityCommand,
}

#[derive(Debug, Args)]
struct ChallengeArgs {
    #[command(subcommand)]
    command: ChallengeCommand,
}

#[derive(Debug, Subcommand)]
enum ChallengeCommand {
    /// Create a fresh challenge for an expected responder AID.
    Create {
        responder: IdentifierPrefix,
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign an exact challenge with the responder's current key.
    Respond {
        challenge: PathBuf,
        #[arg(long)]
        alias: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify that a response matches a challenge and current responder KEL.
    Verify {
        challenge: PathBuf,
        response: PathBuf,
    },
}

#[derive(Debug, Args)]
struct AttestArgs {
    #[command(subcommand)]
    command: AttestCommand,
}

#[derive(Debug, Args)]
struct OrgArgs {
    #[command(subcommand)]
    command: OrgCommand,
}

#[derive(Debug, Subcommand)]
enum OrgCommand {
    /// Create a witnessed group AID with one founding controller.
    Create {
        alias: String,
        #[arg(long)]
        controller: String,
    },
    /// Show the current organization identity and controller policy.
    Show { alias: String },
    /// Invite, accept, or finalize a controller change.
    Controller(OrgControllerArgs),
    /// Propose an organization-issued attestation or revocation.
    Attest(OrgAttestArgs),
}

#[derive(Debug, Args)]
struct OrgAttestArgs {
    #[command(subcommand)]
    command: OrgAttestCommand,
}

#[derive(Debug, Subcommand)]
enum OrgAttestCommand {
    /// Build and sign an exact organization action candidate.
    Propose {
        alias: String,
        #[command(subcommand)]
        action: OrgAttestAction,
    },
    /// Propose revocation of an existing organization attestation.
    RevokePropose {
        alias: String,
        target: PathBuf,
        #[arg(long)]
        proposer: String,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum OrgAttestAction {
    /// Propose an organization personally-known assertion.
    Knows {
        subject: IdentifierPrefix,
        #[arg(long)]
        proposer: String,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Args)]
struct ProposalArgs {
    #[command(subcommand)]
    command: ProposalCommand,
}

#[derive(Debug, Subcommand)]
enum ProposalCommand {
    /// Sign an approval for the exact proposal SAID.
    Approve {
        proposal: PathBuf,
        #[arg(long)]
        controller: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Publish the exact candidate after all controller approvals validate.
    Finalize {
        proposal: PathBuf,
        #[arg(required = true, num_args = 1..)]
        approvals: Vec<PathBuf>,
        #[arg(long)]
        finalizer: String,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Args)]
struct OrgControllerArgs {
    #[command(subcommand)]
    command: OrgControllerCommand,
}

#[derive(Debug, Subcommand)]
enum OrgControllerCommand {
    /// Invite one new controller under the current organization policy.
    Invite {
        alias: String,
        #[arg(long)]
        controller: IdentifierPrefix,
        #[arg(long)]
        out: PathBuf,
    },
    /// Validate an invitation and explicitly accept controller responsibility.
    Accept {
        invitation: PathBuf,
        #[arg(long)]
        alias: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify consent and publish the stable-AID controller transition.
    Finalize {
        alias: String,
        invitation: PathBuf,
        acceptance: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum AttestCommand {
    /// Assert that the issuer personally knows the subject AID.
    Knows {
        subject: IdentifierPrefix,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Revoke an attestation as its original individual issuer.
    Revoke {
        target: PathBuf,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Args)]
struct VerifyArgs {
    #[command(subcommand)]
    command: VerifyCommand,
}

#[derive(Debug, Subcommand)]
enum VerifyCommand {
    /// Verify an individual or organization attestation proof.
    Attestation { proof: PathBuf },
    /// Verify a controller-set transition from public evidence.
    ControllerSet { proof: PathBuf },
    /// Verify a target historically and its supplied revocation evidence.
    Revocation {
        target: PathBuf,
        revocation: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum IdentityCommand {
    /// Create a new transferable identity with current and next keys.
    Create {
        #[arg(long)]
        alias: String,
    },
    /// Show a locally controlled identity.
    Show {
        #[arg(long)]
        alias: String,
    },
    /// Resolve and validate an AID's KEL and witness receipts.
    Verify { aid: IdentifierPrefix },
    /// Rotate to the previously committed next key and commit a future key.
    Rotate {
        #[arg(long)]
        alias: String,
    },
    /// Export public contact, KEL, endpoint, and receipt evidence.
    ExportContact {
        #[arg(long)]
        alias: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Import and validate a public contact bundle.
    ImportContact { bundle: PathBuf },
}

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Contact(#[from] ContactError),
    #[error(transparent)]
    Challenge(#[from] ChallengeError),
    #[error(transparent)]
    Attestation(#[from] AttestationError),
    #[error(transparent)]
    Organization(#[from] OrganizationError),
    #[error(transparent)]
    Proposal(#[from] ProposalError),
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),
    #[error("Unsupported MVP feature: {0}")]
    Unsupported(String),
    #[error("State error: cannot determine a default home; pass --home or set HEARSAY_HOME")]
    MissingHome,
}

#[derive(Serialize)]
struct JsonError<'a> {
    ok: bool,
    code: &'a str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<serde_json::Value>,
}

enum CommandOutput {
    Identity(&'static str, IdentityView),
    Challenge(&'static str, ChallengeView),
    Attestation(&'static str, AttestationView),
    Organization(&'static str, OrganizationView),
    Controller(&'static str, ControllerOperationView),
    Proposal(&'static str, ProposalView),
    Revocation(&'static str, RevocationView),
}

pub async fn run(cli: Cli) -> Result<(), CliError> {
    let home_path = cli.home.unwrap_or(default_home()?);
    let home =
        Home::open(home_path, cli.allow_insecure_permissions).map_err(IdentityError::from)?;
    let config_path = cli.config.unwrap_or_else(|| home.config_path());
    // KERIOX 0.17.13 prints OOBI diagnostics directly to stdout. Capture those
    // while JSON mode is active so stdout remains one stable JSON document.
    let quiet_stdout = cli
        .json
        .then(gag::Gag::stdout)
        .transpose()
        .map_err(|error| IdentityError::Store(StoreError::Other(error.to_string())))?;

    let (output, warn_plaintext) = match cli.command {
        Command::Identity(args) => match args.command {
            IdentityCommand::Create { alias } => {
                let (view, warn_plaintext) = identity::create(&home, &config_path, &alias).await?;
                (CommandOutput::Identity("created", view), warn_plaintext)
            }
            IdentityCommand::Show { alias } => {
                let view = identity::show(&home, &config_path, &alias)?;
                (CommandOutput::Identity("found", view), false)
            }
            IdentityCommand::Verify { aid } => {
                let view = identity::verify(&home, &config_path, aid).await?;
                (CommandOutput::Identity("valid", view), false)
            }
            IdentityCommand::Rotate { alias } => {
                let view = identity::rotate(&home, &config_path, &alias).await?;
                (CommandOutput::Identity("rotated", view), false)
            }
            IdentityCommand::ExportContact { alias, out } => {
                let view = contact::export(&home, &config_path, &alias, &out)?;
                (CommandOutput::Identity("contact-exported", view), false)
            }
            IdentityCommand::ImportContact { bundle } => {
                let view = contact::import(&home, &config_path, &bundle)?;
                (CommandOutput::Identity("contact-imported", view), false)
            }
        },
        Command::Challenge(args) => match args.command {
            ChallengeCommand::Create { responder, out } => (
                CommandOutput::Challenge("created", challenge::create(&home, responder, &out)?),
                false,
            ),
            ChallengeCommand::Respond {
                challenge: challenge_path,
                alias,
                out,
            } => (
                CommandOutput::Challenge(
                    "responded",
                    challenge::respond(&home, &challenge_path, &alias, &out)?,
                ),
                false,
            ),
            ChallengeCommand::Verify {
                challenge: challenge_path,
                response,
            } => (
                CommandOutput::Challenge(
                    "valid",
                    challenge::verify(&home, &challenge_path, &response)?,
                ),
                false,
            ),
        },
        Command::Attest(args) => match args.command {
            AttestCommand::Knows {
                subject,
                issuer,
                out,
            } => (
                CommandOutput::Attestation(
                    "issued",
                    attestation::issue_knows(&home, &config_path, &issuer, subject, &out).await?,
                ),
                false,
            ),
            AttestCommand::Revoke {
                target,
                issuer,
                out,
            } => (
                CommandOutput::Revocation(
                    "revoked",
                    lifecycle::revoke_individual(&home, &config_path, &target, &issuer, &out)
                        .await?,
                ),
                false,
            ),
        },
        Command::Org(args) => match args.command {
            OrgCommand::Create { alias, controller } => (
                CommandOutput::Organization(
                    "created",
                    organization::create(&home, &config_path, &alias, &controller).await?,
                ),
                false,
            ),
            OrgCommand::Show { alias } => (
                CommandOutput::Organization(
                    "found",
                    organization::show(&home, &config_path, &alias)?,
                ),
                false,
            ),
            OrgCommand::Controller(args) => match args.command {
                OrgControllerCommand::Invite {
                    alias,
                    controller,
                    out,
                } => (
                    CommandOutput::Controller(
                        "invited",
                        organization::invite_controller(
                            &home,
                            &config_path,
                            &alias,
                            controller,
                            &out,
                        )
                        .await?,
                    ),
                    false,
                ),
                OrgControllerCommand::Accept {
                    invitation,
                    alias,
                    out,
                } => (
                    CommandOutput::Controller(
                        "accepted",
                        organization::accept_controller(
                            &home,
                            &config_path,
                            &invitation,
                            &alias,
                            &out,
                        )?,
                    ),
                    false,
                ),
                OrgControllerCommand::Finalize {
                    alias,
                    invitation,
                    acceptance,
                    out,
                } => (
                    CommandOutput::Controller(
                        "finalized",
                        organization::finalize_controller(
                            &home,
                            &config_path,
                            &alias,
                            &invitation,
                            &acceptance,
                            &out,
                        )
                        .await?,
                    ),
                    false,
                ),
            },
            OrgCommand::Attest(args) => match args.command {
                OrgAttestCommand::Propose { alias, action } => match action {
                    OrgAttestAction::Knows {
                        subject,
                        proposer,
                        out,
                    } => (
                        CommandOutput::Proposal(
                            "proposed",
                            proposal::propose_knows(
                                &home,
                                &config_path,
                                &alias,
                                subject,
                                &proposer,
                                &out,
                            )?,
                        ),
                        false,
                    ),
                },
                OrgAttestCommand::RevokePropose {
                    alias,
                    target,
                    proposer,
                    out,
                } => (
                    CommandOutput::Proposal(
                        "proposed",
                        proposal::propose_revocation(
                            &home,
                            &config_path,
                            &alias,
                            &target,
                            &proposer,
                            &out,
                        )?,
                    ),
                    false,
                ),
            },
        },
        Command::Proposal(args) => match args.command {
            ProposalCommand::Approve {
                proposal: proposal_path,
                controller,
                out,
            } => (
                CommandOutput::Proposal(
                    "approved",
                    proposal::approve(&home, &config_path, &proposal_path, &controller, &out)?,
                ),
                false,
            ),
            ProposalCommand::Finalize {
                proposal: proposal_path,
                approvals,
                finalizer,
                out,
            } => {
                let finalized = proposal::finalize(
                    &home,
                    &config_path,
                    &proposal_path,
                    &approvals,
                    &finalizer,
                    &out,
                )
                .await?;
                (
                    match finalized {
                        FinalizationView::Attestation(view) => {
                            CommandOutput::Attestation("finalized", view)
                        }
                        FinalizationView::Revocation(view) => {
                            CommandOutput::Revocation("finalized", view)
                        }
                    },
                    false,
                )
            }
        },
        Command::Verify(args) => match args.command {
            VerifyCommand::Attestation { proof } => (
                CommandOutput::Attestation(
                    "valid",
                    attestation::verify(&home, &config_path, &proof)?,
                ),
                false,
            ),
            VerifyCommand::ControllerSet { proof } => (
                CommandOutput::Controller(
                    "valid",
                    organization::verify_controller_set(&home, &config_path, &proof)?,
                ),
                false,
            ),
            VerifyCommand::Revocation { target, revocation } => (
                CommandOutput::Revocation(
                    "valid",
                    lifecycle::verify_revocation(&home, &config_path, &target, &revocation)?,
                ),
                false,
            ),
        },
    };
    drop(quiet_stdout);
    if warn_plaintext && !cli.json {
        eprintln!(
            "Warning: this local prototype stores CESR private seeds unencrypted; filesystem permissions are the only at-rest protection."
        );
    }
    print_output(output, cli.json, cli.verbose);
    Ok(())
}

impl CliError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Identity(IdentityError::Store(StoreError::InsecurePermissions { .. })) => 60,
            Self::Contact(ContactError::Store(StoreError::InsecurePermissions { .. })) => 60,
            Self::Challenge(ChallengeError::Store(StoreError::InsecurePermissions { .. })) => 60,
            Self::Attestation(AttestationError::Store(StoreError::InsecurePermissions {
                ..
            })) => 60,
            Self::Organization(OrganizationError::Store(StoreError::InsecurePermissions {
                ..
            })) => 60,
            Self::Proposal(ProposalError::Store(StoreError::InsecurePermissions { .. }))
            | Self::Proposal(ProposalError::Organization(OrganizationError::Store(
                StoreError::InsecurePermissions { .. },
            )))
            | Self::Attestation(AttestationError::Proposal(ProposalError::Store(
                StoreError::InsecurePermissions { .. },
            )))
            | Self::Attestation(AttestationError::Proposal(ProposalError::Organization(
                OrganizationError::Store(StoreError::InsecurePermissions { .. }),
            )))
            | Self::Lifecycle(LifecycleError::Store(StoreError::InsecurePermissions { .. }))
            | Self::Lifecycle(LifecycleError::Attestation(AttestationError::Store(
                StoreError::InsecurePermissions { .. },
            ))) => 60,
            Self::Identity(IdentityError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. }
                | crate::keriox::SmokeError::InfrastructureUnavailable(_),
            )) => 30,
            Self::Contact(ContactError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. }
                | crate::keriox::SmokeError::InfrastructureUnavailable(_),
            )) => 30,
            Self::Challenge(ChallengeError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. }
                | crate::keriox::SmokeError::InfrastructureUnavailable(_),
            )) => 30,
            Self::Attestation(AttestationError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. }
                | crate::keriox::SmokeError::InfrastructureUnavailable(_),
            )) => 30,
            Self::Organization(OrganizationError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. }
                | crate::keriox::SmokeError::InfrastructureUnavailable(_),
            )) => 30,
            Self::Proposal(ProposalError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. }
                | crate::keriox::SmokeError::InfrastructureUnavailable(_),
            ))
            | Self::Proposal(ProposalError::Organization(OrganizationError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. }
                | crate::keriox::SmokeError::InfrastructureUnavailable(_),
            )))
            | Self::Attestation(AttestationError::Proposal(ProposalError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. }
                | crate::keriox::SmokeError::InfrastructureUnavailable(_),
            )))
            | Self::Attestation(AttestationError::Proposal(ProposalError::Organization(
                OrganizationError::Keriox(
                    crate::keriox::SmokeError::InsufficientReceipts { .. }
                    | crate::keriox::SmokeError::InfrastructureUnavailable(_),
                ),
            )))
            | Self::Lifecycle(LifecycleError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. }
                | crate::keriox::SmokeError::InfrastructureUnavailable(_),
            ))
            | Self::Lifecycle(LifecycleError::Attestation(AttestationError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. }
                | crate::keriox::SmokeError::InfrastructureUnavailable(_),
            ))) => 30,
            Self::Proposal(ProposalError::Pending { .. })
            | Self::Attestation(AttestationError::Proposal(ProposalError::Pending { .. }))
            | Self::Lifecycle(LifecycleError::Proposal(ProposalError::Pending { .. }))
            | Self::Lifecycle(LifecycleError::Attestation(AttestationError::Proposal(
                ProposalError::Pending { .. },
            ))) => 40,
            Self::Proposal(ProposalError::Replay(_))
            | Self::Attestation(AttestationError::Proposal(ProposalError::Replay(_)))
            | Self::Lifecycle(LifecycleError::Proposal(ProposalError::Replay(_)))
            | Self::Lifecycle(LifecycleError::Attestation(AttestationError::Proposal(
                ProposalError::Replay(_),
            ))) => 50,
            Self::Identity(IdentityError::Keriox(crate::keriox::SmokeError::Network(_)))
            | Self::Contact(ContactError::Keriox(crate::keriox::SmokeError::Network(_)))
            | Self::Challenge(ChallengeError::Keriox(crate::keriox::SmokeError::Network(_)))
            | Self::Attestation(AttestationError::Keriox(crate::keriox::SmokeError::Network(_)))
            | Self::Organization(OrganizationError::Keriox(crate::keriox::SmokeError::Network(
                _,
            )))
            | Self::Proposal(ProposalError::Keriox(crate::keriox::SmokeError::Network(_)))
            | Self::Lifecycle(LifecycleError::Keriox(crate::keriox::SmokeError::Network(_)))
            | Self::Lifecycle(LifecycleError::Attestation(AttestationError::Keriox(
                crate::keriox::SmokeError::Network(_),
            ))) => 10,
            Self::Identity(IdentityError::Keriox(_)) => 20,
            Self::Contact(ContactError::Keriox(_)) => 20,
            Self::Challenge(ChallengeError::Keriox(_) | ChallengeError::Verification(_)) => 20,
            Self::Attestation(AttestationError::Keriox(_) | AttestationError::Verification(_)) => {
                20
            }
            Self::Organization(OrganizationError::Keriox(_)) => 20,
            Self::Organization(OrganizationError::Verification(_)) => 20,
            Self::Organization(OrganizationError::Domain(crate::domain::DomainError::Said)) => 20,
            Self::Proposal(
                ProposalError::Keriox(_)
                | ProposalError::Verification(_)
                | ProposalError::Domain(crate::domain::DomainError::Said),
            )
            | Self::Attestation(AttestationError::Proposal(
                ProposalError::Keriox(_)
                | ProposalError::Verification(_)
                | ProposalError::Domain(crate::domain::DomainError::Said),
            ))
            | Self::Lifecycle(
                LifecycleError::Keriox(_)
                | LifecycleError::Verification(_)
                | LifecycleError::Domain(crate::domain::DomainError::Said)
                | LifecycleError::Proposal(ProposalError::Keriox(_))
                | LifecycleError::Proposal(ProposalError::Verification(_))
                | LifecycleError::Attestation(AttestationError::Keriox(_))
                | LifecycleError::Attestation(AttestationError::Verification(_))
                | LifecycleError::Attestation(AttestationError::Domain(
                    crate::domain::DomainError::Said,
                ))
                | LifecycleError::Attestation(AttestationError::Proposal(
                    ProposalError::Keriox(_) | ProposalError::Verification(_),
                )),
            ) => 20,
            Self::Organization(OrganizationError::Replay(_)) => 50,
            Self::Attestation(AttestationError::Domain(crate::domain::DomainError::Said)) => 20,
            Self::Identity(IdentityError::Store(_))
            | Self::Contact(
                ContactError::Store(_)
                | ContactError::Bundle(_)
                | ContactError::Json(_)
                | ContactError::Schema(_)
                | ContactError::RootMismatch,
            )
            | Self::Challenge(
                ChallengeError::Store(_)
                | ChallengeError::Bundle(_)
                | ChallengeError::Json(_)
                | ChallengeError::Schema(_),
            )
            | Self::Attestation(
                AttestationError::Store(_)
                | AttestationError::Bundle(_)
                | AttestationError::Domain(_)
                | AttestationError::Contact(_)
                | AttestationError::Json(_)
                | AttestationError::Proposal(_),
            )
            | Self::Organization(_)
            | Self::Proposal(_)
            | Self::Lifecycle(_)
            | Self::MissingHome => 10,
            Self::Unsupported(_) => 70,
        }
    }

    pub fn code(&self) -> &'static str {
        match self.exit_code() {
            60 => "INSECURE_KEY_PERMISSIONS",
            50 => "STALE_OR_REPLAY",
            40 => "POLICY_INSUFFICIENT_APPROVALS",
            30 => "WITNESS_TALLY_UNAVAILABLE",
            20 => "KERI_VERIFICATION_FAILED",
            70 => "UNSUPPORTED_MVP_FEATURE",
            _ => "STATE_OR_SCHEMA_ERROR",
        }
    }

    pub fn json(&self) -> String {
        serde_json::to_string(&JsonError {
            ok: false,
            code: self.code(),
            message: self.to_string(),
            details: self.pending_approval_counts().map(|(valid, required)| {
                serde_json::json!({
                    "valid": valid,
                    "required": required,
                })
            }),
        })
        .expect("JSON error serialization cannot fail")
    }

    fn pending_approval_counts(&self) -> Option<(usize, usize)> {
        match self {
            Self::Proposal(ProposalError::Pending { found, required })
            | Self::Attestation(AttestationError::Proposal(ProposalError::Pending {
                found,
                required,
            }))
            | Self::Lifecycle(LifecycleError::Proposal(ProposalError::Pending {
                found,
                required,
            }))
            | Self::Lifecycle(LifecycleError::Attestation(AttestationError::Proposal(
                ProposalError::Pending { found, required },
            ))) => Some((*found, *required)),
            _ => None,
        }
    }
}

fn print_output(output: CommandOutput, json: bool, verbose: bool) {
    match output {
        CommandOutput::Identity(action, view) => print_identity(action, &view, json, verbose),
        CommandOutput::Challenge(action, view) => {
            if json {
                #[derive(Serialize)]
                struct Output<'a> {
                    ok: bool,
                    action: &'a str,
                    challenge: &'a ChallengeView,
                }
                println!(
                    "{}",
                    serde_json::to_string(&Output {
                        ok: true,
                        action,
                        challenge: &view,
                    })
                    .expect("challenge JSON serialization cannot fail")
                );
            } else {
                println!("Challenge: {action}");
                println!("Challenge SAID: {}", view.challenge_said);
                println!("Challenger: {}", view.challenger);
                println!("Responder: {}", view.responder);
                if let Some(response) = view.response_said {
                    println!("Response SAID: {response}");
                }
                println!("Current-control proof valid: {}", view.valid);
            }
        }
        CommandOutput::Attestation(action, view) => {
            if json {
                #[derive(Serialize)]
                struct Output<'a> {
                    ok: bool,
                    action: &'a str,
                    attestation: &'a AttestationView,
                }
                println!(
                    "{}",
                    serde_json::to_string(&Output {
                        ok: true,
                        action,
                        attestation: &view,
                    })
                    .expect("attestation JSON serialization cannot fail")
                );
            } else {
                println!(
                    "Hearsay verification: {}",
                    if view.valid { "VALID" } else { "INVALID" }
                );
                println!("Relationship: {}", view.relationship);
                println!("Issuer: {}", view.issuer);
                println!("Subject: {}", view.subject);
                println!("Record SAID: {}", view.record_said);
                println!("Anchor sequence: {}", view.anchor_sequence);
                println!(
                    "Witness receipts: {} found, {} required",
                    view.witness_receipts, view.required_receipts
                );
                println!("Lifecycle: {}", view.lifecycle_status);
                if let (Some(valid), Some(required)) = (
                    view.hearsay_approvals_valid,
                    view.hearsay_approvals_required,
                ) {
                    println!("Hearsay approvals: {valid} of {required} valid");
                }
                if let Some(threshold) = view.keri_group_threshold {
                    println!("KERIOX group threshold: {threshold}");
                    if verbose {
                        println!(
                            "Policy note: generic KERI validity alone does not enforce Hearsay controller approvals"
                        );
                    }
                }
            }
        }
        CommandOutput::Organization(action, view) => {
            if json {
                #[derive(Serialize)]
                struct Output<'a> {
                    ok: bool,
                    action: &'a str,
                    organization: &'a OrganizationView,
                }
                println!(
                    "{}",
                    serde_json::to_string(&Output {
                        ok: true,
                        action,
                        organization: &view,
                    })
                    .expect("organization JSON serialization cannot fail")
                );
            } else {
                println!("Organization: {action}");
                println!("Alias: {}", view.alias);
                println!("AID: {}", view.aid);
                println!("Controllers: {}", view.controllers.join(", "));
                println!(
                    "Hearsay approval threshold: {} of {}",
                    view.hearsay_approval_threshold,
                    view.controllers.len()
                );
                println!("KERIOX group threshold: {}", view.keri_group_threshold);
                println!(
                    "Witness receipts: {} found, {} required",
                    view.witness_receipts, view.required_receipts
                );
                if verbose {
                    println!("Controller-set version: {}", view.controller_set_version);
                    println!("Controller-set SAID: {}", view.controller_set_said);
                    println!("KERI sequence: {}", view.latest_sequence);
                    println!("Event digest: {}", view.latest_event_digest);
                }
            }
        }
        CommandOutput::Controller(action, view) => {
            if json {
                #[derive(Serialize)]
                struct Output<'a> {
                    ok: bool,
                    action: &'a str,
                    controller_change: &'a ControllerOperationView,
                }
                println!(
                    "{}",
                    serde_json::to_string(&Output {
                        ok: true,
                        action,
                        controller_change: &view,
                    })
                    .expect("controller-change JSON serialization cannot fail")
                );
            } else {
                println!("Controller change: {action}");
                println!("Organization: {}", view.organization);
                println!("Invitation SAID: {}", view.invitation_said);
                if let Some(acceptance) = view.acceptance_said {
                    println!("Acceptance SAID: {acceptance}");
                }
                println!("Controllers: {}", view.controllers.join(", "));
                println!(
                    "Hearsay approval threshold: {} of {}",
                    view.hearsay_approval_threshold,
                    view.controllers.len()
                );
                println!("KERIOX group threshold: {}", view.keri_group_threshold);
                println!(
                    "Witness receipts: {} found, {} required",
                    view.witness_receipts, view.required_receipts
                );
                if verbose {
                    println!("Controller-set version: {}", view.controller_set_version);
                    if let Some(said) = view.controller_set_said {
                        println!("Controller-set SAID: {said}");
                    }
                    if let Some(sequence) = view.effective_group_sequence {
                        println!("Effective group rotation sequence: {sequence}");
                    }
                    println!(
                        "Policy note: generic KERI threshold 1 does not enforce Hearsay 2-of-2 approvals"
                    );
                }
            }
        }
        CommandOutput::Proposal(action, view) => {
            if json {
                #[derive(Serialize)]
                struct Output<'a> {
                    ok: bool,
                    action: &'a str,
                    proposal: &'a ProposalView,
                }
                println!(
                    "{}",
                    serde_json::to_string(&Output {
                        ok: true,
                        action,
                        proposal: &view,
                    })
                    .expect("proposal JSON serialization cannot fail")
                );
            } else {
                println!("Organization proposal: {action}");
                println!("Proposal SAID: {}", view.proposal_said);
                println!("Organization: {}", view.organization);
                println!("Action: {}", view.action);
                println!("Record SAID: {}", view.record_said);
                println!(
                    "Hearsay approvals: {} of {} valid",
                    view.approvals_valid, view.approvals_required
                );
                if verbose {
                    println!("Controller set: {}", view.controller_set);
                    println!("Candidate event: {}", view.candidate_event_digest);
                    println!("Proposer: {}", view.proposer);
                }
            }
        }
        CommandOutput::Revocation(action, view) => {
            if json {
                #[derive(Serialize)]
                struct Output<'a> {
                    ok: bool,
                    action: &'a str,
                    revocation: &'a RevocationView,
                }
                println!(
                    "{}",
                    serde_json::to_string(&Output {
                        ok: true,
                        action,
                        revocation: &view,
                    })
                    .expect("revocation JSON serialization cannot fail")
                );
            } else {
                println!(
                    "Historical attestation: {}",
                    if view.historical_attestation_valid {
                        "cryptographically valid"
                    } else {
                        "invalid"
                    }
                );
                println!("Supplied lifecycle status: {}", view.lifecycle_status);
                println!("Revocation issuer: {}", view.issuer);
                println!("Target SAID: {}", view.target_said);
                println!("Revocation SAID: {}", view.revocation_said);
                println!(
                    "Witness receipts: {} found, {} required",
                    view.witness_receipts, view.required_receipts
                );
                if let (Some(valid), Some(required)) = (
                    view.hearsay_approvals_valid,
                    view.hearsay_approvals_required,
                ) {
                    println!("Hearsay approvals: {valid} of {required} valid");
                }
                if verbose {
                    println!("Anchor sequence: {}", view.anchor_sequence);
                    println!("Anchor event: {}", view.anchor_event_digest);
                }
            }
        }
    }
}

fn print_identity(action: &str, view: &IdentityView, json: bool, verbose: bool) {
    if json {
        #[derive(Serialize)]
        struct Output<'a> {
            ok: bool,
            action: &'a str,
            identity: &'a IdentityView,
        }
        println!(
            "{}",
            serde_json::to_string(&Output {
                ok: true,
                action,
                identity: view,
            })
            .expect("identity JSON serialization cannot fail")
        );
        return;
    }

    let alias = view
        .alias
        .as_deref()
        .map(|alias| format!(" ({alias})"))
        .unwrap_or_default();
    println!("Identity: {action}");
    println!("AID: {}{alias}", view.aid);
    println!(
        "Witness receipts: {} found, {} required",
        view.witness_receipts, view.required_receipts
    );
    println!("Next key committed: yes");
    if verbose {
        println!("KERI sequence: {}", view.sequence);
        println!("Event digest: {}", view.event_digest);
    }
}

fn default_home() -> Result<PathBuf, CliError> {
    if let Some(path) = env::var_os("HEARSAY_HOME") {
        return Ok(path.into());
    }
    env::var_os("HOME")
        .map(PathBuf::from)
        .map(|path| path.join(".hearsay"))
        .ok_or(CliError::MissingHome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keriox::SmokeError;

    #[test]
    fn exit_codes_cover_every_documented_category() {
        let cases = [
            (CliError::MissingHome, 10, "STATE_OR_SCHEMA_ERROR"),
            (
                CliError::Identity(IdentityError::Keriox(SmokeError::Keriox(
                    "invalid signature".to_owned(),
                ))),
                20,
                "KERI_VERIFICATION_FAILED",
            ),
            (
                CliError::Identity(IdentityError::Keriox(SmokeError::InsufficientReceipts {
                    found: 1,
                    required: 2,
                })),
                30,
                "WITNESS_TALLY_UNAVAILABLE",
            ),
            (
                CliError::Proposal(ProposalError::Pending {
                    found: 1,
                    required: 2,
                }),
                40,
                "POLICY_INSUFFICIENT_APPROVALS",
            ),
            (
                CliError::Proposal(ProposalError::Replay("used".to_owned())),
                50,
                "STALE_OR_REPLAY",
            ),
            (
                CliError::Identity(IdentityError::Store(StoreError::InsecurePermissions {
                    path: "priv_key".to_owned(),
                    mode: 0o644,
                })),
                60,
                "INSECURE_KEY_PERMISSIONS",
            ),
            (
                CliError::Unsupported("membership".to_owned()),
                70,
                "UNSUPPORTED_MVP_FEATURE",
            ),
        ];

        for (error, exit_code, code) in cases {
            assert_eq!(error.exit_code(), exit_code);
            assert_eq!(error.code(), code);
        }
    }

    #[test]
    fn pending_json_includes_policy_counts() {
        let error = CliError::Proposal(ProposalError::Pending {
            found: 1,
            required: 2,
        });
        let value: serde_json::Value = serde_json::from_str(&error.json()).unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["code"], "POLICY_INSUFFICIENT_APPROVALS");
        assert_eq!(value["details"]["valid"], 1);
        assert_eq!(value["details"]["required"], 2);
    }
}
