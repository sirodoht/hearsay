use std::{env, path::PathBuf};

use clap::{Args, Parser, Subcommand};
use keri_controller::IdentifierPrefix;
use serde::Serialize;

use crate::{
    identity::{self, IdentityError, IdentityView},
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
}

#[derive(Debug, Args)]
struct IdentityArgs {
    #[command(subcommand)]
    command: IdentityCommand,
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
}

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("State error: cannot determine a default home; pass --home or set HEARSAY_HOME")]
    MissingHome,
}

#[derive(Serialize)]
struct JsonError<'a> {
    ok: bool,
    code: &'a str,
    message: String,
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

    let (action, view, warn_plaintext) = match cli.command {
        Command::Identity(args) => match args.command {
            IdentityCommand::Create { alias } => {
                let (view, warn_plaintext) = identity::create(&home, &config_path, &alias).await?;
                ("created", view, warn_plaintext)
            }
            IdentityCommand::Show { alias } => {
                let view = identity::show(&home, &config_path, &alias)?;
                ("found", view, false)
            }
            IdentityCommand::Verify { aid } => {
                let view = identity::verify(&home, &config_path, aid).await?;
                ("valid", view, false)
            }
        },
    };
    drop(quiet_stdout);
    if warn_plaintext && !cli.json {
        eprintln!(
            "Warning: this local prototype stores CESR private seeds unencrypted; filesystem permissions are the only at-rest protection."
        );
    }
    print_identity(action, &view, cli.json, cli.verbose);
    Ok(())
}

impl CliError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Identity(IdentityError::Store(StoreError::InsecurePermissions { .. })) => 60,
            Self::Identity(IdentityError::Keriox(
                crate::keriox::SmokeError::InsufficientReceipts { .. },
            )) => 30,
            Self::Identity(IdentityError::Keriox(_)) => 20,
            Self::Identity(IdentityError::Store(_)) | Self::MissingHome => 10,
        }
    }

    pub fn code(&self) -> &'static str {
        match self.exit_code() {
            60 => "INSECURE_KEY_PERMISSIONS",
            30 => "WITNESS_TALLY_UNAVAILABLE",
            20 => "KERI_VERIFICATION_FAILED",
            _ => "STATE_OR_SCHEMA_ERROR",
        }
    }

    pub fn json(&self) -> String {
        serde_json::to_string(&JsonError {
            ok: false,
            code: self.code(),
            message: self.to_string(),
        })
        .expect("JSON error serialization cannot fail")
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
