//! `erebusid-cli` — the command-line client of the ErebusID reference
//! implementation (§11.1: "CLI tool — Rust — node operators and power users").
//!
//! This crate is a **library first, binary second**: `src/main.rs` is a thin
//! wrapper around [`run`], and the desktop GUI (`erebusid-gui`, Tauri) calls
//! the very same [`Cli`] parser, [`dispatch`] and error taxonomy in-process —
//! the GUI can therefore never drift from the CLI's behaviour, output shape
//! or exit-code contract.
//!
//! # Privacy discipline (§10.4)
//!
//! This program performs **no telemetry, no analytics, and no update checks —
//! ever**. It makes no network request except when the user explicitly runs
//! a `net` subcommand (which requires the default-off `net` feature), and
//! then only to the peers the user configured. There is no crash reporting,
//! no usage statistics, no phone-home, and there never will be: an identity
//! tool that leaks metadata contradicts its own specification.
//!
//! # Secret handling (§10.4)
//!
//! The master key is never accepted on the command line (argv is visible to
//! process listings and shell history). It is read from `--key-file <FILE>`
//! or from the `EREBUSID_KEY` environment variable, as 64 lower-case hex
//! characters (32 bytes). Key material is zeroized after use wherever it is
//! held as an owned buffer.
//!
//! # Exit codes
//!
//! Exit codes follow the shared API contract exactly (see
//! [`ProcessExitCode`] and [`classify`]); they are the stable, documented
//! interface of the CLI and are unit-tested.

use clap::{Parser, Subcommand};
use erebusid_core::error::ErebusIdError;

pub mod commands;
use commands::Ctx;

// ===========================================================================
// Exit codes — the CLI's stable interface (shared API contract table)
// ===========================================================================

/// The explicit process exit codes of `erebusid-cli`.
///
/// | code | meaning |
/// |------|---------|
/// | 0    | operation completed successfully |
/// | 1    | usage error (bad arguments / malformed input) |
/// | 2    | cryptographic or protocol failure |
/// | 3    | network failure (DHT / gossip / transport) |
/// | 4    | environment or internal error |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessExitCode {
    /// success
    Success = 0,
    /// bad arguments / malformed input
    Usage = 1,
    /// cryptographic or protocol failure
    Crypto = 2,
    /// DHT / gossip / transport failure
    Network = 3,
    /// environment or internal error
    Internal = 4,
}

impl ProcessExitCode {
    /// The integer handed to `std::process::exit`.
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Map the shared [`ErebusIdError`] taxonomy onto CLI exit codes, exactly
/// per the contract table:
///
/// | variant | exit |
/// |---|---|
/// | (success) | 0 |
/// | `Usage` | 1 |
/// | `KeyError`, `ProofFailure`, `NullifierSeen`, `WeightBelowThreshold`, `RegistryFull` | 2 |
/// | `Network` | 3 |
/// | `Internal`, `PqEnvelopeUnavailable`, `CircuitUnavailable`, `PqSnarkUnavailable` | 4 |
pub fn classify(err: &ErebusIdError) -> ProcessExitCode {
    match err {
        ErebusIdError::Usage(_) => ProcessExitCode::Usage,
        ErebusIdError::KeyError(_) => ProcessExitCode::Crypto,
        ErebusIdError::ProofFailure(_) => ProcessExitCode::Crypto,
        ErebusIdError::NullifierSeen => ProcessExitCode::Crypto,
        ErebusIdError::WeightBelowThreshold => ProcessExitCode::Crypto,
        ErebusIdError::RegistryFull => ProcessExitCode::Crypto,
        ErebusIdError::Network(_) => ProcessExitCode::Network,
        ErebusIdError::Internal(_) => ProcessExitCode::Internal,
        ErebusIdError::PqEnvelopeUnavailable => ProcessExitCode::Internal,
        ErebusIdError::CircuitUnavailable => ProcessExitCode::Internal,
        ErebusIdError::PqSnarkUnavailable => ProcessExitCode::Internal,
    }
}

// ===========================================================================
// Command tree
// ===========================================================================

/// The full clap command tree of `erebusid-cli`.
#[derive(Parser, Debug)]
#[command(
    name = "erebusid-cli",
    version,
    about = "ErebusID v1.0 reference client — sovereign identity through primordial darkness",
    long_about = "ErebusID reference client. The protocol belongs to those who verify it. \
                  This binary performs no telemetry, no analytics and no update checks."
)]
pub struct Cli {
    /// Print all command output as JSON (canonical form of spec/identity.md).
    #[arg(long, global = true)]
    pub json: bool,

    /// Path to the master-key file: 32 bytes as 64 hex characters.
    /// The key is NEVER accepted as a command-line argument (§10.4).
    /// Falls back to the `EREBUSID_KEY` environment variable.
    #[arg(long, global = true, value_name = "FILE")]
    pub key_file: Option<std::path::PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

/// Every subcommand of the CLI, in documentation order.
#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Algorithm 4.1 — generate an identity (master key + identity object).
    Init(commands::init::InitArgs),
    /// Context-key and nullifier derivation (§3.3 / §3.6 / Appendix B.1).
    #[command(subcommand)]
    Keys(commands::keys::KeysArgs),
    /// Pedersen commitments over G1 of BLS12-381 (§3.4).
    #[command(subcommand)]
    Commit(commands::commit::CommitArgs),
    /// Ed25519 signatures under context keys (§3.2 / §3.6).
    #[command(subcommand)]
    Sign(commands::sign::SignArgs),
    /// Algorithm 4.2 — the 3-of-5 vouching ceremony.
    #[command(subcommand)]
    Vouch(commands::vouch::VouchArgs),
    /// Merkle accumulator operations (§3.5 / §4.5).
    #[command(subcommand)]
    Accumulator(commands::accumulator::AccumulatorArgs),
    /// Web-of-trust scoring (§4.3 / §6.1 / §6.4).
    #[command(subcommand)]
    Wot(commands::wot::WotArgs),
    /// Rotation transcripts (Appendix B.3) and self-revocation (§4.5).
    #[command(subcommand)]
    Rotation(commands::rotation::RotationArgs),
    /// Governance of Darkness — signals, tallies, EIP status (§8).
    #[command(subcommand)]
    Governance(commands::governance::GovernanceArgs),
    /// Genesis Attestations — keybook, key burning, heirs (§9).
    #[command(subcommand)]
    Genesis(commands::genesis::GenesisArgs),
    /// Random liveness audits (§6.2.3).
    #[command(subcommand)]
    Audit(commands::audit::AuditArgs),
    /// Hardware wallets — requires building with `--features hw` (§11.1).
    #[cfg(feature = "hw")]
    #[command(subcommand)]
    Hw(commands::hw::HwArgs),
    /// Network operations — requires building with `--features net`.
    #[cfg(feature = "net")]
    #[command(subcommand)]
    Net(commands::net::NetArgs),
}

// ===========================================================================
// Library entry points (used by the binary AND the GUI)
// ===========================================================================

/// Binary entry point: parse argv, dispatch, print, and exit with the
/// contract exit code. The GUI does **not** call this (it must not exit the
/// process) — it calls [`dispatch`] directly.
pub fn run() {
    // clap parse errors are usage errors → exit 1 (contract table), not
    // clap's default 2. `--help` / `--version` are not errors at all: clap
    // reports them through the same channel, but they must display cleanly
    // on stdout and exit 0.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            if matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                println!("{e}");
                std::process::exit(ProcessExitCode::Success.as_i32());
            }
            eprintln!("error: {e}");
            std::process::exit(ProcessExitCode::Usage.as_i32());
        }
    };

    let ctx = Ctx {
        json: cli.json,
        key_file: cli.key_file.clone(),
    };

    match dispatch(&cli, &ctx) {
        Ok(value) => {
            if let Err(err) = ctx.emit(&value) {
                eprintln!("error: {err}");
                std::process::exit(classify(&err).as_i32());
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(classify(&err).as_i32());
        }
    }
}

/// Dispatch a parsed [`Cli`] to its command implementation.
///
/// Shared by the binary and the GUI: the GUI builds a [`Ctx`] with
/// `json: true` and renders the returned [`serde_json::Value`] itself, so
/// the two front-ends execute byte-for-byte the same code paths.
pub fn dispatch(cli: &Cli, ctx: &Ctx) -> Result<serde_json::Value, ErebusIdError> {
    match &cli.command {
        Commands::Init(args) => commands::init::run(args, ctx),
        Commands::Keys(args) => commands::keys::run(args, ctx),
        Commands::Commit(args) => commands::commit::run(args, ctx),
        Commands::Sign(args) => commands::sign::run(args, ctx),
        Commands::Vouch(args) => commands::vouch::run(args, ctx),
        Commands::Accumulator(args) => commands::accumulator::run(args, ctx),
        Commands::Wot(args) => commands::wot::run(args, ctx),
        Commands::Rotation(args) => commands::rotation::run(args, ctx),
        Commands::Governance(args) => commands::governance::run(args, ctx),
        Commands::Genesis(args) => commands::genesis::run(args, ctx),
        Commands::Audit(args) => commands::audit::run(args, ctx),
        #[cfg(feature = "hw")]
        Commands::Hw(args) => commands::hw::run(args, ctx),
        #[cfg(feature = "net")]
        Commands::Net(args) => commands::net::run(args, ctx),
    }
}

// ===========================================================================
// Unit tests — the exit-code table is a contract; it is re-asserted here.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use erebusid_core::error::ErebusIdError;

    #[test]
    fn exit_code_values() {
        assert_eq!(ProcessExitCode::Success.as_i32(), 0);
        assert_eq!(ProcessExitCode::Usage.as_i32(), 1);
        assert_eq!(ProcessExitCode::Crypto.as_i32(), 2);
        assert_eq!(ProcessExitCode::Network.as_i32(), 3);
        assert_eq!(ProcessExitCode::Internal.as_i32(), 4);
    }

    #[test]
    fn classification_matches_contract_table() {
        assert_eq!(
            classify(&ErebusIdError::Usage("bad".into())),
            ProcessExitCode::Usage
        );
        assert_eq!(
            classify(&ErebusIdError::KeyError("key".into())),
            ProcessExitCode::Crypto
        );
        assert_eq!(
            classify(&ErebusIdError::ProofFailure("proof".into())),
            ProcessExitCode::Crypto
        );
        assert_eq!(
            classify(&ErebusIdError::NullifierSeen),
            ProcessExitCode::Crypto
        );
        assert_eq!(
            classify(&ErebusIdError::WeightBelowThreshold),
            ProcessExitCode::Crypto
        );
        assert_eq!(
            classify(&ErebusIdError::Network("dht".into())),
            ProcessExitCode::Network
        );
        assert_eq!(
            classify(&ErebusIdError::Internal("boom".into())),
            ProcessExitCode::Internal
        );
        assert_eq!(
            classify(&ErebusIdError::PqEnvelopeUnavailable),
            ProcessExitCode::Internal
        );
        assert_eq!(
            classify(&ErebusIdError::CircuitUnavailable),
            ProcessExitCode::Internal
        );
        assert_eq!(
            classify(&ErebusIdError::PqSnarkUnavailable),
            ProcessExitCode::Internal
        );
    }
}
