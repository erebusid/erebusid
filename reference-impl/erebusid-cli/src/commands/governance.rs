//! `governance` — §8 governance signaling, tallies and EIP status.
//!
//! Signaling is done with **context keys** (§8.2): the holder's master key
//! derives the `erebus:governance` context key (or any `--context` label),
//! and the signal is signed by that context key — participation in
//! governance never de-anonymizes a voter. Tallies run the §8.3 activation
//! rules against a local replica of the attestation graph (weights `W(v)`,
//! §6.1, from `erebusid-core`).

use clap::Subcommand;
use erebusid_core::error::{ErebusIdError, Result};
use erebusid_core::governance::{
    sign_signal, tally_with_ledger, Eip, EipClass, GovernanceLedger, GovernanceSignal, SignalClass,
};
use serde::{Deserialize, Serialize};

use super::{internal, parse_hex32, unix_now, Ctx};

#[derive(Subcommand, Debug)]
pub enum GovernanceArgs {
    /// Sign a governance signal with a context key (§8.2).
    Signal {
        /// The signaling epoch (§8.2 "over a fixed epoch").
        #[arg(long)]
        epoch: u64,
        /// Activation class: `param` | `hardfork` | `constitutional`.
        #[arg(long, value_name = "CLASS")]
        class: String,
        /// The EIP id this signal refers to (e.g. `EIP-7`).
        #[arg(long)]
        eip: String,
        /// `approve` or `reject`.
        #[arg(long, value_name = "DECISION")]
        decision: String,
        /// Context-key label for the governance key (default
        /// `erebus:governance`; §3.6 — per-context keys are unlinkable).
        #[arg(long)]
        context: Option<String>,
        /// Hard-fork only: security write-up hash (64 hex chars, §8.3).
        #[arg(long, value_name = "HEX")]
        write_up_hash: Option<String>,
        /// Hard-fork only: reproducible test-vector manifest hash (§8.3).
        #[arg(long, value_name = "HEX")]
        manifest_hash: Option<String>,
    },
    /// Tally signal JSON against the live-weight graph (§8.3).
    Tally {
        /// Signals JSON file (array of signal objects, as `signal` outputs).
        #[arg(long, value_name = "FILE")]
        signals: std::path::PathBuf,
        /// Attestation-graph replica JSON (optional; weights come from §6.1).
        #[arg(long, value_name = "FILE")]
        graph: Option<std::path::PathBuf>,
        /// GovernanceLedger JSON for the constitutional two-epoch rule.
        #[arg(long, value_name = "FILE")]
        ledger: Option<std::path::PathBuf>,
    },
    /// Show the EIP lifecycle state and the applicable §8.3 rules.
    Status {
        /// The EIP id.
        #[arg(long)]
        eip: String,
        /// Title of the proposal.
        #[arg(long)]
        title: Option<String>,
        /// Class: `param` | `hardfork` | `constitutional`.
        #[arg(long, value_name = "CLASS")]
        class: String,
        /// Lifecycle state override: `draft` | `review` (default `draft`).
        #[arg(long, value_name = "STATUS")]
        status: Option<String>,
        /// Unix timestamp the review window opened (sets status to Review).
        #[arg(long)]
        review_opened_at: Option<u64>,
        /// "Now" for the review-window check (default: current time).
        #[arg(long)]
        now: Option<u64>,
    },
}

/// Parse a class label + artifacts into a [`SignalClass`].
fn parse_class(
    class: &str,
    eip: &str,
    write_up_hash: Option<String>,
    manifest_hash: Option<String>,
) -> Result<SignalClass> {
    match class.trim().to_ascii_lowercase().as_str() {
        "param" | "parameter-soft-fork" => Ok(SignalClass::ParameterSoftFork { eip: eip.into() }),
        "hardfork" | "cryptographic-hard-fork" => {
            let wu = write_up_hash.ok_or_else(|| {
                ErebusIdError::Usage(
                    "hard-fork signals require --write-up-hash (security write-up, §8.3)".into(),
                )
            })?;
            let tv = manifest_hash.ok_or_else(|| {
                ErebusIdError::Usage(
                    "hard-fork signals require --manifest-hash (test vectors, §8.3)".into(),
                )
            })?;
            Ok(SignalClass::CryptographicHardFork {
                eip: eip.into(),
                write_up_hash: parse_hex32(&wu, "write-up hash")?,
                test_vector_manifest_hash: parse_hex32(&tv, "manifest hash")?,
            })
        }
        "constitutional" | "constitutional-change" => {
            Ok(SignalClass::ConstitutionalChange { eip: eip.into() })
        }
        other => Err(ErebusIdError::Usage(format!(
            "unknown governance class {other:?} (expected param | hardfork | constitutional)"
        ))),
    }
}

/// The governance ledger file format (same as [`GovernanceLedger`]'s serde).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerFile {
    /// epoch → list of approving voter keys (hex).
    pub epochs: std::collections::BTreeMap<String, Vec<String>>,
}

fn load_ledger(path: Option<&std::path::PathBuf>) -> Result<GovernanceLedger> {
    let mut ledger = GovernanceLedger::new();
    let Some(path) = path else {
        return Ok(ledger);
    };
    let text = std::fs::read_to_string(path).map_err(|e| {
        ErebusIdError::Usage(format!("cannot read {}: {e}", path.display()))
    })?;
    let file: LedgerFile = serde_json::from_str(&text)
        .map_err(|e| ErebusIdError::Usage(format!("ledger file: {e}")))?;
    for (epoch, voters) in &file.epochs {
        let e: u64 = epoch.parse().map_err(|_| {
            ErebusIdError::Usage(format!("ledger: epoch {epoch:?} is not a number"))
        })?;
        for v in voters {
            ledger.epochs.entry(e).or_default().insert(parse_hex32(v, "voter key")?);
        }
    }
    Ok(ledger)
}

pub fn run(args: &GovernanceArgs, ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        GovernanceArgs::Signal {
            epoch,
            class,
            eip,
            decision,
            context,
            write_up_hash,
            manifest_hash,
        } => {
            let approve = match decision.trim().to_ascii_lowercase().as_str() {
                "approve" | "yes" | "y" => true,
                "reject" | "no" | "n" => false,
                other => {
                    return Err(ErebusIdError::Usage(format!(
                        "--decision must be approve|reject, got {other:?}"
                    )))
                }
            };
            let sig_class =
                parse_class(class, eip, write_up_hash.clone(), manifest_hash.clone())?;
            // §8.2 — sign with the context key, never the master key.
            let ctx_label = context.clone().unwrap_or_else(|| "erebus:governance".into());
            let master = ctx.load_master_key()?;
            let seed = master.seed();
            let sk_ctx = erebusid_core::keys::context_key(&seed, &ctx_label);
            let signal = sign_signal(&sk_ctx, *epoch, sig_class, approve);

            Ok(serde_json::json!({
                "signal": serde_json::to_value(&signal).map_err(internal)?,
                "voter_pk": hex::encode(signal.voter_pk),
                "epoch": signal.epoch,
                "class": signal.class.name(),
                "eip": signal.class.eip(),
                "approve": signal.approve,
                "sigma": hex::encode(signal.sigma),
                "context": ctx_label,
                "note": "signed with a context key (§8.2): participation in governance never \
                         de-anonymizes a voter; feed the `signal` object to `governance tally \
                         --signals <FILE>`"
            }))
        }
        GovernanceArgs::Tally {
            signals,
            graph,
            ledger,
        } => {
            let text = std::fs::read_to_string(signals).map_err(|e| {
                ErebusIdError::Usage(format!("cannot read {}: {e}", signals.display()))
            })?;
            let sigs: Vec<GovernanceSignal> = serde_json::from_str(&text)
                .map_err(|e| ErebusIdError::Usage(format!("signals file: {e}")))?;
            let graph = super::load_graph(graph.as_ref())?;
            let ledger = load_ledger(ledger.as_ref())?;
            let tally = tally_with_ledger(&sigs, Some(&ledger), &graph)?;
            Ok(serde_json::to_value(&tally).map_err(internal)?)
        }
        GovernanceArgs::Status {
            eip,
            title,
            class,
            status,
            review_opened_at,
            now,
        } => {
            // Class only decides which §8.3 rules/thresholds apply.
            let sig_class = parse_class(
                class,
                eip,
                Some("00".repeat(32)),
                Some("00".repeat(32)),
            )?;
            let eip_class = EipClass::from_signal_class(&sig_class);
            let mut eip_obj = Eip::new(eip.clone(), title.clone().unwrap_or_default(), eip_class);
            if let Some(opened) = review_opened_at {
                eip_obj.open_review(*opened)?;
            }
            if let Some(st) = status {
                match st.trim().to_ascii_lowercase().as_str() {
                    "draft" => eip_obj.status = erebusid_core::governance::EipStatus::Draft,
                    "review" => eip_obj.status = erebusid_core::governance::EipStatus::Review,
                    other => {
                        return Err(ErebusIdError::Usage(format!(
                            "--status must be draft|review, got {other:?}"
                        )))
                    }
                }
            }
            let now = now.unwrap_or_else(unix_now);
            Ok(serde_json::json!({
                "eip": eip_obj.id,
                "title": eip_obj.title,
                "class": eip_obj.class.name(),
                "status": format!("{:?}", eip_obj.status),
                "review_window_days": erebusid_core::constants::EIP_REVIEW_WINDOW_DAYS,
                "review_window_elapsed": eip_obj.review_window_elapsed(now),
                "activation": match eip_obj.class {
                    EipClass::ParameterSoftFork => ">= 2/3 of live weight (§8.3)",
                    EipClass::CryptographicHardFork => ">= 2/3 of live weight + write-up + test vectors (§8.3)",
                    EipClass::ConstitutionalChange => ">= 3/4 of live weight + two consecutive epochs (§8.3)",
                },
            }))
        }
    }
}
