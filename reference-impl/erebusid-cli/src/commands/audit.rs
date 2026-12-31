//! `audit` — §6.2 item 3: random liveness audits.
//!
//! `challenge` issues an audit challenge for the `erebus:audit:liveness-<year>`
//! random context (Appendix A.2's example format). `verify` answers the
//! challenge as the holder (the master key is loaded from `--key-file` /
//! `EREBUSID_KEY`, never argv) and runs the out-of-circuit reference
//! verification of the fresh uniqueness proof: nullifier re-derivation +
//! registry non-membership. Failure → `AuditOutcome::Slashed` (§6.2.3/§6.3):
//! the identity moves to pending and its direct attestors are soft-slashed.

use clap::Subcommand;
use erebusid_core::audit::{
    verify_liveness_response, AuditLedger, LivenessChallenge, LivenessResponse,
};
use erebusid_core::error::{ErebusIdError, Result};
use erebusid_core::nullifier::{NullifierRecord, NullifierRegistry};
use erebusid_core::wot::SlashingState;

use super::{unix_now, Ctx};

#[derive(Subcommand, Debug)]
pub enum AuditArgs {
    /// Issue a random liveness challenge for a subject (§6.2.3).
    Challenge {
        /// The challenged subject public key (64 hex chars).
        #[arg(long, value_name = "HEX")]
        subject: String,
        /// Year of the random context `erebus:audit:liveness-<year>` (A.2).
        #[arg(long)]
        year: u32,
        /// Challenge issue time (Unix seconds; default: now).
        #[arg(long)]
        issued_at: Option<u64>,
    },
    /// Verify the holder's liveness response for a challenge (§6.2.3):
    /// re-derive the nullifier, check registry non-membership, record it —
    /// or slash on failure.
    Verify {
        /// Year of the random context being audited.
        #[arg(long)]
        year: u32,
        /// Registry replica JSON (array of records, §7.3 format). Optional.
        #[arg(long, value_name = "FILE")]
        registry: Option<std::path::PathBuf>,
        /// Attestation-graph replica JSON (attestors to slash on failure).
        #[arg(long, value_name = "FILE")]
        graph: Option<std::path::PathBuf>,
        /// Challenge issue time (Unix seconds; default: now).
        #[arg(long)]
        issued_at: Option<u64>,
    },
}

pub fn run(args: &AuditArgs, ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        AuditArgs::Challenge {
            subject,
            year,
            issued_at,
        } => {
            let subject_pk = super::parse_hex32(subject, "subject key")?;
            let challenge =
                LivenessChallenge::new(subject_pk, *year, issued_at.unwrap_or_else(unix_now));
            challenge.validate()?;
            Ok(serde_json::json!({
                "challenge": serde_json::to_value(&challenge)
                    .map_err(super::internal)?,
                "random_ctx": challenge.random_ctx,
                "note": "the subject must re-prove liveness: a fresh uniqueness proof for this \
                         random context (§6.2.3)"
            }))
        }
        AuditArgs::Verify {
            year,
            registry,
            graph,
            issued_at,
        } => {
            let master = ctx.load_master_key()?;
            let challenge =
                LivenessChallenge::new(master.pk(), *year, issued_at.unwrap_or_else(unix_now));
            let response = LivenessResponse::respond(&challenge, &master.seed())?;

            // Local replica of the per-context nullifier registry (§7.3):
            // records rebuilt through the append-only API.
            let mut registry_model = NullifierRegistry::new();
            if let Some(path) = registry {
                let text = std::fs::read_to_string(path).map_err(|e| {
                    ErebusIdError::Usage(format!("cannot read {}: {e}", path.display()))
                })?;
                let records: Vec<NullifierRecord> = serde_json::from_str(&text)
                    .map_err(|e| ErebusIdError::Usage(format!("registry file: {e}")))?;
                for r in records {
                    // A duplicate in the replica file is the file's problem,
                    // not a failed audit (EIP-0002 §5). ANY OTHER error is
                    // propagated — a corrupt replica must not silently
                    // produce a false "live" verdict (EIP-0003 hardening).
                    if let Err(e) = registry_model.record(&r.ctx, r.nullifier, r.root) {
                        if !matches!(e, ErebusIdError::NullifierSeen) {
                            return Err(e);
                        }
                    }
                }
            }

            let graph = super::load_graph(graph.as_ref())?;
            let mut slashing = SlashingState::default();
            let mut ledger = AuditLedger::default();
            let outcome = verify_liveness_response(
                &challenge,
                &response,
                &mut registry_model,
                &graph,
                &mut slashing,
                &mut ledger,
            )?;
            let slashed = matches!(outcome, erebusid_core::audit::AuditOutcome::Slashed { .. });
            Ok(serde_json::json!({
                "outcome": serde_json::to_value(&outcome).map_err(super::internal)?,
                "random_ctx": challenge.random_ctx,
                "nullifier": hex::encode(response.nullifier),
                "live": !slashed,
                "note": if slashed {
                    "audit failed: identity moved to pending and direct attestors soft-slashed \
                     (marginal weight halved network-wide, §6.3)"
                } else {
                    "liveness re-proved: fresh nullifier recorded in the audit registry (§6.2.3)"
                }
            }))
        }
    }
}
