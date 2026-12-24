//! `commit` — Pedersen commitments over G1 of BLS12-381 (§3.4).
//!
//! `C = Com(m; r) = g^m · h^r`. All group arithmetic lives in
//! `erebusid-core::commit`; the serialization is the vector format
//! (uncompressed `x ‖ y`, 96 bytes, lower-case hex — vectors A.4).

use super::Ctx;

use clap::Subcommand;
use erebusid_core::commit::{fr_from_be_bytes_mod, Commitment};
use erebusid_core::error::{ErebusIdError, Result};

#[derive(Subcommand, Debug)]
pub enum CommitArgs {
    /// Commit to a message `m` under randomness `r` (§3.4).
    Commit {
        /// Committed value (a non-negative integer).
        #[arg(long)]
        m: u64,
        /// Randomness as 32-byte hex (`0x` prefix accepted). Never reuse
        /// randomness across commitments — the opening is a secret.
        #[arg(long, value_name = "HEX")]
        r: String,
    },
    /// Verify an opening `(m, r)` against a commitment (§3.4 binding).
    VerifyCommitment {
        /// Commitment as 96-byte uncompressed hex (`x ‖ y`).
        #[arg(long, value_name = "HEX")]
        commitment: String,
        #[arg(long)]
        m: u64,
        #[arg(long, value_name = "HEX")]
        r: String,
    },
}

pub fn run(args: &CommitArgs, _ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        CommitArgs::Commit { m, r } => {
            let r_fr = parse_scalar(r)?;
            let c = Commitment::commit(*m, r_fr);
            Ok(serde_json::json!({
                "m": m,
                "commitment_uncompressed_hex": c.to_uncompressed_hex(),
                "on_curve": c.is_on_curve(),
            }))
        }
        CommitArgs::VerifyCommitment {
            commitment,
            m,
            r,
        } => {
            let c = Commitment::from_uncompressed_hex(commitment.trim()).map_err(|e| {
                ErebusIdError::Usage(format!("commitment: {e}"))
            })?;
            let r_fr = parse_scalar(r)?;
            Ok(serde_json::json!({
                "valid": c.verify_opening(*m, r_fr),
                "on_curve": c.is_on_curve(),
            }))
        }
    }
}

/// Parse a BLS12-381 scalar from 32-byte hex (mod the group order; the
/// reduction is `erebusid-core`'s digit-by-digit `fr_from_be_bytes_mod`).
pub fn parse_scalar(s: &str) -> Result<erebusid_core::commit::Fr> {
    let raw = hex::decode(super::strip_hex_prefix(s))
        .map_err(|e| ErebusIdError::Usage(format!("randomness: invalid hex: {e}")))?;
    if raw.is_empty() {
        return Err(ErebusIdError::Usage(
            "randomness: empty hex".to_string(),
        ));
    }
    Ok(fr_from_be_bytes_mod(&raw))
}
