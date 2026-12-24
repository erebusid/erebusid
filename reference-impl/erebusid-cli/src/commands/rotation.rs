//! `rotation` — rotation transcripts (Appendix B.3) and self-revocation
//! (§4.5).
//!
//! Transcript acceptance is verified *honestly* (both Ed25519 cross-signature
//! checks run for real); the ZK re-blinding proof check is then reached and
//! — with no trusted-setup ceremony yet (§9.5) — fails closed with
//! `ErebusIdError::CircuitUnavailable` → exit code 4. No pass is ever faked.

use super::Ctx;

use clap::Subcommand;
use erebusid_core::accumulator::MerkleAccumulator;
use erebusid_core::error::{ErebusIdError, Result};
#[cfg(test)]
use erebusid_core::keys::MasterKey;
use erebusid_core::rotation::RotationTranscript;
use serde::{Deserialize, Serialize};

#[derive(Subcommand, Debug)]
pub enum RotationArgs {
    /// Verify a rotation transcript per Appendix B.3.
    Verify {
        /// Transcript JSON file.
        #[arg(long, value_name = "FILE")]
        transcript: std::path::PathBuf,
        /// Optional local replica of the revocation accumulator (JSON state,
        /// same format as the `accumulator` command). pk_old must not be in
        /// it ("pk_old ∉ acc_revocation").
        #[arg(long, value_name = "FILE")]
        revocation_state: Option<std::path::PathBuf>,
    },
    /// Self-revocation (§4.5 form 1): publish
    /// `Sign_sk(pk ‖ "erebus:revoke" ‖ time)`; the key then enters the
    /// revocation accumulator and all future proofs fail automatically.
    Revoke {
        /// Revocation timestamp (Unix seconds); defaults to now.
        #[arg(long)]
        time: Option<u64>,
    },
}

/// Transcript file format (canonical JSON: hex keys, hex signatures).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranscriptFile {
    pub pk_old: String,
    pub pk_new: String,
    /// 64-byte Ed25519 signature of the old key over
    /// `pk_new ‖ ts ‖ "erebus:rotate"`, hex.
    pub sigma_old: String,
    /// 64-byte Ed25519 signature of the new key over
    /// `pk_old ‖ ts ‖ "erebus:rotate"`, hex.
    pub sigma_new: String,
    /// Unix timestamp anchoring the rotation.
    pub ts: u64,
    /// Opaque ZK re-blinding proof bytes (hex; empty until the ceremony).
    #[serde(default)]
    pub reblinding_proof: String,
}

impl TranscriptFile {
    pub fn to_core(&self) -> Result<RotationTranscript> {
        Ok(RotationTranscript {
            pk_old: super::parse_hex32(&self.pk_old, "pk_old")?,
            pk_new: super::parse_hex32(&self.pk_new, "pk_new")?,
            sigma_old: super::parse_sig64(&self.sigma_old)?,
            sigma_new: super::parse_sig64(&self.sigma_new)?,
            ts: self.ts,
            reblinding_proof: decode_optional(&self.reblinding_proof)?,
        })
    }
}

fn decode_optional(hex_str: &str) -> Result<Vec<u8>> {
    if hex_str.trim().is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(super::strip_hex_prefix(hex_str))
        .map_err(|e| ErebusIdError::Usage(format!("reblinding proof: invalid hex: {e}")))
}

pub fn run(args: &RotationArgs, ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        RotationArgs::Verify {
            transcript,
            revocation_state,
        } => {
            let text = std::fs::read_to_string(transcript).map_err(|e| {
                ErebusIdError::Usage(format!("cannot read {}: {e}", transcript.display()))
            })?;
            let file: TranscriptFile = serde_json::from_str(&text)
                .map_err(|e| ErebusIdError::Usage(format!("transcript file: {e}")))?;
            let rot = file.to_core()?;

            // Step 1 — both Ed25519 cross-signatures, verified honestly.
            let signatures_valid =
                erebusid_core::rotation::verify_transcript_signatures(&rot);
            if !signatures_valid {
                return Err(ErebusIdError::ProofFailure(
                    "rotation transcript: cross-signature verification failed (B.3)".to_string(),
                ));
            }

            // Step 2 — pk_old ∉ acc_revocation against the local replica.
            let acc = load_revocation_state(revocation_state.as_ref())?;
            if acc.contains(&rot.pk_old) || acc.is_revoked(&rot.pk_old) {
                return Ok(serde_json::json!({
                    "accepted": false,
                    "signatures_valid": true,
                    "pk_old_revoked": true,
                }));
            }

            // Step 3 — the ZK re-blinding proof (§4.4 step 4). This is the
            // circuit integration point: it fails closed with
            // CircuitUnavailable → exit 4 until the ceremony (§9.5).
            erebusid_core::rotation::verify_transcript(&rot, &acc)?;

            // Unreachable while the ceremony is pending (verify_transcript
            // never returns Ok(true) for the re-blinding check).
            Ok(serde_json::json!({
                "accepted": true,
                "signatures_valid": true,
            }))
        }
        RotationArgs::Revoke { time } => {
            let master = ctx.load_master_key()?;
            let ts = time.unwrap_or_else(default_now);
            // §4.5: Revoke = Sign_sk(pk ‖ "erebus:revoke" ‖ time_be64).
            // The message is assembled from the core's TAG_REVOKE constant;
            // the signature itself comes from erebusid-core (MasterKey::sign).
            let message = revocation_message(&master.pk(), ts);
            let sigma = master.sign(&message);
            Ok(serde_json::json!({
                "pk": hex::encode(master.pk()),
                "time": ts,
                "sig": hex::encode(sigma),
                "note": "publish this object, then add the key to the revocation \
                         accumulator (§3.5): all future proofs fail automatically",
            }))
        }
    }
}

/// Unix time now — computed at call time (the holder's revocation moment).
fn default_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// §4.5 revocation message: `pk ‖ "erebus:revoke" ‖ time_be64`. Assembled
/// here from the core's domain-separation tag (message assembly only; the
/// signature is always computed by `erebusid-core`).
pub fn revocation_message(pk: &[u8; 32], time: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(32 + erebusid_core::constants::TAG_REVOKE.len() + 8);
    msg.extend_from_slice(pk);
    msg.extend_from_slice(erebusid_core::constants::TAG_REVOKE);
    msg.extend_from_slice(&time.to_be_bytes());
    msg
}

/// Load a revocation-accumulator replica (same JSON state format as the
/// `accumulator` command; empty when the file is missing or not given).
fn load_revocation_state(
    path: Option<&std::path::PathBuf>,
) -> Result<MerkleAccumulator> {
    let Some(path) = path else {
        return Ok(MerkleAccumulator::new());
    };
    let text = std::fs::read_to_string(path).map_err(|e| {
        ErebusIdError::Usage(format!("cannot read {}: {e}", path.display()))
    })?;
    let st: crate::commands::accumulator::AccumulatorState = serde_json::from_str(&text)
        .map_err(|e| ErebusIdError::Usage(format!("revocation state: {e}")))?;
    st.rebuild()
}

/// Test helper (§10.4 discipline): build a transcript file object from a
/// signed transcript (used by integration tests and the release tooling).
#[cfg(test)]
pub fn transcript_file(rot: &RotationTranscript) -> TranscriptFile {
    TranscriptFile {
        pk_old: hex::encode(rot.pk_old),
        pk_new: hex::encode(rot.pk_new),
        sigma_old: hex::encode(rot.sigma_old),
        sigma_new: hex::encode(rot.sigma_new),
        ts: rot.ts,
        reblinding_proof: hex::encode(&rot.reblinding_proof),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_file_roundtrip_preserves_hex() {
        let sk_old = MasterKey::from_seed(&[1u8; 32]);
        let sk_new = MasterKey::from_seed(&[2u8; 32]);
        let rot = erebusid_core::rotation::sign_transcript(&sk_old, &sk_new, 1_800_000_000);
        let file = transcript_file(&rot);
        let core = file.to_core().unwrap();
        assert_eq!(core.pk_old, rot.pk_old);
        assert_eq!(core.sigma_new, rot.sigma_new);
        assert!(erebusid_core::rotation::verify_transcript_signatures(&core));
    }
}
