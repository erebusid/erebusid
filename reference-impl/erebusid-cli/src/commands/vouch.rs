//! `vouch` — Algorithm 4.2, the 3-of-5 vouching ceremony.
//!
//! ```text
//! Candidate:   nonce ← random(32)
//!              request_i  = Sign_sk_candidate(pk_attestor_i ‖ nonce ‖ "erebus:vouch-request")
//! Attestor i:  verifies the candidate is a real, distinct human (out-of-band)
//!              attestation_i = Sign_sk_attestor(pk_candidate ‖ nonce ‖ "erebus:vouch")
//! ```
//!
//! Binding and non-transferability (§4.2) are enforced by the signature
//! messages in `erebusid-core::vouch`; the threshold check (3-of-5) is
//! `check_vouch_threshold`. Every request in a bundle is addressed to the
//! exact attestor key that must sign the matching attestation — the
//! regressions from the previous build (misaddressed requests) are rejected
//! by `VouchAttestation::issue` with a `KeyError` (exit 2).

use super::Ctx;

use clap::Subcommand;
use erebusid_core::error::{ErebusIdError, Result};
use erebusid_core::vouch::{VouchAttestation, VouchRequest};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Subcommand, Debug)]
pub enum VouchArgs {
    /// Candidate side — build the signed request bundle for one or more
    /// attestor keys (one nonce for the whole ceremony, Algorithm 4.2).
    VouchRequest {
        /// Attestor public keys, 32-byte hex, one per `--attestor` flag
        /// (up to 5 candidates; at least 3 must sign).
        #[arg(long = "attestor", value_name = "HEX", num_args = 1.., required = true)]
        attestors: Vec<String>,
        /// Write the bundle to this JSON file instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<std::path::PathBuf>,
    },
    /// Attestor side — read a request file, verify it is addressed to us,
    /// and issue the attestation (after the out-of-band human check, §4.2).
    Vouch {
        /// The candidate's request JSON file.
        #[arg(long, value_name = "FILE")]
        request: std::path::PathBuf,
    },
    /// Verify a candidate's vouching: at least 3 distinct valid attestors
    /// signed for exactly this `(pk_candidate, nonce)` (§4.2, 3-of-5).
    VerifyVouching {
        /// The candidate's request JSON file.
        #[arg(long, value_name = "FILE")]
        request: std::path::PathBuf,
        /// Attestation JSON files (at most 5).
        #[arg(long = "attestation", value_name = "FILE", num_args = 1.., required = true)]
        attestations: Vec<std::path::PathBuf>,
    },
}

// ---------------------------------------------------------------------------
// Canonical CLI JSON formats (hex strings, spec/identity.md encoding)
// ---------------------------------------------------------------------------

/// One candidate request, wire format. Every field is lower-case hex.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestFile {
    pub pk_candidate: String,
    pub pk_attestor: String,
    pub nonce: String,
    /// 64-byte Ed25519 signature, hex.
    pub sig: String,
}

impl RequestFile {
    pub fn from_core(r: &VouchRequest) -> RequestFile {
        RequestFile {
            pk_candidate: hex::encode(r.pk_candidate),
            pk_attestor: hex::encode(r.pk_attestor),
            nonce: hex::encode(r.nonce),
            sig: hex::encode(r.sig),
        }
    }

    pub fn to_core(&self) -> Result<VouchRequest> {
        Ok(VouchRequest {
            pk_candidate: super::parse_hex32(&self.pk_candidate, "pk_candidate")?,
            pk_attestor: super::parse_hex32(&self.pk_attestor, "pk_attestor")?,
            nonce: super::parse_hex32(&self.nonce, "nonce")?,
            sig: super::parse_sig64(&self.sig)?,
        })
    }
}

/// The candidate's full bundle: one nonce, one request per attestor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestBundle {
    pub pk_candidate: String,
    pub nonce: String,
    pub requests: Vec<RequestFile>,
}

/// One attestor attestation, wire format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationFile {
    pub pk_attestor: String,
    pub pk_candidate: String,
    pub nonce: String,
    pub sig: String,
}

impl AttestationFile {
    pub fn from_core(a: &VouchAttestation) -> AttestationFile {
        AttestationFile {
            pk_attestor: hex::encode(a.pk_attestor),
            pk_candidate: hex::encode(a.pk_candidate),
            nonce: hex::encode(a.nonce),
            sig: hex::encode(a.sig),
        }
    }

    pub fn to_core(&self) -> Result<VouchAttestation> {
        Ok(VouchAttestation {
            pk_attestor: super::parse_hex32(&self.pk_attestor, "pk_attestor")?,
            pk_candidate: super::parse_hex32(&self.pk_candidate, "pk_candidate")?,
            nonce: super::parse_hex32(&self.nonce, "nonce")?,
            sig: super::parse_sig64(&self.sig)?,
        })
    }
}

pub fn run(args: &VouchArgs, ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        VouchArgs::VouchRequest { attestors, out } => {
            if attestors.len() > erebusid_core::constants::VOUCH_CANDIDATES {
                return Err(ErebusIdError::Usage(format!(
                    "at most {} candidate attestors (§4.2, 3-of-5)",
                    erebusid_core::constants::VOUCH_CANDIDATES
                )));
            }
            let mut sk_master = super::parse_sk32(&read_secret_hex(ctx)?)?;
            let master = erebusid_core::keys::MasterKey::from_seed(&sk_master);
            sk_master.zeroize();
            let nonce = super::random_nonce();
            let mut requests = Vec::new();
            for pk in attestors {
                let pk_attestor = super::parse_hex32(pk, "attestor public key")?;
                // Bound to exactly one attestor key and one nonce (§4.2).
                let request = VouchRequest::build(&master, &pk_attestor, &nonce);
                requests.push(RequestFile::from_core(&request));
            }
            let bundle = RequestBundle {
                pk_candidate: hex::encode(master.pk()),
                nonce: hex::encode(nonce),
                requests,
            };
            if let Some(path) = out {
                let json = serde_json::to_string_pretty(&bundle).map_err(super::internal)?;
                std::fs::write(path, json)
                    .map_err(|e| ErebusIdError::Internal(format!("cannot write bundle: {e}")))?;
                return Ok(serde_json::json!({
                    "written": path.display().to_string(),
                    "attestors": bundle.requests.len(),
                    "nonce": bundle.nonce,
                }));
            }
            serde_json::to_value(&bundle).map_err(super::internal)
        }
        VouchArgs::Vouch { request } => {
            let master = ctx.load_master_key()?;
            let file: RequestFile = serde_json::from_str(&read_file(request)?)
                .map_err(|e| ErebusIdError::Usage(format!("request file: {e}")))?;
            let req = file.to_core()?;
            // Rejects misaddressed requests (KeyError) and bad candidate
            // signatures (ProofFailure) — exit 2 per the taxonomy.
            let att = VouchAttestation::issue(&master, &req)?;
            serde_json::to_value(AttestationFile::from_core(&att)).map_err(super::internal)
        }
        VouchArgs::VerifyVouching {
            request,
            attestations,
        } => {
            if attestations.len() > erebusid_core::constants::VOUCH_CANDIDATES {
                return Err(ErebusIdError::Usage(format!(
                    "at most {} attestations may be submitted (§4.2)",
                    erebusid_core::constants::VOUCH_CANDIDATES
                )));
            }
            let req_file: RequestFile =
                serde_json::from_str(&read_file(request)?)
                    .map_err(|e| ErebusIdError::Usage(format!("request file: {e}")))?;
            let req = req_file.to_core()?;
            let mut atts = Vec::new();
            for path in attestations {
                let a: AttestationFile =
                    serde_json::from_str(&read_file(path)?).map_err(|e| {
                        ErebusIdError::Usage(format!("attestation file {}: {e}", path.display()))
                    })?;
                atts.push(a.to_core()?);
            }
            // WeightBelowThreshold (exit 2) if fewer than 3 distinct valid
            // attestors signed for exactly this (pk_candidate, nonce).
            erebusid_core::vouch::check_vouch_threshold(&req, &atts)?;
            Ok(serde_json::json!({
                "pk_candidate": req_file.pk_candidate,
                "nonce": req_file.nonce,
                "attestations_submitted": atts.len(),
                "threshold": erebusid_core::constants::VOUCH_THRESHOLD,
                "passed": true,
            }))
        }
    }
}

fn read_file(path: &std::path::Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| {
        ErebusIdError::Usage(format!("cannot read {}: {e}", path.display()))
    })
}

fn read_secret_hex(ctx: &Ctx) -> Result<String> {
    if let Some(path) = &ctx.key_file {
        return std::fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| {
                ErebusIdError::Usage(format!("cannot read key file {}: {e}", path.display()))
            });
    }
    std::env::var("EREBUSID_KEY").map_err(|_| {
        ErebusIdError::Usage(
            "no key material: pass --key-file or set EREBUSID_KEY \
             (the master key is never accepted on the command line, §10.4)"
                .to_string(),
        )
    })
}
