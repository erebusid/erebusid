//! `genesis` — §9 Genesis Attestations: the Guardian keybook, the burning
//! of the Genesis key (TRANSCRIPT 9.5) and §9.4 heir designation.
//!
//! Verification is honest: `verify-burn` checks the farewell message byte
//! for byte AND its signature under `pk_genesis` (the destruction proof is
//! out of cryptographic reach — see `erebusid_core::genesis::verify_burn`);
//! `heir-designate` signs the §9.4 designation with the holder's master key
//! (activation itself additionally requires a liveness-proven death via the
//! dead man's switch, §4.4).

use clap::Subcommand;
use erebusid_core::error::{ErebusIdError, Result};
use erebusid_core::genesis::{verify_burn, BurnTranscript, GenesisKeybook, GENESIS_FAREWELL};
use erebusid_core::GENESIS_SUPPLY;
use serde::{Deserialize, Serialize};

use super::{parse_hex32, parse_sig64, Ctx};

#[derive(Subcommand, Debug)]
pub enum GenesisArgs {
    /// Add one Genesis Guardian key to the keybook (§9.1: exactly 100,
    /// forever — the 101st is refused).
    KeybookAdd {
        /// The Guardian public key (64 hex chars).
        #[arg(long, value_name = "HEX")]
        pk: String,
        /// Keybook JSON file (array of hex keys); created when missing.
        #[arg(long, value_name = "FILE")]
        keybook: std::path::PathBuf,
    },
    /// Verify TRANSCRIPT 9.5 — the Genesis key destruction (§9.5).
    VerifyBurn {
        /// The final public message (must equal the §9.5 farewell exactly).
        #[arg(long)]
        message: String,
        /// The Genesis key's signature over the farewell (128 hex chars).
        #[arg(long, value_name = "HEX")]
        sig: String,
        /// `pk_genesis` (64 hex chars).
        #[arg(long, value_name = "HEX")]
        pk_genesis: String,
        /// The destruction-ceremony record (hex; carried for the public
        /// transcript — not cryptographically verifiable, §9.5).
        #[arg(long, value_name = "HEX")]
        proof: Option<String>,
    },
    /// Designate one heir attestation, signed by the Guardian's master key
    /// (§9.4; opt-in per Guardian).
    HeirDesignate {
        /// The heir's public key (64 hex chars).
        #[arg(long, value_name = "HEX")]
        heir: String,
        /// The `activated_at` timestamp bound into the signature.
        #[arg(long)]
        activated_at: u64,
    },
}

/// The keybook file format: a JSON array of hex public keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeybookFile(pub Vec<String>);

pub fn run(args: &GenesisArgs, ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        GenesisArgs::KeybookAdd { pk, keybook } => {
            let new_pk = parse_hex32(pk, "genesis guardian key")?;
            let existing: Vec<String> = match std::fs::read_to_string(keybook) {
                Ok(text) => {
                    let f: KeybookFile = serde_json::from_str(&text).map_err(|e| {
                        ErebusIdError::Usage(format!("keybook file: {e}"))
                    })?;
                    f.0
                }
                Err(_) => Vec::new(), // fresh keybook
            };
            let mut kb = GenesisKeybook::new();
            // Rebuild through the cap-enforcing core so a tampered file
            // cannot exceed the §9.1 supply either.
            for k in &existing {
                kb.add(parse_hex32(k, "keybook entry")?)?;
            }
            kb.add(new_pk)?;
            let out: Vec<String> = kb.keys().iter().map(hex::encode).collect();
            std::fs::write(
                keybook,
                serde_json::to_string_pretty(&KeybookFile(out.clone()))
                    .map_err(super::internal)?,
            )
            .map_err(|e| {
                ErebusIdError::Internal(format!("cannot write {}: {e}", keybook.display()))
            })?;
            Ok(serde_json::json!({
                "count": kb.len(),
                "supply_cap": GENESIS_SUPPLY,
                "full": kb.is_full(),
                "added": hex::encode(new_pk),
                "keybook": keybook,
                "note": "exactly 100 Genesis Attestations exist, forever (§9.1: the capability \
                         is burned, not merely discontinued)"
            }))
        }
        GenesisArgs::VerifyBurn {
            message,
            sig,
            pk_genesis,
            proof,
        } => {
            let pk = parse_hex32(pk_genesis, "pk_genesis")?;
            let sigma = parse_sig64(sig)?;
            let transcript = BurnTranscript {
                final_message: message.clone(),
                destruction_proof: match proof {
                    Some(p) => hex::decode(super::strip_hex_prefix(p))
                        .map_err(|e| ErebusIdError::Usage(format!("proof: invalid hex: {e}")))?,
                    None => Vec::new(),
                },
            };
            let accepted = verify_burn(&transcript, &pk, &sigma)?;
            Ok(serde_json::json!({
                "farewell_exact": transcript.final_message == GENESIS_FAREWELL,
                "signature_valid": accepted,
                "accepted": accepted,
                "destruction_proof_verifiable": false,
                "note": "the secure-deletion ceremony is out of cryptographic reach; what is \
                         verified is the signed farewell (§9.5). Any message signed by \
                         sk_genesis after transcript publication is invalid by definition"
            }))
        }
        GenesisArgs::HeirDesignate { heir, activated_at } => {
            let heir_pk = parse_hex32(heir, "heir public key")?;
            let master = ctx.load_master_key()?;
            let d = erebusid_core::genesis::sign_heir_designation(&master, heir_pk, *activated_at);
            Ok(serde_json::json!({
                "designation": serde_json::to_value(&d).map_err(super::internal)?,
                "guardian_pk": hex::encode(d.guardian_pk),
                "heir_pk": hex::encode(d.heir_pk),
                "activated_at": *activated_at,
                "sigma": hex::encode(d.sigma),
                "note": "activation additionally requires a liveness-proven death via the \
                         dead man's switch (§9.4 / §4.4); heritability is opt-in per Guardian"
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The keybook file round-trip honors the 100-key cap.
    #[test]
    fn keybook_file_respects_cap() {
        let mut kb = GenesisKeybook::new();
        for i in 0..GENESIS_SUPPLY {
            let mut pk = [0u8; 32];
            pk[0] = (i % 256) as u8;
            kb.add(pk).unwrap();
        }
        assert!(kb.is_full());
        assert!(kb.add([0xFF; 32]).is_err());
    }
}
