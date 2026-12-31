//! `sign` — Ed25519 signatures under context keys (§3.2 / §3.6).
//!
//! The holder signs with the *context key* of a context, never with the
//! master key (§3.6: "compromise of a context key never exposes the
//! master"). The context key is derived by `erebusid-core::keys::context_key`
//! and used as an Ed25519 seed through the core `MasterKey` wrapper, so no
//! signing code exists outside `erebusid-core`. Every derivation is pinned
//! by the published signature vector in `keys.json` (A.1).

use super::Ctx;

use clap::Subcommand;
use erebusid_core::error::{ErebusIdError, Result};
use zeroize::Zeroize;

#[derive(Subcommand, Debug)]
pub enum SignArgs {
    /// Sign a message with the context key of `--ctx` (§3.2).
    Sign {
        /// Context string whose context key signs the message.
        #[arg(long)]
        ctx: String,
        /// Message to sign (UTF-8, signed byte-exact).
        #[arg(long, value_name = "TEXT")]
        message: String,
    },
    /// Verify an Ed25519 signature over a message under a public key.
    Verify {
        /// Signer's public key, 32-byte hex.
        #[arg(long, value_name = "HEX")]
        pk: String,
        /// Message (UTF-8, verified byte-exact).
        #[arg(long, value_name = "TEXT")]
        message: String,
        /// Signature, 64-byte hex (canonical JSON form).
        #[arg(long, value_name = "HEX")]
        sig: String,
    },
}

pub fn run(args: &SignArgs, ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        SignArgs::Sign {
            ctx: context,
            message,
        } => {
            let mut sk_master = super::parse_sk32(&read_secret_hex(ctx)?)?;
            // Context-key derivation (§3.6) — the message is signed by
            // sk_ctx = HKDF-SHA3-256(sk_master, "erebus:key", ctx).
            let sk_ctx = erebusid_core::keys::context_key(&sk_master, context);
            sk_master.zeroize();
            let signer = erebusid_core::keys::MasterKey::from_seed(&sk_ctx);
            let mut sk_ctx = sk_ctx;
            sk_ctx.zeroize();
            let sigma = signer.sign(message.as_bytes());
            Ok(serde_json::json!({
                "context": context,
                "pk": hex::encode(signer.pk()),
                "message": message,
                "sig": hex::encode(sigma),
            }))
        }
        SignArgs::Verify { pk, message, sig } => {
            let pk_bytes = super::parse_hex32(pk, "public key")?;
            let sig_bytes = super::parse_sig64(sig)?;
            let valid =
                erebusid_core::keys::verify_ed25519(&pk_bytes, message.as_bytes(), &sig_bytes);
            Ok(serde_json::json!({
                "pk": pk.trim().to_lowercase(),
                "message": message,
                "valid": valid,
            }))
        }
    }
}

/// Read the raw seed hex from `--key-file` / `EREBUSID_KEY` (never argv).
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
