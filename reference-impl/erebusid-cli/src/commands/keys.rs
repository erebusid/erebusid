//! `keys` — context-key and nullifier derivation (§3.3 / §3.6 / Appendix B.1).
//!
//! Both derivations are pure functions of `(sk_master, ctx)` and are
//! pinned by the published vectors A.1/A.2; the actual mathematics lives in
//! `erebusid-core` (`keys::context_key`, `nullifier::nullifier`) — the CLI
//! only orchestrates and formats. The raw seed is read from `--key-file` /
//! `EREBUSID_KEY` (never argv, §10.4) and zeroized immediately after use.

use erebusid_core::error::ErebusIdError;

use super::Ctx;

use clap::Subcommand;
use erebusid_core::error::Result;
use zeroize::Zeroize;

#[derive(Subcommand, Debug)]
pub enum KeysArgs {
    /// Derive the context key `sk_ctx` for a context (§3.6). SENSITIVE:
    /// the output signs and derives nullifiers for this context.
    ContextKey {
        /// Context string, e.g. `erebus:voting:2027-fr`.
        #[arg(long)]
        ctx: String,
        /// Write the key to this NEW file (0600) instead of stdout
        /// (EIP-0003 hardening — stdout lands in scrollback and logs).
        #[arg(long, value_name = "FILE")]
        out: Option<std::path::PathBuf>,
    },
    /// Derive the nullifier for a context (§3.3). Safe to publish: the
    /// registry stores nothing but these hashes.
    Nullifier {
        /// Context string, e.g. `erebus:voting:2027-fr`.
        #[arg(long)]
        ctx: String,
    },
}

pub fn run(args: &KeysArgs, ctx: &Ctx) -> Result<serde_json::Value> {
    let hex_sk = read_secret_hex(ctx)?;
    let mut sk_master = super::parse_sk32(&hex_sk)?;

    let out = match args {
        KeysArgs::ContextKey {
            ctx: context,
            out: out_file,
        } => {
            // HKDF-SHA3-256(ikm = sk_master, salt = "erebus:key", info = ctx)
            let sk_ctx = erebusid_core::keys::context_key(&sk_master, context);
            let payload = serde_json::json!({
                "context": context,
                "sk_ctx": hex::encode(sk_ctx),
            });
            // EIP-0003 hardening: sk_ctx is a full signing key for the
            // context — offer --out FILE (0600) instead of stdout, which
            // lands in terminal scrollback, pipes and CI logs.
            if let Some(path) = out_file {
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .map_err(|e| {
                        ErebusIdError::Usage(format!(
                            "cannot create {} (refusing to overwrite): {e}",
                            path.display()
                        ))
                    })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| {
                            ErebusIdError::Internal(format!("chmod {}: {e}", path.display()))
                        })?;
                }
                writeln!(f, "{payload}").map_err(|e| {
                    ErebusIdError::Internal(format!("write {}: {e}", path.display()))
                })?;
                return Ok(serde_json::json!({
                    "context": context,
                    "written": path.display().to_string(),
                    "note": "context key written with 0600 permissions",
                }));
            }
            eprintln!("[warn] printing a context key to stdout (use --out FILE, §10.4)");
            payload
        }
        KeysArgs::Nullifier { ctx: context } => {
            // SHA3-256(sk_ctx ‖ "erebus:nullifier" ‖ ctx) — Appendix B.1.
            let null = erebusid_core::nullifier::nullifier(&sk_master, context);
            serde_json::json!({
                "context": context,
                "nullifier": hex::encode(null),
            })
        }
    };
    sk_master.zeroize();
    Ok(out)
}

/// Read the key material as a hex string (from `--key-file` or
/// `EREBUSID_KEY`); the byte form is needed for the HKDF/SHA3 recipes of
/// Appendix B.1 and is zeroized by the caller right after use.
fn read_secret_hex(ctx: &Ctx) -> Result<String> {
    if let Some(path) = &ctx.key_file {
        return std::fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| {
                erebusid_core::error::ErebusIdError::Usage(format!(
                    "cannot read key file {}: {e}",
                    path.display()
                ))
            });
    }
    std::env::var("EREBUSID_KEY").map_err(|_| {
        erebusid_core::error::ErebusIdError::Usage(
            "no key material: pass --key-file or set EREBUSID_KEY \
             (the master key is never accepted on the command line, §10.4)"
                .to_string(),
        )
    })
}
