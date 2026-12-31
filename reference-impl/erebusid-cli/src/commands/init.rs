//! `init` — Algorithm 4.1, identity generation.
//!
//! ```text
//! 1.  sk_master ← random(32)
//! 2.  pk_master ← Ed25519_public(sk_master)
//! 3.  pq_blob   ← HybridKEM_Encapsulate(pk_master)   // §10.3 integration point
//! 4.  identity  ← { pk_master, pq_blob, version: 2, id_commit }
//! 5.  sk_master is stored ONLY by the holder (cold storage, §11)
//! ```
//!
//! The key file is written with `0600` permissions and contains the 32-byte
//! master secret as 64 hex characters — nothing else, so there is nothing to
//! leak. The command always prints the cold-storage warning (§11: hardware
//! wallets / offline storage); the master key must never live on a networked
//! disk in production.

use super::Ctx;

use clap::Args;
use erebusid_core::error::{ErebusIdError, Result};
use erebusid_core::keys::Identity;
use zeroize::Zeroize;

#[derive(Args, Debug)]
pub struct InitArgs {
    /// Where to write the master key file (32-byte hex, permissions 0600).
    #[arg(long, value_name = "FILE", default_value = "erebusid-master.key")]
    pub key_file: std::path::PathBuf,
}

pub fn run(args: &InitArgs, _ctx: &Ctx) -> Result<serde_json::Value> {
    // Step 1 — sk_master ← random(32) (CSPRNG; rand_core with getrandom).
    let mut sk_master = super::random_nonce();

    // Steps 2–4 — key hierarchy and identity object, from erebusid-core.
    // (The key file must hold THIS generated seed, so the identity object
    // is assembled from the Algorithm 4.1 fields over our own step-1 key;
    // `keys::enroll()` generates internally and is used when the CLI does
    // not need to persist the seed itself.)
    let master = erebusid_core::keys::MasterKey::from_seed(&sk_master);
    let identity = Identity {
        pk_master: master.pk(),
        pq_blob: None, // §10.3 integration point; never faked
        version: 2,
        // EIP-0003 §1: the enrollment record carries the identity's
        // public ZK commitment (1:1 with this master key).
        id_commit: erebusid_core::keys::id_commit_be32(&sk_master),
    };

    // Step 5 — the key file, holder-only, permissions 0600.
    let key_hex = hex::encode(sk_master);
    sk_master.zeroize();
    write_key_file(&args.key_file, &key_hex)?;

    // The identity object is public and contains nothing linkable (§4.1):
    // it is not registered anywhere central; it becomes meaningful only
    // when attestations point to it.
    Ok(serde_json::json!({
        "pk_master": hex::encode(identity.pk_master),
        "identity_version": identity.version,
        "id_commit": hex::encode(identity.id_commit),
        "pq_envelope_present": identity.pq_blob.is_some(),
        "key_file": args.key_file.display().to_string(),
        "warning": COLD_STORAGE_WARNING,
    }))
}

/// The cold-storage warning printed on every `init` (§4.1 step 5, §11).
pub const COLD_STORAGE_WARNING: &str = "Store this master key OFFLINE (hardware wallet or \
air-gapped cold storage, §11). Whoever holds these 32 bytes holds the identity. The file \
must never reside on a networked machine.";

fn write_key_file(path: &std::path::Path, key_hex: &str) -> Result<()> {
    use std::io::Write;
    if path.exists() {
        return Err(ErebusIdError::Usage(format!(
            "refusing to overwrite existing key file {}",
            path.display()
        )));
    }
    // 0600 — only the holder reads this file, ever (§10.4).
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    };
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path);
    let mut file = file.map_err(|e| {
        ErebusIdError::Internal(format!("cannot create key file {}: {e}", path.display()))
    })?;
    file.write_all(key_hex.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .map_err(|e| {
            ErebusIdError::Internal(format!("cannot write key file {}: {e}", path.display()))
        })?;

    // Human-mode reminder to stderr (JSON output carries the `warning` field).
    if !std::env::args().any(|a| a == "--json") {
        eprintln!("\u{26a0}  {COLD_STORAGE_WARNING}");
    }
    Ok(())
}
