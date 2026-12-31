//! Command implementations and the shared execution context.
//!
//! Every command returns a `serde_json::Value` that the dispatcher prints:
//! pretty JSON under `--json`, human key/value text otherwise. All file
//! formats use lower-case hex strings for keys, signatures and digests —
//! the canonical JSON encoding of `spec/identity.md`.

pub mod accumulator;
pub mod audit;
pub mod commit;
pub mod genesis;
pub mod governance;
#[cfg(feature = "hw")]
pub mod hw;
pub mod init;
pub mod keys;
#[cfg(feature = "net")]
pub mod net;
pub mod rotation;
pub mod sign;
pub mod vouch;
pub mod wot;

use std::path::PathBuf;

use erebusid_core::error::{ErebusIdError, Result};
use erebusid_core::keys::MasterKey;
use zeroize::{Zeroize, Zeroizing};

/// Per-invocation context assembled from the global CLI flags.
pub struct Ctx {
    /// `--json` — canonical JSON output.
    pub json: bool,
    /// `--key-file` — the master key file (env fallback: `EREBUSID_KEY`).
    pub key_file: Option<PathBuf>,
}

impl Ctx {
    /// Print the command result: JSON under `--json`, human text otherwise.
    pub fn emit(&self, value: &serde_json::Value) -> Result<()> {
        if self.json {
            println!("{}", serde_json::to_string_pretty(value).map_err(internal)?);
        } else {
            human_print("", value);
        }
        Ok(())
    }

    /// Load the holder's master key (§10.4).
    ///
    /// Sources, in order: `--key-file FILE`, then the `EREBUSID_KEY`
    /// environment variable. The key is 32 bytes as 64 hex characters and is
    /// **never** accepted on argv (process listings and shell history leak).
    pub fn load_master_key(&self) -> Result<MasterKey> {
        // EIP-0003 hardening: the hex copy is Zeroized on drop — a String
        // holding the master key used to be dropped un-scrubbed, leaving
        // the seed readable in freed heap pages.
        let hex_sk = match &self.key_file {
            Some(path) => Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
                ErebusIdError::Usage(format!("cannot read key file {}: {e}", path.display()))
            })?),
            None => {
                // The env fallback is readable via /proc/<pid>/environ by
                // any same-user process — warn so operators prefer
                // --key-file (the key itself is still never on argv).
                eprintln!(
                    "[warn] EREBUSID_KEY is read from the process environment \
                     (visible in /proc/<pid>/environ); prefer --key-file, §10.4"
                );
                Zeroizing::new(std::env::var("EREBUSID_KEY").map_err(|_| {
                    ErebusIdError::Usage(
                        "no key material: pass --key-file or set EREBUSID_KEY \
                         (the master key is never accepted on the command line, §10.4)"
                            .to_string(),
                    )
                })?)
            }
        };
        let sk = parse_sk32(&hex_sk)?;
        let mk = MasterKey::from_seed(&sk);
        let mut sk = sk;
        sk.zeroize();
        Ok(mk)
    }
}

// ---------------------------------------------------------------------------
// Shared parsing / output helpers
// ---------------------------------------------------------------------------

/// Internal-error wrapper for serde_json failures (exit 4 per the taxonomy).
pub fn internal<E: std::fmt::Display>(e: E) -> ErebusIdError {
    ErebusIdError::Internal(e.to_string())
}

/// Decode a 32-byte value (public key, nullifier, digest …) from hex.
pub fn parse_hex32(s: &str, what: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(strip_hex_prefix(s))
        .map_err(|e| ErebusIdError::Usage(format!("{what}: invalid hex: {e}")))?;
    if raw.len() != 32 {
        return Err(ErebusIdError::Usage(format!(
            "{what}: expected 32 bytes (64 hex chars), got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Decode a master/context secret key from hex (32 bytes).
pub fn parse_sk32(s: &str) -> Result<[u8; 32]> {
    parse_hex32(s, "secret key")
}

/// Decode a 64-byte Ed25519 signature from hex.
pub fn parse_sig64(s: &str) -> Result<[u8; 64]> {
    let raw = hex::decode(strip_hex_prefix(s))
        .map_err(|e| ErebusIdError::Usage(format!("signature: invalid hex: {e}")))?;
    if raw.len() != 64 {
        return Err(ErebusIdError::Usage(format!(
            "signature: expected 64 bytes (128 hex chars), got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Strip an optional leading `0x` from a hex string.
pub fn strip_hex_prefix(s: &str) -> &str {
    s.trim().strip_prefix("0x").unwrap_or(s.trim())
}

/// A fresh 32-byte CSPRNG nonce (Algorithm 4.2: `nonce ← random(32)`).
pub fn random_nonce() -> [u8; 32] {
    use rand_core::RngCore;
    let mut nonce = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Unix time now (seconds) — the holder's audit/signing moment.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Load an [`AttestationGraph`] replica from JSON:
/// `{ "genesis": ["<hex>", …], "attestations": [{"attestor": "<hex>",
/// "candidate": "<hex>", "nonce": "<hex>"}] }`. `None` → empty graph.
pub fn load_graph(
    path: Option<&std::path::PathBuf>,
) -> Result<erebusid_core::wot::AttestationGraph> {
    #[derive(serde::Deserialize)]
    struct AttFile {
        attestor: String,
        candidate: String,
        #[serde(default)]
        nonce: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct GraphFile {
        #[serde(default)]
        genesis: Vec<String>,
        #[serde(default)]
        attestations: Vec<AttFile>,
    }
    let mut graph = erebusid_core::wot::AttestationGraph::new();
    let Some(path) = path else {
        return Ok(graph);
    };
    let text = std::fs::read_to_string(path)
        .map_err(|e| ErebusIdError::Usage(format!("cannot read {}: {e}", path.display())))?;
    let file: GraphFile = serde_json::from_str(&text)
        .map_err(|e| ErebusIdError::Usage(format!("graph file: {e}")))?;
    for g in &file.genesis {
        graph.add_genesis(&parse_hex32(g, "genesis key")?);
    }
    for a in &file.attestations {
        let nonce = match &a.nonce {
            Some(n) => parse_hex32(n, "attestation nonce")?,
            None => [0u8; 32],
        };
        graph
            .add_attestation(erebusid_core::wot::Attestation {
                attestor: parse_hex32(&a.attestor, "attestor")?,
                candidate: parse_hex32(&a.candidate, "candidate")?,
                nonce,
            })
            .map_err(|e| ErebusIdError::Usage(format!("graph: {e}")))?;
    }
    Ok(graph)
}

/// Human-mode printer: `key: value` per top-level field of an object,
/// nested values as inline JSON. Arrays print one entry per line.
fn human_print(prefix: &str, value: &serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match v {
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        human_print(&key, v)
                    }
                    _ => println!("{key}: {v}"),
                }
            }
        }
        serde_json::Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                let key = format!("{prefix}[{i}]");
                match v {
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        human_print(&key, v)
                    }
                    _ => println!("{key}: {v}"),
                }
            }
        }
        other => println!("{prefix}: {other}"),
    }
}
