//! `hw` — §11.1 hardware wallets: the Ledger via standard APIs (the only
//! vendor integration this reference implementation ships, end to end).
//!
//! **Cold storage of master keys only.** The master key never leaves the
//! device; the messages sent over the wire are the SAME canonical,
//! context-key-derived messages the software path signs (vouch, rotation,
//! governance, …), and context keys are derived on-device along the
//! derivation path.
//!
//! This CLI performs **no device I/O and no fake signing**: it encodes the
//! Ledger APDU request frame and either (a) prints it for the platform
//! transport to send, or (b) decodes a raw device response supplied with
//! `--response-hex` (e.g. captured from `ledgerctl`, OS HID, or WebHID).
//! The injection-point design (`LedgerTransport`'s exchange closure) is
//! documented in `erebusid_core::hw`.

use super::Ctx;

use clap::Subcommand;
use erebusid_core::error::{ErebusIdError, Result};
#[cfg(test)]
use erebusid_core::hw::parse_response_apdu;
use erebusid_core::hw::{encode_get_public_key, encode_sign, HardwareWallet, LedgerTransport};

#[derive(Subcommand, Debug)]
pub enum HwArgs {
    /// Derive a context-key public key on the Ledger (INS 0x02).
    LedgerPubkey {
        /// BIP32 path, e.g. `m/44'/501'/0'/0'/0'` (exactly 5 indices).
        #[arg(long)]
        path: String,
        /// Raw device response (hex, payload ‖ SW) from the platform
        /// transport; omit to print the request frame instead.
        #[arg(long, value_name = "HEX")]
        response: Option<String>,
    },
    /// Sign a canonical protocol message on the Ledger (INS 0x03).
    LedgerSign {
        /// BIP32 path of the context key, e.g. `m/44'/501'/0'/0'/0'`.
        #[arg(long)]
        path: String,
        /// File holding the exact canonical message bytes to sign.
        #[arg(long, value_name = "FILE")]
        message_file: std::path::PathBuf,
        /// Raw device response (hex); omit to print the request frame.
        #[arg(long, value_name = "HEX")]
        response: Option<String>,
    },
}

/// Parse a BIP32 path string `m/44'/501'/0'/0'/0'` into indices
/// (`'`/`h` = hardened). Hardening offsets are applied by the core encoder.
pub fn parse_bip32_path(s: &str) -> Result<Vec<u32>> {
    let body = s
        .trim()
        .strip_prefix("m/")
        .ok_or_else(|| ErebusIdError::Usage(format!("hw: path must start with 'm/', got {s:?}")))?;
    body.split('/')
        .map(|seg| {
            let (num, hardened) = match seg.strip_suffix(['\'', 'h', 'H']) {
                Some(n) => (n, true),
                None => (seg, false),
            };
            let idx: u32 = num
                .parse()
                .map_err(|_| ErebusIdError::Usage(format!("hw: bad path index {seg:?}")))?;
            if hardened && idx >= 0x8000_0000 {
                return Err(ErebusIdError::Usage(format!(
                    "hw: index {seg:?} already ≥ 0x80000000"
                )));
            }
            if hardened && idx < 0x8000_0000 {
                Ok(idx | 0x8000_0000)
            } else {
                Ok(idx)
            }
        })
        .collect()
}

/// Parse one injected device response through the core status-word parser
/// (`None` = no response supplied — the caller prints the request frame).
#[cfg(test)]
fn run_apdu(_apdu: &[u8], response: &Option<String>, expected_len: usize) -> Result<Vec<u8>> {
    // No platform transport is bundled (§11.1): the request frame is
    // printed by the callers; `_apdu` is only re-affirmed as unused here.
    match response {
        Some(hex_resp) => {
            let raw = hex::decode(super::strip_hex_prefix(hex_resp))
                .map_err(|e| ErebusIdError::Usage(format!("response: invalid hex: {e}")))?;
            parse_response_apdu(&raw, expected_len)
        }
        None => Ok(Vec::new()),
    }
}

pub fn run(args: &HwArgs, _ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        HwArgs::LedgerPubkey { path, response } => {
            let indices = parse_bip32_path(path)?;
            let apdu = encode_get_public_key(&indices)?;
            let request = hex::encode(&apdu);
            match response {
                Some(hex_resp) => {
                    let raw = hex::decode(super::strip_hex_prefix(hex_resp))
                        .map_err(|e| ErebusIdError::Usage(format!("response: invalid hex: {e}")))?;
                    let mut device = LedgerTransport::new(Box::new(move |_| Ok(raw.clone())));
                    let pk = HardwareWallet::get_public_key(&mut device, &indices)?;
                    Ok(serde_json::json!({
                        "path": path,
                        "pk": hex::encode(pk),
                        "request_apdu": request,
                        "note": "the master key never leaves the device (§11.1); this pk is the \
                                 on-device-derived context key"
                    }))
                }
                None => Ok(serde_json::json!({
                    "path": path,
                    "request_apdu": request,
                    "note": "send these bytes over your platform transport (ledgerctl / OS HID / \
                             WebHID), then pass the raw response with --response-hex; the device \
                             I/O closure is the §11.1 injection point and is not bundled here"
                })),
            }
        }
        HwArgs::LedgerSign {
            path,
            message_file,
            response,
        } => {
            let indices = parse_bip32_path(path)?;
            let msg = std::fs::read(message_file).map_err(|e| {
                ErebusIdError::Usage(format!("cannot read {}: {e}", message_file.display()))
            })?;
            let apdu = encode_sign(&indices, &msg)?;
            let request = hex::encode(&apdu);
            match response {
                Some(hex_resp) => {
                    let raw = hex::decode(super::strip_hex_prefix(hex_resp))
                        .map_err(|e| ErebusIdError::Usage(format!("response: invalid hex: {e}")))?;
                    let mut device = LedgerTransport::new(Box::new(move |_| Ok(raw.clone())));
                    let sigma = HardwareWallet::sign_ed25519(&mut device, &indices, &msg)?;
                    Ok(serde_json::json!({
                        "path": path,
                        "sigma": hex::encode(sigma),
                        "request_apdu": request,
                        "note": "the signature is over the SAME canonical software-path message \
                                 (context-key derived); the master key stayed on the device"
                    }))
                }
                None => Ok(serde_json::json!({
                    "path": path,
                    "request_apdu": request,
                    "note": "single-frame SIGN (path ‖ message); messages too long for one APDU \
                             need the host-side chunking integration point"
                })),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip32_path_parsing() {
        assert_eq!(
            parse_bip32_path("m/44'/501'/0'/0'/0'").unwrap(),
            vec![
                0x8000_002C,
                0x8000_01F5,
                0x8000_0000,
                0x8000_0000,
                0x8000_0000
            ]
        );
        assert!(parse_bip32_path("44'/501'/0'/0'/0'").is_err()); // no m/
        assert!(parse_bip32_path("m/44'/x'/0'/0'/0'").is_err());
        assert!(parse_bip32_path("m/44'/501'").is_ok()); // short path: core rejects length
    }

    #[test]
    fn run_apdu_helper_is_trivially_safe() {
        // The helper exists to keep the flag plumbing honest: it either
        // parses the injected response or (no response) yields unit.
        assert!(run_apdu(&[0xE0, 0x02, 0x00, 0x00, 0x00], &None, 32).is_ok());
        assert!(run_apdu(&[], &Some("deadbeef".into()), 32).is_err());
    }
}
