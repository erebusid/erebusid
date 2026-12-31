//! §11.1 — hardware wallets: "Ledger / Trezor via standard APIs — cold
//! storage of master keys."
//!
//! The design discipline (§11.1 / §3.6):
//!
//! * **The master key never leaves the device.** Messages sent over the
//!   wire are the *same canonical messages as the software path* (the
//!   context-key derived ones — vouch, rotation, governance, …); the device
//!   signs them under the derived context key.
//! * **Context keys are derived on-device when supported** (the Ledger
//!   Ed25519 app derives along a BIP32-Ed25519 path); otherwise the host
//!   requests each path's public key via `GET_PUBLIC_KEY` and treats the
//!   device as the sole holder of the derived keys.
//! * **No device I/O in this crate.** [`LedgerTransport`] owns an exchange
//!   closure (`Box<dyn Fn(&[u8]) -> Result<Vec<u8>, ErebusIdError>>`) that
//!   the *platform host* provides — the "standard APIs" of §11.1 (HID via
//!   the OS, ledgerctl, browser WebHID, …). This crate implements only the
//!   protocol encoders (APDU framing) and the injection point; there is no
//!   hidapi dependency and no fake signer.
//! * [`TrezorBridgeClient`] is an honest skeleton of the Trezor Bridge
//!   HTTP API (POST `http://127.0.0.1:21324/enumerate`, then
//!   `acquire`/`call` with raw protobuf bytes). Every operation returns an
//!   explicit TODO error — no fake responses, no invented transport.

use crate::error::{ErebusIdError, Result};

// ---------------------------------------------------------------------------
// The device abstraction (§11.1)
// ---------------------------------------------------------------------------

/// A hardware wallet able to hold the master key in cold storage and to
/// derive + use context keys per derivation path (§11.1 / §3.6).
pub trait HardwareWallet {
    /// Derive the Ed25519 public key at `path` (e.g. `&[44, 501, 0, 0, 0]`
    /// for a context key). The private key never leaves the device.
    fn get_public_key(&mut self, path: &[u32]) -> Result<[u8; 32]>;

    /// Sign `msg` with the Ed25519 key at `path`. `msg` is the SAME
    /// canonical message the software path would sign (domain-separated by
    /// the caller — vouch / rotation / governance tags, §3.6, B.3, §8.2).
    fn sign_ed25519(&mut self, path: &[u32], msg: &[u8]) -> Result<[u8; 64]>;
}

// ---------------------------------------------------------------------------
// Ledger APDU encoding (Ledger Ed25519 app wire format)
// ---------------------------------------------------------------------------

/// Application class byte of the Ledger Ed25519 app.
pub const LEDGER_CLA: u8 = 0xE0;
/// `INS_GET_PUBLIC_KEY` (0x02) — P1 0x00 / P2 0x00.
pub const LEDGER_INS_GET_PUBLIC_KEY: u8 = 0x02;
/// `INS_SIGN` (0x03).
pub const LEDGER_INS_SIGN: u8 = 0x03;
/// P1/P2 = 0x00: single-frame request (no chunked signing in this encoder;
/// messages longer than one APDU are a host-side integration point).
pub const LEDGER_P1_SINGLE: u8 = 0x00;
pub const LEDGER_P2_SINGLE: u8 = 0x00;
/// The OK status word `0x9000`.
pub const LEDGER_SW_OK: u16 = 0x9000;
/// The derivation-path length this encoder accepts: a length byte `0x05`
/// followed by 4 bytes big-endian per index (1 + 4·5 = 21 bytes of path
/// data), every index hardened.
pub const LEDGER_PATH_LENGTH: usize = 5;

/// BIP32 hardening offset: `0x80000000`.
pub const HARDENED_OFFSET: u32 = 0x8000_0000;

/// Harden a derivation-path index (`0x80000000` offset).
pub fn hardened(index: u32) -> u32 {
    index | HARDENED_OFFSET
}

/// Encode the derivation path as the Ledger app carries it in APDU data:
/// length byte `0x05` + one big-endian u32 per index, each index hardened
/// with the `0x80000000` offset. Exactly [`LEDGER_PATH_LENGTH`] indices
/// (the standard Ed25519 path `m/44'/coin'/account'/x'/y'`).
pub fn encode_derivation_path(path: &[u32]) -> Result<Vec<u8>> {
    if path.len() != LEDGER_PATH_LENGTH {
        return Err(ErebusIdError::Usage(format!(
            "ledger: derivation path must be exactly {LEDGER_PATH_LENGTH} hardened indices, got {}",
            path.len()
        )));
    }
    let mut out = Vec::with_capacity(1 + 4 * path.len());
    out.push(path.len() as u8); // length byte 0x05
    for idx in path {
        out.extend_from_slice(&hardened(*idx).to_be_bytes());
    }
    Ok(out)
}

/// Parse a derivation path back (inverse of [`encode_derivation_path`]).
pub fn parse_derivation_path(encoded: &[u8]) -> Result<Vec<u32>> {
    if encoded.is_empty()
        || encoded[0] as usize != LEDGER_PATH_LENGTH
        || encoded.len() != 1 + 4 * LEDGER_PATH_LENGTH
    {
        return Err(ErebusIdError::Usage(
            "ledger: malformed path encoding (expected length byte 0x05 + 4·5 bytes)".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(LEDGER_PATH_LENGTH);
    for i in 0..LEDGER_PATH_LENGTH {
        let b = &encoded[1 + 4 * i..1 + 4 * (i + 1)];
        let raw = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        if raw & HARDENED_OFFSET == 0 {
            return Err(ErebusIdError::Usage(
                "ledger: path indices must be hardened (0x80000000 offset)".to_string(),
            ));
        }
        // The wire form carries the hardening bit (BIP32); the logical path
        // is the index without it — parse is the inverse of
        // [`encode_derivation_path`], which hardens the `m/44'/…` indices.
        out.push(raw & !HARDENED_OFFSET);
    }
    Ok(out)
}

/// Encode one APDU frame: `CLA ‖ INS ‖ P1 ‖ P2 ‖ Lc ‖ data`.
pub fn encode_apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<Vec<u8>> {
    if data.len() > 255 {
        return Err(ErebusIdError::Usage(format!(
            "ledger: APDU data of {} bytes exceeds the single-frame limit of 255 (chunked \
             signing is a host-side integration point)",
            data.len()
        )));
    }
    let mut apdu = Vec::with_capacity(5 + data.len());
    apdu.extend_from_slice(&[cla, ins, p1, p2, data.len() as u8]);
    apdu.extend_from_slice(data);
    Ok(apdu)
}

/// Parse a device response: payload ‖ SW(2, big-endian). Any status word
/// other than `0x9000` is a [`ErebusIdError::KeyError`] carrying the SW;
/// a payload of unexpected length is rejected too.
pub fn parse_response_apdu(raw: &[u8], expected_payload_len: usize) -> Result<Vec<u8>> {
    if raw.len() < 2 {
        return Err(ErebusIdError::KeyError(format!(
            "ledger: truncated response ({} bytes, no status word)",
            raw.len()
        )));
    }
    let (payload, sw_bytes) = raw.split_at(raw.len() - 2);
    let sw = u16::from_be_bytes([sw_bytes[0], sw_bytes[1]]);
    if sw != LEDGER_SW_OK {
        return Err(ErebusIdError::KeyError(format!(
            "ledger: device rejected the request with status word {sw:#06x}"
        )));
    }
    if payload.len() != expected_payload_len {
        return Err(ErebusIdError::KeyError(format!(
            "ledger: response payload is {} bytes, expected {expected_payload_len}",
            payload.len()
        )));
    }
    Ok(payload.to_vec())
}

/// Build the `GET_PUBLIC_KEY` (0x02) request for `path`.
pub fn encode_get_public_key(path: &[u32]) -> Result<Vec<u8>> {
    let data = encode_derivation_path(path)?;
    encode_apdu(
        LEDGER_CLA,
        LEDGER_INS_GET_PUBLIC_KEY,
        LEDGER_P1_SINGLE,
        LEDGER_P2_SINGLE,
        &data,
    )
}

/// Build the `SIGN` (0x03) request for `path` over `msg` (single frame:
/// `path_encoding ‖ msg`, ≤ 255 bytes of data — longer messages are the
/// host's chunking integration point).
pub fn encode_sign(path: &[u32], msg: &[u8]) -> Result<Vec<u8>> {
    let mut data = encode_derivation_path(path)?;
    if data.len() + msg.len() > 255 {
        return Err(ErebusIdError::Usage(
            "ledger: message too long for a single SIGN APDU (chunked signing is a \
             host-side integration point)"
                .to_string(),
        ));
    }
    data.extend_from_slice(msg);
    encode_apdu(
        LEDGER_CLA,
        LEDGER_INS_SIGN,
        LEDGER_P1_SINGLE,
        LEDGER_P2_SINGLE,
        &data,
    )
}

// ---------------------------------------------------------------------------
// LedgerTransport — the device I/O injection point
// ---------------------------------------------------------------------------

/// The exchange closure the **platform host** provides (§11.1 "Ledger /
/// Trezor via standard APIs"): takes one raw APDU request, returns the raw
/// response bytes. Implementations live in the host environment (OS HID,
/// `ledgerctl`, WebHID, a serial transport, …) — this crate deliberately
/// carries no device driver.
pub type ExchangeFn = dyn Fn(&[u8]) -> std::result::Result<Vec<u8>, ErebusIdError>;

/// A Ledger device reached through the injected exchange closure. Master
/// keys stay on the device; every signing request carries the derivation
/// path of the context key to use (§3.6).
pub struct LedgerTransport {
    exchange: Box<ExchangeFn>,
}

impl LedgerTransport {
    /// Wrap a platform-provided exchange closure.
    pub fn new(exchange: Box<ExchangeFn>) -> LedgerTransport {
        LedgerTransport { exchange }
    }

    /// Send one APDU and parse the status word.
    pub fn exchange(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        (self.exchange)(apdu)
    }
}

impl HardwareWallet for LedgerTransport {
    /// `INS_GET_PUBLIC_KEY` (0x02), P1 0x00 / P2 0x00, data = the 21-byte
    /// path encoding; the response payload is the 32-byte Ed25519 public
    /// key.
    fn get_public_key(&mut self, path: &[u32]) -> Result<[u8; 32]> {
        let apdu = encode_get_public_key(path)?;
        let raw = self.exchange(&apdu)?;
        let payload = parse_response_apdu(&raw, 32)?;
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&payload);
        Ok(pk)
    }

    /// `INS_SIGN` (0x03) over `path_encoding ‖ msg`; the response payload
    /// is the 64-byte Ed25519 signature.
    fn sign_ed25519(&mut self, path: &[u32], msg: &[u8]) -> Result<[u8; 64]> {
        let apdu = encode_sign(path, msg)?;
        let raw = self.exchange(&apdu)?;
        let payload = parse_response_apdu(&raw, 64)?;
        let mut sigma = [0u8; 64];
        sigma.copy_from_slice(&payload);
        Ok(sigma)
    }
}

// ---------------------------------------------------------------------------
// Trezor Bridge — honest skeleton (§11.1)
// ---------------------------------------------------------------------------

/// The Trezor Bridge local endpoint (§11.1 "via standard APIs").
pub const TREZOR_BRIDGE_URL: &str = "http://127.0.0.1:21324";

/// An honest **skeleton** of the Trezor Bridge HTTP API client:
/// `POST {bridge}/enumerate` → device list; `POST {bridge}/acquire/{device}`
/// → session; `POST {bridge}/call` with **raw protobuf bytes** (opaque to
/// this encoder) → response bytes; `POST {bridge}/release/{session}`.
///
/// **TODO — integration point.** No HTTP client is wired in and no response
/// is ever fabricated: every operation returns
/// [`ErebusIdError::Internal`] explaining the exact endpoint sequence the
/// platform host must implement. The protobuf payload for Ed25519 signing
/// (messages `Ping`, `PublicKey`, `SignMessage` of the Trezor protocol) is
/// intentionally left opaque — inventing a serializer here would fake
/// interoperability.
#[derive(Debug, Clone)]
pub struct TrezorBridgeClient {
    /// Bridge base URL (default [`TREZOR_BRIDGE_URL`]).
    pub bridge_url: String,
    /// The acquired session id, once `acquire` has been implemented.
    pub session: Option<String>,
}

impl TrezorBridgeClient {
    pub fn new() -> TrezorBridgeClient {
        TrezorBridgeClient {
            bridge_url: TREZOR_BRIDGE_URL.to_string(),
            session: None,
        }
    }

    /// `POST {bridge_url}/enumerate` — the first step of the Bridge API.
    pub fn enumerate_endpoint(&self) -> String {
        format!("{}/enumerate", self.bridge_url)
    }

    /// `POST {bridge_url}/acquire/{device}` — exclusive session acquisition.
    pub fn acquire_endpoint(&self, device: &str) -> String {
        format!("{}/acquire/{device}", self.bridge_url)
    }

    /// `POST {bridge_url}/call` — raw protobuf request/response exchange.
    pub fn call_endpoint(&self) -> String {
        format!("{}/call", self.bridge_url)
    }
}

impl Default for TrezorBridgeClient {
    fn default() -> Self {
        TrezorBridgeClient::new()
    }
}

impl HardwareWallet for TrezorBridgeClient {
    /// TODO: enumerate → acquire → call (`PublicKey` protobuf). Fails
    /// closed — no fake device responses.
    fn get_public_key(&mut self, _path: &[u32]) -> Result<[u8; 32]> {
        Err(ErebusIdError::Internal(format!(
            "trezor: unimplemented integration point (TODO): POST {} then {} then {} with raw \
             protobuf bytes; the platform host must provide the HTTP transport (§11.1)",
            self.enumerate_endpoint(),
            self.acquire_endpoint("<device>"),
            self.call_endpoint()
        )))
    }

    /// TODO: acquire → call (`SignMessage` protobuf). Fails closed.
    fn sign_ed25519(&mut self, _path: &[u32], _msg: &[u8]) -> Result<[u8; 64]> {
        Err(ErebusIdError::Internal(format!(
            "trezor: unimplemented integration point (TODO): acquire a session ({}) then POST {} \
             with the raw SignMessage protobuf; no fake responses are produced (§11.1)",
            self.acquire_endpoint("<device>"),
            self.call_endpoint()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §11.1 — APDU frame encoding: CLA 0xE0, INS 0x02, P1/P2 0x00, data =
    /// length byte 0x05 + 4-byte BE hardened indices.
    #[test]
    fn apdu_frame_encoding_is_exact() {
        let path = [44u32, 501, 0, 0, 0];
        let data = encode_derivation_path(&path).unwrap();
        // length byte + 5 × u32 BE
        assert_eq!(data.len(), 21);
        assert_eq!(data[0], 0x05);
        assert_eq!(&data[1..5], &hardened(44).to_be_bytes()); // 0x8000002C
        assert_eq!(&data[5..9], &hardened(501).to_be_bytes()); // 0x800001F5
        assert_eq!(&data[9..13], &hardened(0).to_be_bytes());

        let apdu = encode_get_public_key(&path).unwrap();
        assert_eq!(
            apdu[..5],
            [LEDGER_CLA, LEDGER_INS_GET_PUBLIC_KEY, 0x00, 0x00, 21]
        );
        assert_eq!(&apdu[5..], &data[..]);

        // Round-trip: parse recovers the path.
        assert_eq!(parse_derivation_path(&data).unwrap(), path.to_vec());

        // Malformed encodings are rejected.
        assert!(encode_derivation_path(&[44, 501, 0, 0]).is_err());
        let mut unhardened = data.clone();
        unhardened[1] = 44; // drop the hardening bit of the first index
        assert!(parse_derivation_path(&unhardened).is_err());
    }

    /// §11.1 — a full `GET_PUBLIC_KEY` round-trip through a mock exchange
    /// closure returning a canned 32-byte key + SW 0x9000.
    #[test]
    fn get_public_key_roundtrip_with_mock() {
        let canned_pk: Vec<u8> = (0u8..32).collect();
        let mut device = LedgerTransport::new(Box::new(move |apdu: &[u8]| {
            // The request must be the exact frame the encoder builds.
            assert_eq!(apdu[0], LEDGER_CLA);
            assert_eq!(apdu[1], LEDGER_INS_GET_PUBLIC_KEY);
            assert_eq!(apdu[2], LEDGER_P1_SINGLE);
            assert_eq!(apdu[3], LEDGER_P2_SINGLE);
            assert_eq!(apdu[4] as usize, 21);
            let mut resp = canned_pk.clone();
            resp.extend_from_slice(&LEDGER_SW_OK.to_be_bytes());
            Ok(resp)
        }));
        let pk = HardwareWallet::get_public_key(&mut device, &[44, 501, 0, 0, 0]).unwrap();
        let mut expected = [0u8; 32];
        for (i, b) in (0u8..32).enumerate() {
            expected[i] = b;
        }
        assert_eq!(pk, expected);
    }

    /// §11.1 — a full `SIGN` round-trip with a canned 64-byte signature;
    /// the message over the wire is the canonical software-path message.
    #[test]
    fn sign_roundtrip_with_mock() {
        let canned_sig: Vec<u8> = (0u8..64).collect();
        let msg_len = b"canonical-context-derived-message".len();
        let mut device = LedgerTransport::new(Box::new(move |apdu: &[u8]| {
            assert_eq!(apdu[1], LEDGER_INS_SIGN);
            // Lc covers the 21-byte path encoding plus the message.
            assert_eq!(apdu[4] as usize, 21 + msg_len);
            let mut resp = canned_sig.clone();
            resp.extend_from_slice(&LEDGER_SW_OK.to_be_bytes());
            Ok(resp)
        }));
        // The same canonical message the software path would sign (here the
        // rotation transcript half, Appendix B.3).
        let msg = b"canonical-context-derived-message";
        let sigma = HardwareWallet::sign_ed25519(&mut device, &[44, 501, 0, 0, 0], msg).unwrap();
        assert_eq!(sigma, {
            let mut s = [0u8; 64];
            for (i, b) in (0u8..64).enumerate() {
                s[i] = b;
            }
            s
        });
        // An over-long message cannot fit a single APDU and is refused
        // instead of silently chunked.
        let long = vec![0u8; 300];
        assert!(HardwareWallet::sign_ed25519(&mut device, &[44, 501, 0, 0, 0], &long).is_err());
    }

    /// Malformed device responses fail closed with `KeyError`: a non-`9000`
    /// status word, a truncated response, and a wrong payload length.
    #[test]
    fn malformed_responses_rejected() {
        // Device error status word (e.g. 0x6982 "security status not
        // satisfied").
        let mut device = LedgerTransport::new(Box::new(|_| Ok(vec![0x69, 0x82])));
        assert!(matches!(
            HardwareWallet::get_public_key(&mut device, &[44, 501, 0, 0, 0]),
            Err(ErebusIdError::KeyError(_))
        ));

        // Truncated response (no status word at all).
        let mut short = LedgerTransport::new(Box::new(|_| Ok(vec![1u8, 2])));
        assert!(matches!(
            HardwareWallet::get_public_key(&mut short, &[44, 501, 0, 0, 0]),
            Err(ErebusIdError::KeyError(_))
        ));

        // OK status word but a wrong payload length (17 bytes, not 32).
        let mut wrong_len = LedgerTransport::new(Box::new(|_| {
            let mut resp = vec![0xAA; 17];
            resp.extend_from_slice(&LEDGER_SW_OK.to_be_bytes());
            Ok(resp)
        }));
        assert!(matches!(
            HardwareWallet::get_public_key(&mut wrong_len, &[44, 501, 0, 0, 0]),
            Err(ErebusIdError::KeyError(_))
        ));
    }

    /// The Trezor Bridge skeleton is honest: it documents the endpoint
    /// sequence and never fabricates a device response.
    #[test]
    fn trezor_bridge_skeleton_fails_closed() {
        let mut client = TrezorBridgeClient::new();
        assert_eq!(
            client.enumerate_endpoint(),
            "http://127.0.0.1:21324/enumerate"
        );
        assert_eq!(
            client.acquire_endpoint("dev1"),
            "http://127.0.0.1:21324/acquire/dev1"
        );
        assert_eq!(client.call_endpoint(), "http://127.0.0.1:21324/call");
        assert!(matches!(
            HardwareWallet::get_public_key(&mut client, &[44, 501, 0, 0, 0]),
            Err(ErebusIdError::Internal(_))
        ));
        assert!(matches!(
            HardwareWallet::sign_ed25519(&mut client, &[44, 501, 0, 0, 0], b"x"),
            Err(ErebusIdError::Internal(_))
        ));
    }
}
