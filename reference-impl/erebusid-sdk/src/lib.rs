//! # erebusid-sdk
//!
//! The WebAssembly SDK of ErebusID v1.0 (§11.1: "TypeScript/WASM —
//! `npm install erebusid` — three lines to integrate into any site").
//!
//! ## Security posture
//!
//! * **No `eval`, ever** — the SDK exposes pure functions; nothing here
//!   constructs or executes code.
//! * **No global state** — every function is a pure computation over its
//!   arguments; nothing is cached, memoized or written to any store.
//! * **No key retention** — key material lives inside the call frame and
//!   is dropped (zeroized by `erebusid-core`) when the call returns. The
//!   SDK never holds keys between calls and never sends them anywhere.
//! * All cryptography is `erebusid-core` (Ed25519 via ed25519-dalek, SHA3,
//!   HKDF, BLS12-381 via blstrs). The only SDK-local arithmetic is the
//!   SHA3-256 Merkle fold of [`accumulator_root_from_leaves`], pinned by
//!   the published vectors and cross-checked against the core accumulator
//!   in `tests/vectors.rs`.
//!
//! ## Surface (exact, per the shared API contract)
//!
//! - [`derive_context_key`] / [`derive_nullifier`] — Appendix B.1
//! - [`commit`] — §3.4 Pedersen commitment
//! - [`verify_ed25519`] — §3.2 signature verification
//! - [`accumulator_root_from_leaves`] — §3.5 Merkle root
//! - [`build_age_proof_inputs`] / [`build_uniqueness_inputs`] /
//!   [`build_ghost_mode_inputs`] — circom witness-input builders (§5)
//!
//! All JSON is camelCase (the TypeScript convention; see `types.ts`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use erebusid_core::commit::{fr_from_be_bytes_mod, Commitment};
use erebusid_core::constants::TAG_LEAF;
use erebusid_core::error::ErebusIdError;

// ---------------------------------------------------------------------------
// Error mapping — plain string errors over the wasm boundary (the shared
// taxonomy names are preserved in the message prefix).
// ---------------------------------------------------------------------------

fn to_js<E: std::fmt::Display>(err: E) -> JsValue {
    JsValue::from_str(&err.to_string())
}

fn usage(msg: impl std::fmt::Display) -> ErebusIdError {
    ErebusIdError::Usage(msg.to_string())
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(inline_js = r#"
export function parseU64(value, name) {
    if (typeof value !== "bigint") {
        throw new TypeError(`${name} must be a bigint`);
    }
    if (value < 0n || value > 18446744073709551615n) {
        throw new RangeError(`${name} must be between 0 and 2^64 - 1`);
    }
    return value.toString(10);
}
"#)]
extern "C" {
    #[wasm_bindgen(catch, js_name = parseU64)]
    fn parse_js_u64(value: &JsValue, name: &str) -> Result<String, JsValue>;
}

#[cfg(target_arch = "wasm32")]
fn checked_u64(value: &JsValue, name: &str) -> Result<u64, JsValue> {
    let decimal = parse_js_u64(value, name)?;
    decimal
        .parse()
        .map_err(|_| to_js(usage(format!("{name}: invalid unsigned 64-bit integer"))))
}

/// Decode a 32-byte hex payload (0x prefix accepted).
fn decode32(s: &str, what: &str) -> Result<[u8; 32], ErebusIdError> {
    let raw = hex::decode(s.trim().strip_prefix("0x").unwrap_or(s.trim()))
        .map_err(|e| usage(format!("{what}: invalid hex: {e}")))?;
    if raw.len() != 32 {
        return Err(usage(format!(
            "{what}: expected 32 bytes (64 hex chars), got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Derivations (Appendix B.1)
// ---------------------------------------------------------------------------

/// Output of [`derive_context_key`] — `{ skCtx }` (Appendix B.1).
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct ContextKeyOut {
    /// The 32-byte context key, 64 lower-case hex chars. SENSITIVE.
    pub sk_ctx: String,
}

/// Output of [`derive_nullifier`] — `{ nullifier }` (§3.3).
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct NullifierOut {
    /// The 32-byte nullifier, 64 lower-case hex chars. Safe to publish.
    pub nullifier: String,
}

/// Output of [`commit`] — `{ commitment, onCurve }` (§3.4 / A.4).
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct CommitOut {
    /// The uncompressed `x ‖ y` hex of the commitment point.
    pub commitment: String,
    /// Always `true` for a well-formed input — the point lies on G1.
    pub on_curve: bool,
}

/// Output of [`accumulator_root_from_leaves`] — `{ root }` (§3.5 / A.5).
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct RootOut {
    /// The 32-byte Merkle root, 64 lower-case hex chars.
    pub root: String,
}

/// Derive the context key for `(sk_master, ctx)` — Appendix B.1 / §3.6.
/// Returns `{ skCtx }` (64 hex chars). SENSITIVE: the caller must treat it
/// like a signing key. The bytes are dropped (zeroized) on return.
#[wasm_bindgen(js_name = "deriveContextKey")]
pub fn derive_context_key(sk_master_hex: &str, ctx: &str) -> Result<JsValue, JsValue> {
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let sk_ctx = erebusid_core::keys::context_key(&sk, ctx);
    let mut sk = sk;
    sk.fill(0);
    json(&ContextKeyOut {
        sk_ctx: hex::encode(sk_ctx),
    })
    .map_err(to_js)
}

/// Derive the nullifier for `(sk_master, ctx)` — §3.3 / Appendix B.1.
/// Returns `{ nullifier }` (64 hex chars). Safe to publish: registries
/// store nothing but these hashes (§7.3).
#[wasm_bindgen(js_name = "deriveNullifier")]
pub fn derive_nullifier(sk_master_hex: &str, ctx: &str) -> Result<JsValue, JsValue> {
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let null = erebusid_core::nullifier::nullifier(&sk, ctx);
    let mut sk = sk;
    sk.fill(0);
    json(&NullifierOut {
        nullifier: hex::encode(null),
    })
    .map_err(to_js)
}

// ---------------------------------------------------------------------------
// Commitments (§3.4)
// ---------------------------------------------------------------------------

/// Pedersen commitment `C = g^m · h^r` in G1 of BLS12-381 (§3.4).
/// `r_hex` is 32-byte hex (0x prefix accepted, reduced mod the group
/// order). Returns `{ commitment, onCurve }` — the commitment is the
/// uncompressed `x ‖ y` hex of the vectors (A.4).
pub fn commit(m: u64, r_hex: &str) -> Result<JsValue, JsValue> {
    let raw = hex::decode(r_hex.trim().strip_prefix("0x").unwrap_or(r_hex.trim()))
        .map_err(|e| to_js(usage(format!("r: invalid hex: {e}"))))?;
    let r = fr_from_be_bytes_mod(&raw);
    let c = Commitment::commit(m, r);
    json(&CommitOut {
        commitment: c.to_uncompressed_hex(),
        on_curve: c.is_on_curve(),
    })
    .map_err(to_js)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = "commit")]
pub fn commit_wasm(m: &JsValue, r_hex: &str) -> Result<JsValue, JsValue> {
    commit(checked_u64(m, "m")?, r_hex)
}

// ---------------------------------------------------------------------------
// Signatures (§3.2)
// ---------------------------------------------------------------------------

/// Verify an Ed25519 signature over `message` under `pk` (§3.2). Never
/// panics; returns `false` on any malformed key or signature.
#[wasm_bindgen(js_name = "verifyEd25519")]
pub fn verify_ed25519(pk_hex: &str, message: &[u8], sig_hex: &str) -> bool {
    let pk = match decode32(pk_hex, "pk") {
        Ok(pk) => pk,
        Err(_) => return false,
    };
    let mut sig = [0u8; 64];
    let raw = match hex::decode(sig_hex.trim().strip_prefix("0x").unwrap_or(sig_hex.trim())) {
        Ok(raw) => raw,
        Err(_) => return false,
    };
    if raw.len() != 64 {
        return false;
    }
    sig.copy_from_slice(&raw);
    erebusid_core::keys::verify_ed25519(&pk, message, &sig)
}

// ---------------------------------------------------------------------------
// Merkle accumulator (§3.5)
// ---------------------------------------------------------------------------

/// Compute the Merkle accumulator root from leaf elements:
/// `leaf = SHA3-256(b"leaf:" ‖ element)`, `parent = SHA3-256(left ‖ right)`,
/// odd last node duplicated. `leaves_hex` are the **elements** (32-byte
/// hex); the empty set hashes to
/// `SHA3-256(b"erebusid:empty-root")` = the vector root (A.5).
///
/// Cross-checked against `erebusid_core::MerkleAccumulator` in
/// `tests/vectors.rs`; the fold constants come from
/// `erebusid_core::constants` (`TAG_LEAF`).
#[wasm_bindgen(js_name = "accumulatorRootFromLeaves")]
pub fn accumulator_root_from_leaves(leaves_hex: Vec<String>) -> Result<JsValue, JsValue> {
    let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(leaves_hex.len());
    for l in &leaves_hex {
        let element = decode32(l, "leaf element").map_err(to_js)?;
        hashes.push(leaf_hash(&element));
    }
    let root = fold(hashes);
    json(&RootOut {
        root: hex::encode(root),
    })
    .map_err(to_js)
}

/// `leaf(x) = SHA3-256(b"leaf:" ‖ x)` — the vector encoding (A.5); the tag
/// is the core constant, not a local literal.
fn leaf_hash(element: &[u8; 32]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(TAG_LEAF);
    h.update(element);
    h.finalize().into()
}

/// `parent = SHA3-256(left ‖ right)`, odd last node duplicated (A.5).
/// The empty list is the empty-set root.
fn fold(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    if level.is_empty() {
        let mut h = Sha3_256::new();
        h.update(erebusid_core::constants::TAG_EMPTY_ROOT);
        return h.finalize().into();
    }
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = level.last().copied().expect("non-empty checked");
            level.push(last);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            let mut h = Sha3_256::new();
            h.update(pair[0]);
            h.update(pair[1]);
            next.push(h.finalize().into());
        }
        level = next;
    }
    level[0]
}

// ---------------------------------------------------------------------------
// Circuit input builders (§5) — circom witness preparation
// ---------------------------------------------------------------------------

/// §5.1 age-range proof inputs.
/// `r_b_hex` opens `C_birth = Com(birthdate; r_b)`; the builder commits for
/// real (via [`commit`]) so the verifier can check the opening out of
/// circuit, and reports the field-element mapping the circom witness needs.
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct AgeProofInputs {
    /// Public input: the birthdate commitment, uncompressed hex (A.4 form).
    pub c_birth: String,
    /// Public inputs: epoch and threshold as decimal field strings.
    pub current_epoch: String,
    pub threshold_years: String,
    /// Private witness: birthdate and randomness as decimal field strings.
    pub birthdate: String,
    pub r_b: String,
    /// Derived threshold in seconds: `threshold_years * 31_536_000` (§5.1).
    pub threshold_seconds: String,
    /// `current_epoch − birthdate` (the circuit proves
    /// `ageSeconds ≥ thresholdSeconds`, no overflow).
    pub age_seconds: String,
    /// A public binding hash: `SHA3-256(b"erebus:age-bind:" ‖ birthdate ‖ r_b)`
    /// — the in-circuit stand-in for the Pedersen opening check (see the
    /// deviation note in `circuits/README.md`, Appendix A.0).
    pub birth_binding: String,
}

/// Build §5.1 inputs from the committed birthdate opening.
pub fn build_age_proof_inputs(
    birthdate: u64,
    r_b_hex: &str,
    current_epoch: u64,
    threshold_years: u64,
) -> Result<JsValue, JsValue> {
    if current_epoch < birthdate {
        return Err(to_js(usage(
            "currentEpoch precedes birthdate — the age statement cannot hold",
        )));
    }
    let raw = hex::decode(r_b_hex.trim().strip_prefix("0x").unwrap_or(r_b_hex.trim()))
        .map_err(|e| to_js(usage(format!("rB: invalid hex: {e}"))))?;
    let r_b = fr_from_be_bytes_mod(&raw);
    let c = Commitment::commit(birthdate, r_b);
    let threshold_seconds = threshold_years
        .checked_mul(erebusid_core::constants::SECONDS_PER_YEAR)
        .ok_or_else(|| to_js(usage("threshold_years overflows")))?;
    let age_seconds = current_epoch - birthdate;
    json(&AgeProofInputs {
        c_birth: c.to_uncompressed_hex(),
        current_epoch: current_epoch.to_string(),
        threshold_years: threshold_years.to_string(),
        birthdate: birthdate.to_string(),
        r_b: field_decimal_from_bytes(&raw),
        threshold_seconds: threshold_seconds.to_string(),
        age_seconds: age_seconds.to_string(),
        birth_binding: age_binding_hex(birthdate, &raw),
    })
    .map_err(to_js)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = "buildAgeProofInputs")]
pub fn build_age_proof_inputs_wasm(
    birthdate: &JsValue,
    r_b_hex: &str,
    current_epoch: &JsValue,
    threshold_years: &JsValue,
) -> Result<JsValue, JsValue> {
    build_age_proof_inputs(
        checked_u64(birthdate, "birthdate")?,
        r_b_hex,
        checked_u64(current_epoch, "currentEpoch")?,
        checked_u64(threshold_years, "thresholdYears")?,
    )
}

/// §5.2 uniqueness-proof inputs (Appendix B.2 prover side).
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct UniquenessInputs {
    /// Private witness: the context key, as decimal field and hex.
    pub sk_ctx: String,
    pub sk_ctx_hex: String,
    /// Private witness: the context string encoded as a field element.
    pub ctx_field: String,
    /// Public: the derived nullifier (decimal field + hex). The circuit
    /// re-derives it from `sk_ctx` and checks equality with the registry
    /// announcement.
    pub nullifier: String,
    pub nullifier_hex: String,
    /// Public roots (§5.2): registry and web-of-trust.
    pub registry_root: String,
    pub wot_root: String,
    /// Public: the verifier-supplied nonce defeating replay (§5.4).
    pub verifier_nonce: String,
}

/// Build §5.2 inputs. `verifier_nonce_hex` is the session nonce (§5.4
/// binding); roots are 32-byte hex replicas' values.
#[wasm_bindgen(js_name = "buildUniquenessInputs")]
pub fn build_uniqueness_inputs(
    sk_master_hex: &str,
    ctx: &str,
    registry_root_hex: &str,
    wot_root_hex: &str,
    verifier_nonce_hex: &str,
) -> Result<JsValue, JsValue> {
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let sk_ctx = erebusid_core::keys::context_key(&sk, ctx);
    let mut sk = sk;
    sk.fill(0);
    let nullifier = erebusid_core::nullifier::nullifier_from_context_key(&sk_ctx, ctx);
    let registry_root = decode32(registry_root_hex, "registryRoot").map_err(to_js)?;
    let wot_root = decode32(wot_root_hex, "wotRoot").map_err(to_js)?;
    let nonce = decode32(verifier_nonce_hex, "verifierNonce").map_err(to_js)?;
    let _ = (registry_root, wot_root, nonce); // carried as hex below
    json(&UniquenessInputs {
        sk_ctx: field_decimal_from_bytes(&sk_ctx),
        sk_ctx_hex: hex::encode(sk_ctx),
        ctx_field: field_decimal_from_bytes(ctx.as_bytes()),
        nullifier: field_decimal_from_bytes(&nullifier),
        nullifier_hex: hex::encode(nullifier),
        registry_root: registry_root_hex.trim().to_lowercase(),
        wot_root: wot_root_hex.trim().to_lowercase(),
        verifier_nonce: verifier_nonce_hex.trim().to_lowercase(),
    })
    .map_err(to_js)
}

/// §5.5 ghost-mode bundle inputs — one proof bundle asserting
/// "human, unique in ctx, of legal age" while revealing nothing (§5.5).
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct GhostModeInputs {
    /// Uniqueness sub-statement (§5.2).
    pub nullifier: String,
    pub nullifier_hex: String,
    pub registry_root: String,
    pub wot_root: String,
    /// Age sub-statement (§5.1).
    pub c_birth: String,
    pub threshold_years: String,
    pub current_epoch: String,
    pub birth_binding: String,
    /// Revocation accumulator root (§3.5): non-revoked sub-statement.
    pub acc_root: String,
    /// Sanctions accumulator root (§5.3): non-membership sub-statement.
    pub sanctions_root: String,
    /// The single verifier nonce binding every sub-statement (§5.4).
    pub verifier_nonce: String,
}

/// Build §5.5 ghost-mode inputs (all sub-statements bound to one nonce).
pub fn build_ghost_mode_inputs(
    sk_master_hex: &str,
    ctx: &str,
    birthdate: u64,
    r_b_hex: &str,
    current_epoch: u64,
    threshold_years: u64,
    registry_root_hex: &str,
    wot_root_hex: &str,
    acc_root_hex: &str,
    sanctions_root_hex: &str,
    verifier_nonce_hex: &str,
) -> Result<JsValue, JsValue> {
    if current_epoch < birthdate {
        return Err(to_js(usage(
            "currentEpoch precedes birthdate — the age statement cannot hold",
        )));
    }
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let sk_ctx = erebusid_core::keys::context_key(&sk, ctx);
    let mut sk = sk;
    sk.fill(0);
    let nullifier = erebusid_core::nullifier::nullifier_from_context_key(&sk_ctx, ctx);
    let raw = hex::decode(r_b_hex.trim().strip_prefix("0x").unwrap_or(r_b_hex.trim()))
        .map_err(|e| to_js(usage(format!("rB: invalid hex: {e}"))))?;
    let c = Commitment::commit(birthdate, fr_from_be_bytes_mod(&raw));
    json(&GhostModeInputs {
        nullifier: field_decimal_from_bytes(&nullifier),
        nullifier_hex: hex::encode(nullifier),
        registry_root: normalize32(registry_root_hex).map_err(to_js)?,
        wot_root: normalize32(wot_root_hex).map_err(to_js)?,
        c_birth: c.to_uncompressed_hex(),
        threshold_years: threshold_years.to_string(),
        current_epoch: current_epoch.to_string(),
        birth_binding: age_binding_hex(birthdate, &raw),
        acc_root: normalize32(acc_root_hex).map_err(to_js)?,
        sanctions_root: normalize32(sanctions_root_hex).map_err(to_js)?,
        verifier_nonce: normalize32(verifier_nonce_hex).map_err(to_js)?,
    })
    .map_err(to_js)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = "buildGhostModeInputs")]
pub fn build_ghost_mode_inputs_wasm(
    sk_master_hex: &str,
    ctx: &str,
    birthdate: &JsValue,
    r_b_hex: &str,
    current_epoch: &JsValue,
    threshold_years: &JsValue,
    registry_root_hex: &str,
    wot_root_hex: &str,
    acc_root_hex: &str,
    sanctions_root_hex: &str,
    verifier_nonce_hex: &str,
) -> Result<JsValue, JsValue> {
    build_ghost_mode_inputs(
        sk_master_hex,
        ctx,
        checked_u64(birthdate, "birthdate")?,
        r_b_hex,
        checked_u64(current_epoch, "currentEpoch")?,
        checked_u64(threshold_years, "thresholdYears")?,
        registry_root_hex,
        wot_root_hex,
        acc_root_hex,
        sanctions_root_hex,
        verifier_nonce_hex,
    )
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Serialize a value to camelCase JSON → JsValue (serde-wasm-bindgen).
fn json<T: Serialize>(v: &T) -> Result<JsValue, ErebusIdError> {
    serde_wasm_bindgen::to_value(v)
        .map_err(|e| ErebusIdError::Internal(format!("wasm serialize: {e}")))
}

/// Big-endian bytes → decimal field-element string (circom witnesses want
/// decimal). Same digit-by-digit reduction convention as the core
/// (`fr_from_be_bytes_mod`); reported as an integer string, the prover
/// wrapper does the final mod-r.
fn field_decimal_from_bytes(bytes: &[u8]) -> String {
    // Simple big-int decimal rendering, MSB-first, no allocation games.
    let mut digits: Vec<u8> = vec![0]; // little-endian decimal digits
    for &b in bytes {
        // digits = digits * 256 + b
        let mut carry = b as u32;
        for d in digits.iter_mut() {
            let v = (*d as u32) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits.reverse();
    let s: String = digits.iter().map(|d| (b'0' + d) as char).collect();
    s.trim_start_matches('0').to_string()
}

/// Normalize a 32-byte hex argument (lower-case, no 0x).
fn normalize32(s: &str) -> Result<String, ErebusIdError> {
    Ok(hex::encode(decode32(s, "root/nonce")?))
}

/// The §5.1 in-circuit binding hash:
/// `SHA3-256(b"erebus:age-bind:" ‖ birthdate(8B be) ‖ r_b)`.
/// Documented deviation (Appendix A.0): the Pedersen opening is verified
/// out of circuit by the verifier; the circuit binds the same `(birthdate,
/// r_b)` pair through this hash. See circuits/README.md.
fn age_binding_hex(birthdate: u64, r_b: &[u8]) -> String {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"erebus:age-bind:");
    h.update(birthdate.to_be_bytes());
    h.update(r_b);
    hex::encode(h.finalize())
}
