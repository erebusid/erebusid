//! # erebusid-sdk
//!
//! The WebAssembly SDK of ErebusID v1.0 (§11.1: "TypeScript/WASM —
//! `npm install erebusid` — five lines of code to integrate into any site").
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
//! - [`derive_context_key`] / [`derive_nullifier`] — Appendix B.1 (v1.0
//!   vectors) and [`derive_zk_nullifier_js`] — the EIP-0002 operative
//!   Poseidon nullifier
//! - [`commit`] — §3.4 Pedersen commitment
//! - [`verify_ed25519`] — §3.2 signature verification
//! - [`accumulator_root_from_leaves`] — §3.5 Merkle root
//! - [`build_age_proof_inputs`] / [`build_uniqueness_inputs`] /
//!   [`build_ghost_mode_inputs`] / [`build_composite_basic_inputs`] —
//!   EIP-0002 witness builders whose output IS the compiled circuits'
//!   input JSON, sibling paths included (§5)
//!
//! All JSON is camelCase (the TypeScript convention; see `types.ts`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use erebusid_core::commit::{fr_from_be_bytes_mod, Commitment};
use erebusid_core::constants::TAG_LEAF;
use erebusid_core::error::ErebusIdError;
use erebusid_core::poseidon::{fr_from_be_hex, fr_to_be_hex};
use erebusid_core::smt::SparsePoseidonTree;
use ff::{Field, PrimeField};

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
// Circuit input builders (§5) — EIP-0002: the witness JSONs are EXACTLY the
// compiled circuits' signal names (circuits/build/<name>), all derivations
// Poseidon via `erebusid_core::zk`, sibling paths computed by the SDK from
// the registry/accumulator leaves the holder supplies. A witness built here
// satisfies the circuit or the proving step fails — no silent mismatch.
// ---------------------------------------------------------------------------

/// Fr → decimal string (the circom witness convention).
fn fr_decimal(v: blstrs::Scalar) -> String {
    let mut le = PrimeField::to_repr(&v);
    le.reverse(); // to_repr is LE; field_decimal_from_bytes wants BE
    field_decimal_from_bytes(&le)
}

/// Hex list of 32-byte field values → tree with each inserted as key=1.
fn tree_from_hex_list(
    items: &[String],
    leaf_of: &dyn Fn(&[u8; 32]) -> blstrs::Scalar,
) -> Result<SparsePoseidonTree, ErebusIdError> {
    let mut tree = SparsePoseidonTree::new();
    for (i, s) in items.iter().enumerate() {
        let raw = decode32(s, &format!("entry[{i}]"))?;
        tree.set(leaf_of(&raw), blstrs::Scalar::from(1u64));
    }
    Ok(tree)
}

/// Non-membership siblings (decimal, leaf-first) for `key` under `tree`,
/// plus the tree root (BE hex). The witness is verified against the root
/// before it leaves this function (the core does the same check).
fn non_membership_siblings(
    tree: &SparsePoseidonTree,
    key: blstrs::Scalar,
) -> Result<(String, Vec<String>), ErebusIdError> {
    let root = tree.root();
    let w = tree.witness(key)?;
    debug_assert_eq!(w.leaf_value, fr_to_be_hex(blstrs::Scalar::ZERO));
    let mut siblings = Vec::with_capacity(w.siblings.len());
    for h in &w.siblings {
        let v = fr_from_be_hex(h)?;
        siblings.push(fr_decimal(v));
    }
    Ok((hex::encode(root), siblings))
}

/// Membership siblings (decimal, leaf-first) for a key PRESENT in `tree`
/// (EIP-0003 identity registry), plus the tree root (BE hex). Fails closed
/// if the key is absent — a membership proof for an unenrolled commitment
/// must never be minted.
fn membership_siblings(
    tree: &SparsePoseidonTree,
    key: blstrs::Scalar,
) -> Result<(String, Vec<String>), ErebusIdError> {
    if tree.get(key).is_none() {
        return Err(ErebusIdError::Usage(
            "membership witness: key is not in the tree".into(),
        ));
    }
    let root = tree.root();
    let w = tree.witness(key)?;
    debug_assert_ne!(w.leaf_value, fr_to_be_hex(blstrs::Scalar::ZERO));
    let mut siblings = Vec::with_capacity(w.siblings.len());
    for h in &w.siblings {
        let v = fr_from_be_hex(h)?;
        siblings.push(fr_decimal(v));
    }
    Ok((hex::encode(root), siblings))
}

/// §5.1 age-range proof inputs — EIP-0001/EIP-0002 encoding. All four
/// fields are the compiled `age_proof.circom` signal names, decimal.
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct AgeProofInputs {
    /// Private witness: civil days since 1900-01-01 (EIP-0001).
    pub birthdate_days: String,
    /// Private witness: Pedersen opening randomness, decimal field.
    pub r_b: String,
    /// Public: the verifier-computed civil-days cutoff (its clock, its
    /// policy — the holder NEVER supplies it, §5.1).
    pub max_birthdate: String,
    /// Public: `P(birthdateDays, rB)` — binds the witness pair.
    pub birth_binding: String,
}

/// Build §5.1 inputs from the committed birthdate opening. Fails closed
/// BEFORE proving when the birthdate is past the cutoff (the circuit would
/// reject the witness too — no eligible-0 proof can be minted, EIP-0001 §2).
pub fn build_age_proof_inputs(
    birthdate_days: u64,
    r_b_hex: &str,
    max_birthdate_days: u64,
) -> Result<JsValue, JsValue> {
    if birthdate_days > max_birthdate_days {
        return Err(to_js(usage(
            "birthdateDays exceed maxBirthdate — the age statement cannot hold",
        )));
    }
    let raw = hex::decode(r_b_hex.trim().strip_prefix("0x").unwrap_or(r_b_hex.trim()))
        .map_err(|e| to_js(usage(format!("rB: invalid hex: {e}"))))?;
    let r_b = fr_from_be_bytes_mod(&raw);
    let binding = erebusid_core::zk::zk_birth_binding(birthdate_days, r_b);
    let c = Commitment::commit(birthdate_days, r_b);
    let _ = c; // the verifier re-checks Com(birthdateDays; rB) out of circuit
    let inputs = AgeProofInputs {
        birthdate_days: birthdate_days.to_string(),
        r_b: field_decimal_from_bytes(&raw),
        max_birthdate: max_birthdate_days.to_string(),
        birth_binding: fr_decimal(binding),
    };
    serde_wasm_bindgen::to_value(&inputs)
        .map_err(|e| to_js(ErebusIdError::Internal(format!("wasm serialize: {e}"))))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = "buildAgeProofInputs")]
pub fn build_age_proof_inputs_wasm(
    birthdate_days: &JsValue,
    r_b_hex: &str,
    max_birthdate_days: &JsValue,
) -> Result<JsValue, JsValue> {
    build_age_proof_inputs(
        checked_u64(birthdate_days, "birthdateDays")?,
        r_b_hex,
        checked_u64(max_birthdate_days, "maxBirthdate")?,
    )
}

/// §5.2 uniqueness-proof inputs — EIP-0002 + EIP-0003. EVERY identity
/// assertion now derives from the ONE secret `idSecret`, whose commitment
/// `idCommit = P(idSecret, 555)` is proven MEMBER of the identity-registry
/// tree (`idRoot`) — the binding EIP-0002 lacked (skCtx and pkMaster were
/// unrelated secrets, so anyone could mint unlimited unique identities).
/// The session tag is the EIP-0003 scoped, non-enumerable one.
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct UniquenessInputs {
    /// Public: the context registry root (BE hex, 64 chars).
    pub registry_root: String,
    /// Public: ctx as a field element (decimal).
    pub ctx_field: String,
    /// Public: `P(zkCtx, 111, ctxField)` (decimal) — announced + re-derived
    /// in circuit, with `zkCtx = P(idSecret, 777, ctxField)`.
    pub nullifier: String,
    /// Public: `P(idSecret, P(verifierPk, nonce, 888))` (decimal) — fresh
    /// per (verifier, nonce); NOT enumerable from public material
    /// (EIP-0003 §2).
    pub session_tag: String,
    /// Public: the identity-registry root (BE hex).
    pub id_root: String,
    /// Private witness: the identity secret `P(Fr(skMaster), 444)` (decimal).
    pub id_secret: String,
    /// Private witness: 48 identity-registry membership siblings (decimal).
    pub siblings_id: Vec<String>,
    /// Private witness: the verifier's session public key (decimal).
    pub verifier_pk: String,
    /// Private witness: the verifier's session nonce (decimal).
    pub verifier_nonce: String,
    /// Private witness: 48 sibling values (decimal, leaf-first).
    pub siblings: Vec<String>,
}

/// Output of [`identity_commitment`] — `{ idCommit }` (EIP-0003 §3).
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct IdentityCommitmentOut {
    /// `idCommit = P(idSecret, 555)`, 64 lower-case BE hex chars — the
    /// identity-registry leaf that enrollment publishes.
    pub id_commit: String,
}

/// The PUBLIC identity commitment `idCommit = P(idSecret, 555)` (BE hex) —
/// what enrollment publishes (signed by the master key) and what the
/// identity-registry tree accumulates. One commitment per master key.
/// Returns `{ idCommit }` as a plain object (1.1.0 returned a JS `Map`
/// holding the same value — container bug, fixed in 1.1.1).
#[wasm_bindgen(js_name = "identityCommitment")]
pub fn identity_commitment(sk_master_hex: &str) -> Result<JsValue, JsValue> {
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let mut sk = sk;
    let commit = erebusid_core::zk::id_commit(erebusid_core::zk::id_secret(&sk));
    sk.fill(0); // the master key never leaves the call frame
    json(&IdentityCommitmentOut {
        id_commit: fr_to_be_hex(commit),
    })
    .map_err(to_js)
}

/// Build §5.2 inputs (EIP-0003). `registry_nullifiers_hex` are the
/// nullifiers already registered in this context; `identity_commits_hex`
/// are the enrolled `idCommit` values (32-byte BE hex each) — the
/// identity-registry tree state whose root the verifier publishes as
/// `idRoot`. FAILS CLOSED if this identity's commitment is NOT enrolled
/// (no proof may mint for an unenrolled secret) or if the nullifier is
/// already present (§7.3 double-entry).
#[wasm_bindgen(js_name = "buildUniquenessInputs")]
pub fn build_uniqueness_inputs(
    sk_master_hex: &str,
    ctx: &str,
    registry_nullifiers_hex: Vec<String>,
    verifier_pk_hex: &str,
    verifier_nonce_hex: &str,
    identity_commits_hex: Vec<String>,
) -> Result<JsValue, JsValue> {
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let mut sk = sk;
    let vpk = decode32(verifier_pk_hex, "verifierPk").map_err(to_js)?;
    let nonce = decode32(verifier_nonce_hex, "verifierNonce").map_err(to_js)?;
    let secret = erebusid_core::zk::id_secret(&sk);
    let commit = erebusid_core::zk::id_commit(secret);
    let tag = erebusid_core::zk::session_tag(&sk, &vpk, &nonce);
    sk.fill(0); // the master key never leaves the call frame
    let nullifier = erebusid_core::zk::zk_nullifier_from_id_secret(secret, ctx);

    // Identity registry: the commitment MUST be present (membership).
    let id_tree = tree_from_hex_list(&identity_commits_hex, &|raw| {
        erebusid_core::poseidon::fr_from_be32(raw)
    })
    .map_err(to_js)?;
    if id_tree.get(commit).is_none() {
        return Err(to_js(usage(
            "this identity is not enrolled (idCommit missing from the identity registry)",
        )));
    }
    let (id_root, siblings_id) = membership_siblings(&id_tree, commit).map_err(to_js)?;

    // Context registry: non-membership, double-entry fails closed (§7.3).
    let tree = tree_from_hex_list(&registry_nullifiers_hex, &|raw| {
        erebusid_core::poseidon::fr_from_be32(raw)
    })
    .map_err(to_js)?;
    if tree.get(nullifier).is_some() {
        return Err(to_js(ErebusIdError::NullifierSeen));
    }
    let (root, siblings) = non_membership_siblings(&tree, nullifier).map_err(to_js)?;
    let inputs = UniquenessInputs {
        registry_root: root,
        ctx_field: fr_decimal(erebusid_core::zk::ctx_field(ctx)),
        nullifier: fr_decimal(nullifier),
        session_tag: fr_decimal(tag),
        id_root,
        id_secret: fr_decimal(secret),
        siblings_id,
        verifier_pk: fr_decimal(erebusid_core::poseidon::fr_from_be32(&vpk)),
        verifier_nonce: fr_decimal(erebusid_core::poseidon::fr_from_be32(&nonce)),
        siblings,
    };
    json(&inputs).map_err(to_js)
}

/// §4.5 non-revocation inputs — EIP-0002 + EIP-0003: the compiled
/// `non_revocation` witness. `revoked_commits_hex` are the revocation
/// accumulator's live idCommit values (the tree keys P(idCommit, 333) are
/// derived here); the SDK computes the non-membership path for THIS
/// identity's leaf and fails closed if the identity IS revoked. The
/// identity-registry membership (`identity_commits_hex`) binds the proof
/// to ONE enrolled identity (EIP-0003 §1 — the EIP-0002 build used an
/// unbound pkMaster, so a revoked identity could dodge the tree).
#[wasm_bindgen(js_name = "buildNonRevocationInputs")]
pub fn build_non_revocation_inputs(
    sk_master_hex: &str,
    verifier_pk_hex: &str,
    verifier_nonce_hex: &str,
    revoked_commits_hex: Vec<String>,
    identity_commits_hex: Vec<String>,
) -> Result<JsValue, JsValue> {
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let mut sk = sk;
    let vpk = decode32(verifier_pk_hex, "verifierPk").map_err(to_js)?;
    let nonce = decode32(verifier_nonce_hex, "verifierNonce").map_err(to_js)?;
    let secret = erebusid_core::zk::id_secret(&sk);
    let commit = erebusid_core::zk::id_commit(secret);
    let tag = erebusid_core::zk::session_tag(&sk, &vpk, &nonce);
    sk.fill(0);

    // Identity registry: the commitment MUST be present (membership).
    let id_tree = tree_from_hex_list(&identity_commits_hex, &|raw| {
        erebusid_core::poseidon::fr_from_be32(raw)
    })
    .map_err(to_js)?;
    if id_tree.get(commit).is_none() {
        return Err(to_js(usage(
            "this identity is not enrolled (idCommit missing from the identity registry)",
        )));
    }
    let (id_root, siblings_id) = membership_siblings(&id_tree, commit).map_err(to_js)?;

    // Revocation accumulator: revokeLeaf = P(idCommit, 333); presence = revoked.
    let tree = tree_from_hex_list(&revoked_commits_hex, &|raw| {
        erebusid_core::zk::revoke_leaf(erebusid_core::poseidon::fr_from_be32(raw))
    })
    .map_err(to_js)?;
    let leaf = erebusid_core::zk::revoke_leaf(commit);
    if tree.get(leaf).is_some() {
        return Err(to_js(usage(
            "this identity is revoked — no proof can be minted",
        )));
    }
    let (root, siblings) = non_membership_siblings(&tree, leaf).map_err(to_js)?;
    let inputs = NonRevocationInputs {
        acc_root: root,
        session_tag: fr_decimal(tag),
        id_root,
        id_secret: fr_decimal(secret),
        siblings_id,
        verifier_pk: fr_decimal(erebusid_core::poseidon::fr_from_be32(&vpk)),
        verifier_nonce: fr_decimal(erebusid_core::poseidon::fr_from_be32(&nonce)),
        siblings,
    };
    json(&inputs).map_err(to_js)
}

/// Compiled `non_revocation.circom` input JSON.
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct NonRevocationInputs {
    /// Public: the revocation accumulator root (BE hex).
    pub acc_root: String,
    /// Public: `P(idSecret, sessionScope)` (decimal) — non-enumerable
    /// (EIP-0003 §2).
    pub session_tag: String,
    /// Public: the identity-registry root (BE hex).
    pub id_root: String,
    /// Private witness.
    pub id_secret: String,
    /// Private witness: identity-registry membership path.
    pub siblings_id: Vec<String>,
    pub verifier_pk: String,
    pub verifier_nonce: String,
    /// Private witness: 48 sibling values (decimal, leaf-first).
    pub siblings: Vec<String>,
}

/// §5.3 non-membership inputs — EIP-0002 + EIP-0003: the compiled
/// `non_membership` witness against the sanctions accumulator
/// (`x = P(idCommit, 111)`); fails closed if the identity IS sanctioned,
/// and binds to the enrolled identity via the identity-registry
/// membership (EIP-0003 §1).
#[wasm_bindgen(js_name = "buildNonMembershipInputs")]
pub fn build_non_membership_inputs(
    sk_master_hex: &str,
    verifier_pk_hex: &str,
    verifier_nonce_hex: &str,
    sanctioned_commits_hex: Vec<String>,
    identity_commits_hex: Vec<String>,
) -> Result<JsValue, JsValue> {
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let mut sk = sk;
    let vpk = decode32(verifier_pk_hex, "verifierPk").map_err(to_js)?;
    let nonce = decode32(verifier_nonce_hex, "verifierNonce").map_err(to_js)?;
    let secret = erebusid_core::zk::id_secret(&sk);
    let commit = erebusid_core::zk::id_commit(secret);
    let tag = erebusid_core::zk::session_tag(&sk, &vpk, &nonce);
    sk.fill(0);

    // Identity registry: the commitment MUST be present (membership).
    let id_tree = tree_from_hex_list(&identity_commits_hex, &|raw| {
        erebusid_core::poseidon::fr_from_be32(raw)
    })
    .map_err(to_js)?;
    if id_tree.get(commit).is_none() {
        return Err(to_js(usage(
            "this identity is not enrolled (idCommit missing from the identity registry)",
        )));
    }
    let (id_root, siblings_id) = membership_siblings(&id_tree, commit).map_err(to_js)?;

    // Sanctions accumulator: x = P(idCommit, 111); presence = sanctioned.
    let tree = tree_from_hex_list(&sanctioned_commits_hex, &|raw| {
        erebusid_core::zk::sanctions_element(erebusid_core::poseidon::fr_from_be32(raw))
    })
    .map_err(to_js)?;
    let x = erebusid_core::zk::sanctions_element(commit);
    if tree.get(x).is_some() {
        return Err(to_js(usage(
            "this identity is sanctioned — no proof can be minted",
        )));
    }
    let (root, siblings) = non_membership_siblings(&tree, x).map_err(to_js)?;
    let inputs = NonMembershipInputs {
        sanctions_root: root,
        session_tag: fr_decimal(tag),
        id_root,
        id_secret: fr_decimal(secret),
        siblings_id,
        verifier_pk: fr_decimal(erebusid_core::poseidon::fr_from_be32(&vpk)),
        verifier_nonce: fr_decimal(erebusid_core::poseidon::fr_from_be32(&nonce)),
        siblings,
    };
    json(&inputs).map_err(to_js)
}

/// Compiled `non_membership.circom` input JSON.
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct NonMembershipInputs {
    /// Public: the sanctions accumulator root (BE hex).
    pub sanctions_root: String,
    /// Public: `P(idSecret, sessionScope)` (decimal) — non-enumerable.
    pub session_tag: String,
    /// Public: the identity-registry root (BE hex).
    pub id_root: String,
    /// Private witness.
    pub id_secret: String,
    /// Private witness: identity-registry membership path.
    pub siblings_id: Vec<String>,
    pub verifier_pk: String,
    pub verifier_nonce: String,
    /// Private witness: 48 sibling values (decimal, leaf-first).
    pub siblings: Vec<String>,
}

/// §5.5 ghost-mode bundle inputs — EIP-0002 + EIP-0003: ONE proof
/// asserting "enrolled identity, unique in ctx, of legal age, not revoked,
/// not sanctioned", bound to a fresh (verifier, nonce) scope, revealing
/// nothing linkable. Every field is the compiled `ghost_mode.circom`
/// signal name.
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct GhostModeInputs {
    // Public.
    pub registry_root: String,
    pub ctx_field: String,
    pub nullifier: String,
    pub acc_root: String,
    pub sanctions_root: String,
    pub max_birthdate: String,
    pub birth_binding: String,
    pub session_tag: String,
    pub id_root: String,
    // Private witness.
    pub id_secret: String,
    pub siblings_id: Vec<String>,
    pub verifier_pk: String,
    pub verifier_nonce: String,
    pub birthdate_days: String,
    pub r_b: String,
    pub siblings_u: Vec<String>,
    pub siblings_r: Vec<String>,
    pub siblings_s: Vec<String>,
}

/// Build §5.5 ghost-mode inputs (EIP-0003). The SDK computes ALL witness
/// paths: `registry_nullifiers_hex` → uniqueness siblings,
/// `revoked_commits_hex` → non-revocation siblings, `sanctioned_commits_hex`
/// → sanctions siblings, `identity_commits_hex` → identity-registry
/// membership siblings (each list is the replica state the roots are
/// computed from). Any failing sub-statement (not enrolled / already
/// registered / revoked / sanctioned / under age) fails CLOSED here,
/// before a proof is attempted.
#[allow(clippy::too_many_arguments)]
pub fn build_ghost_mode_inputs(
    sk_master_hex: &str,
    ctx: &str,
    birthdate_days: u64,
    r_b_hex: &str,
    max_birthdate_days: u64,
    verifier_pk_hex: &str,
    verifier_nonce_hex: &str,
    registry_nullifiers_hex: Vec<String>,
    revoked_commits_hex: Vec<String>,
    sanctioned_commits_hex: Vec<String>,
    identity_commits_hex: Vec<String>,
) -> Result<JsValue, JsValue> {
    if birthdate_days > max_birthdate_days {
        return Err(to_js(usage(
            "birthdateDays exceed maxBirthdate — the age statement cannot hold",
        )));
    }
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let mut sk = sk;
    let vpk = decode32(verifier_pk_hex, "verifierPk").map_err(to_js)?;
    let nonce = decode32(verifier_nonce_hex, "verifierNonce").map_err(to_js)?;
    let secret = erebusid_core::zk::id_secret(&sk);
    let commit = erebusid_core::zk::id_commit(secret);
    let tag = erebusid_core::zk::session_tag(&sk, &vpk, &nonce);
    sk.fill(0);
    let nullifier = erebusid_core::zk::zk_nullifier_from_id_secret(secret, ctx);
    let raw = hex::decode(r_b_hex.trim().strip_prefix("0x").unwrap_or(r_b_hex.trim()))
        .map_err(|e| to_js(usage(format!("rB: invalid hex: {e}"))))?;
    let r_b = fr_from_be_bytes_mod(&raw);
    let binding = erebusid_core::zk::zk_birth_binding(birthdate_days, r_b);

    // Identity registry: the commitment MUST be present (membership).
    let id_tree = tree_from_hex_list(&identity_commits_hex, &|raw| {
        erebusid_core::poseidon::fr_from_be32(raw)
    })
    .map_err(to_js)?;
    if id_tree.get(commit).is_none() {
        return Err(to_js(usage(
            "this identity is not enrolled (idCommit missing from the identity registry)",
        )));
    }
    let (id_root, sibs_id) = membership_siblings(&id_tree, commit).map_err(to_js)?;

    // Uniqueness: registry tree; double-entry fails closed (§7.3).
    let reg_tree = tree_from_hex_list(&registry_nullifiers_hex, &|raw| {
        erebusid_core::poseidon::fr_from_be32(raw)
    })
    .map_err(to_js)?;
    if reg_tree.get(nullifier).is_some() {
        return Err(to_js(ErebusIdError::NullifierSeen));
    }
    let (reg_root, sibs_u) = non_membership_siblings(&reg_tree, nullifier).map_err(to_js)?;

    // Non-revocation: revokeLeaf = P(idCommit, 333); presence = revoked.
    let rev_tree = tree_from_hex_list(&revoked_commits_hex, &|raw| {
        erebusid_core::zk::revoke_leaf(erebusid_core::poseidon::fr_from_be32(raw))
    })
    .map_err(to_js)?;
    let revoke_leaf = erebusid_core::zk::revoke_leaf(commit);
    if rev_tree.get(revoke_leaf).is_some() {
        return Err(to_js(usage(
            "this identity is revoked — no proof can be minted",
        )));
    }
    let (rev_root, sibs_r) = non_membership_siblings(&rev_tree, revoke_leaf).map_err(to_js)?;

    // Sanctions: x = P(idCommit, 111); presence = sanctioned.
    let san_tree = tree_from_hex_list(&sanctioned_commits_hex, &|raw| {
        erebusid_core::zk::sanctions_element(erebusid_core::poseidon::fr_from_be32(raw))
    })
    .map_err(to_js)?;
    let x = erebusid_core::zk::sanctions_element(commit);
    if san_tree.get(x).is_some() {
        return Err(to_js(usage(
            "this identity is sanctioned — no proof can be minted",
        )));
    }
    let (san_root, sibs_s) = non_membership_siblings(&san_tree, x).map_err(to_js)?;

    let inputs = GhostModeInputs {
        registry_root: reg_root,
        ctx_field: fr_decimal(erebusid_core::zk::ctx_field(ctx)),
        nullifier: fr_decimal(nullifier),
        acc_root: rev_root,
        sanctions_root: san_root,
        max_birthdate: max_birthdate_days.to_string(),
        birth_binding: fr_decimal(binding),
        session_tag: fr_decimal(tag),
        id_root,
        id_secret: fr_decimal(secret),
        siblings_id: sibs_id,
        verifier_pk: fr_decimal(erebusid_core::poseidon::fr_from_be32(&vpk)),
        verifier_nonce: fr_decimal(erebusid_core::poseidon::fr_from_be32(&nonce)),
        birthdate_days: birthdate_days.to_string(),
        // REDUCED field element: the witness rB and the birthBinding above
        // must agree mod r (audit fix — an unreduced rB >= r failed at
        // proving time only, after the binding was already committed).
        r_b: fr_decimal(r_b),
        siblings_u: sibs_u,
        siblings_r: sibs_r,
        siblings_s: sibs_s,
    };
    json(&inputs).map_err(to_js)
}

/// §5.4 composite-basic inputs — the ghost bundle WITHOUT the sanctions
/// sub-statement (age ∧ unique ∧ non-revoked, one scope). Built directly
/// from the same derivations (no empty-tree patch-up: the compiled
/// `composite_basic.circom` simply has no sanctions signals).
#[allow(clippy::too_many_arguments)]
pub fn build_composite_basic_inputs(
    sk_master_hex: &str,
    ctx: &str,
    birthdate_days: u64,
    r_b_hex: &str,
    max_birthdate_days: u64,
    verifier_pk_hex: &str,
    verifier_nonce_hex: &str,
    registry_nullifiers_hex: Vec<String>,
    revoked_commits_hex: Vec<String>,
    identity_commits_hex: Vec<String>,
) -> Result<JsValue, JsValue> {
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let mut sk = sk;
    let vpk = decode32(verifier_pk_hex, "verifierPk").map_err(to_js)?;
    let nonce = decode32(verifier_nonce_hex, "verifierNonce").map_err(to_js)?;
    let secret = erebusid_core::zk::id_secret(&sk);
    let commit = erebusid_core::zk::id_commit(secret);
    let tag = erebusid_core::zk::session_tag(&sk, &vpk, &nonce);
    sk.fill(0);
    let nullifier = erebusid_core::zk::zk_nullifier_from_id_secret(secret, ctx);
    let raw = hex::decode(r_b_hex.trim().strip_prefix("0x").unwrap_or(r_b_hex.trim()))
        .map_err(|e| to_js(usage(format!("rB: invalid hex: {e}"))))?;
    let r_b = fr_from_be_bytes_mod(&raw);
    let binding = erebusid_core::zk::zk_birth_binding(birthdate_days, r_b);

    if birthdate_days > max_birthdate_days {
        return Err(to_js(usage(
            "birthdateDays exceed maxBirthdate — the age statement cannot hold",
        )));
    }
    let id_tree = tree_from_hex_list(&identity_commits_hex, &|raw| {
        erebusid_core::poseidon::fr_from_be32(raw)
    })
    .map_err(to_js)?;
    if id_tree.get(commit).is_none() {
        return Err(to_js(usage(
            "this identity is not enrolled (idCommit missing from the identity registry)",
        )));
    }
    let (id_root, sibs_id) = membership_siblings(&id_tree, commit).map_err(to_js)?;

    let reg_tree = tree_from_hex_list(&registry_nullifiers_hex, &|raw| {
        erebusid_core::poseidon::fr_from_be32(raw)
    })
    .map_err(to_js)?;
    if reg_tree.get(nullifier).is_some() {
        return Err(to_js(ErebusIdError::NullifierSeen));
    }
    let (reg_root, sibs_u) = non_membership_siblings(&reg_tree, nullifier).map_err(to_js)?;

    let rev_tree = tree_from_hex_list(&revoked_commits_hex, &|raw| {
        erebusid_core::zk::revoke_leaf(erebusid_core::poseidon::fr_from_be32(raw))
    })
    .map_err(to_js)?;
    let revoke_leaf = erebusid_core::zk::revoke_leaf(commit);
    if rev_tree.get(revoke_leaf).is_some() {
        return Err(to_js(usage(
            "this identity is revoked — no proof can be minted",
        )));
    }
    let (rev_root, sibs_r) = non_membership_siblings(&rev_tree, revoke_leaf).map_err(to_js)?;

    let inputs = CompositeBasicInputs {
        registry_root: reg_root,
        ctx_field: fr_decimal(erebusid_core::zk::ctx_field(ctx)),
        nullifier: fr_decimal(nullifier),
        acc_root: rev_root,
        max_birthdate: max_birthdate_days.to_string(),
        birth_binding: fr_decimal(binding),
        session_tag: fr_decimal(tag),
        id_root,
        id_secret: fr_decimal(secret),
        siblings_id: sibs_id,
        verifier_pk: fr_decimal(erebusid_core::poseidon::fr_from_be32(&vpk)),
        verifier_nonce: fr_decimal(erebusid_core::poseidon::fr_from_be32(&nonce)),
        birthdate_days: birthdate_days.to_string(),
        r_b: fr_decimal(r_b),
        siblings_u: sibs_u,
        siblings_r: sibs_r,
    };
    json(&inputs).map_err(to_js)
}

/// Compiled `composite_basic.circom` input JSON.
#[derive(Debug, Clone, Serialize, Deserialize, tsify::Tsify)]
#[serde(rename_all = "camelCase")]
pub struct CompositeBasicInputs {
    // Public.
    pub registry_root: String,
    pub ctx_field: String,
    pub nullifier: String,
    pub acc_root: String,
    pub max_birthdate: String,
    pub birth_binding: String,
    pub session_tag: String,
    pub id_root: String,
    // Private witness.
    pub id_secret: String,
    pub siblings_id: Vec<String>,
    pub verifier_pk: String,
    pub verifier_nonce: String,
    pub birthdate_days: String,
    pub r_b: String,
    pub siblings_u: Vec<String>,
    pub siblings_r: Vec<String>,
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
    let s = s.trim_start_matches('0').to_string();
    // Audit fix: an all-zero field element must render as "0", not "".
    if s.is_empty() {
        return "0".to_string();
    }
    s
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = "buildGhostModeInputs")]
pub fn build_ghost_mode_inputs_wasm(
    sk_master_hex: &str,
    ctx: &str,
    birthdate_days: &JsValue,
    r_b_hex: &str,
    max_birthdate_days: &JsValue,
    verifier_pk_hex: &str,
    verifier_nonce_hex: &str,
    registry_nullifiers_hex: Vec<String>,
    revoked_commits_hex: Vec<String>,
    sanctioned_commits_hex: Vec<String>,
    identity_commits_hex: Vec<String>,
) -> Result<JsValue, JsValue> {
    build_ghost_mode_inputs(
        sk_master_hex,
        ctx,
        checked_u64(birthdate_days, "birthdateDays")?,
        r_b_hex,
        checked_u64(max_birthdate_days, "maxBirthdate")?,
        verifier_pk_hex,
        verifier_nonce_hex,
        registry_nullifiers_hex,
        revoked_commits_hex,
        sanctioned_commits_hex,
        identity_commits_hex,
    )
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = "buildCompositeBasicInputs")]
pub fn build_composite_basic_inputs_wasm(
    sk_master_hex: &str,
    ctx: &str,
    birthdate_days: &JsValue,
    r_b_hex: &str,
    max_birthdate_days: &JsValue,
    verifier_pk_hex: &str,
    verifier_nonce_hex: &str,
    registry_nullifiers_hex: Vec<String>,
    revoked_commits_hex: Vec<String>,
    identity_commits_hex: Vec<String>,
) -> Result<JsValue, JsValue> {
    build_composite_basic_inputs(
        sk_master_hex,
        ctx,
        checked_u64(birthdate_days, "birthdateDays")?,
        r_b_hex,
        checked_u64(max_birthdate_days, "maxBirthdate")?,
        verifier_pk_hex,
        verifier_nonce_hex,
        registry_nullifiers_hex,
        revoked_commits_hex,
        identity_commits_hex,
    )
}

/// §5.1 (EIP-0001) — civil days since 1900-01-01 for a Gregorian date
/// (leap days counted). FAILS CLOSED on impossible dates (month 0/13, day
/// 31 of February, ...) — the release build has no debug_assert safety
/// net, so the wasm boundary must reject garbage explicitly (audit fix).
/// Exposed so the verifier computes `maxBirthdate` with THE SAME
/// arithmetic the circuit/witness use.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = "civilDaysFromDate")]
pub fn civil_days_from_date_js(year: i64, month: u32, day: u32) -> Result<JsValue, JsValue> {
    let days =
        erebusid_core::keys::civil_days_from_date_checked(year, month, day).map_err(to_js)?;
    if days < 0 {
        return Err(to_js(usage(format!(
            "civilDaysFromDate: {year}-{month:02}-{day:02} precedes the 1900-01-01 epoch"
        ))));
    }
    Ok(JsValue::from(days as u64))
}

/// §5.1 (EIP-0001) — the civil-days cutoff: `today − years` civil years,
/// Feb 29 clamped to Feb 28. THE VERIFIER calls this with its own clock —
/// never accept a cutoff the holder computed.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = "maxBirthdateDays")]
pub fn max_birthdate_days_js(today_days: i64, years: u32) -> i64 {
    erebusid_core::keys::max_birthdate_days(today_days, years)
}

/// EIP-0003 — the OPERATIVE registry nullifier
/// `P(P(idSecret, 777, ctxField), 111, ctxField)` (BE hex, the §7.3
/// record). The SHA3 nullifier of [`derive_nullifier`] stays for the
/// frozen v1.0 vectors only; networks register THIS value. Returns
/// `{ nullifier }` — the same container as [`derive_nullifier`]; the
/// context field element lives in the witness builders' output
/// (`UniquenessInputs.ctxField` and friends), not in this record.
/// 1.1.0 returned a JS `Map` with an undocumented extra `ctxField`
/// (container bug, fixed in 1.1.1).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = "deriveZkNullifier")]
pub fn derive_zk_nullifier_js(sk_master_hex: &str, ctx: &str) -> Result<JsValue, JsValue> {
    let sk = decode32(sk_master_hex, "skMaster").map_err(to_js)?;
    let mut sk = sk;
    let nullifier = erebusid_core::zk::zk_nullifier(&sk, ctx);
    sk.fill(0);
    json(&NullifierOut {
        nullifier: erebusid_core::poseidon::fr_to_be_hex(nullifier),
    })
    .map_err(to_js)
}
