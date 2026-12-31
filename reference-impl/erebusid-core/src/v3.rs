//! §10.3 — the **v3 era** (PQ-only suite): SLH-DSA-SHA2-128s (FIPS 205)
//! hash-based backup signatures and the §10.4 frozen-circuit registry.
//!
//! Compiled ONLY with the `v3-pq` cargo feature (which implies `v2-pq`, and
//! through it `ml-kem`) and only off-wasm32. The PQ math comes verbatim from
//! the published RustCrypto crates — `slh-dsa` 0.2 (SLH-DSA, FIPS 205) for
//! this module, with the v2-era `ml-dsa` 0.1 (ML-DSA-65, FIPS 204) carried
//! forward by [`crate::v2`] — nothing is invented.
//!
//! # The v3 row of the §10.3 migration table
//!
//! | v2 | v3 |
//! |----|----|
//! | ML-DSA-65 signatures; PQ-only master envelope | **PQ-only suite**: ML-DSA-65 (lattice, fast) + **SLH-DSA-128s** (hash-based, conservative); PQ-native SNARKs |
//!
//! # Why SLH-DSA-128s as the hash-based backup ([`slhdsa128s_keypair`])
//!
//! The v3 suite is **PQ-only** (§10.3): once a CRQC is credible, no
//! classical signature is trusted at all. The suite therefore carries BOTH
//! published NIST PQ signature standards:
//!
//! * **ML-DSA-65** (FIPS 204, [`crate::v2`]) — lattice-based, fast, small
//!   (3309-byte signatures): the *operational* leg.
//! * **SLH-DSA-SHA2-128s** (FIPS 205, this module) — stateless hash-based,
//!   the **most conservative** PQ signature that exists: its security
//!   reduces to the pre-image resistance of a hash function alone, with **no
//!   structured-lattice assumption** for a future cryptanalytic break to
//!   attack. The price is size (7856-byte signatures) and signing speed,
//!   which is exactly what one accepts for a *backup* leg.
//!
//! The SHA2-**128s** ("small") parameter set is chosen over SHA2-128f and
//! the SHAKE variants to minimize the signature (7856 bytes, the smallest
//! FIPS 205 offers) at the cost of signing time — the right trade for
//! long-lived identity signatures that are signed once and verified often.
//! Sizes follow FIPS 205 (§9 parameter table; n = 16): pk 32 B, sk 64 B,
//! sig 7856 B — asserted against the published crate in the tests below.
//!
//! # Frozen circuits (§10.4 — "old proofs remain verifiable via frozen circuits")
//!
//! The v3 row changes the ZK layer to "PQ-native SNARKs (e.g.,
//! lattice-based)". §10.4 adds the two discipline rules this module
//! implements:
//!
//! 1. **Ceremony transparency** ("the reference verifier accepts proofs
//!    under any ceremony transcript that the community has validated, not
//!    only the project's"): the [`FrozenCircuitRegistry`] records, per
//!    frozen circuit, the SHA3-256 hash of the ceremony transcript its
//!    verifier is bound to — any community-validated transcript can be
//!    frozen as its own registry entry (a new `version` of the same circuit
//!    `id`), and proofs carry the transcript hash they were produced under.
//! 2. **Old proofs remain verifiable**: the registry is **append-only** —
//!    [`FrozenCircuitRegistry::freeze`] is the only mutation, there is no
//!    removal API, so a frozen circuit can never strand the old proofs that
//!    depend on it. The v1-era Groth16 slot ([`Ed25519V1SlotVerifier`])
//!    stays verifiable forever, independent of whatever the v3 PQ-native
//!    layer does.
//!
//! # Honest status of PQ-native SNARKs (A.0 discipline)
//!
//! No production-ready lattice-based SNARK with a published, audited pure-
//! Rust implementation exists today. The `pq_native_snark` slot is
//! therefore a **fail-closed integration point**
//! ([`PqNativeSnarkVerifier::verify_checked`] returns
//! [`ErebusIdError::PqSnarkUnavailable`]) — exactly like the v1
//! `CircuitUnavailable` precedent (§9.5): the registry accepts such a
//! verifier the day it exists, and until then it never fakes a pass.
//!
//! # Fail-closed contract
//!
//! Without the `v3-pq` feature this module does not exist (cfg-gated, the
//! `v2-pq` pattern): v3 functions are absent, they never return an invented
//! pass. Within the module, malformed keys/signatures/proofs fail closed
//! (`false` or an error), never `true`.

use rand_core::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256};
use slh_dsa::{
    Sha2_128s, Signature as SlhSignature, SigningKey as SlhSigningKey,
    VerifyingKey as SlhVerifyingKey,
};
use std::sync::Arc;

use crate::error::{ErebusIdError, Result};

// ---------------------------------------------------------------------------
// SLH-DSA-SHA2-128s (FIPS 205) sizes — asserted against the published crate
// in the tests below (FIPS 205 §9, n = 16: pk 32, sk 64, sig 7856).
// ---------------------------------------------------------------------------

/// SLH-DSA-SHA2-128s public-key size (`pk` = pk_seed ‖ pk_root, 2·n = 32 B).
pub const SLHDSA128S_VK_BYTES: usize = 32;
/// SLH-DSA-SHA2-128s secret-key size (sk_seed ‖ sk_prf ‖ pk, 4·n = 64 B).
pub const SLHDSA128S_SK_BYTES: usize = 64;
/// SLH-DSA-SHA2-128s signature size (FIPS 205 §9: the smallest, 7856 B).
pub const SLHDSA128S_SIG_BYTES: usize = 7856;

fn internal(e: impl std::fmt::Display) -> ErebusIdError {
    ErebusIdError::Internal(format!("v3: {e}"))
}

// ---------------------------------------------------------------------------
// RNG bridge: the published `slh-dsa` 0.2 crate speaks the `rand_core` 0.10
// `TryRng`/`CryptoRng` interface; the workspace standardizes on `rand_core`
// 0.6. This adapter is the entire bridge (pure delegation, no entropy of its
// own) so the public v3 API keeps the same `RngCore + CryptoRng` signature
// as the v2 module.
// ---------------------------------------------------------------------------

/// Bridges a workspace `rand_core` 0.6 CSPRNG to the `rand_core` 0.10
/// interface the published `slh-dsa` crate expects. Pure delegation: every
/// byte comes from the wrapped generator.
struct RngBridge<'a, R: RngCore + CryptoRng>(&'a mut R);

impl<R: RngCore + CryptoRng> rand_core_010::TryRng for RngBridge<'_, R> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        Ok(self.0.next_u32())
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        Ok(self.0.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

// `TryCryptoRng` is a marker over `TryRng` (rand_core 0.10); opting in gives
// `CryptoRng` via its blanket impl, satisfying `SigningKey::new`'s bound.
impl<R: RngCore + CryptoRng> rand_core_010::TryCryptoRng for RngBridge<'_, R> {}

// ---------------------------------------------------------------------------
// SLH-DSA-SHA2-128s keypair / sign / verify (§10.3 v3 signatures)
// ---------------------------------------------------------------------------

/// §10.3 — generate an **SLH-DSA-SHA2-128s** keypair (FIPS 205) with the
/// given CSPRNG.
///
/// Key generation is FIPS 205 `slh_keygen`: fresh `sk_seed`, `sk_prf` and
/// `pk_seed` are drawn from `rng` (the crate's `SigningKey::new`), and
/// `pk_root` is derived as in Algorithm 18. Returns the raw byte encodings
/// `(vk, sk)` — **32 / 64 bytes** (vk = pk_seed ‖ pk_root, sk = sk_seed ‖
/// sk_prf ‖ pk). See the module docs for why the 128s ("small", SHA2)
/// parameter set is the hash-based backup leg of the v3 suite.
pub fn slhdsa128s_keypair<R: RngCore + CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut bridge = RngBridge(rng);
    let sk = SlhSigningKey::<Sha2_128s>::new(&mut bridge);
    // `Keypair::verifying_key` derives the public key from the secret one.
    use slh_dsa::signature::Keypair;
    let vk = sk.verifying_key();
    Ok((vk.to_bytes().to_vec(), sk.to_bytes().to_vec()))
}

/// §10.3 — sign `msg` with an SLH-DSA-SHA2-128s secret key (the 64-byte
/// encoding produced by [`slhdsa128s_keypair`]). Returns the 7856-byte
/// signature.
///
/// The `slh-dsa` `Signer` implementation is the **deterministic variant** of
/// SLH-DSA (`slh_sign`, FIPS 205 Algorithm 19, empty context string) —
/// RFC-style domain separation is carried by the transcript tags themselves,
/// exactly like the v2 ML-DSA leg ([`crate::v2::mldsa65_sign`]).
pub fn slhdsa128s_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    use slh_dsa::signature::Signer;
    let sk = SlhSigningKey::<Sha2_128s>::try_from(sk).map_err(|_| {
        ErebusIdError::Usage(format!(
            "SLH-DSA-128s sk must be {SLHDSA128S_SK_BYTES} bytes"
        ))
    })?;
    let sig: SlhSignature<Sha2_128s> = sk.try_sign(msg).map_err(internal)?;
    Ok(sig.to_bytes().to_vec())
}

/// §10.3 — verify an SLH-DSA-SHA2-128s signature. `vk` is the 32-byte
/// public-key encoding; `sig` the 7856-byte signature encoding. Malformed
/// keys or signatures fail closed (`false`).
pub fn slhdsa128s_verify(vk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use slh_dsa::signature::Verifier;
    let Ok(vk) = SlhVerifyingKey::<Sha2_128s>::try_from(vk) else {
        return false;
    };
    let Ok(sig) = SlhSignature::<Sha2_128s>::try_from(sig) else {
        return false;
    };
    vk.verify(msg, &sig).is_ok()
}

// ---------------------------------------------------------------------------
// §10.4 — the frozen-circuit registry: "old proofs remain verifiable via
// frozen circuits" + "the reference verifier accepts proofs under any
// ceremony transcript that the community has validated".
// ---------------------------------------------------------------------------

/// §10.4 — one frozen circuit slot: a circuit identifier, its source
/// commitment, the ceremony transcript it is bound to (if any), and the
/// epoch it was frozen at. Once registered in a [`FrozenCircuitRegistry`]
/// the record is immutable — there is no removal API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenCircuit {
    /// Stable circuit identifier (e.g. `"age_proof"`, `"uniqueness"`,
    /// `"pq_native_snark"`). Several `version`s of one id may coexist —
    /// that is the §10.4 multi-ceremony acceptance story.
    pub id: String,
    /// Monotonic version within the `id`; a re-ceremony or a circuit fix
    /// freezes a NEW version and never touches the old one.
    pub version: u32,
    /// SHA3-256 of the exact circuit source (`.circom` / equivalent) this
    /// record was frozen from — [`source_commitment_of`] computes it.
    pub source_commitment: [u8; 32],
    /// SHA3-256 of the trusted-setup ceremony transcript the verifier is
    /// bound to (§10.4 ceremony transparency). `None` for slots that do not
    /// require a ceremony (e.g. the v1-era stand-in slot before §9.5).
    pub ceremony_transcript_hash: Option<[u8; 32]>,
    /// The epoch counter at which the circuit was frozen (audit trail).
    pub frozen_at_epoch: u64,
}

/// §10.4 — the SHA3-256 commitment to a circuit's exact source bytes. What
/// the community verifies against the published ceremony transcript.
pub fn source_commitment_of(circuit_source: &[u8]) -> [u8; 32] {
    Sha3_256::digest(circuit_source).into()
}

/// §10.4 — a verifier for one frozen circuit slot.
///
/// `verify` is the fail-closed boolean path: malformed proofs return
/// `false`, never an error-level pass. Slots whose real verifier does not
/// exist yet override [`CircuitVerifier::verify_checked`] to return a
/// documented integration-point error (the §9.5 `CircuitUnavailable`
/// precedent) — they never fake a result.
pub trait CircuitVerifier: Send + Sync {
    /// Verify `proof` against `public_inputs`. Fail-closed on anything
    /// malformed.
    fn verify(&self, proof: &[u8], public_inputs: &[u8]) -> bool;

    /// The fallible dispatch path used by
    /// [`FrozenCircuitRegistry::verify_under`]. The default delegates to
    /// [`CircuitVerifier::verify`]; a slot with no working verifier yet
    /// overrides this to fail closed with its documented error.
    fn verify_checked(&self, proof: &[u8], public_inputs: &[u8]) -> Result<bool> {
        Ok(self.verify(proof, public_inputs))
    }
}

/// The **v1-era Groth16 circuit slot** stand-in (A.0 honesty).
///
/// Until the §9.5 trusted-setup ceremony produces the real Groth16/BLS12-381
/// circuits, this slot's "proof" artifact is an **Ed25519 signature over the
/// public inputs** (64 bytes) made by the holder's master signing key
/// ([`crate::keys::verify_ed25519`]). It is a stand-in that exercises the
/// registry plumbing end-to-end — append-only freezing, transcript binding,
/// dispatch — and is documented as such; it makes NO Groth16 soundness claim
/// and is replaced wholesale by the post-ceremony verifier without touching
/// the registry (the slot keeps its `id`/`version` and the frozen record
/// stays verifiable under the ceremony binding).
#[derive(Debug, Clone)]
pub struct Ed25519V1SlotVerifier {
    /// The 32-byte Ed25519 public key proofs are verified under.
    pub pk: [u8; 32],
}

impl CircuitVerifier for Ed25519V1SlotVerifier {
    fn verify(&self, proof: &[u8], public_inputs: &[u8]) -> bool {
        let Ok(sig): core::result::Result<&[u8; 64], _> = proof.try_into() else {
            return false; // fail closed: not a 64-byte Ed25519 signature
        };
        crate::keys::verify_ed25519(&self.pk, public_inputs, sig)
    }
}

/// The **`pq_native_snark` slot** — the §10.3 v3-row ZK layer, fail-closed.
///
/// The v3 era promises PQ-native SNARKs (e.g., lattice-based). No
/// production-ready lattice-based SNARK with a published, audited pure-Rust
/// implementation exists today, so this slot's verifier is an integration
/// point: [`CircuitVerifier::verify_checked`] returns
/// [`ErebusIdError::PqSnarkUnavailable`] unconditionally. The registry
/// accepts the real verifier the day it exists (freeze a new version of the
/// slot); until then no PQ-native "proof" ever verifies — and every v1-era
/// proof stays verifiable via its own frozen slot.
#[derive(Debug, Clone, Copy, Default)]
pub struct PqNativeSnarkVerifier;

impl CircuitVerifier for PqNativeSnarkVerifier {
    /// Never reached through [`CircuitVerifier::verify_checked`]; defined
    /// fail-closed (`false`) for direct callers of `verify`.
    fn verify(&self, _proof: &[u8], _public_inputs: &[u8]) -> bool {
        false
    }

    /// Fail closed: no production-ready lattice-based SNARK in pure Rust
    /// exists (§10.3 v3 row) — the documented integration-point error.
    fn verify_checked(&self, _proof: &[u8], _public_inputs: &[u8]) -> Result<bool> {
        Err(ErebusIdError::PqSnarkUnavailable)
    }
}

/// §10.4 — the **append-only** frozen-circuit registry.
///
/// Invariants, by construction:
///
/// * **Append-only** — [`FrozenCircuitRegistry::freeze`] is the only
///   mutation. There is NO removal API: a removed frozen circuit would
///   strand every old proof that references it, violating §10.4 ("old
///   proofs remain verifiable via frozen circuits").
/// * **Duplicate `(id, version)` rejected** — the same slot is never
///   silently re-frozen under a different verifier; a circuit change or
///   re-ceremony freezes a new `version`.
/// * **Ceremony binding** — when a record carries a
///   `ceremony_transcript_hash`, [`FrozenCircuitRegistry::verify_under`]
///   accepts only proofs produced under THAT community-validated transcript
///   (§10.4 ceremony transparency). Multi-ceremony acceptance is expressed
///   by freezing one version per validated transcript.
#[derive(Default)]
pub struct FrozenCircuitRegistry {
    entries: Vec<(FrozenCircuit, Arc<dyn CircuitVerifier>)>,
}

impl std::fmt::Debug for FrozenCircuitRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The verifier dispatch is a `dyn CircuitVerifier` (not `Debug`);
        // the audit surface is the frozen records themselves.
        f.debug_struct("FrozenCircuitRegistry")
            .field("circuits", &self.circuits().collect::<Vec<_>>())
            .finish()
    }
}

impl FrozenCircuitRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// §10.4 — **freeze** a circuit: append its record and the verifier
    /// dispatch for it. Idempotence is refused: freezing an `(id, version)`
    /// pair that already exists returns [`ErebusIdError::Usage`] — freeze a
    /// new `version` instead (the registry is append-only, nothing is
    /// overwritten).
    pub fn freeze(
        &mut self,
        circuit: FrozenCircuit,
        verifier: Arc<dyn CircuitVerifier>,
    ) -> Result<()> {
        if self
            .entries
            .iter()
            .any(|(c, _)| c.id == circuit.id && c.version == circuit.version)
        {
            return Err(ErebusIdError::Usage(format!(
                "frozen circuit `{}v{}` already registered (registry is append-only; freeze a new version)",
                circuit.id, circuit.version
            )));
        }
        self.entries.push((circuit, verifier));
        Ok(())
    }

    /// Full enumeration of the frozen records (audit trail; §10.4
    /// transparency). Order is freeze order; the slice has no removal API.
    pub fn circuits(&self) -> impl Iterator<Item = &FrozenCircuit> {
        self.entries.iter().map(|(c, _)| c)
    }

    /// Look up one frozen record.
    pub fn get(&self, circuit_id: &str, version: u32) -> Option<&FrozenCircuit> {
        self.entries
            .iter()
            .map(|(c, _)| c)
            .find(|c| c.id == circuit_id && c.version == version)
    }

    /// §10.4 — verify `proof` for `public_inputs` **under** the frozen
    /// circuit `(circuit_id, version)`.
    ///
    /// * Unknown `(id, version)` → [`ErebusIdError::Usage`] (fail closed —
    ///   nothing is verified outside the frozen set).
    /// * **Ceremony binding wire convention**: when the frozen record has a
    ///   `ceremony_transcript_hash`, the proof wire format is
    ///   `transcript_hash(32 B) ‖ proof_body`; the leading 32 bytes MUST
    ///   equal the frozen record's hash (a proof produced under any other
    ///   ceremony transcript is rejected with [`ErebusIdError::ProofFailure`],
    ///   as is a proof too short to carry the prefix). When the record has
    ///   no transcript binding the whole `proof` is passed through as the
    ///   body.
    /// * The body then goes to the slot's verifier
    ///   ([`CircuitVerifier::verify_checked`]) — which may itself fail
    ///   closed with a documented integration-point error (e.g.
    ///   [`ErebusIdError::PqSnarkUnavailable`]).
    ///
    /// A `false` return (or an error) is a reject; a `true` is emitted only
    /// by the registered verifier — never invented here.
    pub fn verify_under(
        &self,
        circuit_id: &str,
        version: u32,
        proof: &[u8],
        public_inputs: &[u8],
    ) -> Result<bool> {
        let Some((record, verifier)) = self
            .entries
            .iter()
            .find(|(c, _)| c.id == circuit_id && c.version == version)
        else {
            return Err(ErebusIdError::Usage(format!(
                "no frozen circuit `{circuit_id}v{version}` (old proofs verify only under frozen circuits, §10.4)"
            )));
        };

        // §10.4 ceremony binding: the proof must have been produced under
        // the transcript this record was frozen with.
        let body = match record.ceremony_transcript_hash {
            Some(expected) => {
                if proof.len() < 32 {
                    return Err(ErebusIdError::ProofFailure(
                        "proof shorter than the 32-byte ceremony transcript prefix".into(),
                    ));
                }
                let (prefix, body) = proof.split_at(32);
                if prefix != expected {
                    return Err(ErebusIdError::ProofFailure(
                        "proof ceremony transcript hash does not match the frozen record (§10.4)"
                            .into(),
                    ));
                }
                body
            }
            None => proof,
        };

        verifier.verify_checked(body, public_inputs)
    }
}

// ---------------------------------------------------------------------------
// Tests (§10.3 v3 row + §10.4)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;

    fn test_vk_sk() -> (Vec<u8>, Vec<u8>) {
        let mut rng = rand_core::OsRng;
        slhdsa128s_keypair(&mut rng).unwrap()
    }

    /// §10.3 — FIPS 205 SLH-DSA-SHA2-128s sizes (n = 16), asserted against
    /// the raw encodings produced by the published crate: pk 32, sk 64,
    /// sig 7856.
    #[test]
    fn slhdsa128s_sizes() {
        let (vk, sk) = test_vk_sk();
        assert_eq!(vk.len(), SLHDSA128S_VK_BYTES); // 32
        assert_eq!(sk.len(), SLHDSA128S_SK_BYTES); // 64
        let msg = b"erebus:v3-test";
        let sig = slhdsa128s_sign(&sk, msg).unwrap();
        assert_eq!(sig.len(), SLHDSA128S_SIG_BYTES); // 7856
    }

    /// §10.3 — sign/verify roundtrip; the secret key encoding round-trips
    /// through `try_from` (a re-serialized sk signs identically verified).
    #[test]
    fn slhdsa128s_sign_verify_roundtrip() {
        let (vk, sk) = test_vk_sk();
        let msg = b"erebus:v3-attestation";
        let sig = slhdsa128s_sign(&sk, msg).unwrap();
        assert!(slhdsa128s_verify(&vk, msg, &sig));
        // The sk bytes reconstruct to the same key: a second signature over
        // the same message verifies too.
        let sig2 = slhdsa128s_sign(&sk, msg).unwrap();
        assert!(slhdsa128s_verify(&vk, msg, &sig2));
    }

    /// §10.3 — tampered message, tampered signature, truncated signature,
    /// malformed keys: all fail closed; a different key does not verify.
    #[test]
    fn slhdsa128s_tamper_fails() {
        let (vk, sk) = test_vk_sk();
        let msg = b"erebus:v3-test";
        let sig = slhdsa128s_sign(&sk, msg).unwrap();
        assert!(!slhdsa128s_verify(&vk, b"erebus:v3-test-x", &sig));
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(!slhdsa128s_verify(&vk, msg, &bad));
        assert!(!slhdsa128s_verify(&vk, msg, &sig[..100])); // malformed signature
        assert!(!slhdsa128s_verify(&vk[..31], msg, &sig)); // malformed vk
        assert!(slhdsa128s_sign(&[0u8; 16], msg).is_err()); // malformed sk fails closed
        let (vk2, _sk2) = test_vk_sk();
        assert!(!slhdsa128s_verify(&vk2, msg, &sig)); // wrong key
    }

    /// §10.4 — the v1-era slot: freeze with an Ed25519 stand-in verifier,
    /// verify a 64-byte signature "proof" over the public inputs; a
    /// tampered proof or wrong length fails closed (`false`).
    #[test]
    fn frozen_registry_v1_slot_verify() {
        let mut rng = rand_core::OsRng;
        let sk = ed25519_dalek::SigningKey::generate(&mut rng);
        let pk: [u8; 32] = sk.verifying_key().to_bytes();

        let mut reg = FrozenCircuitRegistry::new();
        reg.freeze(
            FrozenCircuit {
                id: "age_proof".into(),
                version: 1,
                source_commitment: source_commitment_of(b"age_proof.circom v1"),
                ceremony_transcript_hash: None, // §9.5 ceremony still pending
                frozen_at_epoch: 1_700_000_000,
            },
            Arc::new(Ed25519V1SlotVerifier { pk }),
        )
        .unwrap();

        let public_inputs = b"erebus:public-inputs:age-over-18";
        let proof = sk.sign(public_inputs).to_bytes().to_vec();
        assert!(reg
            .verify_under("age_proof", 1, &proof, public_inputs)
            .unwrap());

        // Tampered proof body / wrong length fail closed.
        let mut bad = proof.clone();
        bad[0] ^= 1;
        assert!(!reg
            .verify_under("age_proof", 1, &bad, public_inputs)
            .unwrap());
        assert!(!reg
            .verify_under("age_proof", 1, &proof[..32], public_inputs)
            .unwrap());
        // Wrong public inputs fail closed.
        assert!(!reg
            .verify_under("age_proof", 1, &proof, b"erebus:public-inputs:age-over-21")
            .unwrap());
    }

    /// §10.4 — append-only by construction: freezing more circuits never
    /// invalidates earlier ones; the full enumeration reports every record
    /// in freeze order; unknown slots fail closed.
    #[test]
    fn frozen_registry_immutable_after_later_freezes() {
        let mut rng = rand_core::OsRng;
        let sk = ed25519_dalek::SigningKey::generate(&mut rng);
        let pk: [u8; 32] = sk.verifying_key().to_bytes();

        let mut reg = FrozenCircuitRegistry::new();
        reg.freeze(
            FrozenCircuit {
                id: "age_proof".into(),
                version: 1,
                source_commitment: source_commitment_of(b"age_proof.circom v1"),
                ceremony_transcript_hash: None,
                frozen_at_epoch: 1,
            },
            Arc::new(Ed25519V1SlotVerifier { pk }),
        )
        .unwrap();

        let public_inputs = b"erebus:pi";
        let proof = sk.sign(public_inputs).to_bytes().to_vec();
        assert!(reg
            .verify_under("age_proof", 1, &proof, public_inputs)
            .unwrap());

        // Later freezes (new id, new version of the same id).
        reg.freeze(
            FrozenCircuit {
                id: "uniqueness".into(),
                version: 1,
                source_commitment: source_commitment_of(b"uniqueness.circom v1"),
                ceremony_transcript_hash: None,
                frozen_at_epoch: 2,
            },
            Arc::new(Ed25519V1SlotVerifier { pk }),
        )
        .unwrap();
        reg.freeze(
            FrozenCircuit {
                id: "age_proof".into(),
                version: 2,
                source_commitment: source_commitment_of(b"age_proof.circom v2"),
                ceremony_transcript_hash: None,
                frozen_at_epoch: 3,
            },
            Arc::new(Ed25519V1SlotVerifier { pk }),
        )
        .unwrap();

        // The FIRST frozen circuit still verifies after the later freezes.
        assert!(reg
            .verify_under("age_proof", 1, &proof, public_inputs)
            .unwrap());
        // Full enumeration: every record present, in freeze order.
        let all: Vec<(String, u32)> = reg.circuits().map(|c| (c.id.clone(), c.version)).collect();
        assert_eq!(
            all,
            vec![
                ("age_proof".to_string(), 1),
                ("uniqueness".to_string(), 1),
                ("age_proof".to_string(), 2),
            ]
        );
        assert!(reg.get("uniqueness", 1).is_some());
        assert!(reg.get("nonexistent", 1).is_none());
        // Unknown slot → fail closed, never a verify.
        assert!(matches!(
            reg.verify_under("nonexistent", 1, &proof, public_inputs),
            Err(ErebusIdError::Usage(_))
        ));
    }

    /// §10.4 — the registry is append-only: re-freezing the same
    /// `(id, version)` is rejected, the original record is untouched.
    #[test]
    fn frozen_registry_duplicate_freeze_rejected() {
        let mut rng = rand_core::OsRng;
        let sk = ed25519_dalek::SigningKey::generate(&mut rng);
        let pk: [u8; 32] = sk.verifying_key().to_bytes();

        let mut reg = FrozenCircuitRegistry::new();
        let record = FrozenCircuit {
            id: "age_proof".into(),
            version: 1,
            source_commitment: source_commitment_of(b"age_proof.circom v1"),
            ceremony_transcript_hash: None,
            frozen_at_epoch: 1,
        };
        reg.freeze(record.clone(), Arc::new(Ed25519V1SlotVerifier { pk }))
            .unwrap();
        // Same (id, version) — rejected even with an identical record.
        assert!(matches!(
            reg.freeze(record, Arc::new(Ed25519V1SlotVerifier { pk })),
            Err(ErebusIdError::Usage(_))
        ));
        // The original record survived, unchanged and verifiable.
        assert_eq!(reg.circuits().count(), 1);
        assert_eq!(
            reg.get("age_proof", 1).unwrap().source_commitment,
            source_commitment_of(b"age_proof.circom v1")
        );
    }

    /// §10.3/§10.4 — the `pq_native_snark` slot fails CLOSED with the
    /// documented `PqSnarkUnavailable` integration-point error: no
    /// production-ready lattice-based SNARK exists in pure Rust today, and
    /// nothing is faked. The v1 slot keeps verifying alongside it.
    #[test]
    fn pq_native_snark_slot_fails_closed() {
        let mut reg = FrozenCircuitRegistry::new();
        reg.freeze(
            FrozenCircuit {
                id: "pq_native_snark".into(),
                version: 1,
                source_commitment: source_commitment_of(b"pq-native-snark: reserved slot"),
                ceremony_transcript_hash: None,
                frozen_at_epoch: 1,
            },
            Arc::new(PqNativeSnarkVerifier),
        )
        .unwrap();
        let res = reg.verify_under("pq_native_snark", 1, &[0u8; 128], b"erebus:pi");
        assert!(matches!(res, Err(ErebusIdError::PqSnarkUnavailable)));
        assert_eq!(res.unwrap_err().exit_code(), 4);
    }

    /// §10.4 ceremony transparency — a proof bound to a frozen ceremony
    /// transcript verifies; a proof carrying ANY other transcript hash (or
    /// no prefix at all) is rejected. A circuit frozen without a binding
    /// accepts the raw proof body.
    #[test]
    fn ceremony_transcript_hash_binding() {
        let mut rng = rand_core::OsRng;
        let sk = ed25519_dalek::SigningKey::generate(&mut rng);
        let pk: [u8; 32] = sk.verifying_key().to_bytes();

        // Two community-validated transcripts for the same circuit id
        // (§10.4: "any ceremony transcript that the community has
        // validated" — each gets its own frozen version).
        let transcript_a = Sha3_256::digest(b"ceremony-transcript-A").into();
        let transcript_b = Sha3_256::digest(b"ceremony-transcript-B").into();
        assert_ne!(transcript_a, transcript_b);

        let mut reg = FrozenCircuitRegistry::new();
        for (version, hash) in [(1u32, transcript_a), (2, transcript_b)] {
            reg.freeze(
                FrozenCircuit {
                    id: "age_proof".into(),
                    version,
                    source_commitment: source_commitment_of(b"age_proof.circom"),
                    ceremony_transcript_hash: Some(hash),
                    frozen_at_epoch: u64::from(version),
                },
                Arc::new(Ed25519V1SlotVerifier { pk }),
            )
            .unwrap();
        }

        let public_inputs = b"erebus:pi";
        let body = sk.sign(public_inputs).to_bytes().to_vec();

        // Proof produced under transcript A verifies under the A-bound
        // record (v1) and NOT under the B-bound record (v2) — and vice
        // versa.
        let mut proof_a = Vec::new();
        proof_a.extend_from_slice(&transcript_a);
        proof_a.extend_from_slice(&body);
        assert!(reg
            .verify_under("age_proof", 1, &proof_a, public_inputs)
            .unwrap());
        assert!(matches!(
            reg.verify_under("age_proof", 2, &proof_a, public_inputs),
            Err(ErebusIdError::ProofFailure(_))
        ));

        let mut proof_b = Vec::new();
        proof_b.extend_from_slice(&transcript_b);
        proof_b.extend_from_slice(&body);
        assert!(reg
            .verify_under("age_proof", 2, &proof_b, public_inputs)
            .unwrap());
        assert!(matches!(
            reg.verify_under("age_proof", 1, &proof_b, public_inputs),
            Err(ErebusIdError::ProofFailure(_))
        ));

        // A proof without its transcript prefix is rejected outright.
        assert!(matches!(
            reg.verify_under("age_proof", 1, &body, public_inputs),
            Err(ErebusIdError::ProofFailure(_))
        ));

        // A circuit frozen WITHOUT a transcript binding (pre-§9.5 slot)
        // accepts the raw body unchanged.
        reg.freeze(
            FrozenCircuit {
                id: "unbound".into(),
                version: 1,
                source_commitment: source_commitment_of(b"unbound"),
                ceremony_transcript_hash: None,
                frozen_at_epoch: 9,
            },
            Arc::new(Ed25519V1SlotVerifier { pk }),
        )
        .unwrap();
        assert!(reg
            .verify_under("unbound", 1, &body, public_inputs)
            .unwrap());
    }

    /// §10.4 — the source commitment is SHA3-256 of the exact source bytes
    /// (deterministic, byte-sensitive).
    #[test]
    fn source_commitment_is_sha3_256_of_source() {
        use sha3::Digest;
        let a = source_commitment_of(b"age_proof.circom v1");
        let b = source_commitment_of(b"age_proof.circom v2");
        assert_ne!(a, b);
        assert_eq!(
            a,
            <[u8; 32]>::try_from(Sha3_256::digest(b"age_proof.circom v1").as_slice()).unwrap()
        );
    }
}
