//! §3.6 — the key hierarchy: master keys, context keys, the hybrid PQ
//! envelope, and Algorithm 4.1 (identity generation).
//!
//! ```text
//! master key  sk_master          (offline, cold; protected by hybrid PQ envelope)
//!     │
//!     ├── context keys  sk_ctx    (derived: HKDF-SHA3-256, §3.6 / B.1)
//!     │       └── nullifiers, per-context signatures
//!     ├── attestation key         (signs WoT operations)
//!     └── recovery shares         (split to guardians, §4.4)
//! ```
//!
//! * `sk_master` is the 32-byte Ed25519 seed (RFC 8032); `pk` is derived
//!   from the seed exactly as the RFC specifies.
//! * [`MasterKey`] zeroizes the seed on drop (§10.4).
//! * [`hybrid_envelope`] is the ML-KEM-768 integration point (§3.2/§10.3):
//!   nothing is invented — without a wired-in implementation it returns
//!   [`ErebusIdError::PqEnvelopeUnavailable`].

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use zeroize::{Zeroize, Zeroizing};

use crate::constants::{DEFAULT_AGE_THRESHOLD_YEARS, SECONDS_PER_YEAR, TAG_KEY_SALT};
#[cfg(not(all(feature = "ml-kem", not(target_arch = "wasm32"))))]
use crate::error::ErebusIdError;
use crate::error::Result;

// ---------------------------------------------------------------------------
// Context keys (§3.6 / Appendix B.1)
// ---------------------------------------------------------------------------

/// §3.6 — derive the 32-byte context key for `ctx`:
/// `HKDF-SHA3-256(ikm = sk_master, salt = b"erebus:key", info = ctx, L = 32)`.
pub fn context_key(sk_master: &[u8; 32], ctx: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha3_256>::new(Some(TAG_KEY_SALT), sk_master);
    let mut okm = [0u8; 32];
    // L = 32 <= 255 * HashLen, so expand cannot fail here.
    hk.expand(ctx.as_bytes(), &mut okm)
        .expect("HKDF-Expand output length 32 is valid");
    okm
}

// ---------------------------------------------------------------------------
// Ed25519 (RFC 8032) signatures (§3.2)
// ---------------------------------------------------------------------------

/// Verify an Ed25519 signature (§3.2). `pk` and `sig` are the raw 32-/64-byte
/// encodings. Malformed keys or signatures fail closed (`false`).
pub fn verify_ed25519(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let vk = match VerifyingKey::from_bytes(pk) {
        Ok(vk) => vk,
        Err(_) => return false,
    };
    vk.verify(msg, &Signature::from_bytes(sig)).is_ok()
}

// ---------------------------------------------------------------------------
// Master key
// ---------------------------------------------------------------------------

/// The master secret key (§3.6). Holds the 32-byte Ed25519 seed only; the
/// expanded signing key is derived on demand and the seed is **zeroized on
/// drop** (§10.4).
pub struct MasterKey {
    seed: [u8; 32],
}

impl MasterKey {
    /// Wrap an existing 32-byte seed (the holder's cold-storage secret).
    pub fn from_seed(seed: &[u8; 32]) -> MasterKey {
        MasterKey { seed: *seed }
    }

    /// Generate a fresh master key from the OS CSPRNG (Algorithm 4.1 step 1).
    pub fn generate() -> MasterKey {
        use rand_core::RngCore;
        let mut seed = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut seed);
        MasterKey { seed }
    }

    /// The seed — zeroized when the guard drops.
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.seed)
    }

    /// `pk_master = Ed25519_public(sk_master)` (Algorithm 4.1 step 2).
    pub fn pk(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.seed).verifying_key().to_bytes()
    }

    /// `Sign_sk(m)` (§3.1): 64-byte Ed25519 signature over `msg`.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        SigningKey::from_bytes(&self.seed).sign(msg).to_bytes()
    }

    /// This identity's context key for `ctx` (§3.6).
    pub fn context_key(&self, ctx: &str) -> [u8; 32] {
        context_key(&self.seed, ctx)
    }

    /// This identity's nullifier for `ctx` (§3.3 / Appendix B.1).
    pub fn nullifier(&self, ctx: &str) -> [u8; 32] {
        crate::nullifier::nullifier(&self.seed, ctx)
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // §10.4 — key material never appears in debug output.
        f.write_str("MasterKey(<zeroized on drop>)")
    }
}

// ---------------------------------------------------------------------------
// Identity object (Algorithm 4.1)
// ---------------------------------------------------------------------------

/// The public identity object (Algorithm 4.1): contains nothing linkable,
/// is not registered anywhere central.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub pk_master: [u8; 32],
    /// Hybrid PQ envelope blob (ML-KEM-768, §3.2/§10.3). `None` until a
    /// wired-in implementation produces it — no invented PQ math.
    pub pq_blob: Option<Vec<u8>>,
    pub version: u32,
}

/// Algorithm 4.1 — identity generation:
/// 1. `sk_master ← random(32)`; 2. `pk_master ← Ed25519_public(sk_master)`;
/// 3. `pq_blob ← HybridKEM_Encapsulate(pk_master)` (integration point,
/// `None` while [`hybrid_envelope`] is unavailable); 4. identity =
/// `{ pk_master, pq_blob, version: 1 }`.
pub fn enroll() -> (Identity, MasterKey) {
    let sk = MasterKey::generate();
    let identity = Identity {
        pk_master: sk.pk(),
        pq_blob: hybrid_envelope_blob(&sk.pk()).ok(),
        version: 1,
    };
    (identity, sk)
}

// ---------------------------------------------------------------------------
// Hybrid PQ envelope (§3.2 / §10.3) — ML-KEM-768 via a KEX-combiner.
//
// Compiled ONLY with the `ml-kem` cargo feature and only off-wasm32: the
// PQ math comes verbatim from the published `pqc_kyber` crate (Kyber768,
// the pre-standard naming of ML-KEM-768, FIPS 203) — nothing is invented.
// Without the feature the [`ErebusIdError::PqEnvelopeUnavailable`] path
// stays exactly as the API contract specifies.
// ---------------------------------------------------------------------------

#[cfg(all(feature = "ml-kem", not(target_arch = "wasm32")))]
pub(crate) mod pq {
    use pqc_kyber::{decapsulate, encapsulate, keypair, KyberError, KYBER_SSBYTES};
    // Re-exported (crate-visible) for the roundtrip test's size assertions.
    #[cfg(test)]
    pub(crate) use pqc_kyber::{KYBER_CIPHERTEXTBYTES, KYBER_PUBLICKEYBYTES, KYBER_SECRETKEYBYTES};
    use rand_core::{CryptoRng, RngCore};
    use serde::{Deserialize, Serialize};
    use sha3::{Digest, Sha3_256};

    use crate::constants::TAG_PQ_COMBINER;
    use crate::error::{ErebusIdError, Result};

    /// §3.2 — the `pq_blob` payload: `{ ek, ct, nonce }`, serialized with
    /// serde (JSON; hex strings for compactness). `ek` is the ML-KEM-768
    /// encapsulation key, `ct` the ciphertext, `nonce` a fresh 32-byte
    /// value binding this envelope instance.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PqEnvelopeBlob {
        /// ML-KEM-768 encapsulation key (1184 bytes, hex).
        pub ek: String,
        /// ML-KEM-768 ciphertext (1088 bytes, hex).
        pub ct: String,
        /// Fresh 32-byte per-envelope nonce (hex).
        pub nonce: String,
    }

    fn kyber_err(e: KyberError) -> ErebusIdError {
        ErebusIdError::KeyError(format!("ML-KEM-768 (Kyber768): {e:?}"))
    }

    fn internal(e: impl std::fmt::Display) -> ErebusIdError {
        ErebusIdError::Internal(format!("pq envelope serialization: {e}"))
    }

    /// §3.2 — generate an ML-KEM-768 (Kyber768) keypair with the given RNG.
    /// Returns the raw `(ek, sk)` byte encodings (1184 / 2400 bytes).
    pub fn kem_keypair<R: RngCore + CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>)> {
        // 0.7: keypair() is fallible (parameter check) — map to KeyError.
        let kp = keypair(rng).map_err(kyber_err)?;
        Ok((kp.public.to_vec(), kp.secret.to_vec()))
    }

    /// §3.2 — encapsulate to `ek`: returns `(ct, kem_ss)` where `ct` is the
    /// 1088-byte ciphertext and `kem_ss` the 32-byte KEM shared secret.
    pub fn encapsulate_to<R: RngCore + CryptoRng>(ek: &[u8], rng: &mut R) -> Result<(Vec<u8>, [u8; KYBER_SSBYTES])> {
        let (ct, ss) = encapsulate(ek, rng).map_err(kyber_err)?;
        Ok((ct.to_vec(), ss))
    }

    /// §3.2 — decapsulate `ct` under `sk` (the KEX-combiner's PQ leg).
    pub fn decapsulate_ct(ct: &[u8], sk: &[u8]) -> Result<[u8; KYBER_SSBYTES]> {
        decapsulate(ct, sk).map_err(kyber_err)
    }

    /// §3.2 — the classical leg of the combiner: an Ed25519
    /// "ECDH-flavored" binding factor derived from the master public key,
    /// `classical_ss = SHA3-256(pk_master)`. Documented honestly: the full
    /// classical ECDH leg (X25519) arrives with the v2 ML-DSA era per the
    /// §10.3 migration table; v1 binds the envelope to the master key
    /// identity instead of inventing new classical math.
    pub fn classical_binding(pk_master: &[u8; 32]) -> [u8; 32] {
        Sha3_256::digest(pk_master).into()
    }

    /// §3.2 — the KEX-combiner, exactly as specified:
    /// `combined = SHA3-256(kem_ss ‖ classical_ss ‖ b"erebus:pq-combiner")`.
    pub fn combine(kem_ss: &[u8], classical_ss: &[u8]) -> [u8; 32] {
        Sha3_256::new()
            .chain_update(kem_ss)
            .chain_update(classical_ss)
            .chain_update(TAG_PQ_COMBINER)
            .finalize()
            .into()
    }

    /// §3.2 — build the hybrid envelope: fresh ML-KEM-768 keypair,
    /// encapsulation to `ek`, KEX-combined with the classical binding
    /// factor, serialized as [`PqEnvelopeBlob`]. Returns
    /// `(pq_blob, kem_sk)` — the 2400-byte KEM secret key must be escrowed
    /// by the holder for cold storage (out-of-band, alongside the §4.4
    /// recovery shares); it is NOT part of the public blob.
    pub fn envelope<R: RngCore + CryptoRng>(
        pk_master: &[u8; 32],
        rng: &mut R,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let (ek, sk) = kem_keypair(rng)?;
        let (ct, kem_ss) = encapsulate_to(&ek, rng)?;
        let classical_ss = classical_binding(pk_master);
        // The hybrid symmetric key the holder derives when opening the
        // envelope — derived here to prove the combiner runs; not serialized.
        let _combined = combine(&kem_ss, &classical_ss);
        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);
        let blob = PqEnvelopeBlob {
            ek: hex::encode(&ek),
            ct: hex::encode(&ct),
            nonce: hex::encode(nonce),
        };
        Ok((serde_json::to_vec(&blob).map_err(internal)?, sk))
    }

    /// Re-derive the combined hybrid key from the escrowed material:
    /// decapsulate `ct` with `kem_sk`, combine with the classical binding
    /// of `pk_master`. Deterministic — equals the encapsulator's `_combined`.
    pub fn open_envelope(pk_master: &[u8; 32], ct: &[u8], kem_sk: &[u8]) -> Result<[u8; 32]> {
        let kem_ss = decapsulate_ct(ct, kem_sk)?;
        Ok(combine(&kem_ss, &classical_binding(pk_master)))
    }
}

#[cfg(all(feature = "ml-kem", not(target_arch = "wasm32")))]
pub use pq::{classical_binding, combine, decapsulate_ct, encapsulate_to, kem_keypair, open_envelope, PqEnvelopeBlob};

#[cfg(all(feature = "ml-kem", not(target_arch = "wasm32")))]
/// §3.2/§10.3 — the hybrid post-quantum envelope (feature `ml-kem`):
/// classical Ed25519 alongside ML-KEM-768 (Kyber768 via the published
/// `pqc_kyber` crate — FIPS 203 pre-standard naming) through the KEX-combiner
/// `combined = SHA3-256(kem_ss ‖ classical_ss ‖ b"erebus:pq-combiner")`.
///
/// Returns the `pq_blob = { ek, ct, nonce }` (serde/JSON). The ML-KEM
/// secret key is generated and encapsulated against here but is NOT
/// returned by this keyless entry point — escrow it via
/// [`pq::envelope`]/[`hybrid_envelope_with_keypair`] (§4.4 out-of-band).
pub fn hybrid_envelope(pk_master: &[u8; 32]) -> Result<Vec<u8>> {
    use rand_core::OsRng;
    Ok(hybrid_envelope_with_keypair(pk_master, &mut OsRng)?.0)
}

#[cfg(all(feature = "ml-kem", not(target_arch = "wasm32")))]
/// [`hybrid_envelope`] returning the escrowed ML-KEM secret key too:
/// `(pq_blob, kem_sk)` (§3.2).
pub fn hybrid_envelope_with_keypair<R: rand_core::RngCore + rand_core::CryptoRng>(
    pk_master: &[u8; 32],
    rng: &mut R,
) -> Result<(Vec<u8>, Vec<u8>)> {
    pq::envelope(pk_master, rng)
}

#[cfg(not(all(feature = "ml-kem", not(target_arch = "wasm32"))))]
/// §3.2/§10.3 — the hybrid post-quantum envelope: classical Ed25519 alongside
/// ML-KEM-768 via a KEX-combiner.
///
/// **Integration point.** The `ml-kem` cargo feature (off by default) marks
/// where the FIPS-203 implementation plugs in. No PQ crate is in the
/// dependency tree and no PQ math is invented here: every input returns
/// [`ErebusIdError::PqEnvelopeUnavailable`]. It never returns `Ok` unless a
/// wired-in implementation exists behind the feature.
pub fn hybrid_envelope(_pk_master: &[u8; 32]) -> Result<Vec<u8>> {
    Err(ErebusIdError::PqEnvelopeUnavailable)
}

#[cfg(not(all(feature = "ml-kem", not(target_arch = "wasm32"))))]
/// Internal convenience for [`enroll`] (same integration point).
fn hybrid_envelope_blob(_pk_master: &[u8; 32]) -> Result<Vec<u8>> {
    Err(ErebusIdError::PqEnvelopeUnavailable)
}

#[cfg(all(feature = "ml-kem", not(target_arch = "wasm32")))]
/// Internal convenience for [`enroll`]: build the envelope over the actual
/// master public key. The ML-KEM secret key is generated here but not
/// retained by the keyless reference enrollment — a production holder
/// escrows it via [`hybrid_envelope_with_keypair`] (§4.4 out-of-band).
fn hybrid_envelope_blob(pk_master: &[u8; 32]) -> Result<Vec<u8>> {
    use rand_core::OsRng;
    hybrid_envelope_with_keypair(pk_master, &mut OsRng).map(|(blob, _sk)| blob)
}

// ---------------------------------------------------------------------------
// Age eligibility (§5.1, out-of-circuit evaluation of the in-circuit check)
// ---------------------------------------------------------------------------

/// §5.1 — the in-circuit check `current_epoch - birthdate >= threshold *
/// 31536000`, evaluated classically (the circuit constrains exactly this).
/// The boundary is **inclusive**: exactly 18 years is eligible.
pub fn age_eligible(birthdate: u64, current_epoch: u64, threshold_years: u64) -> bool {
    current_epoch.saturating_sub(birthdate) >= threshold_years.saturating_mul(SECONDS_PER_YEAR)
}

/// §5.1 — the default threshold in seconds.
pub fn default_age_threshold_seconds() -> u64 {
    DEFAULT_AGE_THRESHOLD_YEARS * SECONDS_PER_YEAR
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&hex::decode(s).unwrap());
        out
    }

    /// Vectors A.2 — the golden context key derivation.
    #[test]
    fn context_key_matches_golden() {
        let sk = hex32("ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634");
        assert_eq!(
            hex::encode(context_key(&sk, "erebus:voting:2027-fr")),
            "54e37e4378b93fca431dba00d853f75ba82bf79bba7b90728cb390afd3809251"
        );
    }

    #[test]
    fn context_keys_are_unlinkable_across_contexts() {
        let sk = hex32("ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634");
        let a = context_key(&sk, "erebus:voting:2027-fr");
        let b = context_key(&sk, "erebus:social:general");
        assert_ne!(a, b); // §3.3 property 2: computationally independent
    }

    /// Algorithm 4.1 — identity object shape; §10.4 — no key leakage.
    #[test]
    fn enroll_produces_version_1_identity() {
        let (identity, sk) = enroll();
        assert_eq!(identity.version, 1);
        assert_eq!(identity.pk_master, sk.pk());
        // Hybrid envelope availability follows the feature: without `ml-kem`
        // the integration point fails closed (no blob); with it, enrollment
        // produces the real `{ ek, ct, nonce }` blob (§3.2).
        #[cfg(not(all(feature = "ml-kem", not(target_arch = "wasm32"))))]
        assert!(identity.pq_blob.is_none()); // hybrid envelope unavailable
        #[cfg(all(feature = "ml-kem", not(target_arch = "wasm32")))]
        assert!(identity.pq_blob.is_some()); // hybrid envelope wired in
        assert_eq!(identity.pk_master.len(), 32);
    }

    /// §3.2 — tampered messages must fail verification.
    #[test]
    fn ed25519_tamper_fails() {
        let sk = MasterKey::from_seed(&hex32(
            "ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634",
        ));
        let msg = b"erebus:test-vector:v1.0";
        let sig = sk.sign(msg);
        assert!(verify_ed25519(&sk.pk(), msg, &sig));
        assert!(!verify_ed25519(&sk.pk(), b"erebus:test-vector:v1.0-x", &sig));
        let mut bad = sig;
        bad[0] ^= 1;
        assert!(!verify_ed25519(&sk.pk(), msg, &bad));
    }

    /// §3.6 — compromise of a context key never exposes the master.
    #[test]
    fn master_seed_is_not_a_context_key() {
        let sk = hex32("ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634");
        let ck = context_key(&sk, "erebus:voting:2027-fr");
        assert_ne!(&sk[..], &ck[..]);
    }

    /// §5.1 — boundary semantics of the age check (vectors A.6).
    #[test]
    fn age_boundary_is_inclusive() {
        let b = 1_000_000_000u64;
        assert!(age_eligible(b, b + 18 * SECONDS_PER_YEAR, 18));
        assert!(!age_eligible(b, b + 18 * SECONDS_PER_YEAR - 1, 18));
    }

    /// §3.2/§10.3 — without the `ml-kem` feature the hybrid envelope
    /// integration point fails closed (the contract's
    /// `PqEnvelopeUnavailable` path).
    #[cfg(not(all(feature = "ml-kem", not(target_arch = "wasm32"))))]
    #[test]
    fn hybrid_envelope_is_unavailable() {
        assert!(matches!(
            hybrid_envelope(&[0u8; 32]),
            Err(ErebusIdError::PqEnvelopeUnavailable)
        ));
    }

    /// §3.2/§10.3 — with the `ml-kem` feature: ML-KEM-768 roundtrip
    /// (`decapsulate(ct) == kem_ss`) and KEX-combiner determinism, plus the
    /// blob shape `{ ek, ct, nonce }`. Migration note (§10.3): ML-DSA-65
    /// signatures are a later era — nothing is invented here beyond the
    /// published Kyber768/ML-KEM-768 KEM.
    #[cfg(all(feature = "ml-kem", not(target_arch = "wasm32")))]
    #[test]
    fn pq_envelope_roundtrip_and_combiner_determinism() {
        let mut rng = rand_core::OsRng;

        // KEM roundtrip.
        let (ek, sk) = pq::kem_keypair(&mut rng).unwrap();
        assert_eq!(ek.len(), pq::KYBER_PUBLICKEYBYTES); // 1184
        assert_eq!(sk.len(), pq::KYBER_SECRETKEYBYTES); // 2400
        let (ct, kem_ss) = pq::encapsulate_to(&ek, &mut rng).unwrap();
        assert_eq!(ct.len(), pq::KYBER_CIPHERTEXTBYTES); // 1088
        let opened = pq::decapsulate_ct(&ct, &sk).unwrap();
        assert_eq!(opened, kem_ss);

        // Combiner determinism: same inputs → same hybrid key.
        let classical_ss = pq::classical_binding(&[7u8; 32]);
        let a = pq::combine(&kem_ss, &classical_ss);
        let b = pq::combine(&kem_ss, &classical_ss);
        assert_eq!(a, b);
        // Domain separation: a different classical factor gives a different
        // combined key.
        let other = pq::combine(&kem_ss, &pq::classical_binding(&[8u8; 32]));
        assert_ne!(a, other);

        // Full envelope: blob parses to { ek, ct, nonce } with the right
        // sizes; open_envelope re-derives exactly the encapsulator's key.
        let pk_master = [9u8; 32];
        let (blob, escrowed_sk) = pq::envelope(&pk_master, &mut rng).unwrap();
        let parsed: pq::PqEnvelopeBlob =
            serde_json::from_slice(&blob).expect("pq_blob is serde-serialized");
        assert_eq!(hex::decode(&parsed.ek).unwrap().len(), pq::KYBER_PUBLICKEYBYTES);
        assert_eq!(hex::decode(&parsed.ct).unwrap().len(), pq::KYBER_CIPHERTEXTBYTES);
        assert_eq!(hex::decode(&parsed.nonce).unwrap().len(), 32);
        let ct_bytes = hex::decode(&parsed.ct).unwrap();
        let rederived = pq::open_envelope(&pk_master, &ct_bytes, &escrowed_sk).unwrap();
        // open_envelope is exactly the §3.2 combiner over the escrowed
        // material: decapsulate(ct, kem_sk) ‖ classical binding of the
        // master key. (Each envelope encapsulates under its own fresh KEM
        // keypair, so the shared secret differs from the roundtrip
        // keypair's `opened` above — the hybrid key binds to the escrowed
        // kem_sk, not to any other envelope.)
        let escrowed_ss = pq::decapsulate_ct(&ct_bytes, &escrowed_sk).unwrap();
        assert_eq!(
            rederived,
            pq::combine(&escrowed_ss, &pq::classical_binding(&pk_master))
        );
        // A different master key binds the combiner to a different hybrid
        // key (the classical leg is part of the KEX combiner, §3.2).
        let other = pq::open_envelope(&[0xFFu8; 32], &ct_bytes, &escrowed_sk).unwrap();
        assert_ne!(rederived, other);
        assert_eq!(escrowed_sk.len(), pq::KYBER_SECRETKEYBYTES);
    }
}
