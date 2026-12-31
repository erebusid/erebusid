//! §10.3 — the **v2 era** (CRQC credible): ML-DSA-65 (FIPS 204)
//! signatures and the PQ-only master envelope.
//!
//! Compiled ONLY with the `v2-pq` cargo feature (which implies `ml-kem`)
//! and only off-wasm32. The PQ math comes verbatim from the published
//! RustCrypto crates — `ml-dsa` 0.1 (ML-DSA-65, FIPS 204) and `pqc_kyber`
//! (ML-KEM-768 via [`crate::keys::pq`]) — nothing is invented.
//!
//! # What changes from v1 (§10.3 migration table)
//!
//! | v1 | v2 |
//! |----|----|
//! | Ed25519 signatures | **ML-DSA-65 signatures** ([`mldsa65_sign`] / [`mldsa65_verify`]) |
//! | hybrid envelope: `combined = SHA3-256(kem_ss ‖ SHA3-256(pk_master) ‖ TAG_PQ_COMBINER)` | PQ-only envelope: `combined = SHA3-256(kem_ss ‖ SHA3-256(vk_mldsa) ‖ TAG_PQ_COMBINER_V2)` |
//!
//! The v1 combiner's *classical* leg (an Ed25519-flavored binding derived
//! from the master key) is **REPLACED** by an ML-DSA-65 verification-key
//! binding ([`mldsa_binding`]) with a new domain tag
//! (`TAG_PQ_COMBINER_V2 = b"erebus:pq-combiner-v2"`): once a CRQC is
//! credible, no classical leg is trusted, so the envelope binds to the
//! PQ signature key only (§10.3: "master envelope becomes PQ-only").
//! [`open_envelope_v2`] re-derives the combined key from the escrowed
//! material (the ML-KEM secret key, escrowed out-of-band per §4.4, plus
//! the holder's ML-DSA verification key) — exactly like the v1
//! `keys::pq::open_envelope` contract.
//!
//! # Rotation (§4.4 + §10.3 "without re-vouching")
//!
//! The §4.4 rotation machinery ([`crate::rotation`]) already carries the
//! attestations with the identity: the transcript moves trust to `pk_new`
//! and the ZK re-blinding proof carries the commitments — no re-vouching.
//! The v2 era only swaps the *signature algorithm* on the transcript legs:
//! [`sign_rotation_transcript_v2`] / [`verify_rotation_transcript_v2`] are
//! the ML-DSA-65 leg over the **same transcript shape** (Appendix B.3
//! message `pk_counterparty ‖ ts_be ‖ b"erebus:rotate"`, as produced by
//! [`crate::rotation::rotation_message`]) — no new transcript format is
//! introduced here, and the Ed25519 legs of [`crate::rotation`] are
//! untouched.
//!
//! # Fail-closed contract
//!
//! Without the `v2-pq` feature this module does not exist (cfg-gated,
//! exactly like the v1 `ml-kem` pattern): v2 functions are absent, they
//! never return an invented pass.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa65,
    Signature, SigningKey, VerifyingKey,
};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::constants::TAG_PQ_COMBINER_V2;
use crate::error::{ErebusIdError, Result};
use crate::keys::pq;

// ---------------------------------------------------------------------------
// ML-DSA-65 (FIPS 204) sizes — asserted against the published crate in
// the tests below (the crate's own size table: SigningKeySize 4032,
// VerifyingKeySize 1952, signature 3309 for MlDsa65).
// ---------------------------------------------------------------------------

/// ML-DSA-65 verification key encoding (`pkEncode`, FIPS 204 §5.3).
pub const MLDSA65_VK_BYTES: usize = 1952;
/// ML-DSA-65 secret key encoding (`skEncode`, FIPS 204 §5.3).
pub const MLDSA65_SK_BYTES: usize = 4032;
/// ML-DSA-65 signature encoding (`sigEncode`, FIPS 204 §5.3).
pub const MLDSA65_SIG_BYTES: usize = 3309;

fn key_err(e: impl std::fmt::Display) -> ErebusIdError {
    ErebusIdError::KeyError(format!("ML-DSA-65: {e}"))
}

fn internal(e: impl std::fmt::Display) -> ErebusIdError {
    ErebusIdError::Internal(format!("v2 envelope serialization: {e}"))
}

// ---------------------------------------------------------------------------
// ML-DSA-65 keypair / sign / verify (§10.3 v2 signatures)
// ---------------------------------------------------------------------------

/// §10.3 — generate an ML-DSA-65 keypair with the given CSPRNG.
///
/// Key generation is `ML-DSA.KeyGen` (FIPS 204 Algorithm 1): a fresh 32-byte
/// seed is drawn from `rng`, then `ML-DSA.KeyGen_internal` (Algorithm 6)
/// deterministically expands it. Returns the raw byte encodings
/// `(vk, sk)` — 1952 / 4032 bytes.
///
/// **Encoding note (documented honestly).** The published `ml-dsa` 0.1
/// crate prefers carrying the secret key as its 32-byte *seed* (its
/// `skEncode`/`skDecode` pair — the FIPS 204 §5.3 expanded form — is
/// deprecated there because `skDecode` does not validate maliciously
/// crafted keys). ErebusID's escrow contract (§4.4 out-of-band escrow,
/// same channel as the ML-KEM secret key) carries the FIPS 204 `skEncode`
/// form, so the 4032-byte expanded encoding is returned here; the
/// deprecation is acknowledged and the parse-side risk is handled by
/// reconstructing from keys that only ever originate from
/// [`mldsa65_keypair`].
pub fn mldsa65_keypair<R: RngCore + CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut seed_bytes = [0u8; 32];
    rng.fill_bytes(&mut seed_bytes);
    let seed =
        ml_dsa::Seed::try_from(&seed_bytes[..]).map_err(|_| key_err("internal: seed encoding"))?;
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let vk = sk.expanded_key().verifying_key().encode();
    #[allow(deprecated)]
    let sk_bytes = sk.expanded_key().to_expanded();
    Ok((vk.as_slice().to_vec(), sk_bytes.as_slice().to_vec()))
}

/// §10.3 — sign `msg` with an ML-DSA-65 secret key (the 4032-byte FIPS 204
/// `skEncode` form produced by [`mldsa65_keypair`]). Returns the 3309-byte
/// signature encoding.
///
/// The `ml-dsa` `Signer` implementation for the expanded key is the
/// **deterministic variant** of ML-DSA with an empty context string
/// (RFC-style domain separation is carried by the transcript tags
/// themselves, e.g. `b"erebus:rotate"` — see [`crate::rotation`]).
pub fn mldsa65_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let enc = ExpandedSigningKeyBytes::<MlDsa65>::try_from(sk).map_err(|_| {
        ErebusIdError::Usage(format!("ML-DSA-65 sk must be {MLDSA65_SK_BYTES} bytes"))
    })?;
    #[allow(deprecated)]
    let expanded = ExpandedSigningKey::<MlDsa65>::from_expanded(&enc);
    use ml_dsa::Signer;
    let sig = expanded.sign(msg);
    Ok(sig.encode().as_slice().to_vec())
}

/// §10.3 — verify an ML-DSA-65 signature. `vk` is the 1952-byte
/// `pkEncode` form; `sig` the 3309-byte `sigEncode` form. Malformed keys
/// or signatures fail closed (`false`).
pub fn mldsa65_verify(vk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa65>::try_from(vk) else {
        return false;
    };
    let Ok(enc_sig) = EncodedSignature::<MlDsa65>::try_from(sig) else {
        return false;
    };
    let Some(sigma) = Signature::<MlDsa65>::decode(&enc_sig) else {
        return false;
    };
    use ml_dsa::Verifier;
    VerifyingKey::<MlDsa65>::decode(&enc_vk)
        .verify(msg, &sigma)
        .is_ok()
}

// ---------------------------------------------------------------------------
// Rotation v2 (§4.4 + §10.3: "Rotation carries all live identities without
// re-vouching") — the PQ signature leg over the SAME transcript shape.
// ---------------------------------------------------------------------------

/// §4.4/§10.3 — sign a rotation transcript with the ML-DSA-65 leg.
///
/// `transcript_bytes` is the **same** Appendix B.3 signed message the
/// Ed25519 legs sign (`pk_counterparty ‖ ts_be ‖ b"erebus:rotate"`,
/// [`crate::rotation::rotation_message`]) — or the full serialized
/// transcript, whichever the rotation record carries; no new transcript
/// shape is introduced. The §4.4 machinery (attestations carried with the
/// identity, ZK re-blinding, nullifier-set carry-over) is unchanged and
/// NOT duplicated here: this is only the PQ signature algorithm swap.
pub fn sign_rotation_transcript_v2(sk_mldsa: &[u8], transcript_bytes: &[u8]) -> Result<Vec<u8>> {
    mldsa65_sign(sk_mldsa, transcript_bytes)
}

/// §4.4/§10.3 — verify the ML-DSA-65 leg of a rotation transcript.
/// Fail-closed on malformed inputs.
pub fn verify_rotation_transcript_v2(vk: &[u8], transcript: &[u8], sig: &[u8]) -> bool {
    mldsa65_verify(vk, transcript, sig)
}

// ---------------------------------------------------------------------------
// The PQ-only master envelope (§10.3 v2 row) — no classical leg.
// ---------------------------------------------------------------------------

/// §10.3 — the v2 binding leg, replacing the v1 classical (Ed25519) leg:
/// `mldsa_binding = SHA3-256(vk_mldsa)`. Binds the envelope to the
/// holder's PQ *signature* identity instead of any classical key.
pub fn mldsa_binding(vk_mldsa: &[u8]) -> [u8; 32] {
    Sha3_256::digest(vk_mldsa).into()
}

/// §10.3 — the PQ-only KEX-combiner, exactly as specified:
/// `combined = SHA3-256(kem_ss ‖ mldsa_binding ‖ TAG_PQ_COMBINER_V2)`.
/// (v1: `SHA3-256(kem_ss ‖ SHA3-256(pk_master) ‖ b"erebus:pq-combiner")`
/// — the classical leg is replaced by the ML-DSA binding and the domain
/// tag changes, so v1 and v2 combined keys are computationally unrelated.)
pub fn pq_only_combine(kem_ss: &[u8], mldsa_binding: &[u8; 32]) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(kem_ss)
        .chain_update(mldsa_binding)
        .chain_update(TAG_PQ_COMBINER_V2)
        .finalize()
        .into()
}

/// §10.3 — the `pq_blob` payload of the **v2 (PQ-only)** master envelope:
/// `{ version, ek, ct, nonce }` (serde/JSON, hex strings). Shape mirrors
/// the v1 [`crate::keys::pq::PqEnvelopeBlob`] with an explicit
/// `version: 2` discriminator — the combiner difference (ML-DSA binding +
/// `TAG_PQ_COMBINER_V2`) is re-derived from the holder's ML-DSA
/// verification key at open time, not serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqEnvelopeV2Blob {
    /// Envelope format version — always `2` (PQ-only combiner, §10.3).
    pub version: u32,
    /// ML-KEM-768 encapsulation key (1184 bytes, hex).
    pub ek: String,
    /// ML-KEM-768 ciphertext (1088 bytes, hex).
    pub ct: String,
    /// Fresh 32-byte per-envelope nonce (hex).
    pub nonce: String,
}

/// §10.3 — build the **v2 PQ-only master envelope**: ML-KEM-768
/// encapsulation to the holder's encapsulation key `ek_mlkem` (1184
/// bytes), KEX-combined with the ML-DSA-65 binding of `vk_mldsa` (1952
/// bytes) — **no Ed25519 leg**.
///
/// Returns `(pq_blob, combined)`:
///
/// * `pq_blob` — the serialized [`PqEnvelopeV2Blob`];
/// * `combined` — the 32-byte v2 hybrid key derived by the combiner at
///   encapsulation time.
///
/// **Escrow contract (§4.4, same as v1).** The ML-KEM-768 *secret* key
/// matching `ek_mlkem` was generated at master-key enrollment and is
/// escrowed out-of-band by the holder (the cold-storage channel shared
/// with the §4.4 guardian shares and the ML-DSA secret key). It is NOT
/// generated or returned here: this envelope encapsulates against the
/// holder's existing encapsulation key, and [`open_envelope_v2`]
/// re-derives `combined` from the escrowed material. (The v1
/// `keys::pq::envelope` generated a fresh KEM keypair per envelope and
/// returned its secret key; the v2 envelope keeps the holder's
/// long-lived ML-KEM keypair so the migration carries the already-escrowed
/// material — §10.3 "holders rotate to PQ keys" without re-escrow.)
///
/// Fail-closed: `vk_mldsa` must parse as an ML-DSA-65 verification key and
/// `ek_mlkem` must be a valid ML-KEM-768 encapsulation key, or
/// [`ErebusIdError::KeyError`] is returned — no envelope is emitted for
/// malformed keys.
pub fn envelope_v2_pq_only<R: RngCore + CryptoRng>(
    vk_mldsa: &[u8],
    ek_mlkem: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, [u8; 32])> {
    // Fail closed on malformed ML-DSA vk before touching the KEM.
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa65>::try_from(vk_mldsa) else {
        return Err(ErebusIdError::Usage(format!(
            "ML-DSA-65 vk must be {MLDSA65_VK_BYTES} bytes"
        )));
    };
    let _ = VerifyingKey::<MlDsa65>::decode(&enc_vk); // pkDecode accepts any 1952 bytes; the parse is the shape check

    // ML-KEM-768 encapsulation to the holder's ek (§10.3 v2 row).
    let (ct, kem_ss) = pq::encapsulate_to(ek_mlkem, rng)?;

    // The PQ-only combiner (ML-DSA binding leg, no classical leg).
    let combined = pq_only_combine(&kem_ss, &mldsa_binding(vk_mldsa));

    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce);
    let blob = PqEnvelopeV2Blob {
        version: 2,
        ek: hex::encode(ek_mlkem),
        ct: hex::encode(&ct),
        nonce: hex::encode(nonce),
    };
    Ok((serde_json::to_vec(&blob).map_err(internal)?, combined))
}

/// §10.3 — re-derive the v2 combined hybrid key from the escrowed
/// material: decapsulate `ct` with the escrowed ML-KEM secret key
/// `kem_sk`, combine with the ML-DSA binding of `vk_mldsa` under
/// `TAG_PQ_COMBINER_V2`. Deterministic — equals the encapsulator's
/// `combined`. A wrong `vk_mldsa` or wrong `kem_sk` yields a different
/// key (fail-closed by mismatch), never an error-level pass.
pub fn open_envelope_v2(vk_mldsa: &[u8], ct: &[u8], kem_sk: &[u8]) -> Result<[u8; 32]> {
    let kem_ss = pq::decapsulate_ct(ct, kem_sk)?;
    Ok(pq_only_combine(&kem_ss, &mldsa_binding(vk_mldsa)))
}

// ---------------------------------------------------------------------------
// Tests (§10.3)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rotation::rotation_message;

    fn test_vk_sk() -> (Vec<u8>, Vec<u8>) {
        let mut rng = rand_core::OsRng;
        mldsa65_keypair(&mut rng).unwrap()
    }

    /// §10.3 — FIPS 204 ML-DSA-65 parameter sizes, asserted against the
    /// raw encodings produced by the published crate.
    #[test]
    fn mldsa65_sizes() {
        let (vk, sk) = test_vk_sk();
        assert_eq!(vk.len(), MLDSA65_VK_BYTES); // 1952
        assert_eq!(sk.len(), MLDSA65_SK_BYTES); // 4032
        let msg = b"erebus:v2-test";
        let sig = mldsa65_sign(&sk, msg).unwrap();
        assert_eq!(sig.len(), MLDSA65_SIG_BYTES); // 3309
    }

    /// §10.3 — sign/verify roundtrip.
    #[test]
    fn mldsa65_sign_verify_roundtrip() {
        let (vk, sk) = test_vk_sk();
        let msg = b"erebus:rotation-transcript:v2";
        let sig = mldsa65_sign(&sk, msg).unwrap();
        assert!(mldsa65_verify(&vk, msg, &sig));
    }

    /// §10.3 — tampered message, tampered signature and truncated
    /// signature all fail verification (fail-closed).
    #[test]
    fn mldsa65_tamper_fails() {
        let (vk, sk) = test_vk_sk();
        let msg = b"erebus:v2-test";
        let sig = mldsa65_sign(&sk, msg).unwrap();
        assert!(!mldsa65_verify(&vk, b"erebus:v2-test-x", &sig));
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(!mldsa65_verify(&vk, msg, &bad));
        assert!(!mldsa65_verify(&vk, msg, &sig[..100])); // malformed signature
        assert!(!mldsa65_verify(&vk[..1951], msg, &sig)); // malformed vk
                                                          // A different key does not verify the signature.
        let (vk2, _sk2) = test_vk_sk();
        assert!(!mldsa65_verify(&vk2, msg, &sig));
    }

    /// §4.4/§10.3 — the rotation v2 leg signs the SAME transcript shape
    /// (`rotation_message`, Appendix B.3) and verifies under the holder's
    /// ML-DSA vk; a re-ordered or edited transcript fails.
    #[test]
    fn rotation_transcript_v2_leg() {
        let (vk, sk) = test_vk_sk();
        let msg = rotation_message(&[7u8; 32], 1_800_000_000);
        let sig = sign_rotation_transcript_v2(&sk, &msg).unwrap();
        assert!(verify_rotation_transcript_v2(&vk, &msg, &sig));
        assert!(!verify_rotation_transcript_v2(&vk, b"tampered", &sig));
        let (vk2, _sk2) = test_vk_sk();
        assert!(!verify_rotation_transcript_v2(&vk2, &msg, &sig));
    }

    /// §10.3 — envelope v2 open roundtrip: `open_envelope_v2` re-derives
    /// exactly the encapsulator's combined key from the escrowed material;
    /// the blob parses to `{ version: 2, ek, ct, nonce }` with the right
    /// sizes.
    #[test]
    fn envelope_v2_open_roundtrip() {
        let mut rng = rand_core::OsRng;

        // Holder keys: ML-DSA-65 keypair + long-lived ML-KEM-768 keypair
        // (the KEM secret key is escrowed out-of-band, §4.4).
        let (vk, sk) = test_vk_sk();
        let (ek, kem_sk) = pq::kem_keypair(&mut rng).unwrap();

        let (blob, combined) = envelope_v2_pq_only(&vk, &ek, &mut rng).unwrap();
        let parsed: PqEnvelopeV2Blob =
            serde_json::from_slice(&blob).expect("v2 pq_blob is serde-serialized");
        assert_eq!(parsed.version, 2);
        assert_eq!(
            hex::decode(&parsed.ek).unwrap().len(),
            pq::KYBER_PUBLICKEYBYTES
        );
        assert_eq!(
            hex::decode(&parsed.ct).unwrap().len(),
            pq::KYBER_CIPHERTEXTBYTES
        );
        assert_eq!(hex::decode(&parsed.nonce).unwrap().len(), 32);

        // open_envelope_v2 == the combiner over the escrowed material.
        let ct_bytes = hex::decode(&parsed.ct).unwrap();
        let escrowed_ss = pq::decapsulate_ct(&ct_bytes, &kem_sk).unwrap();
        let rederived = open_envelope_v2(&vk, &ct_bytes, &kem_sk).unwrap();
        assert_eq!(rederived, combined);
        assert_eq!(
            rederived,
            pq_only_combine(&escrowed_ss, &mldsa_binding(&vk))
        );

        // The signature key signs under the v2 era (sk escrowed alongside).
        let sig = mldsa65_sign(&sk, b"erebus:v2-enrollment").unwrap();
        assert!(mldsa65_verify(&vk, b"erebus:v2-enrollment", &sig));
    }

    /// §10.3 — a wrong ML-DSA vk (or wrong kem_sk) re-derives a DIFFERENT
    /// combined key: the PQ-only binding leg is part of the combiner, so a
    /// mismatched identity fails closed by mismatch.
    #[test]
    fn envelope_v2_wrong_binding_fails() {
        let mut rng = rand_core::OsRng;
        let (vk, _sk) = test_vk_sk();
        let (ek, kem_sk) = pq::kem_keypair(&mut rng).unwrap();
        let (_blob, combined) = envelope_v2_pq_only(&vk, &ek, &mut rng).unwrap();
        let parsed: PqEnvelopeV2Blob = serde_json::from_slice(&_blob).unwrap();
        let ct_bytes = hex::decode(&parsed.ct).unwrap();

        let (vk_wrong, _sk_wrong) = test_vk_sk();
        assert_ne!(
            open_envelope_v2(&vk_wrong, &ct_bytes, &kem_sk).unwrap(),
            combined
        );
        let (ek_wrong, kem_sk_wrong) = pq::kem_keypair(&mut rng).unwrap();
        let _ = ek_wrong;
        assert_ne!(
            open_envelope_v2(&vk, &ct_bytes, &kem_sk_wrong).unwrap(),
            combined
        );
    }

    /// §10.3 — malformed keys fail closed: the envelope rejects a
    /// non-ML-DSA vk with a usage error before any KEM work.
    #[test]
    fn envelope_v2_rejects_malformed_vk() {
        let mut rng = rand_core::OsRng;
        let (ek, _kem_sk) = pq::kem_keypair(&mut rng).unwrap();
        let res = envelope_v2_pq_only(&[0u8; 16], &ek, &mut rng);
        assert!(matches!(res, Err(ErebusIdError::Usage(_))));
    }

    /// §10.3 — domain separation: the v2 combiner (ML-DSA binding +
    /// TAG_PQ_COMBINER_V2) is computationally unrelated to the v1 combiner
    /// over the same KEM secret.
    #[cfg(all(feature = "ml-kem", not(target_arch = "wasm32")))]
    #[test]
    fn v2_combiner_differs_from_v1() {
        let mut rng = rand_core::OsRng;
        let (vk, _sk) = test_vk_sk();
        let (ek, _kem_sk) = pq::kem_keypair(&mut rng).unwrap();
        let (_ct, kem_ss) = pq::encapsulate_to(&ek, &mut rng).unwrap();
        let v2 = pq_only_combine(&kem_ss, &mldsa_binding(&vk));
        let v1 = pq::combine(&kem_ss, &pq::classical_binding(&[9u8; 32]));
        assert_ne!(v2, v1);
    }
}
