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
        SigningKey::from_bytes(&self.seed)
            .verifying_key()
            .to_bytes()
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
    /// EIP-0003 §1 — the identity's ZK commitment
    /// `idCommit = P(idSecret, 555)` (32-byte BE), computed at enrollment
    /// from the master seed. This makes the 1:1 pkMaster↔idCommit binding
    /// CONCRETE: one identity, one commitment; the enrollment layer
    /// registers this value (signed by sk_master) in the identity
    /// registry and treats a second commitment for the same pkMaster as
    /// equivocation evidence. `#[serde(default)]` keeps v1 JSON records
    /// deserializable; a zero id_commit in a v1 record means "enroll".
    #[serde(default)]
    pub id_commit: [u8; 32],
}

/// Algorithm 4.1 — identity generation: (1) `sk_master ← random(32)`;
/// (2) `pk_master ← Ed25519_public(sk_master)`; (3) `pq_blob ←
/// HybridKEM_Encapsulate(pk_master)` (integration point, `None` while
/// [`hybrid_envelope`] is unavailable); (4) identity =
/// `{ pk_master, pq_blob, version: 1 }`.
pub fn enroll() -> (Identity, MasterKey) {
    let sk = MasterKey::generate();
    let identity = Identity {
        pk_master: sk.pk(),
        pq_blob: hybrid_envelope_blob(&sk.pk()).ok(),
        version: 2,
        id_commit: fr32_to_be32(crate::zk::id_commit(crate::zk::id_secret(&sk.seed))),
    };
    (identity, sk)
}

/// Field element → canonical 32-byte BE (helper for the identity record).
fn fr32_to_be32(v: blstrs::Scalar) -> [u8; 32] {
    use ff::PrimeField;
    let mut le = v.to_repr();
    le.reverse();
    le
}

/// EIP-0003 §1 — the identity commitment as canonical 32-byte BE, ready
/// for the enrollment record (Algorithm 4.1): `P(P(Fr(skMaster),444),555)`.
pub fn id_commit_be32(sk_master: &[u8; 32]) -> [u8; 32] {
    fr32_to_be32(crate::zk::id_commit(crate::zk::id_secret(sk_master)))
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
    pub fn encapsulate_to<R: RngCore + CryptoRng>(
        ek: &[u8],
        rng: &mut R,
    ) -> Result<(Vec<u8>, [u8; KYBER_SSBYTES])> {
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
pub use pq::{
    classical_binding, combine, decapsulate_ct, encapsulate_to, kem_keypair, open_envelope,
    PqEnvelopeBlob,
};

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
// Age eligibility (§5.1)
// ---------------------------------------------------------------------------

/// v1.0 epoch check — DEPRECATED since EIP-0001 (vectors-1.1.0): a 365-day
/// year ignores leap days and opens the gate 4–5 days before the civil
/// birthday. Kept only so frozen v1.0 artifacts stay testable; the
/// operative §5.1 gate is [`civil_age_gate`].
pub fn age_eligible(birthdate: u64, current_epoch: u64, threshold_years: u64) -> bool {
    current_epoch.saturating_sub(birthdate) >= threshold_years.saturating_mul(SECONDS_PER_YEAR)
}

/// §5.1 — the default threshold in seconds (v1.0 encoding; see above).
pub fn default_age_threshold_seconds() -> u64 {
    DEFAULT_AGE_THRESHOLD_YEARS * SECONDS_PER_YEAR
}

// ---------------------------------------------------------------------------
// Civil-day arithmetic (§5.1, EIP-0001 / EIP-0002)
// ---------------------------------------------------------------------------

/// Days from 1970-01-01 (Howard Hinnant's `days_from_civil`, exact for the
/// whole proleptic Gregorian calendar).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = ((m as i64) + 9) % 12; // Mar=0 … Feb=11
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`] (`civil_from_days`).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (mp + if mp < 10 { 3 } else { -9 }) as u32;
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// EIP-0001 — days since **1900-01-01** for a civil date (Gregorian,
/// always positive for post-1900 dates). This is the §5.1 `birthdateDays`
/// encoding: no Unix-epoch negatives, no signed-comparator pitfall, and
/// every calendar day counts (leap days included).
pub fn civil_days_from_date(year: i64, month: u32, day: u32) -> i64 {
    debug_assert!((1..=12).contains(&month) && (1..=31).contains(&day));
    days_from_civil(year, month, day) - days_from_civil(1900, 1, 1)
}

/// EIP-0001 — FAIL-CLOSED variant for untrusted input (wasm boundary,
/// verifier endpoints): rejects impossible dates instead of wrapping them
/// (month 13 previously wrapped via the Hinnant arithmetic in release
/// builds). Returns the same value as [`civil_days_from_date`] for valid
/// dates.
pub fn civil_days_from_date_checked(year: i64, month: u32, day: u32) -> Result<i64> {
    use crate::error::ErebusIdError;
    if !(1..=12).contains(&month) {
        return Err(ErebusIdError::Usage(format!(
            "civil date: month must be 1..=12, got {month}"
        )));
    }
    let dim = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => unreachable!("month validated above"),
    };
    if !(1..=dim).contains(&day) {
        return Err(ErebusIdError::Usage(format!(
            "civil date: day must be 1..={dim} for month {month}, got {day}"
        )));
    }
    Ok(civil_days_from_date(year, month, day))
}

/// EIP-0001 — the civil date for a days-since-1900-01-01 count.
pub fn civil_date_from_days(days: i64) -> (i64, u32, u32) {
    civil_from_days(days + days_from_civil(1900, 1, 1))
}

/// EIP-0001 — the verifier's public boundary: `today` (civil days) minus
/// `years` civil years, with the documented Feb 29 → Feb 28 clamp.
/// The verifier computes this from ITS clock; the prover never supplies it.
pub fn max_birthdate_days(today_days: i64, years: u32) -> i64 {
    let (y, m, d) = civil_date_from_days(today_days);
    let ty = y - years as i64;
    let (ty, td) = if m == 2 && d == 29 && !is_leap(ty) {
        (ty, 28u32) // Feb 29 → Feb 28 clamp (EIP-0001 §2)
    } else {
        (ty, d)
    };
    civil_days_from_date(ty, m, td)
}

/// EIP-0001 — the operative §5.1 age gate, civil-calendar exact:
/// `birthdateDays ≤ maxBirthdateDays(today, years)`. The boundary is
/// **inclusive**: born exactly N civil years ago today ⇒ eligible.
pub fn civil_age_gate(birthdate_days: i64, today_days: i64, years: u32) -> bool {
    birthdate_days >= 0 && birthdate_days <= max_birthdate_days(today_days, years)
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

    /// EIP-0001 — the civil-day encoding anchors at 1900-01-01 = 0 and
    /// counts every calendar day (leap days included).
    #[test]
    fn civil_days_anchor_and_leap_years() {
        assert_eq!(civil_days_from_date(1900, 1, 1), 0);
        assert_eq!(civil_days_from_date(1900, 1, 2), 1);
        // 1904 is a leap year (1900 is not): Feb 28 → Mar 1 is 2 days.
        assert_eq!(
            civil_days_from_date(1904, 3, 1) - civil_days_from_date(1904, 2, 28),
            2
        );
        // A full non-leap year is 365 days, a leap year 366.
        assert_eq!(
            civil_days_from_date(2001, 1, 1) - civil_days_from_date(2000, 1, 1),
            366
        );
        assert_eq!(
            civil_days_from_date(1999, 1, 1) - civil_days_from_date(1998, 1, 1),
            365
        );
        // Round-trips.
        for (y, m, d) in [(1970, 1, 1), (2000, 2, 29), (2026, 12, 27), (2004, 2, 29)] {
            let days = civil_days_from_date(y, m, d);
            assert_eq!(civil_date_from_days(days), (y, m, d));
        }
    }

    /// EIP-0001 — the 4–5-day 365-day-year drift is GONE: the gate opens
    /// exactly on the civil birthday, inclusive.
    #[test]
    fn civil_age_gate_is_calendar_exact() {
        let today = civil_days_from_date(2026, 12, 27);
        // Born exactly 18 years ago today → eligible (inclusive boundary).
        assert!(civil_age_gate(
            civil_days_from_date(2008, 12, 27),
            today,
            18
        ));
        // Born one day later → still 17 today → NOT eligible.
        assert!(!civil_age_gate(
            civil_days_from_date(2008, 12, 28),
            today,
            18
        ));
        // The verifier's boundary is exactly the birthday cutoff.
        assert_eq!(
            max_birthdate_days(today, 18),
            civil_days_from_date(2008, 12, 27)
        );
        // The deprecated epoch rule WOULD have opened the gate one day
        // early: leap days accumulate inside `current - birthdate`, so a
        // person born 2008-12-28 passes on 2026-12-27 under the 365-day
        // year (documented drift, EIP-0001 §1) while the civil gate says no.
        let today_secs = today as u64 * 86_400;
        let bd_early_secs = civil_days_from_date(2008, 12, 28) as u64 * 86_400;
        #[allow(deprecated)]
        let legacy = age_eligible(bd_early_secs, today_secs, 18);
        assert!(legacy, "the legacy 365-day rule drifts open (EIP-0001 §1)");
        assert!(!civil_age_gate(
            civil_days_from_date(2008, 12, 28),
            today,
            18
        ));
    }

    /// EIP-0001 — Feb 29 birthdays: the boundary clamps to Feb 28 of a
    /// non-leap target year, and the holder is eligible on Mar 1.
    #[test]
    fn feb29_clamp() {
        let today = civil_days_from_date(2022, 2, 28);
        // 2022-02-28 − 18y = 2004-02-28: born Feb 29, 2004 is NOT eligible yet.
        let bd = civil_days_from_date(2004, 2, 29);
        assert!(!civil_age_gate(bd, today, 18));
        // Next day: 2022-03-01 − 18y = 2004-03-01 ≥ 2004-02-29 → eligible.
        let today1 = civil_days_from_date(2022, 3, 1);
        assert!(civil_age_gate(bd, today1, 18));
        // The clamp itself: 2024-02-29 − 18y ⇒ 2006-02-29 invalid ⇒ Feb 28.
        let leap_today = civil_days_from_date(2024, 2, 29);
        assert_eq!(
            max_birthdate_days(leap_today, 18),
            civil_days_from_date(2006, 2, 28)
        );
    }

    /// Algorithm 4.1 — identity object shape; §10.4 — no key leakage.
    #[test]
    fn enroll_produces_version_2_identity() {
        let (identity, sk) = enroll();
        assert_eq!(identity.version, 2);
        assert_eq!(identity.pk_master, sk.pk());
        // EIP-0003: the enrollment record CARRIES the identity commitment,
        // and it must re-derive from the persisted seed exactly.
        let expected = crate::zk::id_commit(crate::zk::id_secret(&sk.seed));
        assert_eq!(
            identity.id_commit,
            fr32_to_be32(expected),
            "enrolled idCommit matches the seed derivation (1:1 binding)"
        );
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
        assert!(!verify_ed25519(
            &sk.pk(),
            b"erebus:test-vector:v1.0-x",
            &sig
        ));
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
        assert_eq!(
            hex::decode(&parsed.ek).unwrap().len(),
            pq::KYBER_PUBLICKEYBYTES
        );
        assert_eq!(
            hex::decode(&parsed.ct).unwrap().len(),
            pq::KYBER_CIPHERTEXTBYTES
        );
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
