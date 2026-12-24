//! §11.3 — every magic number in one auditable file.
//!
//! Protocol constants (§4.2, §4.4, §5.1, §6.1, §6.2, §6.4) plus the
//! domain-separation tags (byte strings, exactly as written in the shared
//! API contract and the published test vectors).

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

/// §4.3 / §6.1 — depth decay of trust per hop: `w(d) = γ^d`.
pub const DEPTH_DECAY_GAMMA: f64 = 0.7;

/// §5.1 — a year is 365 days, never a "calendar year" (leap seconds and
/// leap days are deliberately not modeled; the circuits check
/// `current_epoch - birthdate >= threshold * SECONDS_PER_YEAR`).
pub const SECONDS_PER_YEAR: u64 = 31_536_000;

/// §5.1 — default age threshold for the age-range proof.
pub const DEFAULT_AGE_THRESHOLD_YEARS: u64 = 18;

/// §4.2 — the vouching ceremony is 3-of-5.
pub const VOUCH_THRESHOLD: usize = 3;

/// §4.2 — number of candidate attestors the candidate asks.
pub const VOUCH_CANDIDATES: usize = 5;

/// §4.4 — Shamir threshold: any `t = 2` guardian shares reconstruct.
pub const SHAMIR_THRESHOLD: usize = 2;

/// §4.4 — default number of guardians.
pub const GUARDIANS_DEFAULT: usize = 3;

/// §4.4 — dead man's switch default silence window (months).
pub const DEAD_MAN_SWITCH_MONTHS: u64 = 12;

/// §6.4 — the graph is "mature" when the median identity depth reaches 4.
pub const BOOTSTRAP_MEDIAN_DEPTH: u64 = 4;

/// §6.2 — fan-out anomaly scoring flags attestors beyond `μ + 3σ`.
pub const FAN_OUT_SIGMA: f64 = 3.0;

/// §8.3 — parameter soft-fork activation threshold: a supermajority of
/// **≥ 2/3** of measured live identity weight (`W`, §6.1) must signal support.
pub const GOV_PARAM_THRESHOLD: f64 = 2.0 / 3.0;

/// §8.3 — cryptographic hard-fork activation threshold: ≥ 2/3 of live weight
/// (plus a security write-up and reproducible test vectors — see
/// `governance::SignalClass::CryptographicHardFork`).
pub const GOV_HARD_FORK_THRESHOLD: f64 = 2.0 / 3.0;

/// §8.3 — constitutional-change threshold: ≥ 3/4 of live weight **and** two
/// consecutive epochs of signaling ("making impulsive capture structurally
/// impossible").
pub const GOV_CONSTITUTIONAL_THRESHOLD: f64 = 0.75;

/// §8.2 — the EIP review window: "a discussion window (minimum 90 days)"
/// before an EIP can move from `Review` to `Activation`/`Rejected`.
pub const EIP_REVIEW_WINDOW_DAYS: u64 = 90;

/// §9.1 — the Genesis supply: "Exactly **100** Genesis Attestations are
/// issued. No more can ever exist: the capability is burned, not merely
/// discontinued."
pub const GENESIS_SUPPLY: usize = 100;

// ---------------------------------------------------------------------------
// Domain-separation tags (byte strings, exactly as written)
// ---------------------------------------------------------------------------

/// §3.6 — HKDF salt for context keys.
pub const TAG_KEY_SALT: &[u8] = b"erebus:key";

/// §3.3 / Appendix B.1 — nullifier derivation.
pub const TAG_NULLIFIER: &[u8] = b"erebus:nullifier";

/// §4.2 — candidate signature over `pk_attestor ‖ nonce`.
pub const TAG_VOUCH_REQUEST: &[u8] = b"erebus:vouch-request";

/// §4.2 — attestor signature over `pk_candidate ‖ nonce`.
pub const TAG_VOUCH: &[u8] = b"erebus:vouch";

/// §4.5 — key revocation.
pub const TAG_REVOKE: &[u8] = b"erebus:revoke";

/// Appendix B.3 — rotation transcript.
pub const TAG_ROTATE: &[u8] = b"erebus:rotate";

/// §3.5 / vectors A.5 — accumulator empty-set root
/// (= `f7872b9e3356d4a9…`, `SHA3-256` of this tag).
pub const TAG_EMPTY_ROOT: &[u8] = b"erebusid:empty-root";

/// §3.4 / vectors A.4 — Pedersen `h` derivation:
/// `h = G1 * (SHA3-256(tag) mod r)`.
pub const TAG_H_GENERATOR: &[u8] = b"erebusid:test-vector:v1.0:h-generator";

/// Vectors A.5 — accumulator leaf preimage: `leaf = SHA3-256(b"leaf:" || el)`.
pub const TAG_LEAF: &[u8] = b"leaf:";

/// §4.4 — reference Shamir coefficient derivation (deterministic vectors;
/// production holders draw coefficients from a CSPRNG).
pub const TAG_SHAMIR: &[u8] = b"erebus:shamir";

/// §8.2 — governance signaling: `EPOCH_BE64 ‖ CLASS_TAG ‖ APPROVE_BYTE`
/// is signed with a context key (signaling never de-anonymizes a voter).
pub const TAG_GOVERNANCE: &[u8] = b"erebus:governance";

/// §9.4 — heir designation: `HEIR_PK ‖ ACTIVATED_AT_BE64` is signed by the
/// Genesis Guardian's key; activation requires a liveness-proven death via
/// the dead man's switch (§4.4).
pub const TAG_HEIR: &[u8] = b"erebus:heir";

/// §3.2 / §10.3 — the hybrid PQ KEX-combiner:
/// `combined = SHA3-256(kem_ss ‖ classical_ss ‖ TAG_PQ_COMBINER)`.
/// Compiled only with the `ml-kem` feature (ML-KEM-768, FIPS 203).
pub const TAG_PQ_COMBINER: &[u8] = b"erebus:pq-combiner";

/// §3.2 / §10.3 (v2 era) — the **PQ-only** master-envelope combiner:
/// `combined = SHA3-256(kem_ss ‖ SHA3-256(vk_mldsa) ‖ TAG_PQ_COMBINER_V2)`.
/// The v1 combiner's classical Ed25519 binding leg is REPLACED by an
/// ML-DSA-65 verification-key binding (FIPS 204) once the CRQC threat is
/// credible (§10.3 migration table, v2 row). Compiled only with the
/// `v2-pq` feature.
pub const TAG_PQ_COMBINER_V2: &[u8] = b"erebus:pq-combiner-v2";

/// §9.2 / preface — the Genesis Challenge commitment tag:
/// `COMMITMENT = SHA3-256(TAG_GENESIS_CHALLENGE ‖ preimage_be_u64)` with
/// the preimage in `[0, 2^40)` (see [`crate::puzzle`]).
pub const TAG_GENESIS_CHALLENGE: &[u8] = b"erebus:genesis-challenge:v1";

#[cfg(test)]
mod tests {
    use super::*;

    /// §3.5 / vectors A.5 — the empty-set root is the hash of the tag.
    #[test]
    fn empty_root_tag_hashes_to_published_value() {
        use sha3::{Digest, Sha3_256};
        let digest: [u8; 32] = Sha3_256::digest(TAG_EMPTY_ROOT).into();
        assert_eq!(
            hex::encode(digest),
            "f7872b9e3356d4a9edd7cd36ebd46e9c14d82198ee3a1fc101ba08d428c7b00f"
        );
    }
}
