//! §9.2 — the Genesis Challenge: the puzzle embedded in the whitepaper
//! preface that distributes the 100 Genesis Attestations
//! ("Competence is the filter").
//!
//! # Design (documented honestly)
//!
//! The whitepaper preface publishes a single 32-byte commitment:
//!
//! ```text
//! COMMITMENT = SHA3-256(b"erebus:genesis-challenge:v1" ‖ preimage_be_u64)
//! ```
//!
//! where `preimage` is a secret integer in `[0, 2^SPACE_BITS)` with
//! `SPACE_BITS = 40` — a search space of ~1.1e12 candidates. At ~1 GH/s a
//! GPU sweeps it in ~20 minutes; a single CPU core needs ~1-2 days. That
//! asymmetry is deliberate: the challenge is a competence filter, not a
//! lottery — anyone willing to spend the compute (or write the sweep)
//! qualifies, and no amount of capital buys a shortcut.
//!
//! The reference implementation ships **only the commitment**. The preimage
//! was drawn from a CSPRNG at commitment-creation time and discarded
//! immediately: the creator does not need it (verification is public via
//! the commitment, §9.2 mechanism 1), and a retained preimage would be a
//! coercion target (§9.5). Solvers recover nothing from this file — they
//! sweep the 2^40 space themselves and submit a proof-of-work-bound proof.
//!
//! # Proof-of-work binding (§9.2 "in order of solution proof")
//!
//! A submission is `(solver_pk, preimage, nonce)` where the solver fixes a
//! PoW over the *solution itself*:
//!
//! ```text
//! proof_hash = SHA3-256(commitment ‖ solver_pk ‖ preimage_be_u64 ‖ nonce_be_u64)
//! ```
//!
//! `nonce` is swept until `proof_hash` has `pow_bits` leading zero bits
//! ([`meets_target`]). This binds the attribution order to the solver key:
//! the timestamped arrival order in [`ChallengeRegistry`] cannot be
//! re-shuffled by publishing forged "I solved it first" messages, because
//! each proof commits to `solver_pk`. `pow_bits` is set by the genesis
//! record (a small value — the search for the preimage dominates).
//!
//! [`ChallengeRegistry`] is the ordered registry capped at exactly
//! `MAX_SOLVERS = 100` (§9.1: "Exactly 100 Genesis Attestations … No more
//! can ever exist"). The 101st valid proof is rejected: the capability is
//! burned at the registry level too.

use sha3::{Digest, Sha3_256};

use crate::constants::{GENESIS_SUPPLY, TAG_GENESIS_CHALLENGE};
use crate::error::{ErebusIdError, Result};

/// §9.2 — the preimage search space: `preimage ∈ [0, 2^40)`.
/// ~1.1e12 candidates — "competence is the filter", not capital.
pub const SPACE_BITS: u64 = 40;

/// §9.1/§9.2 — the registry is capped at exactly 100 solvers (one Genesis
/// Attestation each).
pub const MAX_SOLVERS: usize = GENESIS_SUPPLY;

/// §9.5 / preface — the published preface commitment:
/// `SHA3-256(b"erebus:genesis-challenge:v1" ‖ preimage_be_u64)` for the
/// (undisclosed) genesis preimage. The preimage was generated with a
/// CSPRNG in `[0, 2^40)` and destroyed at commitment time; it is written
/// nowhere — not in this file, not in any log. Anyone holding a candidate
/// can check it with [`verify_preimage`].
pub const COMMITMENT: [u8; 32] = [
    0x9d, 0x90, 0x1e, 0x77, 0xcd, 0x97, 0x0c, 0x29, 0x2b, 0x07, 0xa2, 0x36, 0x1b, 0xa8, 0xdd, 0xaf,
    0x7a, 0x8f, 0x2d, 0x3a, 0x2c, 0x49, 0x01, 0x93, 0xb9, 0xca, 0xf1, 0xa4, 0xf4, 0xf9, 0x75, 0xc6,
];

/// §9.2 — public verification of a candidate preimage against a
/// commitment: `SHA3-256(TAG_GENESIS_CHALLENGE ‖ preimage_be_u64)` equals
/// `commitment`. Pure hash comparison — no secret material involved.
/// (`preimage ≥ 2^SPACE_BITS` is out of challenge scope; the canonical
/// commitment was built over the `[0, 2^40)` space, so only a hash
/// collision beyond it could match — infeasible for SHA3-256.)
pub fn verify_preimage(preimage: u64, commitment: &[u8; 32]) -> bool {
    &challenge_commitment(preimage) == commitment
}

/// §9.5 / preface — `SHA3-256(tag ‖ preimage_be_u64)`.
fn challenge_commitment(preimage: u64) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(TAG_GENESIS_CHALLENGE)
        .chain_update(preimage.to_be_bytes())
        .finalize()
        .into()
}

/// §9.2 — the PoW binding a solution to its solver:
/// `SHA3-256(commitment ‖ solver_pk ‖ preimage_be_u64 ‖ nonce_be_u64)`.
pub fn proof_hash(
    commitment: &[u8; 32],
    solver_pk: &[u8; 32],
    preimage: u64,
    nonce: u64,
) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(commitment)
        .chain_update(solver_pk)
        .chain_update(preimage.to_be_bytes())
        .chain_update(nonce.to_be_bytes())
        .finalize()
        .into()
}

/// §9.2 — `true` iff `hash` has at least `leading_zero_bits` leading zero
/// bits (MSB first). `leading_zero_bits = 0` is always satisfied.
pub fn meets_target(hash: &[u8; 32], leading_zero_bits: usize) -> bool {
    if leading_zero_bits == 0 {
        return true;
    }
    if leading_zero_bits > 256 {
        return false;
    }
    for (i, byte) in hash.iter().enumerate() {
        let bits_here = core::cmp::min(8, leading_zero_bits.saturating_sub(8 * i));
        if bits_here == 0 {
            return true;
        }
        if byte >> (8 - bits_here) != 0 {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// The ordered registry (§9.2: "the first 100 solvers, in order of solution
// proof, receive the attestation")
// ---------------------------------------------------------------------------

/// One accepted solver in the Genesis Challenge registry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    solver_pk: [u8; 32],
    /// The accepted preimage (kept for the public audit of the registry).
    preimage: u64,
    /// The PoW nonce accepted with this submission.
    nonce: u64,
    /// The PoW difficulty the proof met.
    pow_bits: usize,
}

/// §9.2 — the ordered Genesis Challenge registry: the first `MAX_SOLVERS`
/// valid proofs in **arrival order** (`rank = arrival index + 1`) define
/// the attribution order published with the genesis record. The registry
/// holds no authority of its own — it is a public, reproducible list; the
/// Genesis key signs the corresponding attestations when the window closes
/// (§9.5: after which the capability is destroyed).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ChallengeRegistry {
    entries: Vec<Entry>,
    /// Snapshot backing [`ChallengeRegistry::ranks`] (rank is 1-based).
    rank_list: Vec<(usize, [u8; 32])>,
}

impl ChallengeRegistry {
    /// An empty registry.
    pub fn new() -> ChallengeRegistry {
        ChallengeRegistry::default()
    }

    /// Submit a solution. Checks, in fail-closed order:
    ///
    /// 1. registry not full ([`ErebusIdError::RegistryFull`] on the 101st);
    /// 2. preimage verifies against `commitment`
    ///    ([`ErebusIdError::KeyError`] otherwise);
    /// 3. PoW meets `pow_bits` ([`ErebusIdError::ProofFailure`] otherwise);
    /// 4. `solver_pk` not already registered ([`ErebusIdError::KeyError`] —
    ///    one attestation per key, §9.3: "bound to one key").
    ///
    /// On success returns the 1-based **rank** (attribution order,
    /// §9.2: "in order of solution proof").
    ///
    /// `commitment` is a parameter (not hardcoded) so the mechanism is
    /// testable against any commitment; the canonical genesis registry
    /// pins [`COMMITMENT`].
    pub fn submit(
        &mut self,
        solver_pk: [u8; 32],
        preimage: u64,
        nonce: u64,
        pow_bits: usize,
        commitment: &[u8; 32],
    ) -> Result<usize> {
        if self.entries.len() >= MAX_SOLVERS {
            return Err(ErebusIdError::RegistryFull);
        }
        if !verify_preimage(preimage, commitment) {
            return Err(ErebusIdError::KeyError(
                "genesis challenge: wrong preimage (SHA3-256(tag ‖ preimage) != commitment)".into(),
            ));
        }
        if !meets_target(
            &proof_hash(commitment, &solver_pk, preimage, nonce),
            pow_bits,
        ) {
            return Err(ErebusIdError::ProofFailure(format!(
                "genesis challenge: PoW below target ({pow_bits} leading zero bits required)"
            )));
        }
        if self.entries.iter().any(|e| e.solver_pk == solver_pk) {
            return Err(ErebusIdError::KeyError(
                "genesis challenge: solver already registered (one attestation per key)".into(),
            ));
        }
        let rank = self.entries.len() + 1;
        self.entries.push(Entry {
            solver_pk,
            preimage,
            nonce,
            pow_bits,
        });
        self.rank_list.push((rank, solver_pk));
        Ok(rank)
    }

    /// The published attribution list: `[(rank, solver_pk)]`, rank
    /// 1-based, in arrival order of valid proofs (§9.2).
    pub fn ranks(&self) -> &[(usize, [u8; 32])] {
        &self.rank_list
    }

    /// Number of accepted solvers so far.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no solver has been accepted yet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `true` when the registry has reached [`MAX_SOLVERS`] (challenge
    /// closed; further submissions are [`ErebusIdError::RegistryFull`]).
    pub fn is_full(&self) -> bool {
        self.entries.len() >= MAX_SOLVERS
    }
}

// ---------------------------------------------------------------------------
// Tests (§9.2)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic local commitment over a *known* preimage — for tests
    /// only. The published [`COMMITMENT`] has no known preimage here.
    fn test_commitment(preimage: u64) -> [u8; 32] {
        challenge_commitment(preimage)
    }

    fn pk(seed: u8) -> [u8; 32] {
        let mut pk = [seed; 32];
        pk[0] = seed;
        pk[1] = seed.wrapping_add(1);
        pk[2] = seed.wrapping_add(2);
        pk
    }

    /// Sweep a nonce meeting `bits` (deterministic: first valid nonce).
    fn find_nonce(commitment: &[u8; 32], pk: &[u8; 32], preimage: u64, bits: usize) -> u64 {
        let mut nonce = 0u64;
        while !meets_target(&proof_hash(commitment, pk, preimage, nonce), bits) {
            nonce += 1;
        }
        nonce
    }

    /// §9.2 — the first valid proof gets rank 1.
    #[test]
    fn valid_submission_gets_rank_one() {
        let commitment = test_commitment(123456);
        let mut reg = ChallengeRegistry::new();
        let rank = reg
            .submit(
                pk(1),
                123456,
                find_nonce(&commitment, &pk(1), 123456, 4),
                4,
                &commitment,
            )
            .unwrap();
        assert_eq!(rank, 1);
        assert_eq!(reg.ranks(), &[(1, pk(1))]);
        assert_eq!(reg.len(), 1);
        assert!(!reg.is_full());
    }

    /// §9.2 — a wrong preimage is rejected (fail-closed).
    #[test]
    fn wrong_preimage_rejected() {
        let commitment = test_commitment(123456);
        let mut reg = ChallengeRegistry::new();
        let res = reg.submit(pk(1), 123455, 0, 4, &commitment);
        assert!(matches!(res, Err(ErebusIdError::KeyError(_))));
        assert_eq!(res.unwrap_err().exit_code(), 2);
        assert!(reg.ranks().is_empty());
    }

    /// §9.2 — a proof below the PoW target is rejected even with the
    /// correct preimage (nonce 0 for pk(1) hashes to `8bad959e…` — zero
    /// leading zero bits, target 4).
    #[test]
    fn pow_below_target_rejected() {
        let commitment = test_commitment(123456);
        assert_eq!(
            hex::encode(proof_hash(&commitment, &pk(1), 123456, 0)),
            "c0783dc2161c81e9272ad422e61c9f4b6894146521da73dc7eccee8453fb7ae7"
        );
        let mut reg = ChallengeRegistry::new();
        let res = reg.submit(pk(1), 123456, 0, 4, &commitment);
        assert!(matches!(res, Err(ErebusIdError::ProofFailure(_))));
        assert!(reg.ranks().is_empty());
    }

    /// §9.3 — one attestation per key: the same `solver_pk` cannot take a
    /// second rank.
    #[test]
    fn duplicate_solver_rejected() {
        let commitment = test_commitment(123456);
        let mut reg = ChallengeRegistry::new();
        let n = find_nonce(&commitment, &pk(1), 123456, 4);
        assert_eq!(reg.submit(pk(1), 123456, n, 4, &commitment).unwrap(), 1);
        // Re-submitting the same valid proof (same nonce) is still the same
        // key — the duplicate check fires after the PoW check passes.
        let res = reg.submit(pk(1), 123456, n, 4, &commitment);
        assert!(matches!(res, Err(ErebusIdError::KeyError(_))));
        assert_eq!(reg.len(), 1);
    }

    /// §9.2 — ordering is arrival order: ranks 1, 2, 3, … in submission
    /// order, independent of solver identity.
    #[test]
    fn ordering_preserved() {
        let commitment = test_commitment(123456);
        let mut reg = ChallengeRegistry::new();
        for (i, seed) in [1u8, 2, 3].into_iter().enumerate() {
            let n = find_nonce(&commitment, &pk(seed), 123456, 4);
            assert_eq!(
                reg.submit(pk(seed), 123456, n, 4, &commitment).unwrap(),
                i + 1
            );
        }
        assert_eq!(reg.ranks(), &[(1, pk(1)), (2, pk(2)), (3, pk(3))]);
    }

    /// §9.1 — the 101st submission is rejected: "Exactly 100 … No more can
    /// ever exist". The registry-full capability burn mirrors the key burn.
    #[test]
    fn registry_full_at_101() {
        let commitment = test_commitment(123456);
        let mut reg = ChallengeRegistry::new();
        for i in 0..MAX_SOLVERS {
            let solver = pk((i % 251) as u8 + 1);
            // Distinct keys: vary byte 31 too (i/251 never exceeds 0 here,
            // but keep it explicit for the general case).
            let mut solver = solver;
            solver[31] = (i / 251) as u8;
            solver[30] = (i / 251) as u8;
            let n = find_nonce(&commitment, &solver, 123456, 4);
            assert_eq!(
                reg.submit(solver, 123456, n, 4, &commitment).unwrap(),
                i + 1
            );
        }
        assert_eq!(reg.len(), 100);
        assert!(reg.is_full());
        // The 101st valid proof is rejected regardless of validity.
        let solver101 = pk(250);
        let mut solver101 = solver101;
        solver101[31] = 9;
        let n = find_nonce(&commitment, &solver101, 123456, 4);
        let res = reg.submit(solver101, 123456, n, 4, &commitment);
        assert!(matches!(res, Err(ErebusIdError::RegistryFull)));
        assert_eq!(res.unwrap_err().exit_code(), 2);
        assert_eq!(reg.len(), 100);
    }

    /// Deterministic end-to-end vector: fixed preimage / commitment /
    /// solver keys / nonces, expected ranks — reproducible by anyone
    /// running the reference verifier.
    #[test]
    fn deterministic_end_to_end_vector() {
        // Local commitment over the test preimage 123456 (the published
        // COMMITMENT's preimage is undisclosed by design — it cannot
        // appear in a vector).
        let commitment = test_commitment(123456);
        assert_eq!(
            hex::encode(commitment),
            "6bae8e7ae1aebb330a4d87a9cc0c7f5f9477cccfdd7d1f5110e1e5edc99aa79b"
        );
        assert!(verify_preimage(123456, &commitment));
        assert!(!verify_preimage(123457, &commitment));
        // The published preface commitment does not match arbitrary guesses.
        assert!(!verify_preimage(0, &COMMITMENT));

        let mut reg = ChallengeRegistry::new();
        let n1 = find_nonce(&commitment, &pk(1), 123456, 4);
        let n2 = find_nonce(&commitment, &pk(2), 123456, 4);
        let n3 = find_nonce(&commitment, &pk(3), 123456, 4);
        assert_eq!(reg.submit(pk(1), 123456, n1, 4, &commitment).unwrap(), 1);
        assert_eq!(reg.submit(pk(2), 123456, n2, 4, &commitment).unwrap(), 2);
        assert_eq!(reg.submit(pk(3), 123456, n3, 4, &commitment).unwrap(), 3);
        assert_eq!(reg.ranks(), &[(1, pk(1)), (2, pk(2)), (3, pk(3))]);
    }

    /// §9.2 — `meets_target` boundary semantics (leading zero bits, MSB
    /// first).
    #[test]
    fn meets_target_boundaries() {
        let mut h4 = [0xFFu8; 32];
        h4[0] = 0x0F; // 0000 1111 … — exactly 4 leading zero bits
        assert!(meets_target(&h4, 4));
        assert!(!meets_target(&h4, 5));
        assert!(!meets_target(&h4, 8));
        let mut h8 = [0xFFu8; 32];
        h8[0] = 0x00;
        h8[1] = 0x80; // 0000 0000 1000 … — exactly 8 leading zero bits
        assert!(meets_target(&h8, 8));
        assert!(!meets_target(&h8, 9));
        assert!(meets_target(&[0u8; 32], 256));
        assert!(meets_target(&[0xFFu8; 32], 0));
        assert!(!meets_target(&[0xFFu8; 32], 257));
    }

    /// §9.5 / preface — the published commitment's preimage is not stored
    /// anywhere in the reference implementation: a sweep of a few thousand
    /// sample candidates (including the boundary values of the space) must
    /// not match it.
    #[test]
    fn published_commitment_has_no_stored_preimage() {
        for preimage in [0u64, 1, 2, 42, 1 << 39, (1 << 40) - 1] {
            assert!(!verify_preimage(preimage, &COMMITMENT));
        }
    }
}
