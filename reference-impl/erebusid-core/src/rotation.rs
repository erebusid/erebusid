//! §4.4 — rotation and social recovery, Appendix B.3 — transcript
//! verification.
//!
//! ```text
//! accept Rot = (pk_old, pk_new, σ_old, σ_new, ts) iff
//!     Verify_Ed25519(pk_old, pk_new ‖ ts ‖ "erebus:rotate", σ_old)
//! and Verify_Ed25519(pk_new, pk_old ‖ ts ‖ "erebus:rotate", σ_new)
//! and pk_old ∉ acc_revocation
//! and the ZK re-blinding proof (old→new commitment carry-over) verifies
//! ```
//!
//! `sk_master` is split `t = 2` of `k = 3` into guardian shares (Shamir,
//! Algorithm 4.4 step 2). The reference implementation uses a self-contained
//! prime field `p = 2^256 − 189` (Miller–Rabin verified; no external crate
//! beyond the workspace dependencies). Shares are returned **unencrypted**:
//! encrypting them to the guardians' attestation keys and delivering them
//! out-of-band is an integration point — see [`split_secret`]'s TODO
//! (§4.4: "Shares are encrypted to guardians' attestation keys and delivered
//! out-of-band").
//!
//! The ZK re-blinding check is a **circuit integration point**
//! ([`verify_reblinding_proof`]): it rejects every input with
//! [`ErebusIdError::CircuitUnavailable`] (no ceremony yet, §9.5). No pass is
//! ever faked.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::accumulator::MerkleAccumulator;
use crate::constants::{DEAD_MAN_SWITCH_MONTHS, SECONDS_PER_YEAR, TAG_ROTATE, TAG_SHAMIR};
#[cfg(test)]
use crate::constants::{GUARDIANS_DEFAULT, SHAMIR_THRESHOLD};
use crate::error::{ErebusIdError, Result};
use crate::keys::{verify_ed25519, MasterKey};

// ===========================================================================
// A self-contained 256-bit prime field: p = 2^256 − 189 (prime; Miller–Rabin
// verified at generation time). Limbs are little-endian u64.
// ===========================================================================
mod field {
    use std::cmp::Ordering;

    /// A field element: four little-endian u64 limbs, always reduced (< P).
    pub type Fe = [u64; 4];

    /// p = 2^256 − 189, little-endian limbs. The `−189` sits in the
    /// least-significant limb (189 < 2^64), i.e. `limb0 = MAX − 188`.
    /// **Regression guard:** the previous build had the constant rotated to
    /// `[MAX, MAX, MAX, MAX − 188]` — a different (non-prime) modulus —
    /// which broke every reconstruction needing a real field inverse
    /// (the t = 2 pairing of shares 1 and 3 divides by ±2).
    pub const P: Fe = [u64::MAX - 188, u64::MAX, u64::MAX, u64::MAX];

    pub fn cmp(a: &Fe, b: &Fe) -> Ordering {
        for i in (0..4).rev() {
            match a[i].cmp(&b[i]) {
                Ordering::Equal => continue,
                o => return o,
            }
        }
        Ordering::Equal
    }

    pub fn is_zero(a: &Fe) -> bool {
        a.iter().all(|&x| x == 0)
    }

    /// Subtract `P` from `r` modulo 2^256 (implements `r − P` for
    /// `P ≤ r < 2P`, and `r + (2^256 − P)` when the virtual carry bit is set).
    fn sub_p_assign(r: &mut Fe) {
        let mut borrow = 0u128;
        for i in 0..4 {
            let t = (r[i] as u128)
                .wrapping_sub(P[i] as u128)
                .wrapping_sub(borrow);
            r[i] = t as u64;
            borrow = if (t >> 64) != 0 { 1 } else { 0 };
        }
    }

    /// `a + b (mod P)`.
    pub fn add(a: &Fe, b: &Fe) -> Fe {
        let mut r = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            let t = a[i] as u128 + b[i] as u128 + carry as u128;
            r[i] = t as u64;
            carry = (t >> 64) as u64;
        }
        // a + b < 2P, so a single conditional reduction suffices (a set
        // carry bit means the true sum is r + 2^256 > P).
        if carry == 1 || cmp(&r, &P) != Ordering::Less {
            sub_p_assign(&mut r);
        }
        r
    }

    /// `a − b (mod P)` for `0 ≤ a, b < P`.
    pub fn sub(a: &Fe, b: &Fe) -> Fe {
        if cmp(a, b) != Ordering::Less {
            let mut r = [0u64; 4];
            let mut borrow = 0u128;
            for i in 0..4 {
                let t = (a[i] as u128)
                    .wrapping_sub(b[i] as u128)
                    .wrapping_sub(borrow);
                r[i] = t as u64;
                borrow = if (t >> 64) != 0 { 1 } else { 0 };
            }
            r
        } else {
            let mut d = [0u64; 4];
            let mut borrow = 0u128;
            for i in 0..4 {
                let t = (P[i] as u128)
                    .wrapping_sub(b[i] as u128)
                    .wrapping_sub(borrow);
                d[i] = t as u64;
                borrow = if (t >> 64) != 0 { 1 } else { 0 };
            }
            add(&d, a) // d < P so `add` handles the wrap exactly
        }
    }

    /// Reduce a 512-bit product modulo P by MSB-first binary long division.
    fn reduce(w: &[u64; 8]) -> Fe {
        let mut r: Fe = [0; 4];
        for i in (0..512).rev() {
            let bit = (w[i / 64] >> (i % 64)) & 1;
            let hi = r[3] >> 63; // bit carried out of the doubling
            let mut n = [0u64; 4];
            for k in (1..4).rev() {
                n[k] = (r[k] << 1) | (r[k - 1] >> 63);
            }
            n[0] = (r[0] << 1) | bit;
            // Invariant: true value 2r + bit (+ 2^256·hi) < 2P ⇒ one
            // conditional subtraction yields the reduced residue.
            if hi == 1 || cmp(&n, &P) != Ordering::Less {
                sub_p_assign(&mut n);
            }
            r = n;
        }
        r
    }

    /// Schoolbook 4×4-limb multiplication followed by reduction mod P.
    pub fn mul(a: &Fe, b: &Fe) -> Fe {
        let mut w = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let t = a[i] as u128 * b[j] as u128 + w[i + j] as u128 + carry;
                w[i + j] = t as u64;
                carry = t >> 64;
            }
            let mut k = i + 4;
            while carry != 0 && k < 8 {
                let t = w[k] as u128 + carry;
                w[k] = t as u64;
                carry = t >> 64;
                k += 1;
            }
        }
        reduce(&w)
    }

    /// `base^exp (mod P)` by square-and-multiply (MSB-first).
    pub fn pow(base: &Fe, exp: &Fe) -> Fe {
        let mut result: Fe = [1, 0, 0, 0];
        let mut started = false;
        for i in (0..256).rev() {
            if started {
                result = mul(&result, &result);
            }
            let bit = (exp[i / 64] >> (i % 64)) & 1;
            if bit == 1 {
                result = mul(&result, base);
                started = true;
            }
        }
        result
    }

    /// Multiplicative inverse via Fermat's little theorem (`a^(p−2)`);
    /// `inv(0) = 0` by convention.
    pub fn inv(a: &Fe) -> Fe {
        let e = sub(&P, &[2, 0, 0, 0]);
        pow(a, &e)
    }

    /// Parse a 256-bit big-endian integer, reduced into the field
    /// (a single conditional subtraction suffices: input < 2^256 < 2P).
    pub fn from_be_bytes(b: &[u8; 32]) -> Fe {
        let mut fe = [0u64; 4];
        for k in 0..4 {
            let mut limb = 0u64;
            for j in 0..8 {
                limb = (limb << 8) | b[k * 8 + j] as u64;
            }
            fe[3 - k] = limb;
        }
        if cmp(&fe, &P) != Ordering::Less {
            sub_p_assign(&mut fe);
        }
        fe
    }

    /// Serialize as 256-bit big-endian.
    pub fn to_be_bytes(a: &Fe) -> [u8; 32] {
        let mut out = [0u8; 32];
        for k in 0..4 {
            let limb = a[3 - k];
            for j in 0..8 {
                out[k * 8 + j] = (limb >> (56 - 8 * j)) as u8;
            }
        }
        out
    }

    /// Embed a `u64` (Shamir evaluation points `x = 1..k`).
    pub fn from_u64(v: u64) -> Fe {
        [v, 0, 0, 0]
    }
}

// ===========================================================================
// Shamir secret sharing (§4.4, Algorithm 4.4 step 2) — t = 2 of k = 3.
// ===========================================================================

/// One guardian share: a nonzero evaluation point `index` and the field
/// element `f(index)`. Bytes are big-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub index: u8,
    pub value: [u8; 32],
}

/// §4.4 — split `secret` into `total` shares with threshold `threshold`
/// (Shamir over the 256-bit prime field above).
///
/// **TODO (§4.4 integration point):** the returned shares are *unencrypted*.
/// In production each share must be encrypted to the corresponding
/// guardian's attestation key and "delivered out-of-band" before it ever
/// touches the network. Polynomial coefficients are also derived
/// deterministically (SHA3-256 over [`TAG_SHAMIR`], the secret and the
/// coefficient index) so the vectors are reproducible; production holders
/// must draw them from a CSPRNG.
pub fn split_secret(secret: &[u8; 32], threshold: usize, total: usize) -> Result<Vec<Share>> {
    if threshold == 0 || threshold > total || total == 0 {
        return Err(ErebusIdError::Usage(format!(
            "invalid Shamir parameters: threshold = {threshold}, total = {total}"
        )));
    }
    let s = field::from_be_bytes(secret);
    // f(x) = s + a₁·x + … + a_{t−1}·x^{t−1}; deterministic reference coefficients.
    let mut coeffs = Vec::with_capacity(threshold);
    coeffs.push(s);
    for j in 1..threshold {
        let h: [u8; 32] = Sha3_256::new()
            .chain_update(TAG_SHAMIR)
            .chain_update(secret)
            .chain_update([j as u8])
            .finalize()
            .into();
        coeffs.push(field::from_be_bytes(&h));
    }
    let mut shares = Vec::with_capacity(total);
    for i in 1..=total {
        let x = field::from_u64(i as u64);
        // Horner from the top coefficient down.
        let mut y: field::Fe = [0, 0, 0, 0];
        for c in coeffs.iter().rev() {
            y = field::add(&field::mul(&y, &x), c);
        }
        shares.push(Share {
            index: i as u8,
            value: field::to_be_bytes(&y),
        });
    }
    Ok(shares)
}

/// Reconstruct the secret from ≥ `threshold` shares via Lagrange
/// interpolation at `x = 0`. Fails with [`ErebusIdError::Usage`] if fewer
/// than `threshold` shares are supplied or indices repeat.
pub fn reconstruct_secret(shares: &[Share], threshold: usize) -> Result<[u8; 32]> {
    if shares.len() < threshold {
        return Err(ErebusIdError::Usage(format!(
            "Shamir reconstruction needs at least {threshold} shares, got {}",
            shares.len()
        )));
    }
    let mut indices = BTreeSet::new();
    for s in shares {
        if s.index == 0 {
            return Err(ErebusIdError::Usage(
                "Shamir share index must be nonzero".to_string(),
            ));
        }
        if !indices.insert(s.index) {
            return Err(ErebusIdError::Usage(
                "duplicate Shamir share index".to_string(),
            ));
        }
    }
    let pts: Vec<(field::Fe, field::Fe)> = shares
        .iter()
        .map(|s| {
            (
                field::from_u64(s.index as u64),
                field::from_be_bytes(&s.value),
            )
        })
        .collect();
    // s = Σᵢ yᵢ · Π_{j≠i} xⱼ / (xⱼ − xᵢ)
    let mut acc: field::Fe = [0, 0, 0, 0];
    for (i, (xi, yi)) in pts.iter().enumerate() {
        let mut num: field::Fe = [1, 0, 0, 0];
        let mut den: field::Fe = [1, 0, 0, 0];
        for (j, (xj, _)) in pts.iter().enumerate() {
            if i == j {
                continue;
            }
            num = field::mul(&num, xj);
            den = field::mul(&den, &field::sub(xj, xi));
        }
        if field::is_zero(&den) {
            return Err(ErebusIdError::Usage(
                "Shamir reconstruction hit a zero divisor (duplicate index?)".to_string(),
            ));
        }
        let lam = field::mul(&num, &field::inv(&den));
        acc = field::add(&acc, &field::mul(yi, &lam));
    }
    Ok(field::to_be_bytes(&acc))
}

// ===========================================================================
// Rotation transcripts (Appendix B.3)
// ===========================================================================

/// A published rotation transcript (Algorithm 4.4 step 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationTranscript {
    pub pk_old: [u8; 32],
    pub pk_new: [u8; 32],
    #[serde(with = "crate::serde_hex64")]
    pub sigma_old: [u8; 64],
    #[serde(with = "crate::serde_hex64")]
    pub sigma_new: [u8; 64],
    /// Unix timestamp (seconds) anchoring the rotation.
    pub ts: u64,
    /// Opaque ZK re-blinding proof bytes (old→new commitment carry-over,
    /// §4.4 step 4). Circuit integration point; empty until the ceremony.
    pub reblinding_proof: Vec<u8>,
}

/// The signed message of a rotation transcript half:
/// `pk_counterparty ‖ ts ‖ "erebus:rotate"` (Appendix B.3).
pub fn rotation_message(pk_counterparty: &[u8; 32], ts: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(32 + 8 + TAG_ROTATE.len());
    msg.extend_from_slice(pk_counterparty);
    msg.extend_from_slice(&ts.to_be_bytes());
    msg.extend_from_slice(TAG_ROTATE);
    msg
}

/// Co-sign a rotation transcript (Algorithm 4.4 step 3): the old key signs
/// `pk_new ‖ ts ‖ "erebus:rotate"`, the new key signs
/// `pk_old ‖ ts ‖ "erebus:rotate"`.
pub fn sign_transcript(sk_old: &MasterKey, sk_new: &MasterKey, ts: u64) -> RotationTranscript {
    RotationTranscript {
        pk_old: sk_old.pk(),
        pk_new: sk_new.pk(),
        sigma_old: sk_old.sign(&rotation_message(&sk_new.pk(), ts)),
        sigma_new: sk_new.sign(&rotation_message(&sk_old.pk(), ts)),
        ts,
        reblinding_proof: Vec::new(),
    }
}

/// Both Ed25519 signature checks of Appendix B.3 (the non-ZK part of the
/// acceptance rule).
pub fn verify_transcript_signatures(rot: &RotationTranscript) -> bool {
    verify_ed25519(
        &rot.pk_old,
        &rotation_message(&rot.pk_new, rot.ts),
        &rot.sigma_old,
    ) && verify_ed25519(
        &rot.pk_new,
        &rotation_message(&rot.pk_old, rot.ts),
        &rot.sigma_new,
    )
}

/// §4.4 step 4 / §9.5 — the ZK re-blinding proof (old→new commitment
/// carry-over) is a **circuit integration point**. The Groth16 trusted-setup
/// ceremony has not yet happened, so this function rejects every input with
/// [`ErebusIdError::CircuitUnavailable`]. It never returns `Ok(true)`.
pub fn verify_reblinding_proof(_proof: &[u8]) -> Result<bool> {
    Err(ErebusIdError::CircuitUnavailable)
}

/// Full Appendix B.3 acceptance check against the verifier's local replica
/// of the public revocation accumulator (§3.5: the accumulator is a single
/// public value replicated everywhere):
///
/// 1. both Ed25519 signatures verify;
/// 2. `pk_old ∉ acc_revocation` (not accumulated now, not tombstoned);
/// 3. the ZK re-blinding proof verifies — **unavailable**, returns
///    [`ErebusIdError::CircuitUnavailable`] when everything else passes.
///
/// Signature-only verification is available via [`verify_transcript_signatures`].
pub fn verify_transcript(
    rot: &RotationTranscript,
    acc_revocation: &MerkleAccumulator,
) -> Result<bool> {
    if !verify_transcript_signatures(rot) {
        return Ok(false);
    }
    if acc_revocation.contains(&rot.pk_old) || acc_revocation.is_revoked(&rot.pk_old) {
        return Ok(false);
    }
    verify_reblinding_proof(&rot.reblinding_proof)
}

// ===========================================================================
// Dead man's switch (§4.4)
// ===========================================================================

/// §4.4 — if an identity performs no liveness signature for the chosen
/// window (default [`DEAD_MAN_SWITCH_MONTHS`]), guardians may trigger
/// rotation — by co-signing a [`RotationTranscript`] among themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadManSwitch {
    /// Timestamp (Unix seconds) of the last liveness signature.
    pub last_liveness_ts: u64,
    /// Window length in months (protocol default: 12).
    pub window_months: u64,
}

impl DeadManSwitch {
    /// A switch armed at `last_liveness_ts` with the default 12-month window.
    pub fn new(last_liveness_ts: u64) -> DeadManSwitch {
        DeadManSwitch {
            last_liveness_ts,
            window_months: DEAD_MAN_SWITCH_MONTHS,
        }
    }

    /// The window in seconds (`months · SECONDS_PER_YEAR / 12`).
    pub fn window_seconds(&self) -> u64 {
        self.window_months * SECONDS_PER_YEAR / 12
    }

    /// Has liveness silence reached the window?
    pub fn is_expired(&self, now_ts: u64) -> bool {
        now_ts.saturating_sub(self.last_liveness_ts) >= self.window_seconds()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&hex::decode(s).unwrap());
        out
    }

    #[test]
    fn shamir_roundtrip_default_parameters() {
        let secret = hex32("ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634");
        let shares = split_secret(&secret, SHAMIR_THRESHOLD, GUARDIANS_DEFAULT).unwrap();
        assert_eq!(shares.len(), 3);
        // Any two of the three reconstruct (t = 2).
        assert_eq!(reconstruct_secret(&shares[0..2], 2).unwrap(), secret);
        assert_eq!(reconstruct_secret(&shares[1..3], 2).unwrap(), secret);
        assert_eq!(
            reconstruct_secret(&[shares[0], shares[2]], 2).unwrap(),
            secret
        );
        // One share is not enough.
        assert!(reconstruct_secret(&shares[0..1], 2).is_err());
    }

    #[test]
    fn transcript_verification_b3() {
        let sk_old = MasterKey::from_seed(&hex32(
            "ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634",
        ));
        let sk_new = MasterKey::from_seed(&hex32(
            "e7679c9b0ff63f1dc9a84e84402f91fdbcd226fcd18a285168f95e3a6c7314cc",
        ));
        let rot = sign_transcript(&sk_old, &sk_new, 1_800_000_000);
        assert!(verify_transcript_signatures(&rot));
        // Tampered signature fails.
        let mut bad = rot.clone();
        bad.sigma_old[0] ^= 1;
        assert!(!verify_transcript_signatures(&bad));
        // Tampered timestamp fails.
        let mut bad_ts = rot.clone();
        bad_ts.ts += 1;
        assert!(!verify_transcript_signatures(&bad_ts));
        // Full verification reaches the circuit integration point…
        let acc = MerkleAccumulator::new();
        assert!(matches!(
            verify_transcript(&rot, &acc),
            Err(ErebusIdError::CircuitUnavailable)
        ));
        // …but fails closed when pk_old is revoked.
        let mut acc_rev = MerkleAccumulator::new();
        acc_rev
            .add(&rot.pk_old)
            .expect("accumulator add (unique leaf)");
        assert!(matches!(verify_transcript(&rot, &acc_rev), Ok(false)));
    }

    #[test]
    fn dead_man_switch_window() {
        let dms = DeadManSwitch::new(0);
        assert_eq!(dms.window_seconds(), 31_536_000); // 12 months
        assert!(!dms.is_expired(31_536_000 - 1));
        assert!(dms.is_expired(31_536_000));
    }
}
