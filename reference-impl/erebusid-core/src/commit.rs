//! §3.4 — Pedersen commitments in G1 of BLS12-381.
//!
//! ```text
//! C = Com(m; r) = g^m · h^r
//! ```
//!
//! * **Binding** — `C` cannot be opened to two different messages.
//! * **Hiding** — `C` reveals nothing about `m`.
//! * `g` is the standard G1 generator of BLS12-381.
//! * `h = G1 · (SHA3-256(b"erebusid:test-vector:v1.0:h-generator") mod r)`
//!   (§3.4, test vectors A.4) — nothing-up-my-sleeve by construction.
//!
//! Serialization (vectors A.4): uncompressed `x(48B) ‖ y(48B)`, both
//! big-endian, hex-encoded — this is *not* the zcash `G1Uncompressed` wire
//! format (which packs flag bits), it is a plain coordinate concatenation,
//! exactly as published in `commitments.json`.

use std::sync::OnceLock;

use blstrs::{G1Affine, G1Projective, Scalar};
use ff::Field;
use group::Group;
use sha3::{Digest, Sha3_256};

use crate::constants::TAG_H_GENERATOR;
use crate::error::{ErebusIdError, Result};

/// The BLS12-381 scalar field Fr (blstrs `Scalar`, an `ff::PrimeField`).
pub type Fr = Scalar;

/// Reduce an arbitrary big-endian byte string modulo the group order `r`,
/// digit by digit (`acc = acc·256 + b (mod r)`), so inputs longer than one
/// scalar are handled exactly. Used for `h`-derivation and vector randomness.
pub fn fr_from_be_bytes_mod(bytes: &[u8]) -> Fr {
    let mut acc = Fr::ZERO;
    for &b in bytes {
        acc = acc * Fr::from(256u64) + Fr::from(b as u64);
    }
    acc
}

/// Parse an affine G1 point from `x(48B) ‖ y(48B)` (big-endian), verifying
/// curve membership. This is the inverse of [`g1_serialize`].
pub fn g1_deserialize(bytes: &[u8]) -> Result<G1Affine> {
    if bytes.len() != 96 {
        return Err(ErebusIdError::Usage(format!(
            "G1 uncompressed point must be 96 bytes, got {}",
            bytes.len()
        )));
    }
    let mut buf = [0u8; 96];
    buf.copy_from_slice(bytes);
    let opt = G1Affine::from_uncompressed(&buf);
    if bool::from(opt.is_none()) {
        return Err(ErebusIdError::Usage(
            "point is not a valid BLS12-381 G1 element".to_string(),
        ));
    }
    Ok(opt.unwrap())
}

/// Serialize an affine G1 point as `x(48B) ‖ y(48B)`, big-endian (vectors A.4).
/// For non-identity points the blstrs uncompressed encoding coincides with
/// the plain coordinate concatenation (the flag bits live in the top bits
/// of byte 0, which are 0 there); the masking is defensive and a no-op.
pub fn g1_serialize(p: &G1Affine) -> [u8; 96] {
    let mut out = [0u8; 96];
    let raw = p.to_uncompressed();
    out.copy_from_slice(raw.as_ref());
    out[0] &= 0x3f;
    out
}

/// Hex form of [`g1_serialize`] (lower-case, as published in the vectors).
pub fn g1_serialize_hex(p: &G1Affine) -> String {
    hex::encode(g1_serialize(p))
}

/// The standard G1 generator of BLS12-381 (the `g` of §3.4).
pub fn g1_generator() -> G1Affine {
    G1Projective::generator().into()
}

static H_GENERATOR: OnceLock<G1Affine> = OnceLock::new();

/// §3.4 / vectors A.4 — the Pedersen generator:
/// `h = G1 · (SHA3-256(b"erebusid:test-vector:v1.0:h-generator") mod r)`.
/// Computed once, cached. Golden value (x ‖ y, big-endian):
/// `0024c7b63d5a2075…78dc8f5d6ff17755642f3e3880be4f31b0bee665841b09322f8bdd2dd871f122`.
pub fn h_generator() -> G1Affine {
    *H_GENERATOR.get_or_init(|| {
        let digest: [u8; 32] = Sha3_256::digest(TAG_H_GENERATOR).into();
        let s = fr_from_be_bytes_mod(&digest);
        (G1Projective::generator() * s).into()
    })
}

/// §3.4 — a Pedersen commitment `C = g^m · h^r` in G1 of BLS12-381.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Commitment(pub G1Affine);

impl Commitment {
    /// Commit to `m` under randomness `r`.
    pub fn commit(m: u64, r: Fr) -> Commitment {
        let c = G1Projective::generator() * Fr::from(m) + G1Projective::from(h_generator()) * r;
        Commitment(c.into())
    }

    /// Verify an opening `(m, r)` against this commitment (§3.4 binding).
    pub fn verify_opening(&self, m: u64, r: Fr) -> bool {
        Commitment::commit(m, r).0 == self.0
    }

    /// The underlying affine point.
    pub fn point(&self) -> G1Affine {
        self.0
    }

    /// `x(48B) ‖ y(48B)`, big-endian, hex (lower-case) — the vector format.
    pub fn to_uncompressed_hex(&self) -> String {
        g1_serialize_hex(&self.0)
    }

    /// Parse from the vector serialization, re-checking the curve equation.
    pub fn from_uncompressed_hex(s: &str) -> Result<Commitment> {
        let raw = hex::decode(s)
            .map_err(|e| ErebusIdError::Usage(format!("bad commitment hex: {e}")))?;
        Ok(Commitment(g1_deserialize(&raw)?))
    }

    /// Does this point satisfy the G1 curve equation? (vectors assert
    /// `on_curve`.) A point that round-trips through the validated
    /// uncompressed encoding is a genuine curve element.
    pub fn is_on_curve(&self) -> bool {
        let mut buf = [0u8; 96];
        buf.copy_from_slice(&g1_serialize(&self.0));
        bool::from(G1Affine::from_uncompressed(&buf).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vectors A.4 — `h` derivation reproduces the published generator.
    #[test]
    fn h_generator_matches_vector() {
        let h = h_generator();
        assert_eq!(
            g1_serialize_hex(&h),
            "0024c7b63d5a20751c6e50cd03e6edc0d79a6e0281712a1c0348bbc525a01550\
             46245f6faedced874ec8bffb6c6e717410077846e82e61c89890d5ddcb706d09\
             78dc8f5d6ff17755642f3e3880be4f31b0bee665841b09322f8bdd2dd871f122"
                .replace('\n', "")
        );
    }

    #[test]
    fn roundtrip_and_homomorphism() {
        let r = fr_from_be_bytes_mod(&[7u8; 32]);
        let c = Commitment::commit(42, r);
        assert!(c.is_on_curve());
        assert!(c.verify_opening(42, r));
        assert!(!c.verify_opening(43, r));
        let c2 = Commitment::from_uncompressed_hex(&c.to_uncompressed_hex()).unwrap();
        assert_eq!(c, c2);
        // Additivity (shared contract, regression rule): with the SAME
        // randomness basis, Com(a;r) + Com(b;r) = Com(a+b; r+r) — NOT
        // Com(a+b; r). The previous build compared against Com(5; r) and
        // failed; the group equation is
        //   g^2·h^r · g^3·h^r = g^5·h^{2r}.
        let c_a = Commitment::commit(2, r);
        let c_b = Commitment::commit(3, r);
        let c_ab = Commitment::commit(5, r + r);
        let sum = (G1Projective::from(c_a.0) + G1Projective::from(c_b.0)).into();
        assert_eq!(c_ab.0, sum);
        // …and the wrong formula is demonstrably wrong, not accidentally equal:
        assert_ne!(Commitment::commit(5, r).0, sum);
    }
}
