//! EIP-0004 — ON-NODE GROTH16 VERIFICATION over BLS12-381.
//!
//! The poisoning vector the EIP-0003 review documented ("an adversary
//! computing a valid (entries, root) pair for any six arbitrary 32-byte
//! values, broadcast, and every replica appends them") is closed by making
//! registry entries PROOF-CARRYING: a nullifier submission must carry a
//! Groth16 uniqueness proof that THIS verifier checks against the
//! context's verification key before the entry touches any registry.
//!
//! Nothing is invented here: this is the standard Groth16 verification
//! equation over the BLS12-381 pairing,
//!
//! ```text
//! e(A, B) == e(α, β) + e(vk_x, γ) + e(C, δ)
//! ```
//!
//! with `vk_x = IC[0] + Σ IC[i+1] · pub[i]`, evaluated with `blstrs`
//! (the same blst backend the whole reference implementation uses).
//! The JSON inputs are exactly the snarkjs artifacts this repo publishes
//! (`zkey export verificationkey` → vkey.json, `groth16 fullprove` →
//! proof.json / public.json) — the node verifies what the circuits
//! produce, bit for bit.
//!
//! Honest scope (EIP-0004 §3): the DHT submission gate enforces
//! proof-carrying entries at INGESTION. Transcripts announced over
//! gossip remain compact (the fixed 1024-byte cover frame cannot carry
//! proofs); adopting replicas fetch the per-entry proof from the DHT
//! record the submitter published. Verification is O(1) pairings
//! (~4 ms with blst) — cheap enough for every submission.

use blstrs::{pairing, G1Affine, G1Projective, G2Affine, Gt, Scalar};
use serde_json::Value;

use crate::error::{ErebusIdError, Result};

// ---------------------------------------------------------------------------
// decimal-string parsing (snarkjs JSON conventions)
// ---------------------------------------------------------------------------

/// Parse a non-negative decimal string into a big-endian byte buffer of
/// `len` bytes. Returns None on a non-canonical value (overflow or
/// non-digit characters) — hostile input fails closed.
fn decimal_to_be(s: &str, len: usize) -> Option<Vec<u8>> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    // little-endian decimal digits; digits × 10 + d per character
    let mut digits: Vec<u8> = vec![0];
    for ch in s.chars() {
        if !ch.is_ascii_digit() {
            return None;
        }
        let mut carry = ch.to_digit(10).unwrap();
        for d in digits.iter_mut() {
            let v = (*d as u32) * 10 + carry;
            *d = (v & 0xff) as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            digits.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    while digits.last() == Some(&0) && digits.len() > 1 {
        digits.pop();
    }
    if digits.len() > len {
        return None;
    }
    let mut out = vec![0u8; len];
    // `digits[j]` is the j-th least-significant byte (base 256); big-endian
    // places the LSB at out[len-1], the MSB at out[len-1-k].
    for (j, d) in digits.iter().enumerate() {
        out[len - 1 - j] = *d;
    }
    Some(out)
}

/// A snarkjs G1 point `[x, y, z]` (decimal strings) → affine.
fn g1_from_json(v: &Value, what: &str) -> Result<G1Affine> {
    let arr = v.as_array().ok_or_else(|| {
        ErebusIdError::Usage(format!("groth16: {what}: expected a coordinate array"))
    })?;
    if arr.len() != 3 {
        return Err(ErebusIdError::Usage(format!(
            "groth16: {what}: expected 3 coordinates, got {}",
            arr.len()
        )));
    }
    let coords = |i: usize| -> Result<Vec<u8>> {
        let s = arr[i]
            .as_str()
            .ok_or_else(|| ErebusIdError::Usage(format!("groth16: {what}[{i}]: not a string")))?;
        decimal_to_be(s, 48).ok_or_else(|| {
            ErebusIdError::Usage(format!("groth16: {what}[{i}]: malformed coordinate"))
        })
    };
    let x = coords(0)?;
    let y = coords(1)?;
    // z MUST be 1 for an affine snarkjs point (canonical form check).
    if coords(2)? != {
        let mut one = vec![0u8; 48];
        one[47] = 1;
        one
    } {
        return Err(ErebusIdError::Usage(format!(
            "groth16: {what}: non-canonical point (z != 1)"
        )));
    }
    // blst's uncompressed serialization is big-endian (x ‖ y, flags in
    // the top byte of x) — verified against a generator round-trip in the
    // EIP-0004 tests.
    let mut buf = [0u8; 96];
    buf[..48].copy_from_slice(&x);
    buf[48..].copy_from_slice(&y);
    G1Affine::from_uncompressed(&buf)
        .into_option()
        .ok_or_else(|| ErebusIdError::Usage(format!("groth16: {what}: point is not on the curve")))
}

/// A snarkjs G2 point `[[x0,x1],[y0,y1],[z0,z1]]` → affine. The buffer
/// layout is the blst uncompressed form: x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1.
fn g2_from_json(v: &Value, what: &str) -> Result<G2Affine> {
    let arr = v.as_array().ok_or_else(|| {
        ErebusIdError::Usage(format!("groth16: {what}: expected a coordinate array"))
    })?;
    if arr.len() != 3 {
        return Err(ErebusIdError::Usage(format!(
            "groth16: {what}: expected 3 coordinates, got {}",
            arr.len()
        )));
    }
    let mut buf = [0u8; 192];
    for (i, comp) in arr.iter().enumerate() {
        let pair = comp.as_array().ok_or_else(|| {
            ErebusIdError::Usage(format!("groth16: {what}[{i}]: expected an Fp2 pair"))
        })?;
        if pair.len() != 2 {
            return Err(ErebusIdError::Usage(format!(
                "groth16: {what}[{i}]: expected 2 Fp2 coordinates, got {}",
                pair.len()
            )));
        }
        for (j, c) in pair.iter().enumerate() {
            let s = c.as_str().ok_or_else(|| {
                ErebusIdError::Usage(format!("groth16: {what}[{i}][{j}]: not a string"))
            })?;
            let bytes = decimal_to_be(s, 48).ok_or_else(|| {
                ErebusIdError::Usage(format!("groth16: {what}[{i}][{j}]: malformed coordinate"))
            })?;
            // Canonical z: the third component must be [1, 0] (BE bytes).
            if i == 2
                && !((j == 0
                    && bytes == {
                        let mut one = vec![0u8; 48];
                        one[47] = 1;
                        one
                    })
                    || (j == 1 && bytes.iter().all(|b| *b == 0)))
            {
                return Err(ErebusIdError::Usage(format!(
                    "groth16: {what}: non-canonical point (z != [1,0])"
                )));
            }
            // The uncompressed blst form carries ONLY x and y (4 field
            // elements = 192 bytes); z is implicit and already validated.
            // blst's Fp2 limb order is [c1, c0] (imaginary first) —
            // verified against a real proof in the EIP-0004 tests.
            if i < 2 {
                let slot = (i * 2 + (1 - j)) * 48;
                buf[slot..slot + 48].copy_from_slice(&bytes);
            }
        }
    }
    G2Affine::from_uncompressed(&buf)
        .into_option()
        .ok_or_else(|| ErebusIdError::Usage(format!("groth16: {what}: point is not on the curve")))
}

/// A snarkjs public input / scalar (decimal string) → field element.
fn scalar_from_json(v: &Value, what: &str) -> Result<Scalar> {
    let s = v
        .as_str()
        .ok_or_else(|| ErebusIdError::Usage(format!("groth16: {what}: not a string")))?;
    let bytes = decimal_to_be(s, 32)
        .ok_or_else(|| ErebusIdError::Usage(format!("groth16: {what}: malformed scalar")))?;
    let mut b = [0u8; 32];
    b.copy_from_slice(&bytes);
    Scalar::from_bytes_be(&b)
        .into_option()
        .ok_or_else(|| ErebusIdError::Usage(format!("groth16: {what}: scalar not reduced mod r")))
}

// ---------------------------------------------------------------------------
// verification key / proof
// ---------------------------------------------------------------------------

/// The Groth16 verification key (the snarkjs `zkey export verificationkey`
/// JSON, parsed and re-validated: every point is checked to be on-curve).
#[derive(Debug, Clone)]
pub struct VerificationKey {
    pub alpha_1: G1Affine,
    pub beta_2: G2Affine,
    pub gamma_2: G2Affine,
    pub delta_2: G2Affine,
    /// IC[0] is the constant term; IC[i+1] multiplies public input i.
    pub ic: Vec<G1Affine>,
}

impl VerificationKey {
    pub fn from_json(v: &Value) -> Result<VerificationKey> {
        if v.get("protocol").and_then(|p| p.as_str()) != Some("groth16") {
            return Err(ErebusIdError::Usage(
                "groth16: vkey: protocol is not groth16".to_string(),
            ));
        }
        if v.get("curve").and_then(|c| c.as_str()) != Some("bls12381") {
            return Err(ErebusIdError::Usage(
                "groth16: vkey: curve is not bls12381".to_string(),
            ));
        }
        let alpha_1 = g1_from_json(
            v.get("vk_alpha_1").ok_or_else(|| {
                ErebusIdError::Usage("groth16: vkey: missing vk_alpha_1".to_string())
            })?,
            "vk_alpha_1",
        )?;
        let beta_2 = g2_from_json(
            v.get("vk_beta_2").ok_or_else(|| {
                ErebusIdError::Usage("groth16: vkey: missing vk_beta_2".to_string())
            })?,
            "vk_beta_2",
        )?;
        let gamma_2 = g2_from_json(
            v.get("vk_gamma_2").ok_or_else(|| {
                ErebusIdError::Usage("groth16: vkey: missing vk_gamma_2".to_string())
            })?,
            "vk_gamma_2",
        )?;
        let delta_2 = g2_from_json(
            v.get("vk_delta_2").ok_or_else(|| {
                ErebusIdError::Usage("groth16: vkey: missing vk_delta_2".to_string())
            })?,
            "vk_delta_2",
        )?;
        let ic_json = v
            .get("IC")
            .ok_or_else(|| ErebusIdError::Usage("groth16: vkey: missing IC".to_string()))?;
        let mut ic = Vec::new();
        for (i, p) in ic_json
            .as_array()
            .ok_or_else(|| ErebusIdError::Usage("groth16: vkey: IC is not an array".to_string()))?
            .iter()
            .enumerate()
        {
            ic.push(g1_from_json(p, &format!("IC[{i}]"))?);
        }
        let n_public = v
            .get("nPublic")
            .and_then(|n| n.as_u64())
            .ok_or_else(|| ErebusIdError::Usage("groth16: vkey: missing nPublic".to_string()))?
            as usize;
        // IC must carry the constant term + one row per public input.
        if ic.len() != n_public + 1 {
            return Err(ErebusIdError::Usage(format!(
                "groth16: vkey: IC has {} rows for {} public inputs",
                ic.len(),
                n_public
            )));
        }
        Ok(VerificationKey {
            alpha_1,
            beta_2,
            gamma_2,
            delta_2,
            ic,
        })
    }

    /// Parse from the snarkjs JSON string. (Named `parse`, not `from_str`,
    /// to avoid the `std::str::FromStr` convention: parsing FAILS CLOSED
    /// with a typed error, it never panics.)
    pub fn parse(json: &str) -> Result<VerificationKey> {
        VerificationKey::from_json(
            &serde_json::from_str(json)
                .map_err(|e| ErebusIdError::Usage(format!("groth16: vkey JSON: {e}")))?,
        )
    }
}

/// The Groth16 proof (the snarkjs `groth16 fullprove` proof.json).
#[derive(Debug, Clone)]
pub struct Proof {
    pub a: G1Affine,
    pub b: G2Affine,
    pub c: G1Affine,
}

impl Proof {
    pub fn from_json(v: &Value) -> Result<Proof> {
        let a = g1_from_json(
            v.get("pi_a")
                .ok_or_else(|| ErebusIdError::Usage("groth16: proof: missing pi_a".to_string()))?,
            "pi_a",
        )?;
        let b = g2_from_json(
            v.get("pi_b")
                .ok_or_else(|| ErebusIdError::Usage("groth16: proof: missing pi_b".to_string()))?,
            "pi_b",
        )?;
        let c = g1_from_json(
            v.get("pi_c")
                .ok_or_else(|| ErebusIdError::Usage("groth16: proof: missing pi_c".to_string()))?,
            "pi_c",
        )?;
        Ok(Proof { a, b, c })
    }

    /// Parse from the snarkjs JSON string (see [`VerificationKey::parse`]).
    pub fn parse(json: &str) -> Result<Proof> {
        Proof::from_json(
            &serde_json::from_str(json)
                .map_err(|e| ErebusIdError::Usage(format!("groth16: proof JSON: {e}")))?,
        )
    }
}

/// EIP-0004 — verify `proof` against `vkey` with public inputs `public`
/// (decimal strings, exactly the snarkjs public.json contents).
///
/// `Ok(true)` ONLY for a mathematically valid proof over the given
/// publics; `Ok(false)` for a well-formed but invalid proof; `Err` for
/// malformed artifacts (hostile input fails closed, never panics).
pub fn verify(vkey: &VerificationKey, proof: &Proof, public: &[Value]) -> Result<bool> {
    if public.len() + 1 != vkey.ic.len() {
        return Err(ErebusIdError::Usage(format!(
            "groth16: {} public inputs for an IC of {} rows",
            public.len(),
            vkey.ic.len()
        )));
    }
    // vk_x = IC[0] + Σ IC[i+1] · pub[i]  (G1 scalar multiplications)
    let mut vk_x = G1Projective::from(vkey.ic[0]);
    for (i, pv) in public.iter().enumerate() {
        let s = scalar_from_json(pv, &format!("public[{i}]"))?;
        vk_x += G1Projective::from(vkey.ic[i + 1]) * s;
    }
    // The verification equation, additively-encoded GT:
    //   e(A, B) == e(α, β) + e(vk_x, γ) + e(C, δ)
    let lhs: Gt = pairing(&proof.a, &proof.b);
    let rhs: Gt = pairing(&vkey.alpha_1, &vkey.beta_2)
        + pairing(&G1Affine::from(vk_x), &vkey.gamma_2)
        + pairing(&proof.c, &vkey.delta_2);
    Ok(lhs == rhs)
}

/// Convenience: verify from the three snarkjs JSON strings.
pub fn verify_json(vkey_json: &str, proof_json: &str, public_json: &str) -> Result<bool> {
    let vk = VerificationKey::parse(vkey_json)?;
    let proof = Proof::parse(proof_json)?;
    let public: Vec<Value> = serde_json::from_str(public_json)
        .map_err(|e| ErebusIdError::Usage(format!("groth16: public JSON: {e}")))?;
    verify(&vk, &proof, &public)
}

// ---------------------------------------------------------------------------
// tests — the REAL published artifacts must verify, and tampering must fail
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dir() -> std::path::PathBuf {
        std::env::var_os("EREBUSID_CIRCUIT_BUILD")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("../../circuits/build"))
    }

    fn load(name: &str) -> String {
        let p = build_dir().join(name);
        std::fs::read_to_string(&p).unwrap_or_else(|e| {
            panic!(
                "cannot read {} ({e}); run circuits/ceremony.sh first",
                p.display()
            )
        })
    }

    /// EIP-0004 — the REAL age_proof demo proof verifies in pure Rust.
    #[test]
    fn verifies_real_age_proof() {
        assert!(
            verify_json(
                &load("age_proof/age_proof_vkey.json"),
                &load("age_proof/proof.json"),
                &load("age_proof/public.json")
            )
            .expect("verify"),
            "the published age_proof demo proof must verify"
        );
    }

    /// The REAL uniqueness demo proof (identity-bound, EIP-0003) verifies.
    #[test]
    fn verifies_real_uniqueness_proof() {
        assert!(
            verify_json(
                &load("uniqueness/uniqueness_vkey.json"),
                &load("uniqueness/proof.json"),
                &load("uniqueness/public.json")
            )
            .expect("verify"),
            "the published uniqueness demo proof must verify"
        );
    }

    /// A TAMPERED public input must fail — the verifier binds proofs to
    /// their publics (no proof transplanting).
    #[test]
    fn rejects_tampered_public() {
        let mut public: Value = serde_json::from_str(&load("age_proof/public.json")).unwrap();
        if let Value::Array(items) = &mut public {
            for item in items.iter_mut() {
                // flip the last digit of the maxBirthdate decimal
                if let Some(s) = item.as_str() {
                    let mut chars: Vec<char> = s.chars().collect();
                    let last = chars.last_mut().unwrap();
                    *last = if *last == '0' { '1' } else { '0' };
                    *item = Value::String(chars.into_iter().collect());
                }
            }
        }
        let vk = VerificationKey::parse(&load("age_proof/age_proof_vkey.json")).unwrap();
        let proof = Proof::parse(&load("age_proof/proof.json")).unwrap();
        assert!(
            !verify(&vk, &proof, public.as_array().unwrap()).expect("verify"),
            "a tampered public input must NOT verify"
        );
    }

    /// Hostile artifacts fail closed with errors, never panic.
    #[test]
    fn hostile_inputs_fail_closed() {
        assert!(VerificationKey::parse("not json").is_err());
        assert!(Proof::parse("{\"pi_a\": [1,2,3]}").is_err());
        // a decimal too large for 48 bytes must be rejected
        let huge = "9".repeat(200);
        assert!(decimal_to_be(&huge, 48).is_none());
        assert!(decimal_to_be("01", 48).is_none(), "non-canonical");
        assert_eq!(decimal_to_be("0", 4), Some(vec![0, 0, 0, 0]));
        assert_eq!(decimal_to_be("256", 4), Some(vec![0, 0, 1, 0]));
    }
}
