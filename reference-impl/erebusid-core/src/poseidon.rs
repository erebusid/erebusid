//! Poseidon over the BLS12-381 scalar field — the in-circuit hash, in Rust.
//!
//! EIP-0002 (vectors-1.1.0): the ZK path's derivations (nullifier,
//! birthBinding, session tags, accumulator leaves and tree nodes) are
//! **Poseidon exactly as the circom circuits compute it**, so the SDK, the
//! core and the compiled circuits agree bit-for-bit. This module mirrors
//! circomlib 2.0.5 `poseidon.circom` (PoseidonEx, `initialState = 0`,
//! one output) with the grain-generated round constants copied verbatim in
//! [`poseidon_constants`] and parsed into `blstrs::Scalar` on first use.
//!
//! Freeze note (§3.2): the constants are the standard circomlib set
//! (generated for a 254-bit field by the Hades reference script). They are
//! all strictly below the BLS12-381 group order, so they are valid Fr
//! elements; the set is FROZEN before the Genesis window and any change is
//! a cryptographic hard-fork (§8.3) requiring new ceremony parameters.
//!
//! Cross-checks:
//! * `poseidon_ref.py` — an independent Python implementation of the same
//!   round structure, whose outputs are hard-coded as known-answer tests;
//! * the compiled circuit witnesses (`circuits/build/`, generated with
//!   circom 2.1.9 `--prime bls12381`) — the definitive check that Rust and
//!   circom agree (golden test in `tests/golden_vectors.rs`).

use std::sync::OnceLock;

use blstrs::Scalar as Fr;
use ff::{Field, PrimeField};

use crate::error::{ErebusIdError, Result};

mod poseidon_constants {
    include!("poseidon_constants.rs");
}

use poseidon_constants::{
    C_2, C_3, C_4, C_5, M_2, M_3, M_4, M_5, N_ROUNDS_P, P_2, P_3, P_4, P_5, S_2, S_3, S_4, S_5,
};

/// Number of full rounds (circomlib: `nRoundsF = 8`).
const ROUNDS_F: usize = 8;

/// The parsed round constants for one state width `t = nInputs + 1`.
struct Params {
    t: usize,
    c: Vec<Fr>,
    s: Vec<Fr>,
    m: Vec<Vec<Fr>>,
    p: Vec<Vec<Fr>>,
}

fn fr_from_hex(s: &str) -> Fr {
    let h = s.trim_start_matches("0x");
    // circomlib writes constants without zero-padding; normalize to 32 bytes.
    let padded = format!("{h:0>64}");
    let bytes = hex::decode(&padded).expect("hex constant");
    let mut be = [0u8; 32];
    // All circomlib constants are < the BN254 order < the BLS12-381 order,
    // so a 32-byte big-endian read is in range; assert rather than reduce.
    be[32 - bytes.len()..].copy_from_slice(&bytes);
    let repr = {
        // from_repr wants the little-endian field representation.
        let mut le = be;
        le.reverse();
        le
    };
    let opt = Fr::from_repr(repr);
    assert!(bool::from(opt.is_some()), "constant out of range: {s}");
    opt.unwrap()
}

fn parse(t: usize) -> Params {
    let rp = N_ROUNDS_P[t - 2] as usize;
    let c_raw: &[&str] = match t {
        2 => C_2.as_slice(),
        3 => C_3.as_slice(),
        4 => C_4.as_slice(),
        5 => C_5.as_slice(),
        _ => panic!("Poseidon arity 1..=4 supported (t = 2..=5)"),
    };
    let s_raw: &[&str] = match t {
        2 => S_2.as_slice(),
        3 => S_3.as_slice(),
        4 => S_4.as_slice(),
        5 => S_5.as_slice(),
        _ => unreachable!(),
    };
    let m: Vec<Vec<Fr>> = match t {
        2 => mat(&M_2),
        3 => mat(&M_3),
        4 => mat(&M_4),
        5 => mat(&M_5),
        _ => unreachable!(),
    };
    let p: Vec<Vec<Fr>> = match t {
        2 => mat(&P_2),
        3 => mat(&P_3),
        4 => mat(&P_4),
        5 => mat(&P_5),
        _ => unreachable!(),
    };
    assert_eq!(c_raw.len(), t * ROUNDS_F + rp);
    assert_eq!(s_raw.len(), rp * (2 * t - 1));
    Params {
        t,
        c: c_raw.iter().map(|h| fr_from_hex(h)).collect(),
        s: s_raw.iter().map(|h| fr_from_hex(h)).collect(),
        m,
        p,
    }
}

/// A t×t hex-string matrix → Fr matrix.
fn mat<const T: usize>(rows: &[[&str; T]; T]) -> Vec<Vec<Fr>> {
    rows.iter()
        .map(|row| row.iter().map(|h| fr_from_hex(h)).collect())
        .collect()
}

fn params(t: usize) -> &'static Params {
    static P2: OnceLock<Params> = OnceLock::new();
    static P3: OnceLock<Params> = OnceLock::new();
    static P4: OnceLock<Params> = OnceLock::new();
    static P5: OnceLock<Params> = OnceLock::new();
    match t {
        2 => P2.get_or_init(|| parse(2)),
        3 => P3.get_or_init(|| parse(3)),
        4 => P4.get_or_init(|| parse(4)),
        5 => P5.get_or_init(|| parse(5)),
        _ => panic!("Poseidon arity 1..=4 supported (t = 2..=5)"),
    }
}

/// Poseidon over Fr with `inputs.len()` inputs (1..=4), matching the
/// circomlib template bit-for-bit. This is the §3.2 in-circuit hash
/// `P(x)` used by every ZK-path derivation of EIP-0002.
pub fn poseidon(inputs: &[Fr]) -> Fr {
    assert!(
        !inputs.is_empty() && inputs.len() <= 4,
        "Poseidon arity 1..=4"
    );
    let prm = params(inputs.len() + 1);
    let t = prm.t;
    let rp = N_ROUNDS_P[t - 2] as usize;

    // state = [initialState(0), inputs…]
    let mut st: Vec<Fr> = Vec::with_capacity(t);
    st.push(Fr::ZERO);
    st.extend_from_slice(inputs);
    // ark[0]: state[i] += C[i] — the initial round-constant addition
    // (initialState = 0 sits in slot 0 and the inputs follow it).
    for i in 0..t {
        st[i] += prm.c[i];
    }

    let sigma_all = |st: &mut Vec<Fr>| {
        for x in st.iter_mut() {
            let x2 = *x * *x;
            let x4 = x2 * x2;
            *x = x4 * *x; // x^5, matching circomlib's Sigma template
        }
    };
    // Mix: out[i] = Σ_j M[j][i]·in[j] — note the transposed indexing.
    let mix = |st: &Vec<Fr>, m: &Vec<Vec<Fr>>| -> Vec<Fr> {
        (0..t)
            .map(|i| {
                let mut lc = Fr::ZERO;
                for j in 0..t {
                    lc += m[j][i] * st[j];
                }
                lc
            })
            .collect()
    };

    // Full rounds, first half (ROUNDS_F/2 - 1 arked rounds).
    for r in 0..ROUNDS_F / 2 - 1 {
        sigma_all(&mut st);
        for i in 0..t {
            st[i] += prm.c[(r + 1) * t + i];
        }
        st = mix(&st, &prm.m);
    }
    // Mid full round: ark at (RF/2)·t, mix with the pre-partial matrix P.
    sigma_all(&mut st);
    for i in 0..t {
        st[i] += prm.c[(ROUNDS_F / 2) * t + i];
    }
    st = mix(&st, &prm.p);

    // Partial rounds: only state[0] goes through Sigma.
    for r in 0..rp {
        st[0] = {
            let x2 = st[0] * st[0];
            let x4 = x2 * x2;
            x4 * st[0]
        };
        // circomlib: mixS.in[0] = sigma.out + C[(RF/2+1)·t + r]
        st[0] += prm.c[(ROUNDS_F / 2 + 1) * t + r];
        let mut next = Vec::with_capacity(t);
        let row = (2 * t - 1) * r;
        let mut lc = Fr::ZERO;
        for i in 0..t {
            lc += prm.s[row + i] * st[i];
        }
        next.push(lc);
        for i in 1..t {
            next.push(st[i] + st[0] * prm.s[row + t + i - 1]);
        }
        st = next;
    }

    // Full rounds, second half (ROUNDS_F/2 - 1 arked rounds).
    for r in 0..ROUNDS_F / 2 - 1 {
        sigma_all(&mut st);
        for i in 0..t {
            st[i] += prm.c[(ROUNDS_F / 2 + 1) * t + rp + r * t + i];
        }
        st = mix(&st, &prm.m);
    }
    // Final full round: Sigma everywhere, then MixLast with M column 0.
    sigma_all(&mut st);
    let mut out = Fr::ZERO;
    for j in 0..t {
        out += prm.m[j][0] * st[j];
    }
    out
}

/// Convenience: Poseidon over two inputs (the tree/leaf/binding hash).
pub fn poseidon2(a: Fr, b: Fr) -> Fr {
    poseidon(&[a, b])
}

/// 32-byte big-endian value → Fr (reduced mod r, digit by digit).
pub fn fr_from_be32(bytes: &[u8; 32]) -> Fr {
    crate::commit::fr_from_be_bytes_mod(bytes)
}

/// Fr → 32-byte big-endian hex (the canonical registry/vectors encoding).
pub fn fr_to_be_hex(v: Fr) -> String {
    let mut le = v.to_repr();
    le.reverse(); // to_repr is little-endian; the canonical form is BE
    hex::encode(le)
}

/// Parse a 32-byte big-endian hex string (0x accepted) into Fr.
pub fn fr_from_be_hex(s: &str) -> Result<Fr> {
    let raw = hex::decode(s.trim().strip_prefix("0x").unwrap_or(s.trim()))
        .map_err(|e| ErebusIdError::Usage(format!("field hex: {e}")))?;
    if raw.len() != 32 {
        return Err(ErebusIdError::Usage(format!(
            "field hex: expected 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut be = [0u8; 32];
    be.copy_from_slice(&raw);
    Ok(fr_from_be32(&be))
}

/// Encode ≤ 31 bytes (e.g. a context string) as the big-endian Fr the
/// circuits receive as `ctxField`. Longer inputs are SHA3-256-condensed
/// first (documented in EIP-0002 §2; both sides use this exact function).
pub fn field_from_bytes(bytes: &[u8]) -> Fr {
    use sha3::{Digest, Sha3_256};
    if bytes.len() <= 31 {
        let mut be = [0u8; 32];
        be[32 - bytes.len()..].copy_from_slice(bytes);
        return fr_from_be32(&be);
    }
    let d: [u8; 32] = Sha3_256::digest(bytes).into();
    fr_from_be32(&d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decimal string → 32-byte big-endian (no external bigint dep in tests).
    fn dec_to_be32(s: &str) -> [u8; 32] {
        // digits are processed MSB-first: acc = acc·10 + d
        let mut acc: Vec<u8> = vec![0u8]; // big-endian byte accumulator
        for d in s.bytes().map(|b| (b - b'0') as u32) {
            let mut carry = d;
            for a in acc.iter_mut().rev() {
                let v = (*a as u32) * 10 + carry;
                *a = (v & 0xff) as u8;
                carry = v >> 8;
            }
            while carry > 0 {
                acc.insert(0, (carry & 0xff) as u8);
                carry >>= 8;
            }
        }
        let mut be = [0u8; 32];
        let start = 32usize
            .checked_sub(acc.len())
            .expect("decimal fits 32 bytes");
        be[start..].copy_from_slice(&acc);
        be
    }

    fn dec(s: &str) -> Fr {
        fr_from_be_hex(&hex::encode(dec_to_be32(s))).expect("field")
    }

    fn hex_of(v: Fr) -> String {
        fr_to_be_hex(v)
    }

    /// Known-answer: `poseidon_ref.py` (independent Python implementation of
    /// the same round structure) over BLS12-381 Fr.
    #[test]
    fn known_answer_vectors() {
        // P(1, 2) — scripts/poseidon_ref.py "[1,2]"
        assert_eq!(
            hex_of(poseidon(&[dec("1"), dec("2")])),
            "64d1384aff073b27ff1bb67e78a9bf44b60b59bb40f87f386283866e02ee5939"
        );
        // P(1, 2, 3)
        assert_eq!(
            hex_of(poseidon(&[dec("1"), dec("2"), dec("3")])),
            "273f0694c44cd42536c953917f4be0f82c4b655973659e21d8c1952e16afb511"
        );
        // P(0, 0)
        assert_eq!(
            hex_of(poseidon(&[dec("0"), dec("0")])),
            "6c2bac92f1ffd53ea9c3166480d221f6d8b716ce67ba22b751781cbd305bfc7b"
        );
        // P(12345, 67890)
        assert_eq!(
            hex_of(poseidon(&[dec("12345"), dec("67890")])),
            "3b46df37507cb7a9bce1535c2952199ec2f79399a9fec5cddafa06daf8f7ef00"
        );
    }

    /// Determinism and input-sensitivity.
    #[test]
    fn deterministic_and_sensitive() {
        let a = poseidon(&[dec("1"), dec("2")]);
        let b = poseidon(&[dec("1"), dec("2")]);
        let c = poseidon(&[dec("2"), dec("1")]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        // A different arity never collides with a padded shorter call.
        let d = poseidon(&[dec("1"), dec("2"), dec("0")]);
        assert_ne!(poseidon(&[dec("1"), dec("2")]), d);
    }

    /// Round-trip through the canonical BE hex encoding.
    #[test]
    fn hex_roundtrip() {
        let v = poseidon(&[dec("42"), dec("7")]);
        assert_eq!(fr_from_be_hex(&fr_to_be_hex(v)).unwrap(), v);
    }
}
