//! Mutation fuzzing of the EIP-0004 Groth16 verifier — the audit
//! preparation work item for the on-node verification gate.
//!
//! Method: take the REAL published artifacts (vkey, proof, publics from
//! the circuits build), then systematically mutate one element at a time
//! with a seeded PRNG (deterministic — every run exercises the same
//! corpus) and assert the one invariant the verifier must never break:
//!
//!     a mutated artifact NEVER verifies.
//!
//! `Ok(false)` (well-formed, invalid) or `Err` (malformed, fail-closed)
//! are both acceptable outcomes; `Ok(true)` for anything but the exact
//! original artifacts is a verifier bug and fails the suite. Hostile
//! JSON (truncations, junk, huge decimals, non-ASCII) must never panic.

use erebusid_core::groth16::verify_json;
use serde_json::Value;

/// Deterministic xorshift64* — no external dependency, same corpus every
/// run (a fuzzer that changes under the auditor's feet proves nothing).
fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn build_artifact(rel: &str) -> String {
    let p = std::path::PathBuf::from("../../circuits/build").join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("cannot read {} ({e}); run the ceremony first", p.display()))
}

/// Outcome contract for a mutated artifact.
fn assert_never_verifies(vkey: &str, proof: &str, public: &str, what: &str) {
    if let Ok(true) = verify_json(vkey, proof, public) {
        panic!("VERIFIER BUG: {what} verified — mutated artifact accepted")
    }
}

/// Collect the paths of every decimal-string leaf UNDER the given root
/// keys only. snarkjs nests G2 coordinates two levels deep
/// (`[[x, y], [u, v]]`), and the artifacts also carry metadata fields
/// (`protocol`, `nPublic`, `curve`) the verifier never reads — mutating
/// those must not count, or the fuzzer would flag its own no-ops.
/// Paths are strings throughout (array indices stringified).
fn decimal_leaf_paths(v: &Value, roots: &[&str]) -> Vec<Vec<String>> {
    fn walk(v: &Value, path: Vec<String>, out: &mut Vec<Vec<String>>) {
        match v {
            Value::String(s) if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) => {
                out.push(path)
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    let mut p = path.clone();
                    p.push(i.to_string());
                    walk(item, p, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for key in roots {
        if key.is_empty() {
            // the whole document (public.json is a bare array)
            walk(v, Vec::new(), &mut out);
        } else if let Some(node) = v.get(*key) {
            walk(node, vec![key.to_string()], &mut out);
        }
    }
    out
}

/// Mutate exactly ONE random decimal-string leaf under `roots`.
fn mutate_decimal_leaf(json: &str, roots: &[&str], rng: &mut u64) -> String {
    let mut v: serde_json::Value = serde_json::from_str(json).expect("artifact json");
    let paths = decimal_leaf_paths(&v, roots);
    assert!(!paths.is_empty(), "no decimal leaves under {roots:?}");
    let path = &paths[(xorshift(rng) as usize) % paths.len()];
    let mut node = &mut v;
    for step in path {
        node = match node {
            Value::Array(items) => &mut items[step.parse::<usize>().expect("array index")],
            Value::Object(map) => &mut map[step.as_str()],
            _ => panic!("unexpected path shape"),
        };
    }
    let s = node.as_str().expect("decimal leaf").to_string();
    let mut chars: Vec<char> = s.chars().collect();
    let i = (xorshift(rng) as usize) % chars.len();
    let c = chars[i];
    chars[i] = char::from(b'0' + ((c as u8 - b'0' + 1 + (xorshift(rng) % 9) as u8) % 10));
    *node = serde_json::Value::String(chars.into_iter().collect());
    v.to_string()
}

#[test]
fn mutated_proofs_never_verify() {
    let vkey = build_artifact("uniqueness/uniqueness_vkey.json");
    let proof = build_artifact("uniqueness/proof.json");
    let public = build_artifact("uniqueness/public.json");
    let roots = ["pi_a", "pi_b", "pi_c"];
    let mut rng = 0xE0E1u64; // fixed seed
    for i in 0..200 {
        let m = mutate_decimal_leaf(&proof, &roots, &mut rng);
        assert_never_verifies(&vkey, &m, &public, &format!("proof mutation #{i}"));
    }
}

#[test]
fn mutated_publics_never_verify() {
    let vkey = build_artifact("uniqueness/uniqueness_vkey.json");
    let proof = build_artifact("uniqueness/proof.json");
    let public = build_artifact("uniqueness/public.json");
    let roots = [""];
    let mut rng = 0xE0E2u64;
    for i in 0..120 {
        let m = mutate_decimal_leaf(&public, &roots, &mut rng);
        assert_never_verifies(&vkey, &proof, &m, &format!("public mutation #{i}"));
    }
}

#[test]
fn mutated_vkeys_never_verify() {
    let vkey = build_artifact("uniqueness/uniqueness_vkey.json");
    let proof = build_artifact("uniqueness/proof.json");
    let public = build_artifact("uniqueness/public.json");
    let roots = ["alpha_1", "beta_2", "gamma_2", "delta_2", "IC"];
    let mut rng = 0xE0E3u64;
    for i in 0..120 {
        let m = mutate_decimal_leaf(&vkey, &roots, &mut rng);
        assert_never_verifies(&m, &proof, &public, &format!("vkey mutation #{i}"));
    }
}

#[test]
fn hostile_json_fails_closed_never_panics() {
    let vkey = build_artifact("uniqueness/uniqueness_vkey.json");
    let proof = build_artifact("uniqueness/proof.json");
    let public = build_artifact("uniqueness/public.json");

    // a public decimal far larger than any field element
    let huge_public = format!("[{}]", "9".repeat(400));
    let hostile: Vec<(&str, &str, &str)> = vec![
        ("", "", ""),
        ("not json", "not json", "not json"),
        ("{", "{", "{"),
        ("null", "null", "null"),
        ("[]", "[]", "[]"),
        ("{\"n\": }", "{\"pi_a\": }", "[1,2,]"),
        (&vkey, &proof, &huge_public),
    ];
    for (i, (v, p, pubj)) in hostile.iter().enumerate() {
        if let Ok(true) = verify_json(v, p, pubj) {
            panic!("hostile artifact #{i} VERIFIED")
        }
    }
    // truncated JSON anywhere → Err, never panic
    for cut in 1..proof.len().min(2000) {
        if verify_json(&vkey, &proof[..cut], &public).unwrap_or(false) {
            panic!("truncated proof at byte {cut} verified");
        }
    }
}

/// Cross-check: the UNMUTATED artifacts still verify after all this —
/// the corpus itself is sane.
#[test]
fn the_original_artifacts_still_verify() {
    assert!(verify_json(
        &build_artifact("uniqueness/uniqueness_vkey.json"),
        &build_artifact("uniqueness/proof.json"),
        &build_artifact("uniqueness/public.json")
    )
    .expect("verify"));
}
