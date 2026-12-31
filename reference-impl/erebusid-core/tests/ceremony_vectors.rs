//! Ceremony test vectors v1.1 — the 2026-12-30 execution of the production
//! ceremony protocol (`ceremony-kit/PROTOCOL.md`, §3.2/§10.4) with an
//! EXTERNAL drand beacon (League of Entropy, round fixed BEFORE any
//! contribution).
//!
//! HONESTY (normative, mirrors `ceremony_transcript.json.honesty_note`):
//! the keys come from a SINGLE-MACHINE execution of the production protocol
//! — one actor played the coordinator and all three parties. The
//! distributed-trust guarantee of a REAL multi-party ceremony is NOT
//! achieved. What these vectors prove: the ceremony pipeline produced
//! Groth16 parameters whose demo proofs verify in PURE RUST (no snarkjs),
//! every published hash matches its file, and the external beacon record is
//! self-consistent. Production still requires three physically independent
//! parties (CEREMONY-STATUS.md checklist).
//!
//! Vector location: env var `EREBUSID_TEST_VECTORS_V11`, default
//! `../../test-vectors/v1.1` (relative to this crate). The v1.0 vectors
//! stay normative and are checked by `golden_vectors.rs`.

use erebusid_core::groth16::verify_json;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const CIRCUITS: [&str; 6] = [
    "age_proof",
    "uniqueness",
    "non_membership",
    "non_revocation",
    "composite_basic",
    "ghost_mode",
];

fn vectors_dir() -> PathBuf {
    std::env::var_os("EREBUSID_TEST_VECTORS_V11")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("../../test-vectors/v1.1"))
}

fn load(name: &str) -> String {
    let path = vectors_dir().join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read published vectors at {} ({e})", path.display()))
}

fn read_bytes(name: &str) -> Vec<u8> {
    let path = vectors_dir().join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {} ({e})", path.display()))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// §8.3 — every ceremony demo proof must verify under its ceremony vkey in
/// pure Rust, i.e. the Rust verifier (EIP-0004) and the circuit parameters
/// agree bit-for-bit on the BLS12-381 pairing.
#[test]
fn ceremony_proofs_verify_in_pure_rust() {
    for c in CIRCUITS {
        let vkey = load(&format!("{c}_vkey.json"));
        let proof = load(&format!("{c}_proof.json"));
        let public = load(&format!("{c}_public.json"));
        match verify_json(&vkey, &proof, &public) {
            Ok(true) => {}
            other => panic!("{c}: ceremony proof does NOT verify in pure Rust: {other:?}"),
        }
    }
}

/// Every file the manifest hash-lists must match its published SHA-256.
#[test]
fn manifest_hashes_match_published_files() {
    let man: Value = serde_json::from_str(&load("manifest.json")).expect("manifest.json: JSON");
    let files = man["files"].as_object().expect("manifest.files object");
    assert!(
        files.len() >= 19,
        "v1.1 publishes 6×(vkey+proof+public)+transcript"
    );
    for (name, want) in files {
        let want = want.as_str().expect("hash string");
        let got = sha256_hex(&read_bytes(name));
        assert_eq!(got, want, "{name}: published hash mismatch");
    }
}

/// The external beacon record must be self-consistent: a 192-hex-char BLS
/// G2 signature whose SHA-256 matches the recorded digest, on the League of
/// Entropy chain, with the round fixed before any contribution.
#[test]
fn external_beacon_record_is_self_consistent() {
    let tr: Value =
        serde_json::from_str(&load("ceremony_transcript.json")).expect("transcript JSON");
    assert_eq!(
        tr["version"].as_str().unwrap_or(""),
        "1.1",
        "vector set version"
    );
    let beacon = &tr["beacon"];
    let sig = beacon["signature"].as_str().expect("beacon.signature");
    assert_eq!(
        sig.len(),
        192,
        "drand signature must be 192 hex chars (BLS G2)"
    );
    assert!(
        sig.chars().all(|c| c.is_ascii_hexdigit()),
        "signature must be hex"
    );
    let recorded = beacon["sha256_signature_hex"]
        .as_str()
        .expect("sha256_signature_hex");
    assert_eq!(
        sha256_hex(sig.as_bytes()),
        recorded,
        "sha256(signature) mismatch"
    );
    assert!(
        beacon["round"].as_u64().unwrap_or(0) > 0,
        "round must be positive"
    );
    let authority = beacon["authority"].as_str().expect("authority");
    assert!(
        authority.contains("8990e7a9"),
        "authority must pin the League of Entropy chain"
    );
    assert!(
        tr["honesty_note"]
            .as_str()
            .unwrap_or_default()
            .contains("NOT achieved"),
        "the honesty note must state the distributed-trust limit"
    );
}

/// The transcript binds each published vkey to its ceremony chain: the
/// vkey's SHA-256 equals the chain's final_vkey_sha256, and every chain
/// carries the full provenance (r1cs, phase-1 ptau, final zkey).
#[test]
fn transcript_binds_vkeys_to_ceremony_chains() {
    let tr: Value =
        serde_json::from_str(&load("ceremony_transcript.json")).expect("transcript JSON");
    let chains = tr["chains"].as_object().expect("chains object");
    assert_eq!(chains.len(), 6, "all six circuits must be chain-bound");
    for c in CIRCUITS {
        let ch = &chains[c];
        let want = ch["final_vkey_sha256"]
            .as_str()
            .unwrap_or_else(|| panic!("{c}: missing final_vkey_sha256"));
        let got = sha256_hex(&read_bytes(&format!("{c}_vkey.json")));
        assert_eq!(
            got, want,
            "{c}: published vkey is not the ceremony chain's vkey"
        );
        for field in ["r1cs_sha256", "ptau_sha256", "final_zkey_sha256"] {
            assert!(
                ch[field].as_str().map(|s| s.len() == 64).unwrap_or(false),
                "{c}: missing/short {field}"
            );
        }
        let steps = ch["steps"].as_array().expect("steps array");
        assert_eq!(steps.len(), 4, "{c}: coordinator setup + A + B + C");
        assert!(
            steps
                .iter()
                .all(|s| s["sha256"].as_str().map(|h| h.len() == 64).unwrap_or(false)),
            "{c}: every chain step must be hash-listed"
        );
    }
}
