//! Golden test vectors (Appendix A / shared API contract) — the published
//! files in `test-vectors/v1.0/` are normative: the code bends to them,
//! never the reverse. Every value below is re-asserted from the JSON.
//!
//! Vector location: env var `EREBUSID_TEST_VECTORS`, default
//! `../../test-vectors/v1.0` (relative to this crate).

use erebusid_core::accumulator::MerkleAccumulator;
use erebusid_core::commit::{fr_from_be_bytes_mod, g1_serialize_hex, Commitment};
use erebusid_core::error::ErebusIdError;
use erebusid_core::keys::{age_eligible, context_key, verify_ed25519, MasterKey};
use erebusid_core::nullifier::{nullifier, NullifierRegistry};
use erebusid_core::rotation::{sign_transcript, verify_transcript, verify_transcript_signatures};
use erebusid_core::{commit, keys};
use sha3::{Digest, Sha3_256};

fn vectors_dir() -> std::path::PathBuf {
    std::env::var_os("EREBUSID_TEST_VECTORS")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("../../test-vectors/v1.0"))
}

fn load_json(name: &str) -> serde_json::Value {
    let path = vectors_dir().join(name);
    let raw = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read published vectors at {} ({e}); set EREBUSID_TEST_VECTORS",
            path.display()
        )
    });
    serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{name}: bad JSON: {e}"))
}

fn hex32(v: &serde_json::Value, key: &str) -> [u8; 32] {
    let s = v[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing hex field `{key}`"));
    let bytes = hex::decode(s).unwrap_or_else(|e| panic!("`{key}`: bad hex: {e}"));
    assert_eq!(bytes.len(), 32, "`{key}` must be 32 bytes");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn str_field<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing field `{key}`"))
}

// ===========================================================================
// keys.json — master key, pk, Ed25519 signature (A.1/A.2)
// ===========================================================================

#[test]
fn golden_master_key_pk_and_signature() {
    let keys = load_json("keys.json");
    assert_eq!(
        str_field(&keys, "label"),
        "erebusid:test-vector:v1.0:master-key"
    );

    let sk = hex32(&keys, "sk_master");
    assert_eq!(
        hex::encode(Sha3_256::digest(keys["label"].as_str().unwrap().as_bytes())),
        hex::encode(sk),
        "sk_master must equal SHA3-256 of the label (public by construction)"
    );

    // pk from the 32-byte seed (RFC 8032), via the crate's own key type.
    let mk = MasterKey::from_seed(&sk);
    assert_eq!(hex::encode(mk.pk()), str_field(&keys, "pk_master"));

    let sig_test = &keys["signature_test"];
    assert_eq!(str_field(sig_test, "message"), "erebus:test-vector:v1.0");
    let sigma_hex = str_field(sig_test, "sigma");
    let sigma_bytes = hex::decode(sigma_hex).expect("sigma hex");
    let mut sigma = [0u8; 64];
    sigma.copy_from_slice(&sigma_bytes);
    let msg = b"erebus:test-vector:v1.0";

    // verify = TRUE, and the crate's own signature reproduces it (determinism).
    assert_eq!(
        hex::encode(mk.sign(msg)),
        sigma_hex,
        "published sigma must be reproducible"
    );
    assert!(verify_ed25519(&mk.pk(), msg, &sigma));
    assert!(sig_test["verify"].as_bool().unwrap());

    // A tampered message must fail.
    assert!(!verify_ed25519(
        &mk.pk(),
        b"erebus:test-vector:v1.0-tampered",
        &sigma
    ));
    let mut bad = sigma;
    bad[0] ^= 1;
    assert!(!verify_ed25519(&mk.pk(), msg, &bad));
}

// ===========================================================================
// nullifiers.json — context keys + nullifiers (A.2) and registry (A.3)
// ===========================================================================

#[test]
fn golden_context_keys_and_nullifiers() {
    let nul_json = load_json("nullifiers.json");
    let keys = load_json("keys.json");
    let sk = hex32(&keys, "sk_master");

    for entry in nul_json["context_keys"]
        .as_array()
        .expect("context_keys array")
    {
        let ctx = str_field(entry, "ctx");
        let sk_ctx = hex32(entry, "sk_ctx");
        let nul = hex32(entry, "nullifier");
        assert_eq!(
            context_key(&sk, ctx),
            sk_ctx,
            "context_key({ctx}) must match the published value"
        );
        assert_eq!(
            nullifier(&sk, ctx),
            nul,
            "nullifier({ctx}) must match the published value (Appendix B.1)"
        );
    }
    assert_eq!(nul_json["context_keys"].as_array().unwrap().len(), 4);
}

#[test]
fn golden_registry_nullifiers() {
    let nul_json = load_json("nullifiers.json");
    let ctx = str_field(&nul_json["registry"], "context");
    let identities = nul_json["registry"]["identities"]
        .as_array()
        .expect("registry.identities array");
    assert_eq!(identities.len(), 5);
    for id in identities {
        let sk = hex32(id, "sk");
        let expected = hex32(id, "nullifier");
        assert_eq!(
            nullifier(&sk, ctx),
            expected,
            "registry {} nullifier must match (Appendix A.3)",
            str_field(id, "id")
        );
    }
}

/// §3.3/§7.3 — presenting the same nullifier twice is a replay.
#[test]
fn registry_replay_is_nullifier_seen() {
    let nul_json = load_json("nullifiers.json");
    let ctx = str_field(&nul_json["registry"], "context");
    let first = &nul_json["registry"]["identities"][0];
    let nul = hex32(first, "nullifier");

    let mut reg = NullifierRegistry::new();
    let root = MerkleAccumulator::new().root();
    assert!(reg.record(ctx, nul, root).is_ok());
    assert!(reg.seen(ctx, &nul));
    assert!(matches!(
        reg.record(ctx, nul, root),
        Err(ErebusIdError::NullifierSeen)
    ));
}

// ===========================================================================
// commitments.json — Pedersen generators + vectors (A.4)
// ===========================================================================

#[test]
fn golden_pedersen_generators() {
    let c_json = load_json("commitments.json");
    let g = commit::g1_generator();
    let h = commit::h_generator();
    assert_eq!(
        g1_serialize_hex(&g),
        str_field(&c_json, "g1_generator_uncompressed_hex"),
        "g must be the standard blstrs G1 generator (uncompressed x‖y)"
    );
    assert_eq!(
        g1_serialize_hex(&h),
        str_field(&c_json, "h_generator_uncompressed_hex"),
        "h = G1 · (SHA3-256(b\"erebusid:test-vector:v1.0:h-generator\") mod r)"
    );
    // the published h lies on G1 and differs from g (nothing-up-my-sleeve)
    let h_json = load_json("commitments.json");
    let h_commit =
        Commitment::from_uncompressed_hex(str_field(&h_json, "h_generator_uncompressed_hex"))
            .expect("published h parses and is on-curve");
    assert!(h_commit.is_on_curve());
    assert_ne!(h_commit.to_uncompressed_hex(), g1_serialize_hex(&g));
}

#[test]
fn golden_commitment_vectors() {
    let c_json = load_json("commitments.json");
    let vectors = c_json["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 3);
    for vec in vectors {
        let m = vec["m"].as_u64().expect("m");
        let r_hex = str_field(vec, "r_hex");
        assert!(r_hex.starts_with("0x"), "r_hex is 0x-prefixed");
        // The published generator emits `r_hex = hex(r)` (Python `hex()`),
        // which does NOT zero-pad to whole bytes — e.g. vector 1 is 63
        // nibbles. r is an integer scalar, so left-pad to whole bytes
        // (value-preserving) before the big-endian decode.
        let r_digits = &r_hex[2..];
        let r_padded = if r_digits.len() % 2 == 0 {
            r_digits.to_string()
        } else {
            format!("0{r_digits}")
        };
        let r_bytes = hex::decode(&r_padded).expect("r hex bytes");
        let r = fr_from_be_bytes_mod(&r_bytes);

        let c = Commitment::commit(m, r);
        assert_eq!(
            c.to_uncompressed_hex(),
            str_field(vec, "commitment_uncompressed_hex"),
            "Com({m}; r) must match the published vector"
        );
        assert_eq!(vec["on_curve"].as_bool(), Some(true));
        assert!(c.is_on_curve(), "the published commitment must lie on G1");
        // opening (§3.4 binding): the published (m, r) opens C; nothing else does.
        assert!(c.verify_opening(m, r));
        assert!(!c.verify_opening(m + 1, r));
        assert!(!c.verify_opening(m, fr_from_be_bytes_mod(&[7u8; 32])));
    }
}

// ===========================================================================
// accumulator.json — roots + membership / non-membership (A.5)
// ===========================================================================

#[test]
fn golden_accumulator_roots() {
    let a_json = load_json("accumulator.json");
    let elements: Vec<[u8; 32]> = a_json["elements"]
        .as_array()
        .expect("elements array")
        .iter()
        .map(hex32_value)
        .collect();
    assert_eq!(elements.len(), 4);

    let roots = &a_json["roots"];
    let empty_root = hex32(&a_json, "empty_root");
    assert_eq!(MerkleAccumulator::new().root(), empty_root);

    let mut acc = MerkleAccumulator::new();
    assert_eq!(
        acc.root(),
        empty_root,
        "empty root = SHA3-256(b\"erebusid:empty-root\")"
    );
    acc.add(&elements[0]).unwrap();
    assert_eq!(acc.root(), hex32(roots, "after_add_1"));
    acc.add(&elements[1]).unwrap();
    assert_eq!(acc.root(), hex32(roots, "after_add_2"));
    acc.add(&elements[2]).unwrap();
    assert_eq!(acc.root(), hex32(roots, "after_add_3"));
    acc.add(&elements[3]).unwrap();
    assert_eq!(acc.root(), hex32(roots, "after_add_4"));

    // remove identity_2 (tombstone) → final root
    let final_root = acc.remove(&elements[1]).unwrap();
    assert_eq!(final_root, hex32(roots, "final_after_remove_identity_2"));
    assert_eq!(acc.root(), final_root);
    // tombstone semantics: identity_2 can never be re-added (§4.5)
    assert!(acc.is_revoked(&elements[1]));
    assert!(matches!(
        acc.add(&elements[1]),
        Err(ErebusIdError::ProofFailure(_))
    ));
}

fn hex32_value(v: &serde_json::Value) -> [u8; 32] {
    let s = v.as_str().expect("hex string element");
    let bytes = hex::decode(s).expect("element hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

#[test]
fn golden_accumulator_membership_and_non_membership() {
    let a_json = load_json("accumulator.json");
    let elements: Vec<[u8; 32]> = a_json["elements"]
        .as_array()
        .expect("elements array")
        .iter()
        .map(hex32_value)
        .collect();
    let roots = &a_json["roots"];

    // membership of identity_1 verifies against the after_add_4 root…
    let mut acc4 = MerkleAccumulator::new();
    for el in &elements {
        acc4.add(el).unwrap();
    }
    let root4 = hex32(roots, "after_add_4");
    let proof_id1 = acc4.membership_proof(&elements[0]).unwrap();
    assert!(MerkleAccumulator::verify_membership(&proof_id1, &root4));
    // …and identity_5 (never added) has no membership at all
    let nul_json = load_json("nullifiers.json");
    let identity_5 = &nul_json["registry"]["identities"][4];
    let el5 = hex32(identity_5, "nullifier");
    assert!(acc4.membership_proof(&el5).is_err());

    // non-membership of identity_5 verifies against the final root…
    let mut acc_final = acc4.clone();
    let final_root = acc_final.remove(&elements[1]).unwrap();
    assert_eq!(final_root, hex32(roots, "final_after_remove_identity_2"));
    let nm_id5 = acc_final.non_membership_proof(&el5);
    assert!(MerkleAccumulator::verify_non_membership(&nm_id5));
    // tampered non-membership (claim a present element) fails
    let nm_bad = acc_final.non_membership_proof(&elements[0]);
    assert!(!MerkleAccumulator::verify_non_membership(&nm_bad));

    // …and identity_2's membership witness, valid before revocation, FAILS
    // against the final root after it (§4.5: future proofs automatically fail).
    let proof_id2 = acc4.membership_proof(&elements[1]).unwrap();
    assert!(MerkleAccumulator::verify_membership(&proof_id2, &root4));
    assert!(!MerkleAccumulator::verify_membership(
        &proof_id2,
        &final_root
    ));
}

// ===========================================================================
// age_proof.json — 4 cases incl. both 18-year boundaries (A.6 / §5.1)
// ===========================================================================

#[test]
fn golden_age_proof_cases() {
    let a_json = load_json("age_proof.json");
    let cases = a_json["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 4);
    let mut saw_boundary = 0;
    for case in cases {
        let birthdate = case["birthdate"].as_u64().expect("birthdate");
        let current = case["current_epoch"].as_u64().expect("current_epoch");
        let threshold = case["threshold_years"].as_u64().expect("threshold_years");
        let expected = str_field(case, "expected_in_circuit_outcome");
        let eligible = age_eligible(birthdate, current, threshold);
        assert_eq!(
            (if eligible { "eligible" } else { "not_eligible" }),
            expected,
            "age case `{}` outcome",
            str_field(case, "name")
        );
        // §5.1: the circuit constrains exactly this arithmetic
        assert_eq!(
            eligible,
            current.saturating_sub(birthdate)
                >= threshold * erebusid_core::constants::SECONDS_PER_YEAR
        );
        if current.saturating_sub(birthdate)
            == threshold * erebusid_core::constants::SECONDS_PER_YEAR
        {
            saw_boundary += 1; // exactly-on-threshold case must be eligible
            assert!(eligible, "the inclusive boundary is eligible");
        }
    }
    assert_eq!(
        saw_boundary, 1,
        "exactly one case sits on the exact boundary"
    );
}

// ===========================================================================
// Appendix B.3 — rotation transcript against published keys
// ===========================================================================

#[test]
fn golden_rotation_transcript_b3() {
    let keys = load_json("keys.json");
    let sk_old = MasterKey::from_seed(&hex32(&keys, "sk_master"));
    let nul_json = load_json("nullifiers.json");
    let sk_new = MasterKey::from_seed(&hex32(&nul_json["registry"]["identities"][0], "sk"));

    let ts = 1_800_000_000u64;
    let rot = sign_transcript(&sk_old, &sk_new, ts);
    // both halves verify over pk_counterparty ‖ ts ‖ "erebus:rotate"
    assert!(verify_transcript_signatures(&rot));
    assert_eq!(rot.pk_old, sk_old.pk());
    assert_eq!(rot.pk_new, sk_new.pk());
    // tampering fails
    let mut bad = rot.clone();
    bad.sigma_old[0] ^= 1;
    assert!(!verify_transcript_signatures(&bad));
    let mut bad_ts = rot.clone();
    bad_ts.ts += 1;
    assert!(!verify_transcript_signatures(&bad_ts));

    // full acceptance reaches the re-blinding circuit integration point
    let acc = MerkleAccumulator::new();
    assert!(matches!(
        verify_transcript(&rot, &acc),
        Err(ErebusIdError::CircuitUnavailable)
    ));
    // …but fails closed when pk_old is already revoked
    let mut acc_rev = MerkleAccumulator::new();
    acc_rev.add(&rot.pk_old).unwrap();
    assert!(matches!(verify_transcript(&rot, &acc_rev), Ok(false)));
}

// ===========================================================================
// §3.2/§10.3 — hybrid envelope integration point
// ===========================================================================

#[test]
fn hybrid_envelope_is_an_honest_integration_point() {
    let keys = load_json("keys.json");
    let pk = hex32(&keys, "pk_master");
    // Without the `ml-kem` feature the integration point fails closed —
    // no PQ math is invented (§10.4). With the feature the published
    // ML-KEM-768 implementation is wired in and the envelope must produce
    // a real, parseable `{ ek, ct, nonce }` blob (§3.2) — still no fake
    // pass in either configuration.
    #[cfg(not(all(feature = "ml-kem", not(target_arch = "wasm32"))))]
    assert!(matches!(
        keys::hybrid_envelope(&pk),
        Err(ErebusIdError::PqEnvelopeUnavailable)
    ));
    #[cfg(all(feature = "ml-kem", not(target_arch = "wasm32")))]
    {
        let blob = keys::hybrid_envelope(&pk).expect("wired-in ML-KEM-768 envelope (§3.2)");
        let parsed: serde_json::Value = serde_json::from_slice(&blob).expect("blob is JSON");
        assert!(parsed["ek"].as_str().is_some(), "blob carries ek");
        assert!(parsed["ct"].as_str().is_some(), "blob carries ct");
        assert!(parsed["nonce"].as_str().is_some(), "blob carries nonce");
    }
}
