//! Golden-vector re-assertions for the SDK.
//!
//! The published vectors in `test-vectors/v1.0/` are normative: the SDK
//! bends to them, never the reverse. These tests re-assert, through the
//! SDK's own code paths *and* through `erebusid-core`, every value the
//! release publishes (Appendix A.1–A.5).
//!
//! Scope note: exports that cross the wasm boundary (returning `JsValue`)
//! only exist on `wasm32` — on a native host they abort by design
//! (wasm-bindgen's non-wasm32 stub). The core-vector tests run everywhere;
//! the wasm-boundary tests are gated to `wasm32` so a native
//! `cargo test -p erebusid-sdk` exercises everything that can exist there.

use erebusid_core::keys::MasterKey;

const SK_MASTER: &str = "ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634";
const PK_MASTER: &str = "8af9714b804f07a27fa740112215c0736a061e1248ca7163e9b97a1dbf3be35c";

/// (ctx, sk_ctx, nullifier) — vectors A.2.
const CONTEXTS: &[(&str, &str, &str)] = &[
    (
        "erebus:voting:2027-fr",
        "54e37e4378b93fca431dba00d853f75ba82bf79bba7b90728cb390afd3809251",
        "13994fd5f1e23e1a7ee0e039fbd3b033aa9e8486d6b2b05f14348fe9021220b3",
    ),
    (
        "erebus:social:general",
        "9f7729c12264421155aa61140b754b934b5f6edaaa0a4d0049adee9d44077bdb",
        "92f7bdc41a3c9a1efa610ea72058c1a566f0febf5cfa2e712a372fd069879aec",
    ),
    (
        "erebus:kyc-light:bank-eu",
        "9f9827ce7f25a761b9f70a72d2cca3d5f767a5d437d92f36bb9267d559212417",
        "e7e5ee7a429d3964df329d19a8d45070e1b0e0ba46538ae4fcbe9108150c7d2a",
    ),
    (
        "erebus:audit:liveness-2026",
        "5196a351e81bc8e44c4203062a360240893416b53961ed7190f776aabe44606e",
        "74127e155e7525771221497bc1e41773f5ff57bfd556cffdef263f394836f7a6",
    ),
];

/// Nullifier-registry identities — vectors A.3 (context
/// `erebus:voting:2027-fr`).
const REGISTRY_SKS: &[&str] = &[
    "e7679c9b0ff63f1dc9a84e84402f91fdbcd226fcd18a285168f95e3a6c7314cc",
    "5361fb421402963174480325bf9684f7c6a00347f64cb934d675f0002be13011",
    "9fac4f27209c3096b1bf6a0f7d7c5290b556cbc76535d621ff383bff95275570",
    "69fbe5399b29ab6ae773ff0f2967726f709c3347ffb850530ca587b5225ef8f1",
    "51a1a386d3fc25db6df4b4d8fe1271a1407c2980a06d6dfda852ce2eae2a3a91",
];

/// Expected registry nullifiers for [`REGISTRY_SKS`], in order
/// (test-vectors/v1.0/nullifiers.json → `registry`).
const REGISTRY_NULLIFIERS: &[&str] = &[
    "9632349071d1d2a06b5d19c21d9a8c73ac19871139c18fce90c769c3157fa9ae",
    "0ebf02ee37022595efe4a631b7fc5d01086337e191fdd7fb20d5a34be2cd98e3",
    "b614d0499bdc4e3650399d09b73ff68b0176851a80e092aa02735cfe43a22ae2",
    "1df2361ef37fb67585971d21ce1365b8591e7162173d9279c2652610d1ec28b4",
    "bd004e1202bd1f4da1bac7f1e6ce115c492ae04b4c125581956171eacd3ec73c",
];

const REGISTRY_CTX: &str = "erebus:voting:2027-fr";

fn sk_master() -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hex::decode(SK_MASTER).unwrap());
    out
}

#[test]
fn master_key_vector_a1() {
    let mk = MasterKey::from_seed(&sk_master());
    assert_eq!(hex::encode(mk.pk()), PK_MASTER);
}

#[test]
fn context_keys_and_nullifiers_vector_a2() {
    let sk = sk_master();
    for (ctx, sk_ctx, nullifier) in CONTEXTS {
        assert_eq!(
            hex::encode(erebusid_core::keys::context_key(&sk, ctx)),
            *sk_ctx,
            "context key for {ctx}"
        );
        assert_eq!(
            hex::encode(erebusid_core::nullifier::nullifier(&sk, ctx)),
            *nullifier,
            "nullifier for {ctx}"
        );
    }
}

#[test]
fn registry_nullifiers_vector_a3() {
    // Five distinct identities in one registry context (§3.3 / A.3): each
    // derives its expected nullifier, and the five nullifiers are pairwise
    // distinct (G2 — one identity cannot shadow another in the registry).
    assert_eq!(REGISTRY_SKS.len(), REGISTRY_NULLIFIERS.len());
    let mut nks = Vec::with_capacity(REGISTRY_SKS.len());
    for (sk_hex, nk_hex) in REGISTRY_SKS.iter().zip(REGISTRY_NULLIFIERS) {
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&hex::decode(sk_hex).unwrap());
        let nk = hex::encode(erebusid_core::nullifier::nullifier(&sk, REGISTRY_CTX));
        assert_eq!(nk, *nk_hex, "registry nullifier for identity {sk_hex}");
        nks.push(nk);
    }
    let unique: std::collections::HashSet<_> = nks.iter().collect();
    assert_eq!(
        unique.len(),
        REGISTRY_SKS.len(),
        "nullifiers must be unique per identity"
    );
}

#[test]
fn signature_vector_a1() {
    let mk = MasterKey::from_seed(&sk_master());
    let message = b"erebus:test-vector:v1.0";
    let sigma = mk.sign(message);
    assert!(erebusid_core::keys::verify_ed25519(
        &mk.pk(),
        message,
        &sigma
    ));
    // SDK path — and a tampered message must fail verification.
    assert!(erebusid_sdk::verify_ed25519(
        PK_MASTER,
        message,
        &hex::encode(sigma)
    ));
    let tampered: Vec<u8> = message.iter().map(|b| b ^ 1).collect();
    assert!(!erebusid_sdk::verify_ed25519(
        PK_MASTER,
        &tampered,
        &hex::encode(sigma)
    ));
}

#[test]
#[cfg(target_arch = "wasm32")]
fn sdk_derive_functions_match_core() {
    for (ctx, sk_ctx, nullifier) in CONTEXTS {
        let key_out: serde_json::Value = serde_wasm_bindgen::from_value(
            erebusid_sdk::derive_context_key(SK_MASTER, ctx).unwrap(),
        )
        .unwrap();
        assert_eq!(key_out["skCtx"], *sk_ctx);
        let null_out: serde_json::Value =
            serde_wasm_bindgen::from_value(erebusid_sdk::derive_nullifier(SK_MASTER, ctx).unwrap())
                .unwrap();
        assert_eq!(null_out["nullifier"], *nullifier);
    }
}

#[test]
#[cfg(target_arch = "wasm32")]
fn sdk_commit_matches_core_and_is_on_curve() {
    let r = fr_from_be_bytes_mod(&[7u8; 32]);
    let c = Commitment::commit(42, r);
    let out: serde_json::Value =
        serde_wasm_bindgen::from_value(erebusid_sdk::commit(42, &hex::encode([7u8; 32])).unwrap())
            .unwrap();
    assert_eq!(out["commitment"], c.to_uncompressed_hex());
    assert_eq!(out["onCurve"], true);
    // Binding: a different opening must not verify — the SDK never fakes.
    assert_ne!(
        out["commitment"],
        Commitment::commit(43, r).to_uncompressed_hex()
    );
}

/// Vectors A.5 — the five golden accumulator roots (adds of identity_1..4
/// in `erebus:voting:2027-fr`, then removal of identity_2), the empty-set
/// root, and the SDK's independent fold reproducing every root
/// byte-for-byte (the leaf encoding is `SHA3-256(b"leaf:" ‖ element)`).
#[test]
#[cfg(target_arch = "wasm32")]
fn accumulator_roots_vector_a5() {
    let nullifiers: Vec<[u8; 32]> = REGISTRY_SKS
        .iter()
        .map(|sk| {
            let mut s = [0u8; 32];
            s.copy_from_slice(&hex::decode(sk).unwrap());
            erebusid_core::nullifier::nullifier(&s, REGISTRY_CTX)
        })
        .collect();

    let expected_after_add = [
        "69309ff13d627b89e8ae449e6379d6e1447b6f5e7a72156250d43a6fc652ba70",
        "d6fc009b898d4b6e00928ab4a0abd71076c3320745e5788a2e294df3a271e0bf",
        "e7304c1689e680f7f5f0cde7a099e00c19979266aeb72a6981a67c4a948a88f3",
        "f9c2bd1bef49e7722ebc5e1eeb477a0cc1d416b553b0a0edb91f39210e0671f2",
    ];
    let expected_final = "35960567d787814061547797c3c11acd84e9a8a74789dd205b71ea732cb2425d";
    let expected_empty = "f7872b9e3356d4a9edd7cd36ebd46e9c14d82198ee3a1fc101ba08d428c7b00f";

    // Empty root (A.5) — via the SDK fold with no leaves.
    let empty: serde_json::Value =
        serde_wasm_bindgen::from_value(erebusid_sdk::accumulator_root_from_leaves(vec![]).unwrap())
            .unwrap();
    assert_eq!(empty["root"], expected_empty);

    let mut acc = MerkleAccumulator::new();
    for (i, nf) in nullifiers.iter().take(4).enumerate() {
        acc.add(nf).unwrap();
        assert_eq!(
            hex::encode(acc.root()),
            expected_after_add[i],
            "root after add #{}",
            i + 1
        );
        // SDK fold of the same prefix must agree with the core accumulator
        // (the single-leaf case uses the SAME published encoding).
        let sdk: serde_json::Value = serde_wasm_bindgen::from_value(
            erebusid_sdk::accumulator_root_from_leaves(
                nullifiers.iter().take(i + 1).map(hex::encode).collect(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(sdk["root"], hex::encode(acc.root()));
    }

    acc.remove(&nullifiers[1]).unwrap();
    assert_eq!(hex::encode(acc.root()), expected_final);

    // Membership for identity_1, and the §4.5 tombstone rule for
    // identity_2: its non-membership proof must fail forever after
    // removal ("a nullifier that has ever been in a registry cannot
    // re-mint").
    let proof = acc.membership_proof(&nullifiers[0]).unwrap();
    assert!(MerkleAccumulator::verify_membership(&proof, &acc.root()));
    let nm = acc.non_membership_proof(&nullifiers[1]);
    assert!(
        !MerkleAccumulator::verify_non_membership(&nm),
        "tombstoned element"
    );
}

#[test]
#[cfg(target_arch = "wasm32")]
fn sdk_age_and_ghost_input_builders() {
    // birthdate 2000-01-01T00:00:00Z = 946684800; epoch 2026-01-01 =
    // 1767225600; threshold 18y → ageSeconds 820541120 ≥ 567648000.
    let r_hex = hex::encode([7u8; 32]);
    let out: serde_json::Value = serde_wasm_bindgen::from_value(
        erebusid_sdk::build_age_proof_inputs(946_684_800, &r_hex, 1_767_225_600, 18).unwrap(),
    )
    .unwrap();
    assert_eq!(out["thresholdSeconds"], 567_648_000_u64.to_string());
    assert_eq!(out["ageSeconds"], 820_541_120_u64.to_string());
    // The commitment input is a real Pedersen commitment over the opening.
    let c = Commitment::commit(946_684_800, fr_from_be_bytes_mod(&[7u8; 32]));
    assert_eq!(out["cBirth"], c.to_uncompressed_hex());

    // Ghost-mode builder: roots/nonce normalized, nullifier matches core.
    let root = hex::encode([9u8; 32]);
    let ghost: serde_json::Value = serde_wasm_bindgen::from_value(
        erebusid_sdk::build_ghost_mode_inputs(
            SK_MASTER,
            REGISTRY_CTX,
            946_684_800,
            &r_hex,
            1_767_225_600,
            18,
            &root,
            &root,
            &root,
            &root,
            &hex::encode([5u8; 32]),
        )
        .unwrap(),
    )
    .unwrap();
    let nf = erebusid_core::nullifier::nullifier(&sk_master(), REGISTRY_CTX);
    assert_eq!(ghost["nullifierHex"], hex::encode(nf));
    assert_eq!(ghost["verifierNonce"], hex::encode([5u8; 32]));
    assert_eq!(ghost["registryRoot"], root);
}

#[test]
#[cfg(target_arch = "wasm32")]
fn sdk_rejects_malformed_input_without_panicking() {
    assert!(erebusid_sdk::derive_nullifier("zzzz", "ctx").is_err());
    assert!(erebusid_sdk::derive_nullifier("abcd", "ctx").is_err()); // too short
    assert!(!erebusid_sdk::verify_ed25519("zzzz", b"m", "00"));
    assert!(erebusid_sdk::accumulator_root_from_leaves(vec!["zz".into()]).is_err());
}
