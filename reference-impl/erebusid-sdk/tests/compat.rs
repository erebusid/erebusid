//! Cross-language compatibility tests (EIP-0002 + EIP-0003): the values
//! here were computed INDEPENDENTLY by scripts/zk_demo_inputs.py (the
//! Python reference that also produced the circuit witness JSONs verified
//! by snarkjs in circuits/build/). Rust must reproduce them exactly — if
//! one side drifts (Poseidon constants, SMT fold, field encoding), these
//! tests fail before any proof is minted.

use blstrs::Scalar as Fr;
use erebusid_core::keys::civil_days_from_date;
use erebusid_core::poseidon::fr_to_be_hex;
use erebusid_core::smt::SparsePoseidonTree;
use erebusid_core::zk;
use ff::Field;
use ff::PrimeField;

fn h32(s: &str) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(s.as_bytes()).into()
}

#[test]
fn zk_nullifier_from_context_key_matches_python_reference() {
    // Python: nullifier = P(fr32(sha3("erebusid:zk-demo:ctx-key")), 111,
    //                        field_from_bytes(b"erebus:voting:2027-fr"))
    // This derivation is FROZEN (EIP-0002 §2 — registry records already
    // minted with it keep validating); the OPERATIVE nullifier is the
    // EIP-0003 identity-bound chain tested below.
    let n = zk::zk_nullifier_from_context_key(
        &h32("erebusid:zk-demo:ctx-key"),
        "erebus:voting:2027-fr",
    );
    assert_eq!(
        fr_to_be_hex(n),
        "3b28142f06b87e24883067ebde836b1e81ad4c66267f7ea31ea2602a92b0fe1a"
    );
}

#[test]
fn identity_chain_matches_python_reference() {
    // Python (EIP-0003): idSecret = P(fr32(sha3("…sk-master")), 444);
    // idCommit = P(idSecret, 555); zkCtx = P(idSecret, 777, ctxField);
    // nullifier = P(zkCtx, 111, ctxField).
    let skm = h32("erebusid:zk-demo:sk-master");
    let secret = zk::id_secret(&skm);
    assert_eq!(
        fr_to_be_hex(zk::id_commit(secret)),
        "397f8f0c2f611d1a23cc9fd8fdc0e2d6a1af390b8b90a9ebba012063e4e075ee",
        "idCommit — the public enrollment leaf"
    );
    assert_eq!(
        fr_to_be_hex(zk::zk_nullifier(&skm, "erebus:voting:2027-fr")),
        "2a795af6a616288ed36b8526107c3e6cae71ca678b4a8121d586a69415939ad4",
        "nullifier — identity-bound, per-context"
    );
}

#[test]
fn scoped_session_tag_and_birth_binding_match_python_reference() {
    // Python (EIP-0003 §2): sessionTag = P(idSecret, P(vpk, nonce, 888))
    // — the EIP-0002 tag P(pkMaster, nonce) was enumerable from the
    // public WoT key set; this one is not.
    assert_eq!(
        fr_to_be_hex(zk::session_tag(
            &h32("erebusid:zk-demo:sk-master"),
            &h32("erebusid:zk-demo:verifier-pk"),
            &h32("erebusid:zk-demo:verifier-nonce"),
        )),
        "2dee30fff1011056ca68c43bdf94b70f6efa499f9cb897f004fb2bb7dc597941"
    );
    let bd = civil_days_from_date(2000, 1, 15);
    assert_eq!(bd, 36538, "civil days 2000-01-15 (EIP-0001 anchor)");
    let r_b = Fr::from(987_654_321u64);
    assert_eq!(
        fr_to_be_hex(zk::zk_birth_binding(bd as u64, r_b)),
        "63bd91c5d21fcc5a7b470c4e081288c9fd92c2c67b2a0ff8940fcadfdb36b506"
    );
}

#[test]
fn registry_root_matches_python_reference() {
    // The demo registry: two OTHER identities registered; our slot empty.
    // Python Smt (zk_demo_inputs.py, EIP-0003 chain) computed root
    // 0x3c9ecb9d… over the EIP-0003 nullifiers of sk-master-other{1,2}.
    let ctx = "erebus:voting:2027-fr";
    let skm = h32("erebusid:zk-demo:sk-master");
    let o1 = h32("erebusid:zk-demo:sk-master-other1");
    let o2 = h32("erebusid:zk-demo:sk-master-other2");
    let mut tree = SparsePoseidonTree::new();
    tree.set(zk::zk_nullifier(&o1, ctx), Fr::from(1u64));
    tree.set(zk::zk_nullifier(&o2, ctx), Fr::from(1u64));
    let root = tree.root();
    assert_eq!(
        hex::encode(root),
        "03c9ecb9da3396707b36a95c3c6be7eef889d43ef9e30c13855f34ca74757789"
    );
    // And the non-membership witness for OUR nullifier closes to that root
    // — the exact witness the uniqueness circuit verifies.
    let ours = zk::zk_nullifier(&skm, ctx);
    let w = tree.witness(ours).expect("witness");
    assert_eq!(
        w.leaf_value,
        fr_to_be_hex(Fr::ZERO),
        "our slot is empty — non-membership"
    );
    // Fold the path back by hand (circuit semantics) and compare to root.
    let mut acc = Fr::ZERO;
    let bits = slot_bits(ours);
    for i in 0..48usize {
        let sib = fr_from_be_hex(&w.siblings[i]).expect("field");
        acc = if bits[i] == 0 {
            poseidon2(acc, sib)
        } else {
            poseidon2(sib, acc)
        };
    }
    assert_eq!(fr_to_be_hex(acc), hex::encode(root), "path closes to root");
}

#[test]
fn identity_registry_membership_matches_python_reference() {
    // Python (EIP-0003 §1): the identity tree holds our commitment and two
    // others, all value 1. The membership witness folds from the LEAF (1),
    // not 0 — exactly what SmtMembership verifies in-circuit.
    let skm = h32("erebusid:zk-demo:sk-master");
    let o1 = h32("erebusid:zk-demo:sk-master-other1");
    let o2 = h32("erebusid:zk-demo:sk-master-other2");
    let mut tree = SparsePoseidonTree::new();
    let commit = zk::id_commit(zk::id_secret(&skm));
    tree.set(commit, Fr::from(1u64));
    tree.set(zk::id_commit(zk::id_secret(&o1)), Fr::from(1u64));
    tree.set(zk::id_commit(zk::id_secret(&o2)), Fr::from(1u64));
    assert_eq!(
        hex::encode(tree.root()),
        "4020f6b7247939c657db5c12be54210e4bdf260bf18e1b242a1d5fb65049c903",
        "idRoot — the published identity-registry root"
    );
    let w = tree.witness(commit).expect("witness");
    assert_eq!(
        w.leaf_value,
        fr_to_be_hex(Fr::from(1u64)),
        "our slot HOLDS the enrolled leaf"
    );
    let mut acc = Fr::from(1u64);
    let bits = slot_bits(commit);
    for i in 0..48usize {
        let sib = fr_from_be_hex(&w.siblings[i]).expect("field");
        acc = if bits[i] == 0 {
            poseidon2(acc, sib)
        } else {
            poseidon2(sib, acc)
        };
    }
    assert_eq!(
        fr_to_be_hex(acc),
        hex::encode(tree.root()),
        "membership path closes"
    );
}

#[test]
fn revocation_and_sanctions_roots_match_python_reference() {
    let skm = h32("erebusid:zk-demo:sk-master");
    let o1 = h32("erebusid:zk-demo:sk-master-other1");
    let o2 = h32("erebusid:zk-demo:sk-master-other2");
    let commit = zk::id_commit(zk::id_secret(&skm));
    let c1 = zk::id_commit(zk::id_secret(&o1));
    let c2 = zk::id_commit(zk::id_secret(&o2));
    let mut rev = SparsePoseidonTree::new();
    rev.set(zk::revoke_leaf(c1), Fr::from(1u64));
    rev.set(zk::revoke_leaf(c2), Fr::from(1u64));
    assert_eq!(
        hex::encode(rev.root()),
        "4aafcf092c95598ab17dbd73ab052325b992b288d49bf8ae7852b7d65833c128"
    );
    let leaf = zk::revoke_leaf(commit);
    assert!(rev.witness(leaf).expect("w").leaf_value == fr_to_be_hex(Fr::ZERO));

    let mut san = SparsePoseidonTree::new();
    san.set(zk::sanctions_element(c1), Fr::from(1u64));
    san.set(zk::sanctions_element(c2), Fr::from(1u64));
    assert_eq!(
        hex::encode(san.root()),
        "610b8c6decfd38a39720f80c9fc9b9987c23fcf8b02c61b492497067104a7b3c"
    );
}

// -- local helpers (kept test-local to not grow the public surface) -------

use erebusid_core::poseidon::{fr_from_be_hex, poseidon2};

fn slot_bits(key: Fr) -> Vec<u8> {
    let le = key.to_repr();
    let mut idx: u64 = 0;
    for (i, b) in le.iter().enumerate().take(8) {
        idx |= (*b as u64) << (8 * i);
    }
    (0..48).map(|i| ((idx >> i) & 1) as u8).collect()
}
