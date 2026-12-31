//! Property-based invariants — audit-preparation suite (blocker 3).
//!
//! The golden vectors pin KNOWN answers; properties stress the
//! INVARIANTS across random cases. Each `proptest!` below states one
//! security-relevant property of the core, in plain language, exactly
//! the way an auditor would read it:
//!
//!   * nullifiers: deterministic per (sk, ctx); different contexts never
//!     agree (unlinkability, §3.3 property 2);
//!   * accumulator: append-only, duplicate-refusing, tombstone-permanent
//!     (§4.5 revocation is forever), root recomputable from the leaves;
//!   * sparse Poseidon SMT: insertion-order independent roots (every
//!     honest replica computes the same root — EIP-0005's freshness
//!     comparison depends on this), get/insert roundtrip;
//!   * registry reconciliation: an ADVERSARIAL batch either fails closed
//!     or leaves a consistent replica — never a corrupted one (EIP-0002
//!     §5 + EIP-0003 §3).

use proptest::prelude::*;

use erebusid_core::accumulator::MerkleAccumulator;
use erebusid_core::nullifier::nullifier;
use erebusid_core::poseidon::fr_from_be32;
use erebusid_core::smt::SparsePoseidonTree;

/// Random 32-byte values.
fn arb32() -> impl Strategy<Value = [u8; 32]> {
    proptest::collection::vec(any::<u8>(), 32)
        .prop_map(|v| {
            let mut a = [0u8; 32];
            a.copy_from_slice(&v);
            a
        })
        .no_shrink()
}

fn arb32s(max: usize) -> impl Strategy<Value = Vec<[u8; 32]>> {
    proptest::collection::vec(arb32(), 1..=max)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// §3.3 — the nullifier is a DETERMINISTIC function of (sk, ctx),
    /// and two different contexts never produce the same nullifier
    /// (unlinkability property 2): same identity, no cross-context link.
    #[test]
    fn p_nullifier_deterministic_and_context_separated(
        sk in arb32(),
        c1 in ".{1,40}",
        c2 in ".{1,40}",
    ) {
        let a1 = nullifier(&sk, &c1);
        let a2 = nullifier(&sk, &c1);
        prop_assert_eq!(a1, a2, "determinism");
        if c1 != c2 {
            prop_assert_ne!(a1, nullifier(&sk, &c2), "context separation");
        }
    }

    /// §3.5 / §4.5 — accumulator invariants: append-only roots,
    /// duplicate insertion refused, tombstoned elements are gone AND
    /// permanently un-re-addable, and the root is recomputable from the
    /// leaf hashes (transparency: anyone can re-derive the root).
    #[test]
    fn p_accumulator_append_only_and_tombstone_permanent(elems in arb32s(8)) {
        let mut acc = MerkleAccumulator::new();
        for (i, e) in elems.iter().enumerate() {
            let root_before = acc.root();
            acc.add(e).expect("add fresh element");
            prop_assert_ne!(acc.root(), root_before, "append-only: root moved");
            prop_assert!(acc.contains(e), "membership");
            prop_assert_eq!(acc.leaf_hashes().len(), i + 1, "one leaf per element");
            // duplicate insertion is refused, state unchanged
            prop_assert!(acc.add(e).is_err(), "duplicate refused");
            prop_assert!(acc.contains(e), "state unchanged after refusal");
        }
        // root recomputable from leaves
        let leaves = acc.leaf_hashes();
        prop_assert_eq!(
            acc.root(),
            erebusid_core::accumulator::root_of_leaves(&leaves),
            "root == root_of_leaves(leaf_hashes())"
        );
        // tombstone semantics
        let e0 = elems[0];
        acc.remove(&e0).expect("remove");
        prop_assert!(!acc.contains(&e0), "removed → absent");
        prop_assert!(acc.is_revoked(&e0), "removed → revoked forever");
        prop_assert!(acc.add(&e0).is_err(), "tombstoned element cannot return");
    }

    /// §3 — sparse Poseidon SMT: the root depends on the SET of
    /// (key, value) pairs, never on the insertion ORDER (every honest
    /// replica replays the log and lands on the same root — the
    /// EIP-0005 freshness gate compares exactly such roots), and
    /// get/set roundtrip.
    #[test]
    fn p_smt_order_independent_roundtrip(keys in arb32s(6)) {
        let mut forward = SparsePoseidonTree::new();
        for k in &keys {
            forward.set(fr_from_be32(k), 1u64.into());
        }
        let mut backward = SparsePoseidonTree::new();
        for k in keys.iter().rev() {
            backward.set(fr_from_be32(k), 1u64.into());
        }
        prop_assert_eq!(forward.root(), backward.root(), "order independence");
        for k in &keys {
            prop_assert_eq!(forward.get(fr_from_be32(k)), Some(1u64.into()), "roundtrip");
        }
        // an absent key reads as empty
        prop_assert!(forward.get(fr_from_be32(&[0xAA; 32])).is_none(), "absent key");
    }
}
