//! Property-based invariant for registry reconciliation — audit
//! preparation (blocker 3), EIP-0002 §5 + EIP-0003 §3.
//!
//! THE invariant: `adopt_tail` is fail-closed against ADVERSARIAL input.
//! For every random batch / base_seq / announced root, exactly one of
//! two outcomes is acceptable:
//!
//!   * `Err` — the replica's state is byte-for-byte unchanged;
//!   * `Ok` — the replica's state is internally consistent (seq == log
//!     length, no duplicate nullifiers, root recomputable by replay) and
//!     its root matches the announced root.
//!
//! Anything else — a partial adoption, a duplicated entry, a root that
//! no longer matches the log — is a reconciliation bug.

use proptest::prelude::*;
use rand_core::{OsRng, RngCore};

use erebusid_net::registry::ContextRegistry;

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

/// The replica is internally consistent: seq == log length, no
/// duplicate nullifiers, and the root is exactly what a deterministic
/// replay of the log produces.
fn consistent(reg: &ContextRegistry) -> bool {
    let seen = reg.seen_nullifiers().to_vec();
    let mut dup = std::collections::HashSet::new();
    if seen.iter().any(|n| !dup.insert(*n)) {
        return false;
    }
    let mut replay = ContextRegistry::new("ctx");
    for n in &seen {
        replay
            .record(n)
            .expect("replay of non-duplicates cannot fail");
    }
    replay.root_seq() == reg.root_seq()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Adversarial batches never corrupt the replica.
    #[test]
    fn p_adopt_tail_never_corrupts_on_adversarial_input(
        batch in arb32s(6),
        base_seq in 0usize..=8,
    ) {
        let mut victim = ContextRegistry::new("ctx");
        victim.record(&[1u8; 32]).expect("seed");
        victim.record(&[2u8; 32]).expect("seed");
        let before = (victim.root(), victim.root_seq().1, victim.seen_nullifiers().to_vec());

        // A HONEST source replays the batch into its own log (skipping
        // duplicates the way `record` does: a batch that self-duplicates
        // or collides with the victim's prefix is adversarial and must
        // be refused outright).
        let mut src = ContextRegistry::new("ctx");
        let mut self_consistent_batch = true;
        for n in &batch {
            if src.record(n).is_err() {
                self_consistent_batch = false;
                break;
            }
        }

        let outcome = victim.adopt_tail(&batch, base_seq as u64, &src.root());

        match outcome {
            Err(_) => {
                // fail-closed: NOTHING moved.
                prop_assert_eq!(before.0, victim.root(), "root unchanged on Err");
                prop_assert_eq!(before.1, victim.root_seq().1, "seq unchanged on Err");
                prop_assert_eq!(before.2, victim.seen_nullifiers().to_vec(), "log unchanged on Err");
                prop_assert!(consistent(&victim));
            }
            Ok(_) => {
                // Adoption happened: the result must be consistent AND
                // match the announced root.
                prop_assert!(consistent(&victim), "adopted state is consistent");
                prop_assert_eq!(src.root(), victim.root(), "adopted the announced root");
            }
        }

        // A batch that is internally inconsistent (self-duplicating or
        // colliding with the victim's prefix) must NEVER be adopted.
        if !self_consistent_batch {
            prop_assert!(outcome.is_err(), "inconsistent batch must be refused");
        }
    }

    /// A wrong announced root is ALWAYS refused, whatever the batch.
    #[test]
    fn p_adopt_tail_refuses_wrong_roots(batch in arb32s(5), base_seq in 0usize..=8) {
        let mut victim = ContextRegistry::new("ctx");
        victim.record(&[1u8; 32]).expect("seed");
        victim.record(&[2u8; 32]).expect("seed");
        let before = (victim.root(), victim.root_seq().1, victim.seen_nullifiers().to_vec());
        let wrong: [u8; 32] = {
            let mut a = [0u8; 32];
            OsRng.fill_bytes(&mut a);
            a
        };
        let _ = victim.adopt_tail(&batch, base_seq as u64, &wrong);
        prop_assert_eq!(before.0, victim.root(), "wrong root ⇒ nothing moved");
        prop_assert_eq!(before.2, victim.seen_nullifiers().to_vec());
    }
}
