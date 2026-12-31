# EIP-0006 — One primitive on the nullifier path (Poseidon registry root)

**Status:** Accepted (closes the SHA3 stand-in residual) ·
**Date:** 2026-12-30 · **Author:** Kaito Hoshikawa
<kaitohoshikawa@proton.me>

> "Le stand-in SHA3 hors circuits tient sur le chemin testé, mais ce
> n'est pas une garantie générale." — the audit blocker, verbatim

## 1. The residual

EIP-0002 removed the SHA3/Poseidon mismatch from the NULLIFIER derivation
(`N = P(zkCtx, 111, ctxField)` — in-circuit Poseidon, SDK Poseidon, core
Poseidon, bit-for-bit). EIP-0005 added the in-circuit Poseidon view of the
registry (`smt_root()`). But one protocol-decision hash on the nullifier
path still was NOT Poseidon: the §7.3 gossip root — the accumulator root a
replica announces, reconciles against and equivocation-checks — was folded
with SHA3-256 (`MerkleAccumulator`). The circuits cannot compute SHA3; the
node could not re-derive the gossip root with the same primitive the
circuits speak; every cross-view argument (convergence, freshness) carried
a hash seam. The honest audit statement was "it holds on the tested path,
but that is not a general guarantee."

## 2. The fix: `PoseidonAccumulator`

`erebusid-core/src/accumulator.rs` gains `PoseidonAccumulator` — the same
contract as `MerkleAccumulator` (add / remove with permanent tombstone
semantics / membership + non-membership witnesses), folded with the SAME
Poseidon the circuits compute (circomlib 2.0.5 constants, `crate::poseidon`).
Domain separation is structural, not accidental:

```
leaf  = P([LEAF_TAG,  x])        arity 2,  LEAF_TAG  = "erebusid:acc:leaf:v1:"
node  = P([NODE_TAG,  L, R])     arity 3,  NODE_TAG  = "erebusid:acc:node:v1:"
empty = P([EMPTY_TAG])           arity 1,  EMPTY_TAG = "erebusid:acc:empty:v1:"
```

Different arity AND different first input ⇒ no leaf encoding can collide
with a node encoding, and both are disjoint from the empty root. Tags are
parsed as BE field integers ≤ 31 bytes — the exact `field_from_bytes`
convention. Known-answer roots are pinned by test AND cross-computed by the
independent Python implementation (`scripts/poseidon_ref.py --acc-empty`,
`--acc-root`):

* empty root = `28df032c727953622af8007c60659d40c9545187ae4390785f5b76cd0a70c5a0`
* leaf of `01…00` = `3e8a5a81c9be325ef7adee161a1dd6087b318e966866413b910cdb620a93d922`

`ContextRegistry` (§7.3) now folds its gossip root with `PoseidonAccumulator`
(`erebusid-net/src/registry.rs`). After this change the ENTIRE nullifier
path speaks one primitive:

```
nullifier (P, in-circuit) → registry gossip root (P) → in-circuit SMT root (P)
```

SHA3 remains ONLY where a published contract pins it — the §3.5
revocation/sanctions accumulator encoding (`accumulator.json`, test-vectors
v1.0 A.5) and `field_from_bytes`' ≤31-byte condensation for long context
strings. Neither is a protocol-decision hash on the nullifier path; the
DHT `record_key` SHA3 is a routing index (security comes from the Ed25519
signature and the hash binding, not from index collision resistance).

## 3. What changes, what breaks

* Registry roots change (new encoding) — root values are live protocol
  state, not published vectors; replicas replay the log and agree.
* `adopt_tail` scratch rebuilds use the same new accumulator — the
  fail-closed reconciliation semantics are unchanged (verified by the
  existing registry tests, updated to the new root values).
* Test-vectors v1.0 `accumulator.json` is UNTOUCHED (it pins the §3.5
  SHA3 contract, which stays normative for revocation/sanctions witnesses).
* The v1.1 vector set carries the new registry roots implicitly through
  the ceremony demo artifacts.

## 4. Tests (all passing)

* `poseidon_domain_tags_are_distinct_and_pinned` — tag/arity separation,
  pinned known-answer roots.
* `poseidon_accumulator_lifecycle_and_tombstones` — same lifecycle
  contract as the SHA3 accumulator (§3.5 semantics over §7.3 primitive).
* `poseidon_witnesses_verify_and_tampering_fails` — membership +
  non-membership witnesses; flipped sides / swapped siblings / mutated
  leaf sets all fail.
* `poseidon_registry_root_rederivable_from_the_raw_primitive` — the
  strongest form of the one-primitive guarantee: the accumulator root is
  re-derived with ONLY `poseidon()` (no internal helper), bit-for-bit.
* All `ContextRegistry`/node/gossip/property tests pass unchanged in
  semantics with the new primitive.

## 5. Honest scope

One primitive removes the seam; it does not prove correctness beyond the
tested distribution. The cross-view equivalence is additionally exercised
by `scripts/conformance.py` (circuit↔spec, randomized) and the
bit-for-bit Rust↔circuit registry test (`rust_smt_root_matches_the_
circuit_demo_bit_for_bit`). Formal equivalence remains future work
(spec/audit-preparation.md §5).
