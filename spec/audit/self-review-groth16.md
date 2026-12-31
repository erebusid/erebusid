# Self-review — `erebusid-core/src/groth16.rs` (EIP-0004 on-node verifier)

**Date:** 2026-12-30 · **Reviewer:** project maintainer (self-review)
**Scope:** the 454-line handwritten Groth16 verification module over BLS12-381.

> **What this document is.** A structured, falsifiable pass over the module
> with the same checklist an external auditor would use, written BEFORE the
> external audit so the audit can diff claims against code. It is NOT an
> independent audit: it was written by the same person who wrote the module,
> and the honest label for this document is exactly that — a self-review.
> Every claim below links to code or a test; every residual is stated.

## Verdict summary

| Area | Verdict | Evidence |
| --- | --- | --- |
| Verification equation | CORRECT | `e(A,B) = e(α,β) + e(vk_x,γ) + e(C,δ)`, additive `Gt` encoding, `blstrs::pairing` (groth16.rs:350-354) |
| Canonical-form enforcement | CORRECT | `z == 1` enforced for every G1 (line 101-109) and G2 (`z == [1,0]`, line 152-164) point |
| On-curve + subgroup membership | CORRECT | every point deserialized via `G1Affine/G2Affine::from_uncompressed`, which blstrs 0.7.1 implements as `from_uncompressed_unchecked().and_then(\|p\| p.is_on_curve() & p.is_torsion_free())` — a non-subgroup (small-subgroup) point is REJECTED at parse time, not merely at pairing time (blstrs-0.7.1/src/g1.rs:319-322, g2.rs same pattern) |
| Decimal parsing (attacker-controlled) | CORRECT | `decimal_to_be` rejects empty, non-canonical leading zeros, non-digits, overflow (`>48`/`>32` bytes); hostile-input test asserts all of it (groth16.rs:443-453) |
| Scalar range check | CORRECT | `Scalar::from_bytes_be` non-reduced ⇒ `Err` (line 189-191) |
| Key/proof structural checks | CORRECT | `protocol == "groth16"`, `curve == "bls12381"` pinned (lines 212-220); `IC.len() == nPublic + 1` (line 264); verifier rejects `public.len() + 1 != ic.len()` (line 335) |
| Panic-freedom on hostile input | TESTED | `fuzz_groth16.rs` — 20k-case mutation corpus, the one invariant "a mutated artifact NEVER verifies"; `Ok(false)`/`Err` accepted, `Ok(true)` is a bug |
| Proof-transplanting | TESTED | dht.rs `transplanted_proof_is_rejected` — a proof bound to a different nullifier is refused before pairing |

## Findings (ordered by severity)

### F-1 (RESOLVED during this review) — subgroup validation depended on the blstrs call, not an explicit check

The module never calls `is_torsion_free()` itself; correctness rests entirely
on `from_uncompressed` doing it. It does (verified against the vendored
blstrs 0.7.1 source, see table). If the dependency were swapped to an
implementation whose deserializer skips subgroup checks, this module would
silently lose the small-subgroup defense. **Mitigation now in place:** this
document pins the reasoning; the auditor should confirm the same for the
blstrs version resolved in `Cargo.lock`. Optional hardening (not done): an
explicit `is_torsion_free()` assert after parse, at ~zero cost.

### F-2 (RESOLVED) — malleability surface

Groth16 proofs are malleable in the abstract ((A,B,C) → (-A,-B,C) style
variants). Here the canonical-form gate (`z==1`) plus subgroup checks plus
the DHT key-binding (the submission's nullifier must equal publics[2] AND
hash to the record key) mean every malleated variant that could pass the
pairing still binds to the SAME public inputs — and EIP-0005's freshness
gate then compares those publics against the CURRENT registry view. The
mutation fuzzer asserts the invariant empirically across 20k cases. No
exploit path found; the residual is documented rather than claimed away.

### F-3 (OPEN, low) — proof/public JSON size is unbounded at the `verify_json` layer

`verify_json` parses whatever strings it is handed. On the DHT ingestion
path the 4 KiB `MemoryStoreConfig::max_value_bytes` cap bounds it, but the
function itself trusts the caller. Recommendation (post-audit): a max-size
guard inside `verify_json` (e.g. 256 KiB) so future call sites cannot
re-introduce the unbounded parse.

### F-4 (OPEN, informational) — `Gt` additive encoding is an implementation detail

The comparison `lhs == rhs` relies on blstrs' additive group encoding of
`Gt` (addition == pairing multiplication). This is blstrs' documented
behavior and is empirically pinned by the real-artifact tests, but an
auditor should treat it as a compatibility contract of the pinned blstrs
version (0.7.1) — same reasoning as F-1.

### F-5 (OPEN, informational) — side channels

`verify` runs on public inputs; the secrets stay inside the proof, so
timing side channels on `vk_x` accumulation expose nothing user-specific.
No countermeasures taken; none required at this layer.

## What this self-review does NOT establish

* That the module is bug-free — a self-review by the original author has
  correlated blind spots. The external audit (spec/audit-preparation.md §2
  ranks this module P0) is still required before any security claim.
* Anything about the CEREMONY parameter trust (that is the ceremony
  blocker, tracked in CEREMONY-STATUS.md).
* Circuit↔spec equivalence beyond the differential conformance suite
  (scripts/conformance.py) — a formal method remains future work
  (spec/audit-preparation.md §5).

## Reproduction commands

```bash
# the full suite including the mutation fuzzer
cd reference-impl && cargo test -p erebusid-core --all-features
# targeted: hostile + tampered artifacts
cargo test -p erebusid-core --all-features groth16
cargo test -p erebusid-core --all-features --test fuzz_groth16
```
