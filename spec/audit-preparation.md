# Audit preparation pack — ErebusID reference implementation

**Status:** living document · **Date:** 2026-12-28 · Maintainer: Kaito
Hoshikawa <kaitohoshikawa@proton.me>

This pack is what an external auditor receives BEFORE the engagement:
module inventory, threat model, machine-checked invariants, honest
residuals, and what the test suites do and do not prove. It is written
to be falsifiable — every claim links to a file or a test that asserts
it, so the auditor can diff the claim against the code.

## 1. What this is (and is not)

The repository is the REFERENCE IMPLEMENTATION and specification of the
ErebusID protocol (whitepaper v1.0, EIP-0001…0005). It has NOT been
independently audited. Nothing in this pack is an audit; it is the
packaged evidence an auditor needs to start one. The parameter set is
the **2026-12-30 execution of the PRODUCTION ceremony protocol**
(`ceremony-kit/`, full scale: three powers-of-tau chains — 2^10/2^15/2^16
— and all six circuits, setup → A → B → C → external drand beacon each,
every contribution hash-bound by published attestations, every final
zkey cryptographically verified, transcript re-verified by
`coordinator-verify.sh`: 117 checks, 0 failures; published in
`ceremony-kit/run-2026-12-30/`) — **but ALL FOUR roles were played by
ONE actor on ONE machine: this is a single-machine execution of the
production protocol, NOT the distributed-trust guarantee of a real
ceremony** (§10.4). That residual is structural, not fixable in-repo:
it requires three physically independent parties. What this repo CAN
and DOES ship as of 2026-12-30: `ceremony-kit/` — the production
protocol, per-party contribution scripts that verify incoming hashes
and never log entropy, the coordinator's manifest verifier, and an
EXTERNAL beacon (drand, League of Entropy chain `8990e7a9…`, round
fixed before contributions, value cross-checked from two independent
hosts, BLS verification left explicitly to the parties with the drand
client — never pretended in bash) — now PROVEN executable at full
scale. The trust distribution itself remains to be performed —
checklist in `CEREMONY-STATUS.md`.

## 2. Module inventory and review priorities

| Priority | Module | LOC (approx.) | What it does | Why an auditor looks here first |
| --- | --- | --- | --- | --- |
| P0 | `erebusid-core/src/groth16.rs` | ~460 | on-node Groth16 verification (pairing equation, JSON parsing) | handwritten crypto; the failure mode is forged proof acceptance (EIP-0004) |
| P0 | `circuits/*.circom` | 6 circuits | the proven statements (age, uniqueness, non-revocation, non-membership, composite, ghost_mode) | a circuit bug mints false statements that verify |
| P0 | `erebusid-core/src/poseidon*.rs`, `smt.rs` | ~1500 | field hashing + sparse tree | root forgery = registry/identity forgery |
| P1 | `erebusid-net/src/registry.rs`, `node.rs` | ~1300 | replicated registries, reconciliation, ingestion gates (EIP-0002/3/4/5) | consensus-level attacks: poisoning, equivocation, replay |
| P1 | `erebusid-core/src/nullifier.rs`, `keys.rs`, `rotation.rs` | ~1200 | key derivation, nullifiers, rotation | key-separation failures = de-anonymization |
| P2 | `erebusid-core/src/v2.rs`, `v3.rs`, `hw.rs`, `genesis.rs`, `governance.rs` | ~2500 | PQ eras, hardware wallet, genesis | future-facing; compile fail-closed |
| P2 | `erebusid-net/src/transport.rs`, `dht.rs`, `gossip.rs`, `seed.rs` | ~800 | libp2p plumbing | DoS / junk resistance |

## 3. Threat model (summary)

Adversaries: (a) a malicious submitter forging proofs or replaying
submissions; (b) a colluding quorum of registry peers poisoning a fresh
replica (EIP-0003 §3 residual); (c) an eclipse/partition adversary;
(d) a malicious verifier harvesting identity data (the anti-honeypot
property — nothing is stored); (e) a parameter-ceremony coordinator
(controlled only by the REAL multi-party ceremony — see §1); (f) a
malicious node operator (equivocation is slashable, evidence persisted
to `offenses.jsonl`). Out of scope: endpoint compromise of the user's
device (§11 hardware wallet protocol reduces but cannot eliminate),
traffic-analysis beyond the constant-rate cover traffic (§10.2), and
quantum adversaries during the v1 era (§10.3 migration path is
specified and compiled fail-closed, not deployed).

## 4. Machine-checked invariants (where each lives)

* **Verifier soundness against mutation** — 440+ mutated
  proofs/publics/vkeys plus truncated/hostile JSON never verify and
  never panic: `erebusid-core/tests/fuzz_groth16.rs` (5 tests, seeded
  and deterministic).
* **Accumulator append-only + tombstone permanence; SMT order
  independence; nullifier determinism + context separation** —
  randomized properties: `erebusid-core/tests/property_invariants.rs`
  (3 proptests).
* **Reconciliation fail-closed against adversarial batches** (wrong
  root, gap, duplicates ⇒ state untouched; adoption ⇒ consistent and
  matching the announced root):
  `erebusid-net/tests/property_registry.rs` (2 proptests).
* **Root freshness gates** (stale `registryRoot` refused; unpinned or
  mismatched `idRoot` refused; Rust SMT root == circuit demo root
  BIT-FOR-BIT): `erebusid-net/src/node.rs` `mod eip0005_tests` (7
  tests, EIP-0005).
* **Proof-carrying ingestion** (real published proofs pass; tampered
  and transplanted proofs fail): `erebusid-net/src/dht.rs`
  `mod eip0004_tests`.
* **Golden vectors** (the published constants re-asserted end to end):
  `erebusid-core/tests/golden_vectors.rs` (11 tests) plus the SDK
  cross-language vector suite (`erebusid-sdk/tests/vectors.rs`).
* **Ceremony vectors v1.1** (the published parameter set is bound to the
  pure-Rust verifier): every demo proof in `test-vectors/v1.1/` verifies
  against its published vkey, every file matches its published SHA-256,
  and the beacon recomputes from its public preimage —
  `erebusid-core/tests/ceremony_vectors.rs` (4 tests).
* **Negative witness tests**: an ineligible birthdate cannot compute a
  witness at all (no `valid = 0` proof exists): `circuits/demo.sh`.
* **Network parser fuzzing** (EIP-0006 work item, added 2026-12-30): every
  parser a remote peer feeds — gossip frames, announcements, DHT
  attestation records, proof-carrying submissions, multiaddr endpoints —
  never panics and fails closed over a 20k-case deterministic mutation
  corpus: `erebusid-net/tests/fuzz_parsers.rs` (6 tests).
* **Live network** (added 2026-12-30): three REAL libp2p swarms over TCP
  loopback — bootstrap through a real multiaddr, gossip-root convergence
  with verified reconciliation, cover traffic in flight (decodes to None),
  equivocation refused over the wire:
  `erebusid-net/tests/live_network.rs` (4 tests).
* **Circuit↔spec differential conformance** (added 2026-12-30): for N
  randomized inputs the spec — re-implemented INDEPENDENTLY in Python
  (`scripts/poseidon_ref.py` + `scripts/conformance.py`) — and the
  compiled circom witness generator agree BIT-FOR-BIT on every public
  input, and the proofs verify under the ceremony vkeys (age_proof and
  the full uniqueness statement: 5 publics, two SMT trees, all
  derivations).
* **One primitive on the nullifier path** (EIP-0006, added 2026-12-30):
  the §7.3 registry gossip root folds with Poseidon (tagged leaf/node/
  empty encodings, known-answer roots cross-computed by the independent
  Python implementation); the root is re-derivable from the RAW
  `poseidon()` primitive bit-for-bit;
  `erebusid-core/src/accumulator.rs` `mod tests` + `eips/EIP-0006-….md`.
* **Genesis window** (added 2026-12-30): a REAL fail-closed enrollment
  window — before/during/after issuance rules, the 101st key refused,
  out-of-window records detected by transcript audit:
  `erebusid-core/src/genesis.rs` `mod tests` (3 tests).

Full suite: `cargo test --workspace --all-features --locked` (all
features) plus `python3 scripts/conformance.py all` for the ZK
conformance layer; `cargo clippy --workspace --all-features --all-targets
-- -D warnings` clean, `cargo fmt --check` clean.

## 5. What the tests do NOT prove (honest residuals)

1. **Distributed-trust of parameters** — rehearsal-only ceremony (§1).
   Until a real multi-party ceremony publishes transcripts from
   independent parties, a coordinator controlling this machine could
   have biased the parameters. Every artifact hash is published so the
   transition is checkable.
2. **Circuit-under-spec equivalence** — the R1CS is compiled and its
   proofs verify, but no tool proves the circuit computes exactly the
   SPECIFIED statement (no formal verification, e.g. no ZoKrates/CirC
   cross-check or hand-audit of every constraint). An auditor SHOULD
   constraint-review `uniqueness.circom` and `ghost_mode.circom` first.
3. **The libp2p layer** — narrowed by the parser fuzzer and the live
   multi-node suite (both added 2026-12-30), but still honest: there is
   no libFuzzer/AFL coverage-guided campaign, no eclipse-resistance
   simulation under an active routing adversary, and resource-exhaustion
   beyond the DHT store caps is untested.
4. **Timing/side channels** — constant-time claims are NOT asserted
   anywhere; the cover traffic hides rate, not content, and no
   formal timing analysis exists.
5. **`adopt_tail` transcript trust** — modulo corroboration, a replica
   still trusts announced transcripts (EIP-0002 §3); the property suite
   asserts fail-closed behavior, not consensus under active adversary
   in simulation.
6. **PQ eras and hardware wallet** — compiled and unit-tested, not
   deployed; the APDU encoders are untested against real devices.

## 6. Recommended audit scope and sequencing

Phase 1 (the gate): `groth16.rs` + `uniqueness.circom`/`ghost_mode.circom`
constraint review + `poseidon`/`smt` — these decide whether a forged
statement can verify. Phase 2 (the registry): EIP-0002→0005 node-side
gates and the gossip/DHT surfaces. Phase 3 (the identity): keys,
nullifiers, rotation, WoT. A two-week independent review of Phase 1 is
the minimum bar before ANY parameter set derived from this repository
is trusted by third parties; the ceremony rehearsal is reproducible by
anyone via `circuits/ceremony_mp.sh` (every input hash is in the
transcript), so audit findings on the pipeline apply to the artifacts
directly.

## 6b. What the pack now contains (2026-12-30 additions)

* `spec/audit/self-review-groth16.md` — the structured self-review of the
  P0 module: equation, canonical-form gates, on-curve AND subgroup
  validation (pinned against the blstrs 0.7.1 source), hostile-input
  behavior, malleability analysis, and the open findings (F-3/F-4/F-5).
  HONEST LABEL: written by the module's author; it structures the audit,
  it does not replace it.
* `scripts/conformance.py` + `scripts/poseidon_ref.py` — differential
  conformance harness (spec re-implemented from scratch in Python, reads
  the round constants out of `poseidon_constants.rs` directly, shares
  NO code with Rust or the circuits).
* `ceremony-kit/` — see §1 above.
* `eips/EIP-0006-poseidon-registry-root.md` — one primitive on the
  nullifier path; the SHA3 stand-in residual is closed, with the
  remaining SHA3 uses enumerated and justified (published §3.5 vector
  contract; routing index; field condensation).

## 6c. Formal-verification plan (what an engagement would add)

The randomized conformance suite samples the input distribution; a
formal method proves it over the WHOLE distribution. The staged plan:
(1) constraint-level audit of `uniqueness.circom`/`ghost_mode.circom`
against EIP-0003 §1/§2 (manual, in the Phase-1 audit scope);
(2) machine-checked spec extraction — the Python spec in
`scripts/conformance.py` is already the single-source artifact to diff
against; (3) SMT/prover work on the SMT update function and the
non-membership walk (small, decidable, ideal first target); (4) full
circuit equivalence (CirC/PhotoShoot-style tooling or a hand proof over
the R1CS with extraction checks). Nothing in (1)-(4) is claimed as DONE.

## 7. Reproducibility notes

Toolchain pinned by `reference-impl/rust-toolchain.toml` (1.100.1); the
full suite runs with `cargo test --workspace --all-features --locked`
(Cargo.lock committed; `cargo build --locked` reproduces release
builds). Circuit artifacts rebuild from source with `circuits/build.sh`
+ `circuits/ceremony_mp.sh` (circom 2.1.9, snarkjs 0.7.4, circomlib
2.0.5 — exact-pinned; `circuits/package-lock.json` is committed so CI
runs `npm ci` against the audited tree). The transcript records every
artifact hash, so a rebuild is checkable against
`circuits/build/mp/ceremony_summary.json`; the human-readable digest is
regenerated with `bash circuits/transcript_md.sh`. The parameter set is
published in `test-vectors/v1.1/` (vkeys + demo proofs + hashes + the
committed generator `generator/make_v11.py`) and re-asserted by the
Rust suite. CI (`.github/workflows/ci.yml`) runs fmt/clippy, the locked
suite, a circom→ceremony→prove→verify smoke and the audit-prep fuzz
corpus on every push; `.github/workflows/release.yml` builds signed
release artifacts.
