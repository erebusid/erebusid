# Contributing to ErebusID

> **"The protocol belongs to those who verify it."**

That motto is not decoration; it is the contribution model. There is no
foundation, no company, no token, no CEO, and no benevolent dictator
(§8.1) — no permission is needed to run a node, to audit the graph, or to
verify a release. What follows is the process by which the protocol
*evolves*, so that it can never be captured.

## The EIP process (§8.2)

Protocol evolution follows a fully public process. An **EIP —
ErebusID Improvement Proposal** — is a markdown document published by any
person (identified by key, not by name) in the proposal repository.

1. **Draft** — publish the EIP as a markdown document. Sign it with your
   context key (§3.6): participation in governance never de-anonymizes a
   voter.
2. **Review** — a discussion window of **minimum 90 days**, during which
   cryptographic and implementation objections must be addressed on the
   merits. Merits, not identities, decide.
3. **Activation** — changes are classified into three classes:

| class | what it covers | activation rule |
|---|---|---|
| **Parameter soft-fork** | constants, thresholds, decay rates | supermajority (**≥ 2/3**) of measured live identity weight signaling support via signed messages over a fixed epoch |
| **Cryptographic hard-fork** | new primitives, new circuits | the 2/3 weight signal **plus** a security write-up **and reproducible test vectors**; backward compatibility is mandatory — old proofs must remain verifiable forever, or the fork creates a new context namespace instead |
| **Constitutional change** | modifications to the governance section itself | **≥ 3/4** weight **and two consecutive epochs** of signaling, making impulsive capture structurally impossible |

Signaling is done with context keys (§3.6), so participation in
governance never de-anonymizes a voter. Sybil-weight is the attack
surface; the web-of-trust spec (§6) is the defense.

**What does not need an EIP:** bug fixes that restore specified behavior,
documentation, tooling, and node operations. Spec changes, circuit
changes, constant changes, and wire-format changes always do.

## Reproducible builds (§10.4)

Release artifacts are built reproducibly from source and signed with the
project release key (separate from the Genesis key):

```bash
cargo build --release --locked          # pinned toolchain: rust-toolchain.toml
circom circuits/*.circom --wasm -l <circomlib-path>   # all six, deterministic builds
```

A PR that changes a dependency, the toolchain pin, or a circuit must state
its reproducibility impact in the description. Release artifacts the
community cannot reproduce from source are not releases; they are rumors.

## Test-vector discipline

The published vectors in `test-vectors/v1.0/` are **normative** (§8.3):
every conforming implementation must pass all of them.

* The code bends to the vectors. **Never** the reverse. A failing
  re-assertion of a published vector is a hard error; "fixing" the vector
  to match new code is the one change that is rejected on sight.
* New protocol behavior ships with new vectors **in the same change**:
  an EIP that alters a derivation, a message, or a root sequence must
  include regenerated vectors and a protocol-version bump.
* Golden tests locate vectors via `EREBUSID_TEST_VECTORS` (default
  `../../test-vectors/v1.0`).
* Vector generators are committed (`test-vectors/v1.0/generator/`) so
  every value is reproducible from the published circuits and the
  reference implementation.

## Code expectations

* Only workspace dependencies; all cryptography through `erebusid-core`;
  constants only from `erebusid_core::constants` — every magic number in
  one auditable file (§11.3).
* Where a primitive is not yet available (Groth16 parameters, ML-KEM-768),
  the code **fails closed** with a documented integration-point error
  (`CircuitUnavailable`, `PqEnvelopeUnavailable`). Faking a pass is the
  cardinal sin of this codebase.
* No telemetry, no analytics, no update checks, anywhere, ever (§10.4).
* Constant-time discipline on key-dependent paths; no new unsafe code
  (`#![forbid(unsafe_code)]` is load-bearing).
* Honest `TODO`s are welcome; imaginary crypto is not.

## PR review bar

Reviewers judge a PR against the threat model **before** the diff (§2):
read §2 first — adversary classes, assumptions, goals, and non-goals —
because a change that is clean code but weakens an assumption of §2.2 or
moves something from §2.4's non-goals into implicit promise-territory is
rejected regardless of implementation quality. Every cryptographic change
gets a reviewer who reads the relevant whitepaper section end-to-end and
demands the test vectors that pin it; if no cryptographer is available to
review, the PR waits instead of merging. Review the math, then the code —
in that order.

## Legal

* **No CLA.** Nobody is asked to transfer copyright; contributions remain
  with their authors under the license below.
* **Apache 2.0.** All contributions are made under the Apache License 2.0
  (`LICENSE`), the license of the entire reference implementation.
* Contributor identity is a key, not a name (§8.2). If you choose to sign
  your work with a real name, that is your sovereignty.
