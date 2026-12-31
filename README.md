# EREBUSID

**Sovereign Identity through Primordial Darkness**

Prove you are human. Prove you are unique. Prove you are of legal age.
Without revealing your name, your birthdate, your nationality, or anything else.

No database. No registry. No token. No king.

- [Whitepaper](whitepaper/erebusid-v1.0.pdf) — signed, with published test vectors
- [Circuits](circuits/) — circom, Groth16/BLS12-381
- [Reference implementation](reference-impl/) — Rust
- [Spec](spec/) — protocol specification

The first 100 to solve the puzzle in the whitepaper become the Genesis Guardians.

Kaito Hoshikawa is not available for interviews.
The protocol belongs to those who verify it.

> Sovereign Identity through Primordial Darkness.
> A protocol for self-sovereign identity via zero-knowledge proofs and a
> decentralized web-of-trust. Identity is not stored but proven:
> no database, no registry, no king.

Current identity architectures concentrate risk in centralized databases,
creating single points of failure for surveillance and breach. Every leak —
Equifax, Aadhaar, the endless conveyor of platform compromises — is not an
accident but the inevitable product of a design that stores what it should
never possess. ErebusID proposes a protocol where identity is not stored but
proven. Using zero-knowledge proofs, commitment schemes, and a decentralized
web-of-trust rooted in cryptographic darkness, ErebusID enables proofs of
personhood, age, uniqueness, and non-revocation without revealing underlying
personal data or requiring trusted servers. Identity exists only in the void
between proofs. No database. No registry. No king. *(Abstract, whitepaper
v1.0)*

This repository is the reference implementation of the ErebusID protocol,
accompanying the specification in [`whitepaper/erebusid-v1.0.pdf`](whitepaper/erebusid-v1.0.pdf).

**The reference implementation is not the protocol** (§8.3). This code is one
honest reading of the specification; any deviation you can demonstrate from the
paper is a bug in this code, not in the protocol.

## The three eras (§10.3)

ErebusID plans its own obsolescence against the CRQC (cryptographically
relevant quantum computer) threat explicitly. The migration requires no
central authority: holders rotate to PQ keys; attestors re-attest; the graph
heals itself. Old proofs remain verifiable forever — backward compatibility
is mandatory (§8.2).

| Era | Signatures | ZK layer | Master-key envelope |
|---|---|---|---|
| **v1** (current) | Ed25519 (RFC 8032) + BLS12-381 | Groth16 over BLS12-381, Poseidon in-circuit | hybrid: Ed25519 + ML-KEM-768 (FIPS 203) via KEX-combiner |
| **v2** (CRQC credible) | ML-DSA-65 (FIPS 204), PQ-only | transition circuits via the EIP process (§8.2) | PQ-only: ML-KEM combiner binds the ML-DSA-65 verification key |
| **v3** | PQ-only suite | PQ-native SNARKs; **v1 circuits frozen** (§10.4) | PQ-only; old proofs verifiable via the frozen-circuits registry |

## Repository layout (§11.2)

Status is stated honestly: *implemented* means it builds and its tests pass;
*skeleton* means the structure exists but an integration point is pending and
the code fails closed; nothing is claimed that is not true.

| path | § | status |
|---|---|---|
| `spec/` | §3, §6 | implemented — normative standalone specs, pinned to the published vectors |
| `spec/audit-preparation.md` | §10.4 | implemented — the falsifiable audit-preparation pack (inventory, threat model, where every invariant is machine-checked, honest residuals, audit sequencing) + `spec/audit/self-review-groth16.md` (structured self-review of the P0 module, honest label: authored by the module's author) |
| `eips/` | — | implemented — EIP-0001…0005, the change record of the protocol (0004: proof-carrying submissions; 0005: root freshness; 0006: one primitive on the nullifier path — the SHA3 stand-in is gone) |
| `circuits/` | §5.6 | **implemented (EIP-0003)** — six Circom 2 sources COMPILED (circom 2.1.9, `--prime bls12381`; witness/proof JSON in `circuits/build/<c>/`, constraint counts in `circuits/build/README.md`; proving binaries are deliberately not committed — rebuild locally with `bash circuits/build.sh`); **canonical keys = the 2026-12-30 execution of the PRODUCTION protocol** (`ceremony-kit/`): three ptau chains + per-circuit setup→A→B→C→drand-beacon, every `zkey verify` PASS, demo proofs verified and promoted into `circuits/build/<c>/`; published in `test-vectors/v1.1/` (**single-actor execution of the production protocol — the distributed-trust guarantee still requires three physically independent parties, §10.4**); `ceremony_mp.sh` (resumable single-machine harness) and the dev pipeline (`ceremony.sh`) remain as reproducible fallbacks |
| `reference-impl/erebusid-core/` | §11.3 | **implemented** — Poseidon (circomlib-identical), sparse SMT, EIP-0003 identity-bound ZK derivations, civil-day age, **on-node Groth16 verifier over BLS12-381 (`groth16.rs`, EIP-0004)** — verifies the real published proofs, rejects tampered publics, fails closed; hardened by a deterministic mutation-fuzz corpus (440+ mutated artifacts, `tests/fuzz_groth16.rs`) and randomized property invariants (`tests/property_invariants.rs`); the **v1.1 ceremony-vector suite (`tests/ceremony_vectors.rs`) verifies the drand-beaconed proofs in PURE RUST + every published hash + the beacon record** — full workspace: **182 tests / 16 suites green (`--locked --all-features`, the exact CI command)** |
| `reference-impl/erebusid-cli/` | §11.1 | **implemented** — builds; tests green |
| `reference-impl/erebusid-net/` | §7 | **implemented** — reconciliation with seq-consistency gate, sender binding, equivocation refusal (+ persisted JSONL offense evidence), optional `--state-dir` persistence, fresh-replica corroboration quorum (EIP-0002 §5 + EIP-0003 §3), **EIP-0004 proof-carrying nullifier submissions** (DHT gate: schema → key binding → publics consistency → on-node Groth16 verification, fail-closed), **EIP-0005 root freshness** (stale `registryRoot` refused against the replica's Poseidon mirror — bit-for-bit equal to the circuit's tree; `idRoot` pinned, fail-closed; adversarial-batch property tests); parser-fuzz corpus (`tests/fuzz_parsers.rs`: every peer-controlled parser never panics, fails closed) and LIVE multi-node tests (`tests/live_network.rs`: three real libp2p swarms over TCP loopback — bootstrap, gossip convergence, cover traffic, equivocation refused over the wire) AND the live proof-carrying ingestion (real kad DHT publish → EIP-0004 pairing gate → EIP-0005 freshness gates → registry append, replay refused) — which found and fixed the kad client-mode bug (`set_mode(Server)`); net tests green |
| `reference-impl/erebusid-sdk/` | §11.1 | **implemented** — EIP-0003 witness builders (identity-bound, fail-closed); 6/6 cross-language compat tests green (native); WASM build via `wasm-pack build` (see the SDK README) |
| `ceremony-kit/` | §3.2/§10.4 | **implemented AND executed end-to-end at FULL SCALE 2026-12-30** — the PRODUCTION distributed-trust protocol: per-party contribution scripts (verify the incoming hash, entropy generated and destroyed locally, never logged), coordinator manifest verifier (no entropy), external beacon = drand League-of-Entropy round **6772619** FIXED before contributions, cross-checked from two independent hosts (byte-identical), BLS verification left explicitly to the parties (never pretended in bash); **execution transcript: `ceremony-kit/run-2026-12-30/` — coordinator-verify: 117 checks, 0 failures, TRANSCRIPT VALID**; honest limit: ALL four roles were played by ONE actor on ONE machine — the trust distribution itself remains to be performed by three physically independent parties (checklist in `CEREMONY-STATUS.md`) |
| `CEREMONY-STATUS.md` | §10.4 | implemented — the honest ceremony ledger: what the 2026-12-30 full-scale single-actor execution proves and what it does not, and the exact production checklist |
| `scripts/` | — | implemented — `poseidon_ref.py` (independent Python Poseidon, parses the constants source directly), `conformance.py` (circuit↔spec differential conformance on randomized inputs, PASS on age_proof + uniqueness), `zk_demo_inputs.py` (independent generator of the six demo witnesses + the negative case) |
| `test-vectors/v1.0/` | App. A | **implemented** — six vector files + manifest (legacy SHA3 values frozen §8.2; the operative EIP-0003 derivations are pinned by `erebusid-sdk/tests/compat.rs` against the independent Python reference) |
| `test-vectors/v1.1/` | §8.3 | **implemented** — the ceremony parameter set (6× vkey+proof+public copied verbatim from the 2026-12-30 run by `generator/make_v11.py`), `ceremony_transcript.json` (beacon + chains + honesty note) and `manifest.json` (hash of every file); verified in pure Rust by `ceremony_vectors.rs`. v1.0 stays normative |
| `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE` | §11.2 | implemented |

**Not shipped, therefore not claimed:** the §10 operational documents
(`spec/ops/` — runbook, seed-node, monitoring, incident response),
`ROADMAP-AUTO.md`, `sdk-pkg/` (npm package output), and the signed-release
workflow (`release.yml`). They are planned; the tree below lists only what
the repository actually contains.

```
erebusid/
├── README.md
├── LICENSE                          # Apache 2.0
├── genesis-challenge.md             # the Genesis window procedure
├── v2-transition.md                 # §10.3 PQ migration, compiled fail-closed
├── keys/
│   └── erebusid-publickey.asc       # project release key (fingerprint in SECURITY.md)
├── whitepaper/
│   ├── erebusid-v1.0.pdf
│   ├── erebusid-v1.0.md             # source
│   ├── erebusid-v1.0.sha256         # sha256 manifest
│   └── erebusid-v1.0.sha256.asc     # detached signature (release key)
├── eips/                            # EIP-0001 … EIP-0005
├── spec/
│   ├── identity.md
│   ├── nullifier.md
│   ├── web-of-trust.md
│   ├── audit-preparation.md
│   └── audit/                       # structured self-review (P0, Groth16)
├── circuits/
│   ├── age_proof.circom
│   ├── uniqueness.circom
│   ├── non_revocation.circom
│   ├── non_membership.circom
│   ├── composite_basic.circom
│   ├── ghost_mode.circom
│   ├── deps/erebusid_smt.circom     # the SMT templates shared by all six
│   ├── build.sh / ceremony.sh / ceremony_mp.sh / demo.sh
│   └── test_one_by_one.sh
├── reference-impl/
│   ├── erebusid-core/               # keys, nullifiers, commitments, accumulators
│   ├── erebusid-net/                # DHT, gossip, registries, transports
│   ├── erebusid-cli/
│   └── erebusid-sdk/                # WASM + TypeScript bindings
├── test-vectors/
│   ├── v1.0/                        # frozen legacy vectors (SHA3 stand-in era)
│   └── v1.1/                        # multi-party ceremony parameters + demo proofs
├── .github/workflows/               # ci.yml (6 jobs)
├── SECURITY.md                      # vulnerability disclosure (PGP-encrypted)
└── CONTRIBUTING.md                  # "The protocol belongs to those who verify it."
```

There is deliberately no `DISAPPEARANCE.md`. The author does not announce
endings. Endings announce themselves.

## Quickstart

The toolchain is pinned by `reference-impl/rust-toolchain.toml`
(channel `1.100.1`); with `rustup` installed it is selected automatically,
otherwise put `cargo` on your `PATH`:

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# Build (reproducible, §11.4)
cd reference-impl && cargo build --release --locked

# Run the entire published test vector suite (the vectors are normative, §8.3)
cargo test --release -p erebusid-core
```

CLI (binary `erebusid-cli`; the master key is never accepted on a command
line, §10.4):

```bash
./target/release/erebusid-cli init --key-file erebusid-master.key
EREBUSID_KEY="$(cat erebusid-master.key)" \
  ./target/release/erebusid-cli keys nullifier --ctx "erebus:voting:2027-fr"
# → {"context":"erebus:voting:2027-fr","nullifier":"<64 hex>"}  (§3.3 / App. B.1)
```

Web SDK (the §11.1 promise, an age gate in five lines of code). The published
package is **`erebusid-sdk`** on npm (`npm install erebusid-sdk`; the
wasm crate is built with `wasm-pack build --target web` from
`reference-impl/erebusid-sdk`), and every integer field argument is a JS
**`bigint`** (decimal strings are rejected with `TypeError`): witness
inputs are 254-bit field elements and JS numbers lose precision above
2^53. In the example below, `birthdateDays` counts civil days since
1900-01-01 and `rB` is the Pedersen opening randomness (mod r) — both
`bigint`, per EIP-0001:

```ts
import init, { buildAgeProofInputs, civilDaysFromDate, maxBirthdateDays } from "erebusid-sdk";
await init();
// The VERIFIER computes the cutoff from its own clock and its own policy —
// the holder never supplies it (§5.1, EIP-0001):
const today  = civilDaysFromDate(2026, 12, 27);       // civil days, leap days counted
const cutoff = maxBirthdateDays(today, 18);           // Feb 29 clamped to Feb 28
const inputs = buildAgeProofInputs(birthdateDays, rB, cutoff);  // bigints (EIP-0001)
// → { birthdateDays, rB, maxBirthdate, birthBinding } — exactly the
//   compiled age_proof circuit's input JSON (Poseidon, EIP-0002).
```

Hand `inputs` to your Groth16 prover over `circuits/build/age_proof` and
verify the proof server-side. The site never sees the birthdate; no
database is required by design (§7.5). The other builders take the
registry / accumulator state as arguments and compute the Merkle sibling
paths themselves — the witness is complete by construction, and any
sub-statement that cannot hold (already registered, revoked, sanctioned,
under age) fails BEFORE a proof is attempted.

## Build and verification

```bash
# Build (reproducible)
cd reference-impl && cargo build --release --locked

# Run the entire published test vector suite (the golden harness locates
# the vectors via the EREBUSID_TEST_VECTORS env var; the default,
# ../../test-vectors/v1.0 relative to the crate, already points at them)
cargo test --release -p erebusid-core

# Verify the whitepaper hash
sha256sum -c whitepaper/erebusid-v1.0.sha256
```

The golden test suite in `erebusid-core` re-asserts every value published in
`test-vectors/v1.0/` (§11.4): context keys, nullifiers, Ed25519 signatures,
Pedersen commitments on BLS12-381, the four age-range cases including both
boundary cases, and the accumulator roots with membership / non-membership
paths.

## Release signature status

`whitepaper/erebusid-v1.0.sha256` contains the SHA-256 digest of the
whitepaper PDF. The detached signature `erebusid-v1.0.sha256.asc` is
produced by the project release key — **not** the Genesis key (§10.4) —
and shipped alongside it:

```
gpg --detach-sign --armor whitepaper/erebusid-v1.0.sha256
```

The release key IS generated and published (2026-12-31):

```
fingerprint: CD98 5DCA 1BE9 B8E5 E34B  9592 1A7A 3481 9758 FC8C
subkey:      F1A3 9715 463D 0660 38B0  0240 40BB 0D93 5AC3 89A8 (Curve25519, encryption)
key:         keys/erebusid-publickey.asc (ed25519, kaitohoshikawa@proton.me)
```

The same fingerprint is carried by `SECURITY.md` and the whitepaper
preface — all three copies must agree, and the detached signature below
verifies against exactly this key. It is the RELEASE key, separate from
the Genesis key (§10.4), which is destroyed after Transcript 9.5.

## Verifying from scratch

You do not need to trust this repository to verify the protocol:

1. Read `whitepaper/erebusid-v1.0.pdf` — the complete specification, threat
   model, and security analysis.
2. Regenerate the deterministic test vectors yourself. Every value in
   `test-vectors/v1.0/` is derived from public inputs; the generator
   (`test-vectors/v1.0/generator/gen_test_vectors.py`) re-asserts each
   expected output before writing.
3. Reproduce the accumulator roots and the membership / non-membership paths
   from `test-vectors/v1.0/accumulator.json`.
4. Only then run the Rust test suite against the same files.

## What this code will never do

- **No telemetry.** No analytics, no crash reporting, no phone-home of any
  kind. A client that phones home is itself a vulnerability and will not be
  merged (§10.4).
- **No personal data storage.** The only public structures are keys,
  signatures, hashes, roots, and nullifiers.
- **No central service.** Discovery (§7.2), registries (§7.3), and storage
  (§7.4) each have non-centralized implementations in `erebusid-net`.

## Implementation security (§10.4)

- Constant-time operations on all key-dependent paths.
- Reproducible builds from source (`cargo build --release --locked`,
  pinned toolchain in `reference-impl/rust-toolchain.toml`; CI in
  `.github/workflows/ci.yml` runs fmt/clippy `-D warnings`, the full
  locked suite, a ZK prove-and-verify smoke and the audit-preparation
  fuzz corpus on every push).
- Release artifacts signed with the project release key, separate from the
  Genesis key.
- The v1.1 parameter set comes from the **2026-12-30 execution of the
  PRODUCTION ceremony protocol** (`ceremony-kit/`): three powers-of-tau
  chains (2^10/2^15/2^16), each built coordinator → Party A → Party B →
  Party C with per-contribution attestations, then beaconed with an
  EXTERNAL drand round (6772619) FIXED BEFORE any contribution and
  cross-checked from two independent hosts; per circuit, a phase-2 setup →
  A → B → C → drand beacon chain, every final zkey cryptographically
  verified (`snarkjs zkey verify`) and a REAL demo proof published in
  `test-vectors/v1.1/`; the full transcript (manifest + 27 attestations +
  beacon record + log) is published in `ceremony-kit/run-2026-12-30/` and
  re-verified by `coordinator-verify.sh` (117 checks, 0 failures).
  **It is a single-actor execution on one machine** — the distributed-trust
  guarantee requires the same procedure run by three physically independent
  parties (the honest residual the whitepaper's §3.2/§10.4 demand); until
  then no parameter set from this repository is trusted for production.
  The remaining step is human, not technical — three physically independent
  parties running the kit (`CEREMONY-STATUS.md` tracks it).
- Circuit↔spec equivalence is verified by differential conformance on
  randomized inputs (`scripts/conformance.py`, PASS on age_proof and the
  full uniqueness statement against the ceremony keys) — the honest
  scope statement (sampling, not a formal proof) and the formal plan are
  in `spec/audit-preparation.md` §6c; `spec/audit/self-review-groth16.md`
  documents the structured self-review of the on-node verifier with its
  open findings.
- The network layer now has a parser-fuzz corpus (every peer-controlled
  parser: never panics, fails closed) and live multi-node tests (real
  libp2p swarms over TCP loopback: bootstrap, convergence, cover traffic,
  equivocation refusal). What is still NOT tested: coverage-guided
  fuzzing campaigns, eclipse-resistance simulation, resource-exhaustion
  beyond the DHT caps (see `spec/audit-preparation.md` §5.3).
- The final circuit sources will be frozen via the frozen-circuits registry
  (§10.4); the parameter-transition path is now exercised end to end, and
  every integration point still fails closed.

## Contact

Kaito Hoshikawa is not available for interviews (§12). Technical questions go
to the community — readers, implementers, critics of the protocol.
Security issues: see [SECURITY.md](SECURITY.md).

The protocol belongs to those who verify it.
