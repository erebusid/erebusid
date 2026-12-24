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
| `circuits/` | §5.6 | **skeleton** — six Circom 2 sources with real signal structure; not yet compiled (circom is not bundled here); trusted-setup ceremony pending; every unavailable path fails closed |
| `reference-impl/erebusid-core/` | §11.3 | **implemented** — 53 unit tests + 11/11 golden vectors green |
| `reference-impl/erebusid-cli/` | §11.1 | **implemented** — builds; 4 tests green |
| `reference-impl/erebusid-net/` | §7 | **partial** — builds; 8/9 tests green (one IPv6/TCP endpoint test fails in restricted sandboxes) |
| `reference-impl/erebusid-sdk/` | §11.1 | **implemented** — 3/3 golden vector tests green (native); prebuilt WASM in `sdk-pkg/` |
| `test-vectors/v1.0/` | App. A | **implemented** — five vector files + manifest, all re-asserted by the golden suite; `ceremony-logs/` pending |
| `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE` | §11.2 | implemented |

```
erebusid/
├── README.md
├── LICENSE                          # Apache 2.0
├── whitepaper/
│   ├── erebusid-v1.0.pdf
│   └── erebusid-v1.0.sha256         # signed with the project release key
├── spec/
│   ├── identity.md
│   ├── nullifier.md
│   └── web-of-trust.md
├── circuits/
│   ├── age_proof.circom
│   ├── uniqueness.circom
│   ├── non_revocation.circom
│   ├── non_membership.circom
│   ├── composite_basic.circom
│   └── ghost_mode.circom
├── reference-impl/
│   ├── erebusid-core/               # keys, nullifiers, commitments, accumulators
│   ├── erebusid-net/                # DHT, gossip, registries, transports
│   ├── erebusid-cli/
│   └── erebusid-sdk/                # WASM + TypeScript bindings
├── test-vectors/
│   └── v1.0/                        # keys, proofs, transcripts, ceremony logs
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

Web SDK (`sdk-pkg/` — the §11.1 promise, an age gate in three lines):

```ts
import init, { buildAgeProofInputs } from "erebusid";
await init();
const inputs = buildAgeProofInputs(birthdate, rB, Date.now() / 1000 | 0, 18);
```

Hand `inputs` to your Groth16 prover over `circuits/age_proof.circom` and
verify the ~200-byte proof server-side. The site never sees the birthdate;
no database is required by design (§7.5).

## Build and verification

```bash
# Build (reproducible)
cd reference-impl && cargo build --release --locked

# Run the entire published test vector suite (the golden harness locates
# the vectors via the EREBUSID_TEST_VECTORS env var; the default,
# ../../test-vectors/v1.0 relative to the crate, already points at them)
cargo test --release -p erebusid-core

# Verify the whitepaper hash against the signed manifest
gpg --verify whitepaper/erebusid-v1.0.sha256.asc whitepaper/erebusid-v1.0.sha256
sha256sum -c whitepaper/erebusid-v1.0.sha256
```

The golden test suite in `erebusid-core` re-asserts every value published in
`test-vectors/v1.0/` (§11.4): context keys, nullifiers, Ed25519 signatures,
Pedersen commitments on BLS12-381, the four age-range cases including both
boundary cases, and the accumulator roots with membership / non-membership
paths.

## Release signature status

`whitepaper/erebusid-v1.0.sha256` contains the SHA-256 digest of the
whitepaper PDF. The detached signature `erebusid-v1.0.sha256.asc` is to be
produced by the project release key — **not** the Genesis key (§10.4) — at
release time:

```
gpg --detach-sign --armor whitepaper/erebusid-v1.0.sha256
```

The release key fingerprint is published in the whitepaper preface and
mirrored here:

```
0x3B5018BC496752C5FF4E7E9337A1D505DBA07378
```

Primary key: Ed25519 (`[SC]`), created 2026-12-22; encryption subkey:
Curve25519 (`[E]`), `0x10E19D8DB6269A4177E5C2BDD9EF90751B8A8E51`. Any key
whose fingerprint does not match exactly is an impostor. The same
fingerprint policy applies to `SECURITY.md`.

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
  pinned toolchain in `reference-impl/rust-toolchain.toml`).
- Release artifacts signed with the project release key, separate from the
  Genesis key.
- Every Groth16 trusted-setup transcript is published; the reference verifier
  accepts proofs under any ceremony transcript the community has validated.
- The final circuit sources will be frozen via the frozen-circuits registry
  (§10.4); until the ceremony fixes the primitives, every circuit is an
  honest skeleton and every integration point fails closed.

## Contact

Kaito Hoshikawa is not available for interviews (§12). Technical questions go
to the community — readers, implementers, critics of the protocol.
Security issues: see [SECURITY.md](SECURITY.md).

The protocol belongs to those who verify it.
