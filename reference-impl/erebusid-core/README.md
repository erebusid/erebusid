# erebusid-core

The core cryptography of the ErebusID reference implementation (whitepaper
v1.0): key hierarchy, nullifiers, Pedersen commitments, the Merkle
revocation accumulator, the web-of-trust scoring, rotation/social recovery,
and the vouching ceremony.

> "The protocol belongs to those who verify it." — §12

## Module map (§11.3)

| module          | role                                                          |
|-----------------|---------------------------------------------------------------|
| `constants.rs`  | γ=0.7, thresholds, schedules — every magic number, all tags    |
| `keys.rs`       | master/context key hierarchy (§3.6), hybrid PQ envelope (§10.3)|
| `nullifier.rs`  | §3.3 — deterministic, context-bound shadows (Appendix B.1)     |
| `commit.rs`     | Pedersen commitments over G1 of BLS12-381 (§3.4)               |
| `accumulator.rs`| Merkle accumulator with membership/non-membership (§3.5)       |
| `wot.rs`        | attestation graph, weights, SybilRank, slashing (§6)           |
| `rotation.rs`   | rotation transcripts (B.3), Shamir 2-of-3, dead man's switch   |
| `vouch.rs`      | Algorithm 4.2 — the 3-of-5 vouching ceremony                   |
| `error.rs`      | `ErebusIdError` taxonomy + CLI exit codes (shared contract)    |
| `serde_hex64.rs`| lower-case hex serde for `[u8; 64]` signature fields           |

`#![forbid(unsafe_code)]`. Where a primitive does not exist yet (Groth16
circuits §9.5, ML-KEM-768 envelope §10.3) the integration point returns a
documented error (`CircuitUnavailable` / `PqEnvelopeUnavailable`) — nothing
is invented.

## Test vectors

The published vectors in `../../test-vectors/v1.0/` are **normative**.
`tests/golden_vectors.rs` re-asserts every golden value: master key and
Ed25519 signature, all context keys and nullifiers (A.2), the registry
nullifiers (A.3), the accumulator roots with membership/non-membership
behavior (A.5), the Pedersen generators and commitment vectors (A.4), the
four age cases including both 18-year boundaries (A.6), and the Appendix
B.3 rotation-transcript acceptance rule.

Set `EREBUSID_TEST_VECTORS` to point at a vector directory (default:
`../../test-vectors/v1.0`). A failing re-assertion is a hard error — the
vectors are published; the code bends to them, never the reverse.

```bash
cargo test --release -p erebusid-core            # golden vectors + unit tests
EREBUSID_TEST_VECTORS=/path/to/v1.0 cargo test -p erebusid-core
```

## Features

* `ml-kem` (off by default) — marks the ML-KEM-768 hybrid-envelope
  integration point (§3.2/§10.3). Without a wired-in implementation,
  `keys::hybrid_envelope` returns `PqEnvelopeUnavailable`.

## Regression guards (previous-build bugs, fixed here)

* Shamir field modulus: `p = 2^256 − 189` is
  `[u64::MAX − 188, u64::MAX, u64::MAX, u64::MAX]` little-endian — the
  previous build had the constant in the wrong limb, making t=2
  reconstruction fail for share pair (1, 3).
* Commitment additivity: `Com(2;r) + Com(3;r) = Com(5; r+r)`, not `Com(5; r)`.
* Vouch ceremony: Algorithm 4.2 signs **one request per attestor**, each
  addressed to exactly the key that attests; a misaddressed request fails
  with `KeyError`.
* Accumulator single-leaf root: the root of a single leaf is the leaf hash
  itself (pinned by the published `after_add_1` root).
