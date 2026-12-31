# ErebusID Nullifier Specification — v1.0

**Normative.** Version 1.0 · dated 2026-12-25

> **STATUS (2026-12-30): superseded in the operative protocol by
> [EIP-0002](../eips/EIP-0002-poseidon-smt-session-binding-and-reconciliation.md)
> and [EIP-0003](../eips/EIP-0003-identity-binding-and-scoped-sessions.md)
> (and the vector contract of [EIP-0006](../eips/EIP-0006-poseidon-registry-root.md)).
> This document remains NORMATIVE FOR THE FROZEN v1.0 VECTOR SET ONLY
> (test-vectors v1.0, §8.2 backward compatibility): its SHA3/HKDF
> derivations are the published legacy contract, pinned by
> `erebusid-sdk/tests/compat.rs`. The OPERATIVE nullifier/identity
> derivations are the EIP-0003 Poseidon-in-circuit ones —
> `P(idSecret, 444)` → `P(zkCtx, 111, ctxField)` with
> `zkCtx = P(idSecret, 777, ctxField)` — as implemented in
> `erebusid-core/src/nullifier.rs` (fail-closed), `circuits/uniqueness.circom`
> and verified bit-for-bit by `scripts/conformance.py`.**
Author: Kaito Hoshikawa <kaito@erebusid.org>

> The protocol is published. It belongs to no one — which is to say, to
> anyone who verifies it.

The nullifier is the heart of ErebusID: a deterministic, context-bound
shadow of an identity that proves uniqueness while revealing nothing.

## 1. The derivation recipe (§3.3, Appendix B.1)

For a master secret `sk_master` and a context string `ctx`:

```text
context_key(sk_master, ctx) = HKDF-SHA3-256(
    ikm  = sk_master,
    salt = b"erebus:key",
    info = ctx,
    L    = 32 )

nullifier(sk_master, ctx)   = SHA3-256(
    context_key(sk_master, ctx) ‖ b"erebus:nullifier" ‖ ctx )
```

* `ctx` is the UTF-8 encoding of the context string
  (e.g. `erebus:voting:2027-fr`).
* All concatenations are byte-exact, tags included verbatim, no
  separators.
* What a holder actually carries is the **context key**, never the master:
  `nullifier_from_context_key(sk_ctx, ctx)` computes the second hash alone.
* The recipe is pinned by the published vectors A.1/A.2; the reference
  implementations re-assert every value and bend to the vectors, never the
  reverse.

### 1.1 Published vectors (computed, normative)

For the deterministic v1.0 master key
`sk_master = SHA3-256(b"erebusid:test-vector:v1.0:master-key")`
(`keys.json`), the reference implementation computes:

| ctx | `sk_ctx` (context key) | `nullifier` |
|---|---|---|
| `erebus:voting:2027-fr` | `54e37e4378b93fca431dba00d853f75ba82bf79bba7b90728cb390afd3809251` | `13994fd5f1e23e1a7ee0e039fbd3b033aa9e8486d6b2b05f14348fe9021220b3` |
| `erebus:social:general` | `9f7729c12264421155aa61140b754b934b5f6edaaa0a4d0049adee9d44077bdb` | `92f7bdc41a3c9a1efa610ea72058c1a566f0febf5cfa2e712a372fd069879aec` |
| `erebus:kyc-light:bank-eu` | `9f9827ce7f25a761b9f70a72d2cca3d5f767a5d437d92f36bb9267d559212417` | `e7e5ee7a429d3964df329d19a8d45070e1b0e0ba46538ae4fcbe9108150c7d2a` |
| `erebus:audit:liveness-2026` | `5196a351e81bc8e44c4203062a360240893416b53961ed7190f776aabe44606e` | `74127e155e7525771221497bc1e41773f5ff57bfd556cffdef263f394836f7a6` |

These are the values of `test-vectors/v1.0/nullifiers.json`
(`context_keys[0..4]`), re-computed by the reference implementation
(`nullifier::nullifier`, Appendix B.1) and re-asserted by the golden test
`golden_context_keys_and_nullifiers`. The registry identities of A.3 (five
further nullifiers in the context `erebus:voting:2027-fr`) are in the same
file; `transcripts.json` carries one real rotation transcript between the
master key and registry identity 1.

Reproduce the table yourself:

```bash
cd reference-impl && cargo test --release -p erebusid-core   # 11/11 golden
# or compute directly with the committed generator:
cd ../test-vectors/v1.0/generator/vecgen && cargo run --release
```

Unlinkability is visible in the table: the same `sk_master` under two
contexts yields two computationally independent digests (property 2).

## 2. Properties (§3.3)

1. **Deterministic** — the same `(sk, ctx)` always yields the same
   nullifier. Uniqueness is enforced by public registries of *seen
   nullifiers* per context (§7.3), which store nothing but hashes.
2. **Unlinkable** — `nullifier(sk, ctx1)` and `nullifier(sk, ctx2)` are
   computationally independent: the HKDF salt separates contexts at the
   key level and the SHA3 domain tag re-binds at the nullifier level.
3. **Unforgeable** — computing a valid nullifier without `sk` requires
   breaking SHA3 preimage resistance.
4. **Context-bound** — a nullifier from one context is void in another.

## 3. Registry records (§7.3)

Each context defines a nullifier registry: a publicly replicated,
append-only set of seen nullifiers, implemented as a Merkle tree with
published roots. The record published to a context's registry:

```json
{
  "ctx": "erebus:voting:2027-fr",
  "nullifier": "<64 lower-case hex>",
  "root": "<64 lower-case hex>",
  "seq": 42
}
```

* `ctx` — the context this nullifier is bound to (property 4).
* `nullifier` — the seen nullifier, a bare SHA3-256 digest. The registry
  stores nothing else: no identity, no linkage, no attribute.
* `root` — the accumulator root the record was anchored against; replicas
  replaying the same public operation log compute the same root.
* `seq` — the monotonic sequence number of the record in this registry.

Replica rules:

* append-only — a recorded nullifier is never removed; removal from other
  accumulators is tombstoned (§4.5: an element that was ever present
  cannot re-mint a non-membership proof);
* double-entry is detected by non-membership proof failure (§5.2); a
  replica additionally rejects a duplicate with `NullifierSeen`;
* registry roots are gossiped between nodes; **conflicting roots at the
  same sequence number are a detectable equivocation and a slashable
  offense for the node operator**.

Merkle encoding (the published vectors A.5 are normative):

```text
leaf(x)    = SHA3-256(b"leaf:" ‖ x)          // x = the nullifier's hex string
parent     = SHA3-256(left ‖ right)          // odd last node duplicated
empty root = SHA3-256(b"erebusid:empty-root")
           = f7872b9e3356d4a9edd7cd36ebd46e9c14d82198ee3a1fc101ba08d428c7b00f
```

(In-circuit hashing is Poseidon over Fr per §3.2 — the SHA3 encoding above
is the vectors' out-of-circuit stand-in; see `circuits/README.md`,
Appendix A.0.)

## 4. Padding and cover traffic (§10.2)

**What leaks:** timing of proof submissions; IP addresses at the transport
layer (mitigated by Tor integration); traffic volume.

**What does not leak:** identity linkage across contexts (property 2),
attribute values, attester–attestee relationships beyond the public graph
structure, and revocation status linkage (re-randomized commitments break
continuity).

Reference-client rules:

* all proof submissions are padded to **fixed sizes**;
* nullifier registry gossip runs at a **constant rate** via cover traffic:
  every interval each node publishes exactly one 1024-byte frame — a real
  announcement or a same-sized random cover frame — so message volume
  leaks nothing about registry activity;
* frames are indistinguishable without the length-header check by design.

## 5. Post-quantum eras (§10.3)

The CRQC threat is real and planned for explicitly:

| Era | Signatures | ZK layer | Nullifier impact |
|---|---|---|---|
| **v1 (now)** | Ed25519 + BLS12-381 SNARKs + ML-KEM-768 hybrid envelope on master keys | Groth16/BLS12-381 | SHA3-256/Poseidon nullifiers as specified here |
| **v2 (CRQC credible)** | ML-DSA-65 (FIPS 204); master envelope becomes PQ-only | transition circuits (EIP process) | rotation (§4.4) carries all live identities — the context nullifier set carries over by proving, in ZK, that old and new keys belong to the same rotation transcript; **no re-vouching** |
| **v3** | PQ-only suite | PQ-native SNARKs | old proofs remain verifiable via frozen circuits; a new context namespace is created instead of breaking old ones (§8.2) |

The migration requires **no** central authority: holders rotate to PQ
keys; attestors re-attest under PQ keys; the graph heals itself.
Identities that never rotate simply expire into the revocation
accumulator when their classical signatures are no longer trusted — an
honorable death, scheduled decades in advance.

Backward compatibility is mandatory (§8.2): old proofs must remain
verifiable forever, or the fork creates a new context namespace. A
nullifier registry never rewrites history.
