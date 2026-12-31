# ErebusID Web-of-Trust Specification — v1.0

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

The web-of-trust is ErebusID's immune system: how it detects and expels
parasites. Everything in this specification is a **pure, deterministic
function of public data** (§6.2: "there is no moderation committee; there
is mathematics") — the graph contains only keys and signatures, and anyone
can recompute every score from the public operation log.

## 1. Trust propagation — the W(v) formula (§4.3 / §6.1)

Let `G = (V, E)` be the attestation graph. The live-weight of an identity
`v` is:

```text
W(v) = Σ over attestation paths p: v₀ → ... → v   of   Π over hops  γ · δ(cluster)
```

where:

* `v₀` ranges over the **Genesis Attestations** (§9) — exactly 100
  non-transferable roots, at depth 0;
* `γ = 0.7` is the depth-decay per attestation hop (`w(d) = γ^d`);
* `δ(cluster)` is the diversity discount defined in §2 below.

Reference evaluation rules:

* contributions flow on the **level DAG** induced by BFS depth from the
  Genesis set: an edge counts only when the signer sits exactly one level
  above the subject; edges that jump levels or point sideways/backwards
  are not part of any shortest-depth path (documented simplification);
* with that reduction, the dynamic program sums over **all** paths, not
  just shortest ones;
* hard-slashed attestor keys (§3) are dropped from the edge set entirely.

**Live vs pending** (§4.3): an identity with `W(v) ≥ T` is **live**;
below `T` it is **pending** and may not mint context nullifiers except to
gather more attestations. While the bootstrap is active the stricter
`T_genesis` applies (§4).

## 2. Collusion and cluster detection (§6.2)

Colluding identity farmers produce a telltale signature: a dense subgraph
where the same set of attestors vouches for an anomalous number of fresh
identities. Heuristic defenses, implemented in the reference node:

1. **Fan-out anomaly scoring** — an attestor whose attestation count
   exceeds `μ + 3σ` of the graph's attestor out-degree distribution is
   flagged; its marginal weight contribution is discounted automatically
   (`δ = 0.5` for flagged attestors, `1.0` otherwise).
2. **SybilRank-style propagation** — trust is seeded at the Genesis set
   and propagated with the same `γ` decay used for weight; identities
   receiving trust through unusually short, unusually dense paths are
   demoted. The reference `sybil_rank` normalizes the propagated weights
   over all non-Genesis identities.
3. **Random audits** — any live identity may be challenged to re-prove
   liveness (a fresh uniqueness proof for a random context). Failure moves
   the identity to **pending** and **slashes** its attestors (§3).

All detection is transparent: the scoring functions are deterministic and
reproducible from public data. There is no moderation committee; there is
mathematics.

## 3. Slashing — on keys, not identities (§6.3)

An attestor who vouched for a proven Sybil is penalized cryptographically:

* **Soft slash (first offense)** — the key's marginal trust contribution
  is halved network-wide (`δ` is halved again for its outgoing edges).
* **Hard slash (repeated or egregious offense)** — the key's attestation
  keys enter a **distrust accumulator**; signatures from those keys no
  longer count toward `W` at all.

Crucially, **slashing operates on keys, not identities**: the underlying
human may re-enter the graph through new attestations from untainted
attestors. The system punishes behavior, not existence.

The distrust accumulator is a public Merkle accumulator like the
revocation accumulator; membership is checkable by anyone holding only
its published root.

## 4. Bootstrap discipline (§6.4)

Until the graph is **mature** — defined as: median identity depth ≥ 4 —
the following restrictions hold:

* **Genesis Guardians are the only attestors permitted at depth 1.**
* Per-context nullifier registries accept proofs only from identities with
  `W ≥ T_genesis`, a stricter threshold than the steady-state `T`
  (the effective threshold is `max(T, T_genesis)`).
* **The parameters relax automatically as the graph deepens; the
  relaxation schedule is part of the protocol constants, not a governance
  decision, to prevent capture of the bootstrap.** No vote can accelerate
  or delay it.

Reference constants (normative; `erebusid-core/src/constants.rs`):

| constant | value | meaning |
|---|---|---|
| `DEPTH_DECAY_GAMMA` | 0.7 | `γ`, decay per attestation hop |
| `BOOTSTRAP_MEDIAN_DEPTH` | 4 | maturity: median identity depth ≥ 4 |
| `FAN_OUT_SIGMA` | 3.0 | fan-out flag at `μ + 3σ` (§2.1) |

Median depth is taken over non-Genesis nodes; for an even count the lower
median is used (the conservative choice for declaring maturity).

**The steady-state thresholds `T` and `T_genesis` carry no numeric value in
the v1.0 reference code.** `constants.rs` pins only `γ`, the bootstrap
median depth, and the fan-out σ; a numeric `T` is fixed at Genesis through
the parameter soft-fork process (§8.3 — a constant change always requires
an EIP). The comparison itself is pinned: **live** iff `W(v) ≥ T`,
**pending** iff `W(v) < T`, and during bootstrap
`effective_threshold = max(T, T_genesis)`. The reference scoring functions
(`wot.rs`) return `W(v)` and let the registry apply the threshold, so no
code path can quietly substitute a different one.

### 4.1 The cluster discount `δ` (§6.1 / §6.2), exact reference semantics

The discount is multiplicative per attestor, per hop, as implemented in
`AttestationGraph::cluster_discount`:

| attestor state | `δ(u)` |
|---|---|
| normal | 1.0 |
| soft-slashed (§3, first offense) | × 0.5 |
| fan-out-anomalous (beyond `μ + 3σ`, §2.1) | × 0.5 |
| hard-slashed (distrust accumulator, §3) | 0.0 — its edges are dropped from the graph entirely |

Soft slash and a fan-out flag stack multiplicatively (`δ = 0.25`); hard
slash dominates both. Genesis keys themselves start at weight 1.0 (depth
0, no incoming hop to discount).

## 5. Genesis and the burned key (§9)

* Exactly **100** Genesis Attestations exist, forever, under `pk_genesis`;
  the private key is provably destroyed after the Genesis window
  (Transcript 9.5). No more can ever exist — the capability is burned, not
  merely discontinued.
* Genesis Guardians are the only depth-1 attestors during the bootstrap;
  afterwards any live identity may attest.
* Heritability (§9.4) is opt-in per Guardian, signed in advance, activated
  only on a liveness-proven death or disappearance.
* If any message signed by `sk_genesis` appears after the transcript, the
  entire graph is compromised **by definition** and every honest node
  knows it. The creator renounces creation.
