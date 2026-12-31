# ErebusID Identity Specification — v1.0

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

This document is the normative wire and behavior specification of the
ErebusID identity layer. The whitepaper (*ErebusID Whitepaper v1.0*) remains
the complete statement of intent; this spec pins the exact formats a
conforming implementation must reproduce. Where the two disagree, the
published test vectors (`test-vectors/v1.0/`) decide, then this spec, then
the whitepaper prose.

---

## 1. Identity objects (Algorithm 4.1)

```text
ALGORITHM 4.1 — IDENTITY GENERATION
1.  sk_master ← random(32)
2.  pk_master ← Ed25519_public(sk_master)
3.  pq_blob   ← HybridKEM_Encapsulate(pk_master)     // ML-KEM-768 (§10.3)
4.  identity  ← { pk_master, pq_blob, version: 1 }
5.  sk_master is stored ONLY by the holder (cold storage, §11)
```

The identity object is public and contains nothing linkable. It is not
registered anywhere central; it becomes meaningful only when attestations
point to it.

Canonical JSON of the identity object (camelCase, lower-case hex, UTF-8):

```json
{
  "pkMaster": "<64 lower-case hex chars>",
  "pqBlob": null,
  "version": 1
}
```

Rules:

* `pkMaster` — the Ed25519 master public key, 32 bytes, lower-case hex.
* `pqBlob` — the hybrid post-quantum envelope (§10.3), base64 when
  present; `null` on the default reference build (the ML-KEM-768 backend
  is an integration point and is reported, never faked).
* `version` — the identity object format version; `1` for this spec.
* The master secret is **never** serialized into any protocol message. It
  lives only in the holder's key file (0600, 32 bytes as 64 hex chars) and
  is never accepted on a command line (§10.4).

## 2. Byte-exact messages (Algorithm 4.2, §4.5, B.3)

Every social-layer signature is Ed25519 over a byte-exact concatenation.
The tags are ASCII byte strings, included verbatim, with no separators.

| message | bytes | signer |
|---|---|---|
| vouch request | `pk_attestor ‖ nonce ‖ "erebus:vouch-request"` | candidate |
| vouch attestation | `pk_candidate ‖ nonce ‖ "erebus:vouch"` | attestor |
| self-revocation | `pk ‖ "erebus:revoke" ‖ time_be64` | the revoked key |
| rotation half | `pk_counterparty ‖ ts_be64 ‖ "erebus:rotate"` | old / new key |

* `nonce` — 32 bytes from a CSPRNG; one nonce per ceremony.
* `time_be64` / `ts_be64` — Unix seconds, unsigned 64-bit **big-endian**.
* Context-key derivation and nullifier derivation are pinned by Appendix
  B.1 and reproduced byte-exactly by `spec/nullifier.md`.
* Signatures are 64 bytes and serialize as lower-case hex in canonical
  JSON.

## 3. The vouching ceremony (Algorithm 4.2)

Default parameters: **3-of-5** — the candidate chooses 5 candidate
attestors; at least 3 distinct, valid attestor signatures over the same
`(pk_candidate, nonce)` are required.

```text
Candidate:      nonce ← random(32)
                request_i = Sign_sk_candidate(pk_attestor_i ‖ nonce ‖ "erebus:vouch-request")
Attestor i:     verifies the candidate is a real, distinct human (out-of-band)
                attestation_i = Sign_sk_attestor(pk_candidate ‖ nonce ‖ "erebus:vouch")
                attestation_i is published to the attestation DHT (§7.2)
```

* **Binding** — each attestation commits to the candidate's public key and
  the nonce; it cannot be replayed for another key or identity.
* **Non-transferability** — valid for exactly one `(pk_candidate, nonce)`.
* **Privacy of the attestor** — attestors sign under their own context
  keys; nothing links an attestor's attestation key to their master key
  except the attestor's own reveal.
* A request is addressed to exactly one attestor key; an attestor MUST
  reject a request addressed to a different key (reference behavior:
  `KeyError`, CLI exit 2).
* Threshold counting counts **distinct** valid attestor keys for the exact
  `(pk_candidate, nonce)`; fewer than 3 → `WeightBelowThreshold`.

## 4. Attestation DHT record format (§7.2)

A Kademlia DHT maps `pk → attestation records`. The record stored under
key `H("attestation-dht:" ‖ pk)` (SHA3-256) is canonical JSON:

```json
{
  "pk": "<64 hex>",
  "attestations": [
    {
      "pkAttestor": "<64 hex>",
      "pkCandidate": "<64 hex>",
      "nonce": "<64 hex>",
      "sig": "<128 hex>"
    }
  ],
  "published": 1800000000
}
```

Acceptance rules (§7.2 — signature validation before acceptance):

1. the record's `pk` hashes to the DHT key it was found under;
2. **every** attestation signature verifies and is bound to exactly this
   `(pk_candidate, nonce)`;
3. a record failing any check is rejected **entirely** — junk cannot ride
   along.

Running a node requires no account, no token, no permission. Bootstrap is
via community-run seed nodes whose addresses are hard-coded into the
reference client and mirrored in the source repository (§7.2).

## 5. Rotation transcripts (Appendix B.3)

```text
accept Rot = (pk_old, pk_new, σ_old, σ_new, ts) iff
    Verify_Ed25519(pk_old, pk_new ‖ ts_be64 ‖ "erebus:rotate", σ_old)
and Verify_Ed25519(pk_new, pk_old ‖ ts_be64 ‖ "erebus:rotate", σ_new)
and pk_old ∉ acc_revocation
and the ZK re-blinding proof (old→new commitment carry-over) verifies
```

Canonical JSON (`sigmaOld`/`sigmaNew` lower-case hex; `reblindingProof`
hex, empty until the ceremony):

```json
{
  "pkOld": "<64 hex>", "pkNew": "<64 hex>",
  "sigmaOld": "<128 hex>", "sigmaNew": "<128 hex>",
  "ts": 1800000000,
  "reblindingProof": ""
}
```

Until the Groth16 ceremony produces parameters (§9.5), the re-blinding
check **fails closed** (`CircuitUnavailable` → exit 4). It is never
skipped and never faked.

### 5.1 Dead man's switch (§4.4, opt-in)

If an identity performs no liveness signature for the holder-chosen window
(default 12 months), guardians may co-sign a rotation transcript. The
window is measured in seconds (`months · 31,536,000 / 12`); silence ≥
window arms the switch. No central custodian exists; the transcript
mechanism above is the only trigger.

## 6. Revocation (§4.5)

1. **Key revocation** — the holder publishes
   `Revoke = Sign_sk(pk ‖ "erebus:revoke" ‖ time_be64)`; the key enters
   the revocation accumulator. All future proofs automatically fail:
   non-membership proofs become impossible.
2. **Attestation revocation** — an attestor withdraws its attestation by
   the same mechanism. If an identity's weight falls below `T`, it becomes
   **pending**. Slashing (§6.3 of the web-of-trust spec) applies to
   attestors who vouched for Sybils.

Removal from any registry accumulator is **tombstoned**: an element that
has ever been removed can never re-mint a non-membership proof.

## 7. Live vs pending (§4.3)

An identity activated with weight above the global threshold `T` is
**live**. Below it, it is **pending** and may not mint context nullifiers
except for the purpose of gathering more attestations.

* `W(v)` — the live-weight computed per `spec/web-of-trust.md` §1.
* **live**: `W(v) ≥ T`; **pending**: `W(v) < T`.
* While the bootstrap is active (median identity depth < 4, §6.4), the
  stricter `T_genesis` applies (`effective_threshold = max(T, T_genesis)`).
  The relaxation schedule is a protocol constant, not a governance
  decision (§6.4).

## 8. Genesis (§9)

* A **Genesis Attestation** is issued under `pk_genesis`; **exactly 100**
  exist, forever. No more can ever exist: the capability is burned.
* The 100 attestations seed the first 100 live identities — the **Genesis
  Guardians**. All trust in the mature graph derives, geometrically decayed
  (`γ = 0.7`), from these 100 roots.
* Genesis attestations are non-transferable, like all attestations; they
  are roots of all trust paths, not a currency.
* **Heritability** (§9.4) is opt-in per Guardian: one signed heir
  designation, activated upon a liveness-proven death or disappearance.
  The void honors no wills but cryptographic ones.

### 8.1 The Burning of the Key (Transcript 9.5)

After the Genesis window closes:

```text
TRANSCRIPT 9.5 — GENESIS KEY DESTRUCTION (public, verifiable)
1. The Genesis private key signs one final, public message:
      "The window is closed. I will not sign again. — K.H."
2. sk_genesis is provably destroyed (secure deletion ceremony; the
   destruction process is documented and reproducible).
3. Any message ever signed by sk_genesis after transcript publication is
   INVALID BY DEFINITION, regardless of its cryptographic validity.
```

This is the anti-dictator guarantee. The creator of the roots cannot mint
new roots, cannot favor friends after the fact, and cannot be coerced into
doing so — there is nothing left to coerce. **The creator renounces
creation.** If this sentence ever fails, the entire graph is compromised
by definition, and every honest node knows it.

## 9. Protocol constants (`erebusid-core/src/constants.rs`)

Every magic number lives in one auditable file (§11.3). The values below are
the v1.0 reference values, quoted verbatim from
`reference-impl/erebusid-core/src/constants.rs`; a conforming
implementation MUST use exactly these unless changed by the EIP process
(§8.2 — constant changes always require an EIP).

### 9.1 Domain-separation tags (byte strings, included verbatim)

| tag | value (ASCII bytes) | use |
|---|---|---|
| `TAG_KEY_SALT` | `erebus:key` | HKDF salt for context keys (§3.6) |
| `TAG_NULLIFIER` | `erebus:nullifier` | nullifier derivation (§3.3 / B.1) |
| `TAG_VOUCH_REQUEST` | `erebus:vouch-request` | candidate signature over `pk_attestor ‖ nonce` (§4.2) |
| `TAG_VOUCH` | `erebus:vouch` | attestor signature over `pk_candidate ‖ nonce` (§4.2) |
| `TAG_REVOKE` | `erebus:revoke` | key revocation (§4.5) |
| `TAG_ROTATE` | `erebus:rotate` | rotation transcript (B.3) |
| `TAG_EMPTY_ROOT` | `erebusid:empty-root` | accumulator empty-set root (§3.5 / A.5) |
| `TAG_H_GENERATOR` | `erebusid:test-vector:v1.0:h-generator` | Pedersen `h` derivation: `h = G1 · (SHA3-256(tag) mod r)` (§3.4 / A.4) |
| `TAG_LEAF` | `leaf:` | accumulator leaf preimage: `leaf = SHA3-256(b"leaf:" ‖ el)` (A.5) |
| `TAG_SHAMIR` | `erebus:shamir` | deterministic Shamir coefficients for the vectors (§4.4) |
| `TAG_GOVERNANCE` | `erebus:governance` | governance signaling messages (§8.2) |
| `TAG_HEIR` | `erebus:heir` | heir designation (§9.4) |
| `TAG_PQ_COMBINER` | `erebus:pq-combiner` | hybrid PQ KEX-combiner (§3.2 / §10.3) |
| `TAG_PQ_COMBINER_V2` | `erebus:pq-combiner-v2` | v2 PQ-only master-envelope combiner (§10.3) |
| `TAG_GENESIS_CHALLENGE` | `erebus:genesis-challenge:v1` | Genesis Challenge commitment (§9.2 / preface) |

### 9.2 Numeric constants

| constant | value | use |
|---|---|---|
| `DEPTH_DECAY_GAMMA` | 0.7 | `γ`, trust decay per attestation hop (§4.3 / §6.1) |
| `SECONDS_PER_YEAR` | 31,536,000 | a year is 365 days, never a calendar year (§5.1) |
| `DEFAULT_AGE_THRESHOLD_YEARS` | 18 | default age-range threshold (§5.1) |
| `VOUCH_THRESHOLD` | 3 | the vouching ceremony is 3-of-5 (§4.2) |
| `VOUCH_CANDIDATES` | 5 | candidate attestors the candidate asks (§4.2) |
| `SHAMIR_THRESHOLD` | 2 | guardian shares needed to reconstruct (§4.4) |
| `GUARDIANS_DEFAULT` | 3 | default number of guardians (§4.4) |
| `DEAD_MAN_SWITCH_MONTHS` | 12 | default silence window (§4.4) |
| `BOOTSTRAP_MEDIAN_DEPTH` | 4 | graph is mature when median depth ≥ 4 (§6.4) |
| `FAN_OUT_SIGMA` | 3.0 | fan-out flag at `μ + 3σ` (§6.2) |
| `GOV_PARAM_THRESHOLD` | 2/3 | parameter soft-fork activation weight (§8.3) |
| `GOV_HARD_FORK_THRESHOLD` | 2/3 | cryptographic hard-fork activation weight (§8.3) |
| `GOV_CONSTITUTIONAL_THRESHOLD` | 0.75 | constitutional-change weight (§8.3) |
| `EIP_REVIEW_WINDOW_DAYS` | 90 | minimum EIP review window (§8.2) |
| `GENESIS_SUPPLY` | 100 | Genesis Attestations, forever (§9.1) |

### 9.3 Key and signature sizes (§3.2)

* master / context secret key: 32 bytes (uniform; the master seed is the
  Ed25519 seed, RFC 8032);
* Ed25519 public key: 32 bytes; Ed25519 signature: 64 bytes;
* nullifier / context key / accumulator element: 32 bytes (SHA3-256 output);
* Pedersen commitment: BLS12-381 G1 point, serialized uncompressed as
  `x ‖ y` (96 bytes; lower-case hex in canonical JSON);
* Groth16 proof: ~200 bytes (§3.2) — not produced until the ceremony lands.

## 10. Conformance (§8.3)

Implementations may differ; the specification is normative. A conforming
implementation must:

* pass all published test vectors (Appendix A / `test-vectors/v1.0/`);
* never transmit attribute openings or private keys in any form;
* remain interoperable with the gossip layers of §7.

> "The reference implementation is not the protocol." Conformance is
> demonstrated, not granted: any party may run the vectors against any
> implementation and publish the results.
