# ErebusID — Post-Quantum Migration v2→v3 (§10.3)

Coverage document for the reference implementation of the v2 and v3 eras
("CRQC credible", then "PQ-only"): what is implemented behind the `v2-pq` and
`v3-pq` cargo features, the EIP process for transition circuits, rotation
without re-vouching (§4.4), the PQ-native v3 suite, and the verifiability of
old proofs under frozen circuits (§10.4).

---

## 1. The v2 era: what is now implemented

The migration table of §10.3 defines the v2 era as the moment a
cryptographically relevant quantum computer (CRQC) becomes *credible* — not
yet real, but likely enough that the migration must precede the threat. From
that point on:

**Signatures: ML-DSA-65 (FIPS 204).** The reference implementation integrates
the published RustCrypto crate `ml-dsa` 0.1 (exact version 0.1.3), behind the
`v2-pq` cargo feature of `erebusid-core` (outside the feature, the `v2`
module does not exist — the same fail-closed pattern as v1 `ml-kem`: no v2
function is simulated). Sizes at the ML-DSA-65 parameters, verified by tests
against the crate:

| Object | Size |
|---|---|
| Verification key (`pkEncode`) | 1952 bytes |
| Secret key (`skEncode`, FIPS 204 §5.3) | 4032 bytes |
| Signature | 3309 bytes |

Exposed API (`erebusid-core/src/v2.rs`): `mldsa65_keypair` (32-byte CSPRNG
seed → `ML-DSA.KeyGen_internal`), `mldsa65_sign` (deterministic variant,
empty context — domain separation is carried by the transcript tags, e.g.
`b"erebus:rotate"`), `mldsa65_verify` (fail-closed on malformed key or
signature). Honest note: the crate prefers carrying the secret key as a
32-byte seed and deprecates `skEncode`/`skDecode`; ErebusID keeps the FIPS
204 4032-byte form for its escrow contract (same out-of-band channel as the
guardian shares §4.4), and only accepts keys produced by its own keygen.

**Master envelope: PQ-only.** The v1 combination
(`SHA3-256(kem_ss ‖ SHA3-256(pk_master) ‖ "erebus:pq-combiner")`) had a
"classical" leg derived from the Ed25519 master key. In v2, that leg is
**replaced**: the new combiner is

```
combined = SHA3-256(kem_ss ‖ SHA3-256(vk_mldsa) ‖ "erebus:pq-combiner-v2")
```

with the domain constant `TAG_PQ_COMBINER_V2` (`constants.rs`). The KEM
encryption remains ML-KEM-768 (FIPS 203, crate `pqc_kyber` — the `v2-pq`
feature implies `ml-kem`, because what changes in v2 is not the KEM but the
binding leg). `envelope_v2_pq_only(vk_mldsa, ek_mlkem, rng)` encapsulates to
the holder's ML-KEM-768 `ek`, serializes the blob `{ version: 2, ek, ct,
nonce }` (explicit version discriminant) and returns the combined key;
`open_envelope_v2(vk_mldsa, ct, kem_sk)` re-derives it from the escrowed
material (ML-KEM secret key out-of-band §4.4 + ML-DSA `vk`). A wrong `vk` or
wrong KEM key produces a different key — failure by divergence, never a
false success. No Ed25519 leg remains: per §10.3 ("master envelope becomes
PQ-only"), no classical trust is kept in the envelope once a CRQC is
credible.

**Rotation in v2.** See §3 below: same transcripts, new signature leg.

## 2. Transition circuits: the EIP process (§8)

The move of the v2 ZK layer cannot be a centralized decision: it goes
through the §8 governance process, with no central authority.

**Proposal → review → vote flow.**

1. **Draft** — an EIP of class `CryptographicHardFork` (§8.2) describes the
   transition circuit: new constraints, new mandatory artifacts (security
   write-up + reproducible test vectors, a requirement already encoded in
   `governance::SignalClass::CryptographicHardFork`).
2. **Review** — a discussion window of at least **90 days**
   (`EIP_REVIEW_WINDOW_DAYS = 90`): objections on substance, public
   verification of the vectors, audit of the circuit.
3. **Vote** — activation at a majority of **≥ 2/3 of the measured live
   weight** (W, §6.1; `GOV_HARD_FORK_THRESHOLD = 2/3`), via signals signed
   by the context keys (`TAG_GOVERNANCE`) — the vote deanonymizes no one
   (§8.2). A change to the constitution itself would require 3/4 plus two
   consecutive epochs (`GOV_CONSTITUTIONAL_THRESHOLD`).

**Circuit freezing ceremony.** Once activated, the circuit is **frozen**:
its logic no longer evolves, and its trusted-setup transcript is published in
full (§10.4, "Ceremony transparency"). Freezing is what keeps the old
verifiable: a circuit that silently changed would retroactively invalidate
trust in past proofs. The ceremony produces a public, reproducible
transcript; the reference implements freezing as EIP state
(`EipStatus::Activated` + published artifacts), not as an informal promise.

**Why this process for the migration.** The v1→v2 migration is precisely a
cryptographic hard fork: new primitives (ML-DSA-65), new transition circuits
(prove under v1, attest under v2). §10.3 requires that it involve **no
central authority**: holders rotate to PQ keys, attestors re-attest under PQ
keys, the graph heals itself. Identities that never rotate simply expire in
the revocation accumulator once their classical signatures are no longer
approved — "an honorable death, planned decades in advance".

## 3. Rotation without re-vouching (§4.4 + §10.3)

The key sentence of §10.3: "**Rotation carries all live identities without
re-vouching**". This is already the semantics of Algorithm 4.4, implemented
in `rotation.rs`:

1. the rotation transcript `Rot` moves the identity from `pk_old` to
   `pk_new` (mutual co-signature over `counterparty_pk ‖ ts ‖
   "erebus:rotate"`, Appendix B.3);
2. the old key enters the revocation accumulator (§3.5);
3. attribute commitments are re-blinded to `pk_new` via a re-randomization
   proof (the ZK step remains a circuit integration point, fail-closed:
   `CircuitUnavailable` until the ceremony has taken place);
4. the context nullifier set is transferred by a ZK proof that old and new
   key belong to the same transcript — anti-Sybil uniqueness survives
   rotation;
5. **attestations travel with the identity**: the graph is not re-voted,
   vouchings remain attached to the subject of the rotation.

What v2 adds is exactly the **PQ signature leg**, without duplicating the
mechanics: `sign_rotation_transcript_v2(sk_mldsa, transcript_bytes)` and
`verify_rotation_transcript_v2(vk, transcript, sig)` sign the **same
transcript shape** (the B.3 message produced by `rotation::rotation_message`:
`counterparty_pk ‖ ts_be ‖ "erebus:rotate"`) with ML-DSA-65 instead of
Ed25519. No new transcript format is introduced; the Ed25519 legs of
`rotation.rs` remain intact — v2 is only a signature-algorithm swap over the
same bytes.

## 4. The v3 suite: PQ-only — now implemented (feature `v3-pq`)

The v3 row of §10.3 — "**PQ-only suite** / **PQ-native SNARKs (e.g.,
lattice-based)** / old proofs remain verifiable via frozen circuits" — is now
implemented in `erebusid-core/src/v3.rs`, behind the `v3-pq` cargo feature
(which implies `v2-pq`: the PQ-only suite builds on the v2 signing material,
ML-DSA-65 included). Outside the feature, the `v3` module does not exist —
the same fail-closed pattern as `v2-pq`: no v3 function is simulated.

### 4.1 SLH-DSA-SHA2-128s: the hash-based fallback leg (FIPS 205)

The v3 suite is **PQ-only**: no classical signature is approved any longer.
It therefore carries **both** published NIST PQ signature standards, each in
its role:

- **ML-DSA-65** (FIPS 204, module `v2`) — lattice-based, fast, 3309-byte
  signatures: the *operational* leg;
- **SLH-DSA-SHA2-128s** (FIPS 205, RustCrypto crate `slh-dsa` 0.2, exact
  version 0.2.0) — **stateless** hash-based, the most **conservative** PQ
  signature that exists: its security reduces to preimage resistance of a
  hash function, with **no structured-lattice assumption** a future
  cryptanalytic breakthrough could attack. The price is size and signing
  speed — exactly what one accepts for a *fallback* leg.

The chosen parameter set is SHA2-**128s** ("small"): the smallest signature
FIPS 205 offers, at the cost of signing time — the right trade-off for
identity signatures signed once and verified often. Sizes verified by tests
against the crate (`n = 16`):

| Object | Size |
|---|---|
| Verification key (`pk_seed ‖ pk_root`) | 32 bytes |
| Secret key (`sk_seed ‖ sk_prf ‖ pk`) | 64 bytes |
| Signature | 7856 bytes |

API (`erebusid-core/src/v3.rs`): `slhdsa128s_keypair` (CSPRNG →
`slh_keygen`), `slhdsa128s_sign` (deterministic variant, empty context — the
same domain-separation convention as the v2 ML-DSA leg), `slhdsa128s_verify`
(fail-closed on malformed key or signature). Technical note: the published
crate speaks the `rand_core` 0.10 interface (`TryRng`/`CryptoRng`) while the
workspace standardizes `rand_core` 0.6; a pure delegation adapter
(`RngBridge`, three methods, no entropy of its own) keeps the public v3 API
on the same `RngCore + CryptoRng` signature as the v2 module.

### 4.2 The frozen-circuit registry (§10.4) — implemented, append-only

The promise "**old proofs remain verifiable via frozen circuits**" is now
code: `FrozenCircuitRegistry` (append-only), its records
`FrozenCircuit { id, version, source_commitment, ceremony_transcript_hash,
frozen_at_epoch }` and the `CircuitVerifier` dispatch trait. See §5 below.

### 4.3 PQ-native SNARKs: integration point, fail-closed (honest status)

The ZK layer of the v3 row ("PQ-native SNARKs, e.g., lattice-based") **does
not yet exist**: no published, audited, reproducible crate provides a
production-ready lattice-based SNARK in pure Rust today, and inventing one
would violate the project's discipline ("nothing is invented"). The
`pq_native_snark` slot is therefore reserved in the registry with the
`PqNativeSnarkVerifier`, whose `verify_checked` fails closed with the
documented new variant `ErebusIdError::PqSnarkUnavailable` (CLI exit code 4,
same class as `CircuitUnavailable` and `PqEnvelopeUnavailable`). The
registry will accept the real verifier the day a credible crate is published
(new `version` of the slot); until then, no PQ-native "proof" ever verifies —
and every v1-era proof remains verifiable under its own frozen slot. The
natural entry path will be a `CryptographicHardFork` EIP through the same
process as §2 above — with its security write-up and test vectors.

## 5. Verifiability of old proofs: frozen circuits (§10.4)

The migration must never make the past unverifiable — otherwise proof
continuity would become a retroactive power. §10.4 fixes the rule and the
reference carries it:

- **every trusted-setup transcript is published**; the reference verifier
  accepts proofs under **any ceremony transcript validated by the
  community**, not only the project's own;
- in v2/v3, the v1 Groth16/BLS12-381 proofs remain verifiable under their
  **frozen** circuits and published transcript: "old proofs remain
  verifiable via frozen circuits" (§10.3);
- operational consequence: verifiers embed a table of frozen circuits
  `(circuit, transcript)` — each identifiable by the EIP that activated it
  and by the ceremony that initialized it — and verification of an old proof
  happens under the proof's own era circuit, never rewriting history;
- §4.4 rotation preserves identity continuity across eras: an identity that
  rotated to ML-DSA-65 is still the same identity for the graph
  (attestations carried, nullifiers transferred), so old and new proofs
  describe the same entity over different circuits.

**What is now implemented** (`erebusid-core/src/v3.rs`, feature `v3-pq`):
the table above is the `FrozenCircuitRegistry`, with the following
properties, tested:

- **Append-only by construction.** `freeze(...)` is the only mutation;
  there is **no removal API** — a removed frozen circuit would "orphan" the
  old proofs referencing it, which §10.4 forbids. Re-freezing an existing
  `(id, version)` pair is refused (`ErebusIdError::Usage`): a circuit
  modification or a new ceremony freezes a **new version**, never
  overwriting the old one.
- **Source commitment.** Each record carries
  `source_commitment = SHA3-256(circuit source)` (function
  `source_commitment_of`) — what the community checks against the published
  transcript.
- **Ceremony transcript binding.** When the record carries a
  `ceremony_transcript_hash`, `verify_under(id, version, proof,
  public_inputs)` only accepts proofs produced under THAT
  community-validated transcript: the wire format is
  `transcript_hash (32 bytes) ‖ proof body`, and a proof carrying any other
  prefix (or too short to carry it) is rejected with
  `ErebusIdError::ProofFailure`. The multi-ceremony acceptance of §10.4 is
  expressed by freezing **one version per validated transcript**: the
  reference verifier accepts proofs under any transcript the community has
  validated, not only the project's own.
- **Slot dispatch.** `verify_under` delegates to the slot's
  `CircuitVerifier` via `verify_checked` (fail-closed: malformed input →
  `false`; slot without a real verifier → documented integration error). Two
  demonstration slots are provided: the v1 era slot (`Ed25519V1SlotVerifier`
  — until the §9.5 ceremony, the slot's "proof" is a 64-byte Ed25519
  signature over the public inputs; a documented stand-in, with no claim of
  Groth16 soundness) and the `pq_native_snark` slot
  (`PqNativeSnarkVerifier`, §4.3 above), which fails firmly with
  `PqSnarkUnavailable`.

---

*Implementation: `erebusid-core/src/v2.rs` (feature `v2-pq`),
`erebusid-core/src/v3.rs` (feature `v3-pq`), constants `TAG_PQ_COMBINER_V2`
in `constants.rs`, variant `ErebusIdError::PqSnarkUnavailable` in `error.rs`
(CLI classification `erebusid-cli/src/main.rs::classify`), tests in the
modules — `cargo test --release -p erebusid-core --features v3-pq`.*
