# EREBUSID: Sovereign Identity through Primordial Darkness

### A Protocol for Self-Sovereign Identity via Zero-Knowledge Proofs and Decentralized Web-of-Trust

**Specification, Security Analysis, and Reference Implementation**

---

**Author:** Kaito Hoshikawa — 星川 海斗
**Contact:** kaitohoshikawa@proton.me
**PGP:** 0xCD985DCA1BE9B8E5E34B95921A7A34819758FC8C (kaitohoshikawa@proton.me)
*(Ed25519, primary key; encryption subkey Curve25519 0xF1A39715463D066038B0024040BB0D935AC389A8)*
**Repository:** github.com/erebusid/erebusid
**Version:** 1.0 — *[publication date: December 25, 2026]*
**License:** CC BY 4.0 (this document) / Apache 2.0 (reference code)

---

## Abstract

Current identity architectures concentrate risk in centralized databases, creating single points of failure for surveillance and breach. Every leak — Equifax, Aadhaar, the endless conveyor of platform compromises — is not an accident but the inevitable product of a design that stores what it should never possess. ErebusID proposes a protocol where identity is not stored but proven. Using zero-knowledge proofs, commitment schemes, and a decentralized web-of-trust rooted in cryptographic darkness, ErebusID enables proofs of personhood, age, uniqueness, and non-revocation without revealing underlying personal data or requiring trusted servers. Identity exists only in the void between proofs. No database. No registry. No king.

### The Genesis Challenge — a puzzle in this preface

The roots of the ErebusID web-of-trust are not granted. They are earned.

Hidden in the preface you are reading is a single commitment:

```
TAG:         erebus:genesis-challenge:v1
COMMITMENT:  9d901e77cd970c292b07a2361ba8ddaf7a8f2d3a2c490193b9caf1a4f4f975c6
```

`COMMITMENT = SHA3-256("erebus:genesis-challenge:v1" ‖ preimage_be_u64)` for one secret
integer `preimage ∈ [0, 2^40)` — a search space of ~1.1e12 candidates. A GPU at
~1 GH/s sweeps it in roughly 20 minutes; a single CPU core needs one to two days.
That asymmetry is the point: **competence is the filter** (§9.2, mechanism 1).
The preimage has been destroyed. It exists nowhere — not in any file, log or
person — and the creator does not need it: verification is public via the
commitment alone.

**Rules.**

1. A submission is the triple `(solver_pk, preimage, nonce)`, where `solver_pk`
   is the Ed25519 public key of a candidate identity and
   `proof_hash = SHA3-256(COMMITMENT ‖ solver_pk ‖ preimage_be_u64 ‖ nonce_be_u64)`
   must have at least `POW_BITS` leading zero bits (the proof-of-work binding;
   `POW_BITS` is fixed in the genesis record). The PoW binds the proof to the
   solver key, so the attribution order cannot be forged after the fact.
2. A submission is **valid** iff `SHA3-256("erebus:genesis-challenge:v1" ‖
   preimage_be_u64) = COMMITMENT` and the PoW target is met.
3. The **first 100 valid proofs, in order of solution proof** (arrival order),
   each receive one Genesis Attestation — one per solver key; duplicates are
   refused. The 101st valid proof is refused: exactly 100 roots exist, forever.
4. The ordered registry `(rank, solver_pk)` — rank 1 to 100 — is published
   with the genesis record and is reproducible by anyone re-running the
   reference verifier over the public submissions.
5. The challenge closes when the **Genesis window closes**; thereafter the
   Genesis private key signs its farewell and is provably destroyed (§9.5,
   the burning of the key). No authority — including this document's author —
   can mint a 101st root, favor a friend after the fact, or be coerced into
   doing so: there is nothing left to coerce.

**Table of Contents**

1. Identity without Substance *(philosophical foundation)*
2. Threat Model
3. Cryptographic Preliminaries
4. The Identity Protocol
5. Attribute Proofs via Zero-Knowledge
6. Web-of-Trust and Anti-Sybil Defense
7. Network Architecture
8. Governance of Darkness
9. Genesis Attestations
10. Security Analysis
11. Reference Implementation
12. On Communication with the Author
13. Appendix A: Test Vectors *(placeholder)*
14. Appendix B: Reference Pseudocode
15. Appendix C: References

---

# 1. Identity without Substance

*The philosophical foundation of ErebusID.*

## 1.1 The Cathedral of Exposure

For thirty years, we have built digital identity as a cathedral of exposure. Every interaction requires revelation: to prove you are human, you show your face; to prove you are adult, you bare your birthdate; to prove you are trustworthy, you surrender your history. We have constructed systems — databases, registries, social networks — that function as panopticons, not because their architects intended surveillance, but because concentration attracts observation. The Equifax breach, the Aadhaar leaks, the perpetual scandals of Facebook: these are not accidents. They are the inevitable result of storing what should never have been possessed.

The modern identity system is a contradiction. It claims to verify, yet it exposes. It claims to protect, yet it centralizes risk until the target becomes irresistible. We have confused *authentication* — proving what you are — with *identification* — revealing who you are. This confusion is not semantic; it is architectural. It has shaped every login screen, every KYC form, every database schema. We have built our digital lives on the assumption that to exist is to be recorded.

This assumption is false. It is also dangerous.

## 1.2 The Cryptographic Darkness

In Greek cosmogony, Erebus was not merely darkness. He was the primordial void between the Earth and the Underworld — the space where forms exist without substance, where entities pass without being fully seen. This is the precise geometry of zero-knowledge cryptography: the demonstration of truth without the transmission of data.

ErebusID emerges from this void. It proposes that identity is not a record to be stored, but a proof to be generated. The protocol does not ask *"Who are you?"* It asks *"Can you demonstrate the necessary properties?"* The distinction is absolute. In the ErebusID architecture, there exists no database of users, no registry of names, no server holding secrets. There is only mathematics — commitments, nullifiers, and proofs — executed in the darkness between participants.

We reject the premise that trust requires transparency. We reject that verification requires exposure. The cryptographic primitive known as the zero-knowledge proof allows one party to convince another that a statement is true without revealing any information beyond the validity of the statement itself. When you prove your age with ErebusID, you do not reveal your birthdate. You reveal a mathematical certainty: that some committed civil date falls no later than a boundary the verifier computes from its own calendar — today minus eighteen years. The number remains sealed in the void. The truth emerges from it.

## 1.3 The Nullifier: A Shadow of Self

Central to ErebusID is the concept of the nullifier — not a name, not a key, but a deterministic shadow. Each participant generates from their private key a unique value for each context: one nullifier for voting, another for social networks, another for financial compliance. These values are unlinkable. They reveal nothing of the underlying identity, yet they prevent duplication. If you attempt to vote twice with the same nullifier, the system rejects the shadow without ever needing to know your name.

This is the anti-Sybil mechanism of the void. Traditional systems prevent duplicate identities by hoarding personal data — biometrics, phone numbers, government IDs — creating honeypots of vulnerability. ErebusID prevents duplicates through cryptography alone. The nullifier is a proof of uniqueness that contains no unique information. It is a signature written in disappearing ink, valid once, untraceable forever.

## 1.4 The Web of Shadows

How does one enter the void? Not through a corporation, not through a state, but through a web of shadows. ErebusID replaces institutional trust with cryptographic vouching. To mint an identity, you must receive attestations from existing participants — three signatures on your public key, each signer verifying your humanity without learning your name. This is the web-of-trust: not a hierarchy, but a mesh of mutual recognition existing only in the present moment of attestation.

The web-of-trust is often dismissed as unscalable. We argue that it is the only mechanism compatible with human dignity. When a bank vouches for you, you become the bank's property. When the state vouches for you, you become the subject of the state. When three humans vouch for you, knowing nothing but your existence, you remain sovereign. The web does not record who you are. It records only that you were recognized as real.

## 1.5 Identity as Event, Not Entity

ErebusID treats identity not as an entity stored in a file, but as an event — a cryptographic act performed in real time. When you authenticate, you generate a proof. When you sign, you produce a nullifier. When you revoke, you update an accumulator. There is no "account" to hack, because there is no account. There is only the capacity to prove, held exclusively by the holder of the private key.

This is the return to the original promise of the Internet: the ability to interact without physical constraint, now augmented with the ability to interact without informational constraint. You are not a row in a database. You are a ghost in the protocol, real only when you choose to manifest, invisible when you choose to vanish.

## 1.6 The Sovereignty of the Void

We do not propose ErebusID as a product. We propose it as a correction. The current trajectory of digital identity leads to universal surveillance, whether corporate or governmental. The only alternative is a protocol that makes surveillance technically impossible — not illegal, not regulated, but *impossible*.

ErebusID is designed to be unownable. No foundation controls it. No token enriches its creators. No company maintains it. It is a specification, a mathematical construct, a void that belongs to no one because it contains nothing. Like the Internet Protocol or the Bitcoin consensus rules, it functions because participants agree on the rules, not because they trust the rulers.

In the void of Erebus, you are not a user. You are not a customer. You are not a subject. You are a sovereign entity, proving what is necessary, revealing what is chosen, and existing only in the act of proof.

**Welcome to the darkness.**

— *Kaito Hoshikawa, First of the Void*

---

# 2. Threat Model

A protocol that promises darkness must first define the light it resists. This section specifies the adversaries ErebusID is designed to withstand, the assumptions under which its guarantees hold, and — equally important — the guarantees it explicitly does **not** provide.

## 2.1 Adversary Classes

**A1 — Passive Mass Surveillant.**
An actor (state or corporate) that records all network traffic and stores it indefinitely, with the intent of decrypting it later ("store now, decrypt later"). Capabilities: full network observation, historical traffic analysis, unlimited storage. Target: the *content* of proofs and the *metadata* of interactions.

**A2 — Active Network Adversary.**
An actor that controls or manipulates network infrastructure: ISPs, DNS resolvers, national firewalls. Capabilities: traffic injection, BGP hijacking, deep packet inspection (DPI), selective blocking, Sybil node deployment in the discovery layer.

**A3 — Colluding Identity Farmers.**
An actor that seeks to mint many fake identities at scale — botnets, farms, or corrupt groups of real users paid to vouch for machines. Goal: poison the web-of-trust and defeat uniqueness.

**A4 — Malicious Attester.**
A web-of-trust participant who vouches for bots, or who attempts to de-anonymize those it vouches for (e.g., by watermarking attestations to trace them).

**A5 — Quantum Adversary (Future).**
An actor possessing a cryptographically relevant quantum computer (CRQC). Capabilities: breaks ECDLP (thus Ed25519, BLS12-381, X25519) via Shor's algorithm; reduces symmetric security via Grover (effective halving of security bits).

## 2.2 Security Assumptions

**S1 — Cryptographic hardness.** The discrete logarithm problem over the chosen curves, the security of SHA3/Poseidon as hash functions, and the soundness of the zk-SNARK construction hold as currently believed.

**S2 — Honest minority in the web-of-trust.** During bootstrap, at least the threshold of attesters required for entry (3) are honest in the sense that they vouch only for real, distinct humans. Trust is not absolute; it is statistical and decaying (§6).

**S3 — Endpoint security is out of scope.** If a user's device is compromised, their private key is compromised. No protocol protects a stolen key. Mitigations (compartmentalization, rotation, social recovery) exist but are not guarantees (§2.4).

**S4 — Liveness of distributed storage.** Public data (revocation accumulator roots, protocol parameters) is replicated across IPFS/Arweave and community mirrors such that at least one honest replica is always retrievable.

## 2.3 Goals (What ErebusID Guarantees)

| # | Guarantee | Against |
|---|-----------|---------|
| G1 | **Unlinkability** — nullifiers from the same identity in different contexts cannot be linked | A1, A4 |
| G2 | **Uniqueness** — one human cannot hold two live identities in the same context | A3 |
| G3 | **Selective disclosure** — only the proven attribute is revealed; nothing else | A1, A4 |
| G4 | **Non-correlation of attestations** — an attester cannot trace or watermark its attestations | A4 |
| G5 | **Censorship resistance** — the protocol functions without any central service | A2 |
| G6 | **Forward secrecy of identity** — rotation and revocation do not expose historical proofs | A1 |

## 2.4 Non-Goals (What ErebusID Does Not Claim)

- **N1 — Perfect anonymity.** ErebusID is not Tor. It proves attributes; it does not anonymize network location by itself. It composes with anonymity networks but does not replace them.
- **N2 — Endpoint security.** A keylogger on your machine defeats everything. See S3.
- **N3 — Enforcement of real-world facts.** If three colluding humans vouch for a dog, ErebusID proves that three attestations exist — not that the holder is a good person. Cryptography does not replace judgment; it replaces *databases*.
- **N4 — Recovery of a lost key without guardians.** Sovereignty implies responsibility. Lose your key *and* your guardians, and you are a new human. This is a feature, not a bug: an identity that can be resurrected by anyone can be stolen by anyone.

---

# 3. Cryptographic Preliminaries

## 3.1 Notation

| Symbol | Meaning |
|--------|---------|
| `sk` | Private key (32 bytes, uniform) |
| `pk` | Public key derived from `sk` |
| `‖` | Concatenation |
| `H(x)` | SHA3-256 hash |
| `P(x)` | Poseidon hash (ZK-friendly, over the BLS12-381 scalar field) |
| `ZK{ stmt; w }` | Zero-knowledge proof of statement `stmt` with witness `w` |
| `Sign_sk(m)` | Signature of message `m` under `sk` |
| `C = Com(m; r)` | Pedersen commitment to message `m` with randomness `r` |

## 3.2 Primitive Suite

**Asymmetric signatures — Ed25519 (RFC 8032).**
Used for all public, social-layer signatures: attestations, messages, software releases. Chosen for compactness, speed, and mature implementations.

**Pairing-based curve — BLS12-381.**
Used for the ZK layer: zk-SNARK circuits over its scalar field `Fr`, Pedersen commitments in its groups `G1`/`G2`, and (optionally) BLS signatures for aggregated attestations. Chosen because it provides ~128 bits of security with the most mature proving-stack ecosystem (circom, arkworks).

**Hash functions.**
- `SHA3-256` for all classical, out-of-circuit hashing (nullifiers, transcripts, digests).
- `Poseidon` for all in-circuit hashing. SHA3 is not arithmetization-friendly; Poseidon minimizes circuit constraints.

**Zero-knowledge proofs — Groth16.**
Chosen for: constant-size proofs (~200 bytes), constant-time verification (3 pairings), and battle-tested tooling. Trusted ceremony parameters are generated via multi-party computation (MPC) with the standard "one honest participant" assumption; ceremony transcripts are published for verification. Upgrades (PLONK/Halo2, transparent setups) are specified via the EIP process (§8).

**Key encapsulation — hybrid post-quantum envelope (forward-looking).**
Long-lived keys (identity master keys) are protected by a hybrid scheme: classical Ed25519 alongside ML-KEM-768 (NIST FIPS 203) via a KEX-combiner, so that compromise of one primitive does not compromise the identity. See §10.3 for the migration path.

## 3.3 The Nullifier Scheme

The nullifier is the heart of ErebusID. For a private key `sk` and a context string `ctx` (e.g. `"erebus:voting:2027-fr"`):


<div class="figure">
<div class="fig-caption">Figure 3.3 — Deterministic nullifier derivation — one identity, unlinkable per-context shadows (§3.3)</div>

<div class="d-row">
<span class="d-box">sk<i><sub>master</sub></i><br><small>(32 bytes, §3.1)</small></span>
<span class="d-arrow">+</span>
<span class="d-box">context <i>ctx</i><br><small>(namespace, §8.2)</small></span>
<span class="d-arrow">&#8594;</span>
<span class="d-box d-strong">HKDF&#8209;SHA3&#8209;256<br><small>&quot;erebus:nullifier:&quot; &#8214; ctx &#8214; sk</small></span>
<span class="d-arrow">&#8594;</span>
<span class="d-box">nullifier <i>nk</i><br><small>(32 bytes)</small></span>
</div>
<div class="d-row">
<span class="d-box">registry check<br><small>SEEN &#8594; reject (double-spend) &nbsp;|&nbsp; unseen &#8594; accept</small></span>
<span class="d-arrow">&#8594;</span>
<span class="d-box">proof published<br><small>nk only &#8212; nothing else leaks (G1)</small></span>
</div>

</div>



```
nullifier(sk, ctx) = H( sk ‖ "erebus:nullifier" ‖ ctx )
```

Properties:

1. **Deterministic** — the same `(sk, ctx)` always yields the same nullifier. Uniqueness is enforced by public registries of *seen nullifiers* per context (§7.3), which store nothing but hashes.
2. **Unlinkable** — `nullifier(sk, ctx1)` and `nullifier(sk, ctx2)` are computationally independent.
3. **Unforgeable** — computing a valid nullifier without `sk` requires breaking SHA3 preimage resistance.
4. **Context-bound** — a nullifier from one context is void in another.

## 3.4 Commitments

Attribute values (birthdate, nationality set membership, etc.) are never transmitted. They are committed:

```
C = Com(m; r) = g^m · h^r   (Pedersen, in G1 of BLS12-381)
```

- **Binding** — `C` cannot be opened to two different messages.
- **Hiding** — `C` reveals nothing about `m`.
- All attribute commitments are computed at enrollment time by the identity holder; the protocol never learns the openings.

## 3.5 Cryptographic Accumulators

Revocation without a list. ErebusID maintains a public, dynamic accumulator `A` (a Merkle-Patricia accumulator over Poseidon, or an RSA universal accumulator — both supported; the reference implementation uses the Merkle variant for transparency).

- `add(x)` / `remove(x)` update `A` with a public witness update.
- A holder proves `ZK{ "x ∉ accumulated-set"; (x, path) }` — non-membership — in ~log(n) constraints.

**Consequence:** there is no CRL to steal, no revocation database to breach. The accumulator is a single public value replicated everywhere.

## 3.6 Key Hierarchy



<div class="figure">
<div class="fig-caption">Figure 3.6 — Key hierarchy — one master key, context keys that cannot be linked (§3.6)</div>

<div class="d-col">
<span class="d-box d-strong">sk<i><sub>master</sub></i> &nbsp;<small>(never leaves cold storage)</small></span>
<span class="d-arrow">&#8595;</span>
<div class="d-row">
<span class="d-box">Shamir 2&#8209;of&#8209;3<br><small>guardian shares g&#8321; g&#8322; g&#8323; (§4.4)</small></span>
<span class="d-box">HKDF per context<br><small>ck&nbsp;=&nbsp;H(sk,&nbsp;ctx)</small></span>
</div>
<span class="d-arrow">&#8595;</span>
<div class="d-row">
<span class="d-box">recovery of sk<br><small>any 2 shares</small></span>
<span class="d-box">sk<i><sub>ctx A</sub></i>, sk<i><sub>ctx B</sub></i> &#8230;<br><small>nullifiers nk(A) &#8868; nk(B) &nbsp;&#8212;&nbsp; unlinkable (G1)</small></span>
</div>
</div>

</div>


```
master key  sk_master          (offline, cold; protected by hybrid PQ envelope)
    │
    ├── context keys  sk_ctx    (derived: H(sk_master ‖ "erebus:key" ‖ ctx))
    │       └── nullifiers, per-context signatures
    ├── attestation key         (signs WoT operations)
    └── recovery shares         (split to guardians, §4.4)
```

Compromise of a context key never exposes the master. Compromise of the master triggers rotation (§4.4), not exfiltration of history.

---

# 4. The Identity Protocol

## 4.1 Enrollment

```
ALGORITHM 4.1 — IDENTITY GENERATION
1.  sk_master ← random(32)
2.  pk_master ← Ed25519_public(sk_master)
3.  pq_blob   ← HybridKEM_Encapsulate(pk_master)     // ML-KEM-768 envelope (§10.3)
4.  identity  ← { pk_master, pq_blob, version: 1 }
5.  sk_master is stored ONLY by the holder (cold storage, §11)
```

The identity object is public and contains nothing linkable. It is not registered anywhere central; it becomes meaningful only when attestations point to it.

## 4.2 The Vouching Ceremony

To activate an identity, the candidate collects a threshold of attestations. Default parameters: **3-of-5** — the candidate chooses 5 candidate attestors, at least 3 must sign.


<div class="figure">
<div class="fig-caption">Figure 4.2 — The vouching ceremony — 3 valid attestations of 5 requested candidates (§4.2)</div>

<div class="d-col">
<div class="d-row">
<span class="d-box">Candidate</span>
<span class="d-arrow">&#8594;</span>
<span class="d-box">request &quot;erebus:vouch&#8209;request&quot;<br><small>addressed to each attestor&#8217;s pk</small></span>
<span class="d-arrow">&#8594;</span>
<span class="d-box">5 attestors</span>
</div>
<span class="d-arrow">&#8595;</span>
<div class="d-row">
<span class="d-box">attestors sign<br><small>&quot;erebus:vouch&quot; over (subject pk, ctx)</small></span>
<span class="d-arrow">&#8594;</span>
<span class="d-box">Candidate verifies<br><small>all signatures</small></span>
</div>
<span class="d-arrow">&#8595;</span>
<div class="d-row">
<span class="d-box d-strong">&#8805; 3 valid attestations &#8214; identity LIVE<br><small>&lt; 3 &#8594; WeightBelowThreshold, nothing published</small></span>
</div>
</div>

</div>



```
ALGORITHM 4.2 — VOUCHING
Candidate:      nonce ← random(32)
                request_i = Sign_sk_candidate(pk_attestor_i ‖ nonce ‖ "erebus:vouch-request")
Attestor i:     verifies candidate is a real, distinct human (out-of-band, in person or by
                long-standing pseudonymous reputation)
                attestation_i = Sign_sk_attestor(pk_candidate ‖ nonce ‖ "erebus:vouch")
                attestation_i is published to the attestation DHT (§7.2)
```

**Binding** — each attestation commits to the candidate's public key and nonce; it cannot be replayed for another key or another identity.

**Non-transferability** — an attestation is valid for exactly one `(pk_candidate, nonce)`. Selling or lending an attestation is cryptographically meaningless.

**Privacy of the attestor** — attestors sign under their own context keys; nothing in the protocol links an attestor's attestation key to their master key except the attestor's own reveal.

## 4.3 Attestation Graph and Trust Decay

Attestations form a directed graph. The **weight** of an identity's entry is a function of:

- **Depth** — distance from the Genesis set (§9). Weight decays geometrically per hop: `w(d) = γ^d`, default `γ = 0.7`.
- **Diversity** — attestations from a single cluster (see §6.2) count with diminishing returns.

An identity activated with weight above the global threshold `T` is **live**. Below it, it is **pending** and may not mint context nullifiers except for the purpose of gathering more attestations.

## 4.4 Rotation and Social Recovery

Keys die. Identities should not.

```
ALGORITHM 4.4 — MASTER KEY ROTATION
1.  Holder chooses k guardians (default k = 3) at enrollment.
2.  sk_master is split into k shares: (s_1...s_k), any t ≤ k reconstruct (Shamir, t = 2).
    Shares are encrypted to guardians' attestation keys and delivered out-of-band.
3.  To rotate: holder (or guardians, if holder is dead/disappeared) co-sign a rotation
    transcript:  Rot = Sign_sk_old(pk_new) ‖ Sign_sk_new(pk_old) ‖ timestamp
4.  The transcript is published. The old key enters the revocation accumulator (§3.5);
    ALL attribute commitments are re-blinded to pk_new via a re-randomization proof.
5.  Uniqueness is preserved: the identity's *context nullifier set* is carried over by
    proving (in ZK) that the old and new keys belong to the same rotation transcript.
```

**Dead man's switch (optional, opt-in).** If an identity performs no liveness signature for a period the holder chooses (default 12 months), guardians may trigger rotation. This protects inheritances and dormant identities without any central custodian.

## 4.5 Revocation

Two forms, neither requiring a central list:

1. **Key revocation** — the holder publishes `Revoke = Sign_sk(pk ‖ "erebus:revoke" ‖ time)`; the key is added to the accumulator. All future proofs automatically fail (non-membership proofs become impossible).
2. **Attestation revocation** — an attestor may withdraw its attestation (same mechanism). If an identity's weight falls below `T`, it becomes pending. **Slashing** (§6.3) applies to attestors who vouched for Sybils.

---

# 5. Attribute Proofs via Zero-Knowledge

Attributes are never sent. They are proven. The reference circuits (circom; see §11) implement the following proofs over committed values.

## 5.1 Age Range Proof

*(As revised by EIP-0001, vectors-1.0.1. The v1.0 formulation compared Unix
epochs against `threshold · 31,536,000` seconds — a 365-day year that drifts
4–5 days over 18 years, and one that cannot represent pre-1970 birthdates
on unsigned arithmetic. The statement below is calendar-exact and reveals
nothing more.)*

**Statement:** `ZK{ "birthdateDays ≤ maxBirthdateDays"; (birthdateDays, opening) }`

```
Public inputs:  C_birth = Com(birthdateDays; r_b), maxBirthdateDays, birthBinding
Private inputs: birthdateDays, r_b
Constraints:    C_birth == Com(birthdateDays; r_b)
                birthdateDays ≤ maxBirthdateDays  (checked in-circuit, 32-bit, exact)
                valid === 1                        (the flag is constrained, not emitted)
```

Dates are **civil days since 1900-01-01** (Gregorian, always positive — no
negative epochs, no signed comparators). `maxBirthdateDays` is computed by
the **verifier** — its clock, its policy: today minus the threshold in civil
years, with a Feb 29 → Feb 28 clamp. The verifier never receives the
birthdate; that is the reason the boundary is a max-birthdate rather than an
absolute "18th birthday" timestamp.

The verifier learns one bit: *age ≥ threshold*. Not the birthdate, not the exact age, not the year.

## 5.2 Uniqueness Proof (Anti-Sybil)

> **Amended by EIP-0002 and EIP-0003 (operative).** The nullifier is
> `N = P(zkCtx, 111, ctxField)` with `zkCtx = P(idSecret, 777, ctxField)`
> and `idSecret = P(Fr(skMaster), 444)` — Poseidon, not the SHA3
> construction below (kept frozen for the v1.0 vectors). The proof binds
> `idCommit = P(idSecret, 555)` to the public identity-registry root
> (Semaphore-style membership) — the binding that makes uniqueness
> meaningful against an enrolled identity rather than an unbound secret —
> and the session tag is the scoped, non-enumerable
> `P(idSecret, P(verifierPk, nonce, 888))`.

**Statement:** `ZK{ "this identity has exactly one live entry in context ctx"; (sk, path) }`

```
Public inputs:  ctx, nullifier_registry_root, acc_root
Private inputs: sk, Merkle path of attestation set
Constraints:    nullifier == H(sk ‖ "erebus:nullifier" ‖ ctx)
                nullifier ∉ registry_root (non-membership: not already used)
                attestation-weight(sk) ≥ T (membership against WoT root)
```

This is the circuit that replaces CAPTCHAs, phone-number verification, and iris scans: proof of unique humanness with **zero** stored personal data.

## 5.3 Non-Membership Proof (Compliance Without Exposure)

**Statement:** `ZK{ "my sanctioned-set element is not in the current sanctions accumulator"; (x, path) }`

The holder's identity is hashed to a set element `x = P(pk)`. The sanctions issuer maintains a public accumulator `A_sanctions`. The holder proves non-membership. The verifier learns: *not sanctioned*. The issuer learns: nothing.

**KYC-Light composition:** a single proof bundle can assert `(age ≥ 18) ∧ (not sanctioned) ∧ (unique in ctx)` — the entire compliance surface of a bank — with no database on the bank's side holding anything but three verification results.

## 5.4 Selective Disclosure and Composite Proofs

Attributes are committed per-field at enrollment: `C_i = Com(m_i; r_i)`. Circuits support:

- **Granular reveal** — prove a statement about `m_2` while `m_1...m_n` stay sealed.
- **Boolean composition** — `(age ≥ 18 ∧ citizen(EU)) ∨ license(category B)`.
- **Threshold reveal** — a ciphertext under an `(n,t)` threshold key (e.g. 3-of-5 auditors) embedded in the proof; only collusion of `t` auditors opens it.
- **Binding** — every proof is bound to a verifier-supplied nonce/session, defeating replay.

## 5.5 The Ghost Mode

> **Amended by EIP-0002 and EIP-0003 (operative).** The bundle covers
> FIVE assurances — live enrolled identity (identity-registry membership
> under `idRoot`) ∧ unique ∧ of legal age ∧ not revoked ∧ not sanctioned
> — and every sub-statement derives from the ONE identity secret
> `idSecret` (revocation leaf `P(idCommit, 333)`, sanctions element
> `P(idCommit, 111)`): the EIP-0002 build's unrelated `skCtx`/`pkMaster`
> secrets allowed a revoked identity to dodge the tree with a fresh key,
> and its `sessionTag = P(pkMaster, nonce)` was enumerable from the
> public WoT key set. Both flaws are closed; validity remains FORCED
> (no `valid` output, EIP-0001 §2).

The flagship composition. A single proof bundle asserting, simultaneously:

> "I am human. I am unique in this context. I am of legal age."

...while revealing **neither** exact age, **nor** gender, **nor** nationality, **nor** history, **nor** linking information across sessions. One proof, three assurances, zero data. This is the anti-honeypot: even a total breach of the verifier yields nothing, because nothing was stored.

## 5.6 Circuit Inventory (reference implementation)

```
circuits/
├── age_proof.circom          // §5.1
├── uniqueness.circom         // §5.2
├── non_revocation.circom     // §3.5 / §4.5
├── non_membership.circom     // §5.3
├── composite_basic.circom    // (age ∧ unique ∧ non-revoked)
└── ghost_mode.circom         // §5.5 — the flagship bundle
```

All circuits are deterministic builds from published source; verification keys and ceremony transcripts are committed in `test-vectors/v1.0/`.

---

# 6. Web-of-Trust and Anti-Sybil Defense

The web-of-trust is ErebusID's immune system. This section specifies how it detects and expels parasites.

## 6.1 Trust Propagation

Let `G = (V, E)` be the attestation graph. The live-weight of an identity `v` is:

```
W(v) = Σ over attestation paths p: v₀ → ... → v   of   Π over hops  γ   ·   δ(cluster)
```

where `v₀` ranges over Genesis Attestations (§9), `γ = 0.7` is the depth-decay, and `δ(cluster)` penalizes attestations whose attestors are themselves densely interconnected (see 6.2). Computing `W` requires only public data — anyone can audit the graph; no private information is exposed in the process, because the graph contains only keys and signatures.

## 6.2 Collusion and Cluster Detection

Colluding identity farmers produce a telltale signature: a dense subgraph where the same set of attestors vouches for an anomalous number of fresh identities.

**Heuristic defenses (implemented in the reference node):**

1. **Fan-out anomaly scoring** — an attestor whose attestation count exceeds `μ + 3σ` of the graph distribution is flagged; its marginal weight contribution is discounted automatically.
2. **SybilRank-style propagation** — trust is seeded at the Genesis set and propagated with the same decay used for weight; identities receiving trust through unusually short, unusually dense paths are demoted.
3. **Random audits** — any live identity may be challenged to re-prove liveness (a fresh uniqueness proof for a random context). Failure moves the identity to pending and **slashes** its attestors (6.3).

All detection is transparent: the scoring functions are deterministic and reproducible from public data. There is no moderation committee; there is mathematics.

## 6.3 Slashing (Social Stakes)

An attestor who vouched for a proven Sybil is penalized cryptographically:

- Its marginal trust contribution is halved network-wide (soft slash, first offense).
- Its attestation keys enter a **distrust accumulator** (hard slash, repeated or egregious offense): signatures from those keys no longer count toward `W` at all.

Crucially, slashing operates on *keys*, not identities: the underlying human may re-enter the graph through new attestations from untainted attestors. The system punishes behavior, not existence.

## 6.4 Bootstrap Discipline

Until the graph is mature (defined: median identity depth ≥ 4), the following restrictions hold:

- Genesis Guardians (§9) are the only attestors permitted at depth 1.
- Per-context nullifier registries accept proofs only from identities with `W ≥ T_genesis`, a stricter threshold than the steady-state `T`.
- The parameters relax automatically as the graph deepens; the relaxation schedule is part of the protocol constants, not a governance decision, to prevent capture of the bootstrap.

---

# 7. Network Architecture

ErebusID minimizes infrastructure by design. What little it needs is specified here.

## 7.1 Design Principles

1. **No central service.** Every component has at least one viable non-centralized implementation.
2. **Store proofs, not people.** Public infrastructure holds only hashes, roots, and accumulators.
3. **Censorship is a routing problem, not a permission problem.** The protocol assumes hostile networks and routes around them.

## 7.2 Discovery Layer

- **Attestation DHT.** A Kademlia DHT (identical to the standard, with ErebusID-specific record types) maps `pk → attestation records`. Any node may join; bootstrap via community-run seed nodes whose addresses are hard-coded into the reference client and mirrored in the source repository (removing any single seed is a commit away).
- **No registration.** Running a node requires no account, no token, no permission.

## 7.3 Nullifier Registries

Each context defines a nullifier registry: a publicly replicated, append-only set of seen nullifiers, implemented as a Merkle tree with published roots. Properties:

- Registries contain **only nullifiers** — 32-byte values that reveal nothing.
- Double-entry is detected by non-membership proof failure (§5.2).
- Registry roots are gossiped between nodes; conflicting roots are a detectable equivocation and a slashable offense for the node operator.

## 7.4 Censorship Resistance

- **Domain fronting and pluggable transports.** The reference client supports an obfs4-style transport layer; to a DPI observer, ErebusID traffic is indistinguishable from ordinary TLS to a popular service.
- **Replica-first storage.** Protocol parameters, accumulator states, and ceremony transcripts are pinned on IPFS and archived on Arweave. Any single mirror suffices; no mirror is authoritative.
- **Gossip, not hubs.** Node-to-node anti-entropy synchronization of registries and accumulator witnesses tolerates arbitrary network partitions and heal automatically.

## 7.5 What Runs Where

```
Holder device      — key storage, proof generation, signing. Nothing else.
Community nodes    — DHT, registry replication, accumulator witness updates.
Public ledgers     — IPFS/Arweave: parameters, ceremony transcripts, software releases.
Verifier           — verification only. NO database is required, by design.
```

---

# 8. Governance of Darkness

## 8.1 No King

ErebusID has no foundation, no company, no token, no CEO, and no benevolent dictator. It is a specification plus a reference implementation. It functions because participants agree on the rules, not because they trust the rulers. This is a deliberate constraint: any structure that *could* be captured eventually *will* be.

## 8.2 EIPs — ErebusID Improvement Proposals

Protocol evolution follows a fully public process:

1. **Draft** — any person (identified by key, not by name) publishes an EIP as a markdown document in the proposal repository.
2. **Review** — a discussion window (minimum 90 days) during which cryptographic and implementation objections must be addressed on the merits.
3. **Activation** — changes are classified:
   - **Parameter soft-fork** (constants, thresholds, decay rates): activates when a supermajority (≥ 2/3) of measured live identity weight signals support via signed messages over a fixed epoch.
   - **Cryptographic hard-fork** (new primitives, new circuits): requires support as above *plus* a security write-up and reproducible test vectors. Backward compatibility is mandatory: old proofs must remain verifiable forever, or the fork creates a new context namespace instead.
   - **Constitutional change** (modifications to this governance section itself): requires ≥ 3/4 weight *and* two consecutive epochs of signaling, making impulsive capture structurally impossible.

Signaling is done with context keys (§3.6), so participation in governance never de-anonymizes a voter. Sybil-weight is the attack surface; §6 is the defense.

## 8.3 The Reference Implementation Is Not the Protocol

Implementations may differ; the specification is normative. A conforming implementation must:

- pass all published test vectors (Appendix A / `test-vectors/v1.0/`);
- never transmit attribute openings or private keys in any form;
- remain interoperable with the gossip layers of §7.

Conformance is demonstrated, not granted: any party may run the vectors against any implementation and publish the results.

---

# 9. Genesis Attestations

Every trust graph needs roots. This section specifies the origin of the ErebusID web-of-trust — and, just as importantly, the destruction of the power that created it.

## 9.1 Definition

A **Genesis Attestation** is an attestation issued under the Genesis key, `pk_genesis`, whose corresponding private key is destroyed after the Genesis window closes. Exactly **100** Genesis Attestations are issued. No more can ever exist: the capability is burned, not merely discontinued.

Genesis Attestations seed the first 100 live identities — the **Genesis Guardians**. All trust in the mature graph derives, geometrically decayed, from these 100 roots.

## 9.2 Distribution

The 100 attestations are distributed through a single public mechanism chosen at launch and documented immutably in the genesis record itself. Candidate mechanisms, in descending order of the launch's preference for cryptographic fairness:

1. **The Genesis Challenge** — a puzzle embedded in this whitepaper (see the preface commitment). The first 100 solvers, in order of solution proof, receive the attestation. Competence is the filter.
2. **Time-ordered lottery** — the first 100 valid activation requests after genesis time, verifiable by registry order.
3. **Curated hand-delivery** — encrypted delivery to 100 individuals selected for public cryptographic or civil-liberties work. Credibility is the filter.

Whatever the mechanism, the list of Genesis public keys is public; what the Guardians do with their roots is their own sovereignty.

## 9.3 Properties

| Property | Genesis Attestation | Ordinary Attestation |
|---|---|---|
| Issuer | `pk_genesis` (destroyed) | Any live attestor |
| Total supply | Exactly 100, forever | Unbounded |
| Transferable | No (bound to one key, like all attestations) | No |
| Cryptographic role | Root of all trust paths | Interior node of the graph |
| Symbolic role | Founder status | Membership |

## 9.4 Heritability (optional, opt-in per Guardian)

A Guardian may designate, in advance and in signed form, one heir attestation to be activated upon a liveness-proven death or disappearance (via the dead man's switch, §4.4). Heritability is a choice of the Guardian, not a protocol guarantee — the void honors no wills but cryptographic ones.

## 9.5 The Burning of the Key

After the Genesis window closes:

```
TRANSCRIPT 9.5 — GENESIS KEY DESTRUCTION (public, verifiable)
1. The Genesis private key signs one final, public message:
      "The window is closed. I will not sign again. — K.H."
2. sk_genesis is provably destroyed (secure deletion ceremony; the destruction
   process is documented and reproducible).
3. Any message ever signed by sk_genesis after transcript publication is
   INVALID BY DEFINITION, regardless of its cryptographic validity.
```

This is the anti-dictator guarantee. The creator of the roots cannot mint new roots, cannot favor friends after the fact, and cannot be coerced into doing so — there is nothing left to coerce. **The creator renounces creation.** If this sentence ever fails, the entire graph is compromised by definition, and every honest node knows it.

---

# 10. Security Analysis

## 10.1 Collusion Analysis

**Threat:** `c` colluding attestors vouch for `m` fake identities.

**Model:** each fake identity needs 3 attestations; colluders attest in rings to mimic organic diversity.

**Result:** ring collusion is bounded by §6.2. Colluders produce a dense subgraph; `δ(cluster)` discounts their marginal weight; SybilRank propagation demotes their progeny. Empirically (see test-vectors simulations), a graph of `N` honest identities tolerates colluders controlling fewer than ≈ 15% of attestor capacity before fake identities systematically fail `W ≥ T`. Above that, detection is statistical, not certain — ErebusID does not promise magic; it promises that attacks scale linearly in cost while honest growth scales organically.

**Mitigation of catastrophic capture:** if the graph is ever demonstrably majority-captured, the honest minority forks the context namespaces (§8.2), orphaning the captured graph at the cost of restarting trust decay — painful, transparent, and fully decentralized.

## 10.2 Metadata Analysis

**What leaks:** timing of proof submissions; IP addresses at the transport layer (mitigated by Tor integration, N1); traffic volume.

**What does not leak:** identity linkage across contexts (G1), attribute values (G3), attester–attestee relationships beyond the public graph structure (G4), and revocation status linkage (G6 — re-randomized commitments break continuity).

**Padding:** all proof submissions are padded to fixed sizes; nullifier registry gossip runs at constant rate via cover traffic in the reference client.

## 10.3 Post-Quantum Migration Path

ErebusID assumes the CRQC threat is real and plans for it explicitly:

| Era | Signatures | ZK layer | Notes |
|---|---|---|---|
| **v1 (now)** | Ed25519 (signing) + BLS12-381 (SNARKs) + ML-KEM-768 hybrid envelope on master keys | Groth16/BLS12-381 | Master keys already PQ-enveloped |
| **v2 (CRQC credible)** | ML-DSA-65 (FIPS 204) signatures; master envelope becomes PQ-only | Transition circuits (EIP process) | Rotation (§4.4) carries all live identities without re-vouching |
| **v3** | PQ-only suite | PQ-native SNARKs (e.g., lattice-based) | Old proofs remain verifiable via frozen circuits |

The migration requires **no** central authority: holders rotate to PQ keys; attestors re-attest under PQ keys; the graph heals itself. Identities that never rotate simply expire into the revocation accumulator when their classical signatures are no longer trusted — an honorable death, scheduled decades in advance.

**Implementation status of this table (honest).** The cryptographic core of every era is already implemented and tested in the reference implementation, behind fail-closed cargo features: `ml-kem` (v1) carries the ML-KEM-768 hybrid envelope on master keys; `v2-pq` adds ML-DSA-65 (FIPS 204) signatures and the PQ-only master envelope; `v3-pq` adds SLH-DSA-SHA2-128s (FIPS 205) and the frozen-circuit registry — all verified against the published RustCrypto crates. A disabled feature means a missing API, never a simulated one (§10.4). Activation, however, is a governance decision, not a software version: eras are triggered by CRQC credibility through the EIP process. One item remains genuinely future work and is claimed nowhere: the v3-row PQ-native SNARKs — a research frontier, not a shipped artifact. The v1 trusted setup is now OPERATIONAL (EIP-0002/0003, amended 2026-12-27): the six circom circuits of §5.6 are COMPILED (circom 2.1.9, `--prime bls12381` — age_proof 272, uniqueness 24 993, non_revocation/non_membership 24 714, composite_basic 37 373, ghost_mode 49 481 constraints) and the automated single-party parameter pipeline produced real proving/verification keys with end-to-end VERIFIED proofs for age_proof, uniqueness, non_revocation and non_membership, while composite_basic and ghost_mode (37 373 / 49 481 constraints) are witness-validated end-to-end with their parameters generated by the same resumable one-command pipeline (`bash circuits/ceremony.sh <name>`; each circuit is tested individually by `circuits/test_one_by_one.sh` — witness chain, Groth16 proof/verification where parameters exist, and the forced-validity negative test) (§3.2, §10.4: the production multi-party ceremony replaces these single-party parameters before any production use).

## 10.4 Implementation Security

- **Constant-time operations** are mandatory in the reference implementation for all key-dependent paths.
- **Auditable builds**: reproducible builds from source; release artifacts ship with a published sha256 manifest (`whitepaper/erebusid-v1.0.sha256`); a dedicated release key — separate from the Genesis key — signs the manifest starting with the first externally distributed release.
- **Ceremony transparency**: every trusted-setup transcript (Groth16) is published; the reference verifier accepts proofs under any ceremony transcript that the community has validated, not only the project's.

---

# 11. Reference Implementation

## 11.1 Technology Choices

| Component | Technology | Rationale |
|---|---|---|
| Core cryptography | **Rust** | Memory safety is non-negotiable for a protocol whose failure mode is identity theft |
| ZK circuits | **Circom** (Groth16, BLS12-381) | Maturest proving stack; reproducible trusted ceremony |
| CLI tool | Rust | Node operators and power users |
| Web SDK | **TypeScript/WASM** | `npm install erebusid` — five lines of code to integrate into any site |
| Test harness | Python | Rapid prototyping of algorithms before Rust port |
| Hardware wallets | Ledger / Trezor via standard APIs | Cold storage of master keys |

## 11.2 Repository Layout

```
erebusid/
├── README.md
├── LICENSE                          # Apache 2.0
├── whitepaper/
│   ├── erebusid-v1.0.pdf
│   ├── erebusid-v1.0.md             # source
│   ├── erebusid-v1.0.sha256         # sha256 manifest
│   └── erebusid-v1.0.sha256.asc     # detached signature (release key)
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

**Note:** there is deliberately no `DISAPPEARANCE.md`. The author does not announce endings. Endings announce themselves.

## 11.3 Core Module Map (`erebusid-core`)

```
src/
├── keys.rs          # master/context key hierarchy (§3.6), hybrid PQ envelope
├── nullifier.rs     # §3.3 — deterministic context-bound shadows
├── commit.rs        # Pedersen commitments (§3.4)
├── accumulator.rs   # Merkle-Patricia non-membership accumulator (§3.5)
├── wot.rs           # graph, weights, SybilRank, slashing (§6)
├── rotation.rs      # rotation transcripts, social recovery (§4.4)
└── constants.rs     # γ=0.7, T, T_genesis, schedules — every magic number in one auditable file
```

## 11.4 Build and Verification

```
# Build (reproducible)
cargo build --release --locked

# Run the entire published test vector suite
cargo test --release -p erebusid-core
# (the golden harness locates the vectors via the EREBUSID_TEST_VECTORS env
#  var; the default ../../test-vectors/v1.0 relative to the crate already
#  points at them — there is no --test-vectors CLI flag)

# Verify the whitepaper hash
sha256sum -c whitepaper/erebusid-v1.0.sha256
```

---

# 12. On Communication with the Author

**Kaito Hoshikawa is not available for interviews.** Technical questions are to be addressed to the community — the readers, implementers, and critics of this protocol. This document, its signatures, and its test vectors are the complete and sufficient statement of intent.

No interviews. No appearances. No exceptions.

The author exists only in the mathematics. Do not look for the person; look at the proofs. If the proofs are sound, the person is irrelevant. If the proofs are flawed, no person can save them.

---

# Appendix A: Test Vectors

Populated. `test-vectors/v1.0/` ships six JSON vector files plus a
manifest (`keys.json`, `nullifiers.json`, `commitments.json`,
`age_proof.json`, `accumulator.json`, `transcripts.json`): fixed master
keys with known nullifiers per context, an age-proof transcript at the
civil-day threshold (EIP-0001), commitment openings, accumulator roots
with membership/non-membership paths, and signed rotation transcripts.
Every value is reproducible from the reference implementation. The
legacy SHA3 nullifier values stay frozen exactly as published (§8.2
backward compatibility); the OPERATIVE EIP-0002/0003 Poseidon
derivations (identity chain `idSecret → idCommit`, identity-bound
nullifier, scoped session tag, identity-registry membership) are pinned
by `erebusid-sdk/tests/compat.rs` against an INDEPENDENT Python
reference (`scripts/zk_demo_inputs.py`) that also produces the circuit
witness JSONs verified by snarkjs — three independent implementations
must agree before any proof is minted. The parameter-pipeline logs and
constraint counts live in `circuits/build/` (see its README).

# Appendix B: Reference Pseudocode

**B.1 — Nullifier derivation**

```rust
use sha3::{Digest, Sha3_256};

fn nullifier(sk_master: &[u8; 32], ctx: &str) -> [u8; 32] {
    let sk_ctx = hkdf_sha3(sk_master, b"erebus:key", ctx.as_bytes());   // context key (§3.6)
    let mut h = Sha3_256::new();
    h.update(sk_ctx);
    h.update(b"erebus:nullifier");
    h.update(ctx.as_bytes());
    h.finalize().into()
}
```

**B.2 — Uniqueness proof generation (prover side)**

```text
witness:     sk_master, attestation paths, registry Merkle path (non-membership)
public:      ctx, wot_root, registry_root, acc_root, verifier_nonce
circuit:     uniqueness.circom (§5.2)
output:      π  (Groth16 proof, ~200 bytes) bound to verifier_nonce
```

**B.3 — Rotation transcript verification**

```text
accept Rot = (pk_old, pk_new, σ_old, σ_new, ts) iff
    Verify_Ed25519(pk_old, pk_new ‖ ts ‖ "erebus:rotate", σ_old)
and Verify_Ed25519(pk_new, pk_old ‖ ts ‖ "erebus:rotate", σ_new)
and pk_old ∉ acc_revocation
and the ZK re-blinding proof (old→new commitment carry-over) verifies
```

# Appendix C: References

1. S. Nakamoto — *Bitcoin: A Peer-to-Peer Electronic Cash System* (2008). Precedent for pseudonymous, founderless infrastructure.
2. NIST FIPS 203 — *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (ML-KEM).
3. NIST FIPS 204 — *Module-Lattice-Based Digital Signature Standard* (ML-DSA).
4. D. Boneh, B. Lynn, H. Shacham — *Short Signatures from the Weil Pairing* (BLS).
5. J. Groth — *On the Size of Pairing-based Non-interactive Arguments* (Groth16).
6. G. Maxwell et al. — *Nullifier-based anti-double-spending constructions* (Zcash protocol spec).
7. L. Quan et al. — *SybilRank and Sybil detection in social graphs*.
8. A. Fiat, A. Shamir — *How to Prove Yourself* (interactive ZK foundations).
9. A. Shamir — *How to Share a Secret* (social recovery, §4.4).
10. The cypherpunk literature, 1988–present. The void has many authors.

---

*The protocol is published. It belongs to no one — which is to say, to anyone who verifies it.*

**Kaito Hoshikawa — 星川 海斗**
*First of the Void*
