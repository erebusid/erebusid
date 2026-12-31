# The Genesis Challenge (§9.2) — preface and attribution mechanism

> This document contains: (1) the preface paragraph **in English, ready to
> insert verbatim** into the whitepaper; (2) an end-to-end explanation of the
> attribution flow and the reference verifier (code paths).

---

## 1. Preface block — to insert into the whitepaper (verbatim)

The following block is to be inserted into the whitepaper preface, immediately after the abstract, before the table of contents:

---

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

---

## 2. End-to-end attribution flow (explanation)

The mechanism connects three actors: the creator (who no longer holds
anything), the solver (who proves competence), and the network (which
verifies everything).

**Creating the commitment.** At publication time, a 40-bit integer
`preimage` is drawn from a CSPRNG; the commitment
`SHA3-256(tag ‖ preimage_be_u64)` is computed and written into the preface;
the preimage is then destroyed immediately. No trace of it is kept — not in
the repository, not in any log, not with the creator. This is the same logic
as the destruction of `sk_genesis` (§9.5): the power to create roots is
renounced, not merely suspended. The creator cannot "verify" submissions any
faster than anyone else — the preimage is gone.

**The solver's preimage search.** The solver sweeps the space `[0, 2^40)`:
for each candidate `p`, compute
`SHA3-256(b"erebus:genesis-challenge:v1" ‖ p_be)` and compare against
`COMMITMENT`. The cost (~1.1e12 hashes) is the competence filter: a GPU
sweeps it in ~20 minutes, a CPU in 1–2 days — the barrier is work, not
capital or connections.

**A proof bound to the solver.** Finding the preimage is not enough: the
submission must satisfy a proof of work that commits the solver's key,
`proof_hash = SHA3-256(COMMITMENT ‖ solver_pk ‖ preimage_be_u64 ‖ nonce_be_u64)`
with `POW_BITS` leading zero bits. The `nonce` is swept until the target is
met. Without this binding, anyone could claim "I found it first" after the
fact; with it, the arrival order of valid proofs in the registry is the
attribution order — verifiable and unforgeable (§9.2: "the first 100
solvers, in order of solution proof").

**Ordered registry and publication.** Each valid submission receives a rank
(`rank`, 1-based = arrival order). The registry is capped at exactly 100 —
the 101st valid proof, however perfect, is rejected: the registry-side mirror
of the key destruction ("No more can ever exist", §9.1). The list
`(rank, solver_pk)` is published with the genesis record; anyone re-running
the public submissions in order reproduces the same list — compliance is
demonstrated, not requested (§8.4).

**Closing and destruction.** When the Genesis window closes, the registry is
sealed, the 100 attestations are signed by `sk_genesis`, and then the §9.5
sequence executes: a publicly signed farewell, provable destruction of the
key, and by definition the invalidity of any later signature. The puzzle and
the ceremony are one gesture: competence selects the guardians, then the
creator erases himself.

## 3. The reference verifier (code paths)

The entire mechanism lives in the pure core, with no cargo feature required
(`erebusid-core/src/puzzle.rs`, registered in `erebusid-core/src/lib.rs`):

| Function / type | Role |
|---|---|
| `puzzle::COMMITMENT` | The commitment published above (constant `[u8; 32]`); the preimage exists nowhere in the code. |
| `puzzle::verify_preimage(preimage, commitment) -> bool` | Public verification: `SHA3-256(tag ‖ preimage_be) == commitment`. |
| `puzzle::proof_hash(commitment, solver_pk, preimage, nonce)` | The PoW binding the solution to the solver (SHA3-256). |
| `puzzle::meets_target(hash, leading_zero_bits)` | PoW target: leading zero bits. |
| `puzzle::ChallengeRegistry::submit(...)` | Verifies (preimage → PoW → key uniqueness → non-saturation) and assigns the rank; fail-closed errors `KeyError` / `ProofFailure` / `RegistryFull`. |
| `puzzle::ChallengeRegistry::ranks()` | The `[(rank, solver_pk)]` snapshot to publish with the genesis record. |

Constants: `TAG_GENESIS_CHALLENGE = b"erebus:genesis-challenge:v1"` and
`SPACE_BITS = 40` (in `puzzle.rs` and `constants.rs`), `MAX_SOLVERS = 100 =
GENESIS_SUPPLY`. The unit tests in `puzzle.rs` contain a deterministic
end-to-end vector (preimage, commitment, nonces and ranks fixed in the
source), replayable by anyone.

**CLI status.** Verification is currently a library API: the CLI
(`erebusid-cli`) does not yet expose a `genesis-challenge` subcommand — this
is a declared integration point, not a missing protocol feature. A minimal
standalone verifier is a few lines against the crate (e.g.: read JSON
submissions, call `ChallengeRegistry::submit` on each in arrival order,
publish `ranks()`), and the registry thus produced is the input to the
existing CLI `genesis` command for the attestation window and the burn
ceremony (§9.5).
