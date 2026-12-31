# ErebusID Production Ceremony Protocol (§3.2 / §10.4)

**Status:** the production procedure. **The v1.1 keys in the repository come
from the single-machine REHEARSAL (`circuits/ceremony_mp.sh`); no security
promise rests on them until THIS protocol has been executed by three
physically independent parties with the transcripts published.**

This document is the exact, falsifiable procedure. Every step is either an
action one named actor performs on one machine, or a published artifact
anyone can re-verify.

## 0. Actors

| Actor | Role | What they must never do |
| --- | --- | --- |
| Party A, B, C | contribute 256-bit local entropy on their own machines | share entropy, run on shared hardware, skip the hash check |
| Coordinator | assemble the chain, run the final `zkey verify`, publish | contribute entropy (the coordinator contributes NOTHING) |
| drand (League of Entropy) | supply the external beacon | — (a third party by construction) |

The coordinator being a single actor is acceptable **only because it never
contributes entropy and every artifact it publishes is hash-checked against
party attestations**. A malicious coordinator can stall the ceremony (a
liveness problem), not bias the parameters (a soundness problem).

## 1. Tooling (each machine)

* Node.js ≥ 18, `npm i -g snarkjs@0.7.4` (exact version, pinned)
* `openssl`, `sha256sum`, `bash`
* this `ceremony-kit/` directory

## 2. Phase 1 — the powers-of-tau chain (per size)

Sizes: pot10 (age_proof), pot15 (uniqueness, non_revocation,
non_membership), pot16 (composite_basic, ghost_mode).

1. **Coordinator** generates `pot<n>_0000.ptau` (`powersoftau new`),
   publishes `sha256(pot<n>_0000.ptau)`.
2. **Party A** (on A's machine): downloads the ptau, runs
   `party-phase1.sh --size <n> --in pot<n>_0000.ptau --expected-hash <published>`
   → the script REFUSES if the hash does not match, draws entropy locally
   (`openssl rand -hex 32`, never logged), produces `pot<n>_party-a.ptau`
   + a machine-readable attestation (party, incoming hash, output hash,
   entropy COMMITMENT).
3. A publishes the output hash + attestation.
4. **Party B** repeats on A's output; **Party C** repeats on B's output.
5. **Beacon**: the drand round was FIXED AND PUBLISHED BEFORE step 2 (see §4);
   once that round exists, the coordinator applies it:
   `powersoftau beacon pot<n>_party-c.ptau pot<n>_final.ptau <drand-signature-hex> 10`
   then `powersoftau prepare phase2` + `powersoftau verify`.
6. `pot<n>_final.ptau` + its hash are published. The three intermediate
   ptaus are ALSO published (the chain must be auditable).

## 3. Phase 2 — per circuit

For each circuit `<cir>` (r1cs compiled by `circuits/build.sh`, circom
2.1.9, dependencies pinned by `circuits/package-lock.json`):

1. **Coordinator** runs `groth16 setup <cir>.r1cs <pot>_final.ptau` →
   publishes the 0000 zkey hash. (The setup contains no trusted
   randomness — everything it holds comes from the phase-1 ptau.)
2. **Party A** runs `party-phase2.sh --r1cs … --ptau … --in 0000.zkey
   --expected-hash <published>` on A's machine → `…_party-a.zkey` +
   attestation. **B**, then **C**, repeat — each verifying the incoming
   hash first.
3. **Beacon**: `zkey beacon …_party-c.zkey <cir>_final.zkey <drand-signature-hex> 10`
   (the SAME drand signature used in phase 1, or a second published
   round — either is fine as long as it is the recorded one).
4. `zkey verify <cir>.r1cs <pot>_final.ptau <cir>_final.zkey` — the
   cryptographic check that the final zkey corresponds to the r1cs and
   the chain. The coordinator publishes the vkey
   (`zkey export verificationkey`) and its hash.

## 4. The external beacon (drand)

1. Before ANY contribution is processed, the coordinator runs
   `fetch-external-beacon.sh plan [seconds]` and publishes
   `BEACON_ROUND=<n>`. From this point no participant can know the value
   that round will carry.
2. The parties contribute; time passes; the round exists.
3. `fetch-external-beacon.sh collect <n> beacon.json` fetches the round
   from **two independent sources** (`drand.cloudflare.com` and
   `api.drand.sh`), byte-compares them, and records the full response.
4. **Every party** (recommended) re-verifies the record with
   `fetch-external-beacon.sh verify beacon.json`, and — the full check —
   verifies drand's BLS signature against the quicknet group public key
   with the drand client (`drand util verify` / `drand-client`). This
   script does NOT reimplement BLS verification: it records everything
   needed so the check can be run by anyone, and it says so.
5. The beacon value used by snarkjs is EXACTLY the recorded
   `signature` field (192 hex chars).

## 5. Coordinator's final verification + publication

1. The coordinator assembles `ceremony-manifest.json` (see
   `ceremony-manifest.example.json`): every artifact, every hash, every
   attestation, the beacon record.
2. `coordinator-verify.sh --manifest ceremony-manifest.json` re-hashes
   everything, re-checks every attestation binding (party X's output hash
   == the manifest's link hash; party X's incoming hash == the previous
   link), runs `zkey verify` per circuit, and proves one REAL proof under
   each final vkey.
3. Publication: the manifest, all attestations, the beacon record, and
   every artifact hash go to a public location the parties can mirror
   (IPFS pin, multiple hosts). Each party signs the published manifest
   hash with their Ed25519 key and publishes the signature.

## 6. What this achieves — and the honest limit

Achieved (cryptographically, once executed): the parameters are safe if
**at least one** of {Party A, Party B, Party C, drand} acted honestly and
destroyed their entropy — the standard powers-of-tau guarantee, extended
to a beacon nobody in the ceremony controls.

Honest limit: this repository's current keys (test-vectors v1.1) come from
the REHEARSAL, not from this protocol. Until the protocol above is executed
and its transcripts published, the honest status line is the one in
`spec/audit-preparation.md` §1: "the distributed-trust guarantee is NOT
achieved in-repo; it requires three physically independent parties."
