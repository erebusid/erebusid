# Ceremony Status — where the production distributed-trust ceremony stands

**Last updated:** 2026-12-30 (after the full-scale execution) · Maintainer: Kaito Hoshikawa <kaitohoshikawa@proton.me>

## What exists, and what it is worth

| Item | Status | What it PROVES | What it does NOT prove |
| --- | --- | --- | --- |
| `ceremony-kit/` **executed end-to-end at FULL SCALE, 2026-12-30** — transcript `ceremony-kit/run-2026-12-30/` | DONE — 3 ptau chains (2^10/2^15/2^16) coordinator→A→B→C, drand beacon round **6772619** (fixed BEFORE contributions, two independent hosts byte-identical), 6 circuits setup→A→B→C→beacon, every `zkey verify` PASS, 27 attestations, `coordinator-verify.sh`: **117 checks, 0 failures — TRANSCRIPT VALID** | the production procedure executes completely at scale; every link is hash-bound; the beacon is external; the artifacts verify cryptographically; a real demo proof verifies per circuit | nothing about trust distribution — **all four roles were played by ONE actor on ONE machine** |
| `circuits/build/<c>/` canonical keys | DONE — promoted from the run; `demo.sh` 7/7 PASS under them (incl. the minor-birthdate negative) | the canonical pipeline runs on ceremony parameters | the same as above (single actor) |
| `test-vectors/v1.1/` | DONE — regenerated from the run by `generator/make_v11.py`; `ceremony_vectors.rs` verifies each proof in pure Rust + every published hash + the beacon record | the Rust verifier (EIP-0004) agrees with the ceremony parameters bit-for-bit | the same as above |
| `circuits/ceremony_mp.sh` (v1.1 harness) | KEPT as the resumable single-machine harness (its 2026-12-28 outputs were superseded by the run above after the 2026-12-30 environment recycle lost its artifacts) | the pipeline is operational end-to-end | superseded — see the run row |
| External beacon (drand, League of Entropy chain `8990e7a9…`) | PROVEN IN USE — round fixed before contributions, collected from `drand.cloudflare.com` + `api.drand.sh`, byte-compared, recorded, re-verified | the rehearsal no longer depends on a coordinator-controlled beacon | the cryptographic BLS verification of the drand signature (each party runs `drand util verify` — documented, not pretended here) |
| Three physically independent parties | **NOT DONE — STRUCTURAL RESIDUAL** | — | **No security promise rests on any shipped key until this happens.** |

## What the 2026-12-30 full-scale execution changed

1. The production protocol is no longer "designed and kit-tested on pot10":
   it has RUN once, at full scale, producing the keys the repository now
   ships (v1.1 vectors + canonical build artifacts, promoted after
   coordinator-verify said VALID).
2. Every contribution was hash-bound by an attestation published next to
   the transcript; every chain link re-checked by the coordinator's
   verifier (all-or-nothing).
3. The beacon layer is genuinely external for the first time: the drand
   round was fixed and logged BEFORE the first contribution, so no one —
   the executing actor included — knew its value when contributing.
4. One kit bug was found and fixed during the run (honest record):
   `party-phase1.sh` embedded `snarkjs -v`'s multi-line output + an
   unexpected `unknown` fallback (snarkjs exits 99 on `--version`) INSIDE
   the attestation JSON string, producing invalid JSON. The 9 phase-1
   attestations were repaired (metadata field normalized, hashes untouched,
   `coordinator_repair_note` added); the script now captures ONE clean
   version line. See `repair_attestations.py` and the run log.

## The production ceremony checklist (execute to close the blocker)

1. [ ] Name Party A, Party B, Party C (independent persons/machines/locations).
2. [ ] Coordinator publishes the ceremony plan: circuits, ptau sizes (10/15/16), tooling (snarkjs 0.7.4, circom 2.1.9), the drand chain, and the FIXED beacon round (`fetch-external-beacon.sh plan`).
3. [ ] Per size (10, 15, 16): `party-phase1.sh` × A, B, C — each party verifies the incoming hash on their own machine; attestations collected.
4. [ ] Beacon collected (`collect` + cross-source byte-compare) and `powersoftau beacon` + `prepare phase2` + `verify` run and published.
5. [ ] Per circuit (6): `party-phase2.sh` × A, B, C; `zkey beacon` with the recorded drand value; `zkey verify`; vkey exported + hashed.
6. [ ] `coordinator-verify.sh --manifest ceremony-manifest.json` → VALID.
7. [ ] Publish: manifest + all attestations + beacon record + artifact hashes; each party signs the manifest hash.
8. [ ] Regenerate `test-vectors/vX.Y` from the production ceremony and REPLACE the single-actor-run keys; bump the version.

## Honest statements (do not weaken these)

* **Today's shipped keys come from a single-actor execution of the
  production protocol.** One actor played the coordinator and all three
  parties on one machine. A coordinator controlling that machine could have
  biased the parameters. Until checklist item 8 is done, the correct claim
  is: "parameters from a single-machine execution of the production
  ceremony protocol with an external drand beacon; the distributed-trust
  guarantee (§3.2/§10.4) is NOT achieved."
* The execution is not useless: it proves the procedure, de-risks the real
  ceremony, and produces valid testing artifacts. It just proves NOTHING
  about trust distribution.
* The step that remains is HUMAN: three physically independent people on
  three machines running `ceremony-kit/` (steps 1–8 above). Nothing in the
  repository can do it for them.
