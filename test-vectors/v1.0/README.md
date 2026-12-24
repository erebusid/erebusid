# Test vectors v1.0 — ErebusID

Published test vectors for protocol v1.0 (normative; whitepaper Appendix
A). Every conforming implementation must pass **all** of them (§8.3:
"pass all published test vectors"); conformance is demonstrated, not
granted — any party may run the vectors against any implementation and
publish the results.

## Contents

| file | whitepaper | contents |
|---|---|---|
| `keys.json` | A.1 / A.2 | the deterministic master key (public by construction), its Ed25519 `pk_master`, and the signature test (`message`, `sigma`, `verify: true`) |
| `nullifiers.json` | A.2 / A.3 | the nine derived nullifiers: the four canonical contexts of A.2 plus the five registry identities of A.3 (context `erebus:voting:2027-fr`) |
| `commitments.json` | A.4 | the Pedersen generators (`g` = the standard G1 generator; `h` derived from the tag, golden `x ‖ y` hex) and the three commitment vectors, each carrying `m`, `r_hex` (0x-prefixed), `commitment_uncompressed_hex`, `on_curve`, plus binding/hiding/additivity sanity results |
| `age_proof.json` | §5.1 / A.6 | the four age-range cases (including both 18-year boundaries) with `birthdate`, `current_epoch`, `threshold_years`, `expected_in_circuit_outcome` |
| `accumulator.json` | A.5 | the empty-set root and the five golden Merkle roots: adds of identity_1..4 (context `erebus:voting:2027-fr`), then the removal of identity_2; plus membership and non-membership witnesses |
| `transcripts.json` | B.3 | the Ed25519 halves of one rotation transcript (`pk_old`, `pk_new`, `sigma_old`, `sigma_new`, `ts = 1800000000`) between the master key and registry identity 1 — the exact computation of `golden_rotation_transcript_b3`; the ZK re-blinding proof is empty and fails closed (`CircuitUnavailable`) until the ceremony |
| `manifest.json` | A.0 | the SHA-256 digests of all six files and the deviations note |

All values are reproducible from the published circuits
(`circuits/`) and the reference implementation (`reference-impl/`);
generators are committed under `generator/` (`gen_test_vectors.py`, and
`vecgen/` — a cargo project calling `erebusid_core::rotation::sign_transcript`
directly for `transcripts.json`) so every number can be
re-derived independently.

## Appendix A.0 deviations (normative note)

1. **SHA3-256 stand-in for Poseidon.** The vectors hash out of circuit
   with SHA3-256 (leaf encoding `SHA3-256(b"leaf:" ‖ element)`, parents
   `SHA3-256(left ‖ right)`, odd last node duplicated). The in-circuit
   hash **is Poseidon** over Fr (§3.2); the Poseidon constants are frozen
   before the Genesis window. Out-of-circuit verifier tooling uses the
   SHA3 stand-in until then. Documented in `manifest.json` and in every
   circuit header.
2. **Pedersen opening verified out of circuit.** `circuits/age_proof.circom`
   binds `(birthdate, r_b)` via a Poseidon/`birthBinding` hash while the
   verifier checks the full opening `C == g^m · h^r` outside the circuit
   (fixed-base ECC templates are a tracked TODO(EIP)). The commitment
   stays binding; nothing is faked.
3. **No Groth16 parameters yet.** The trusted-setup ceremony (§9.5
   discipline: transcripts published, verifier accepts any community-
   validated transcript) has not produced parameters, so a `proofs.json`
   transcript layer is pending and the vectors publish the age-range
   cases' in-circuit *outcomes* (`age_proof.json`), not live proofs.
   All Rust integration points fail closed with
   `CircuitUnavailable` until the ceremony lands.

## Ceremony logs

```
test-vectors/v1.0/ceremony-logs/
```

**Pending.** This directory is intentionally empty for now: it will hold
the Groth16 multi-party computation transcripts (the standard
"one honest participant" assumption; §3.2) once the ceremony has run.
Until then, no ZK statement can be generated or verified — honest
integration points, never faked passes.
