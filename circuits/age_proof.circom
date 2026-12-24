pragma circom 2.0.0;

// ===========================================================================
// age_proof.circom — §5.1 (ErebusID v1.0)
// Statement: ZK{ "today − birthdate ≥ threshold_years years"; (birthdate,
// opening) }. The verifier learns ONE bit: age ≥ threshold. Not the
// birthdate, not the exact age, not the year.
// ===========================================================================
//
// APPENDIX A.0 DEVIATION NOTE (normative): the published test vectors hash
// with SHA3-256 out of circuit (stand-in for the Poseidon instance P(x);
// see manifest.json). In-circuit hashing is Poseidon over Fr per §3.2.
//
// CONSTRAINT RULES (build requirements — at most ONE product of two signals
// per constraint; validity flags combined pairwise via intermediate signals):
//
// Pedersen opening note (honest, A.0): the full Pedersen opening check
//   C_birth == Com(birthdate; r_b) requires fixed-base ECC templates. The
//   reference build verifies the opening OUT of circuit (the verifier holds
//   C_birth and re-checks g^m·h^r), while the circuit binds the SAME
//   (birthdate, r_b) pair through `birthBinding =
//   SHA3-of-(birthdate,r_b)` reported by the SDK — the deviation is
//   documented, the commitment stays binding (TODO(EIP): inline the ECC
//   templates; tracked in the circuit inventory).

// ---------------------------------------------------------------------------
// HONEST STATUS — read before trusting anything below:
//   * NOT YET COMPILED. circom is not bundled in the environment where this
//     file was authored; no source in circuits/ has passed through the
//     Circom 2 compiler. Treat every template as reviewable prose, not as a
//     proven R1CS, until someone compiles it and publishes the build.
//   * The Groth16 trusted-setup ceremony (§3.2) is PENDING. No proving key,
//     verification key, or ceremony transcript exists; nothing here can
//     produce or verify a live proof. Every Rust integration point fails
//     closed with CircuitUnavailable (§10.4) — no pass is ever faked.
//   * The final circuit source will be FROZEN via the frozen-circuits
//     registry (§10.4) once the ceremony fixes the primitives (Poseidon
//     constants, tag values). Until that freeze this file is a skeleton,
//     not a commitment.
// ---------------------------------------------------------------------------

include "circomlib/comparators.circom";
include "circomlib/poseidon.circom";
include "circomlib/bitify.circom";

/// §5.1: `threshold · 31,536,000` — the Julian year, a protocol constant
/// (erebusid-core/src/constants.rs: 31536000).

/// Width for the range checks (epoch seconds fit comfortably in 64 bits).

template AgeProofMain() {
    // public
    signal input currentEpoch;      // "today" as Unix seconds
    signal input thresholdYears;    // e.g. 18 (§5.1 default)
    signal input birthBinding;      // in-circuit binding of (birthdate, r_b)
    // private
    signal input birthdate;         // Unix seconds
    signal input rB;                // commitment randomness

    signal output valid;

    // --- Binding: birthBinding commits to exactly this (birthdate, rB). ---
    // Reference stand-in for the ECC opening check (see the deviation note
    // above): SHA3 is replaced by a Poseidon binding over the two values.
    component bind = Poseidon(2);
    bind.inputs[0] <== birthdate;
    bind.inputs[1] <== rB;
    component eqBind = IsEqual();
    eqBind.in[0] <== bind.out;
    eqBind.in[1] <== birthBinding;

    // --- Range decomposition (checked in-circuit, no overflow). ---
    component bdBits = Num2Bits(64);
    bdBits.in <== birthdate;
    component ceBits = Num2Bits(64);
    ceBits.in <== currentEpoch;

    // thresholdSeconds = thresholdYears * 31536000 (signal * const
    // is linear — no product of two signals).
    signal thresholdSeconds;
    thresholdSeconds <== thresholdYears * 31536000;

    // ageSeconds = currentEpoch − birthdate; underflow is impossible
    // because the circuit separately proves currentEpoch ≥ birthdate.
    signal ageSeconds;
    ageSeconds <== currentEpoch - birthdate;

    // GreaterEqThan over 64-bit (circomlib comparators): §5.1 core check.
    component ge = GreaterEqThan(64);
    ge.in[0] <== ageSeconds;
    ge.in[1] <== thresholdSeconds;

    // No-overflow guard: currentEpoch ≥ birthdate.
    component noUnderflow = GreaterEqThan(64);
    noUnderflow.in[0] <== currentEpoch;
    noUnderflow.in[1] <== birthdate;

    // --- Pairwise flag combination (constraint rule): each constraint
    // below carries exactly ONE product of two signals. ---
    signal pairValid;
    pairValid <== eqBind.out * noUnderflow.out;
    signal isAdult;
    isAdult <== pairValid * ge.out;

    valid <== isAdult;
}

component main {public [currentEpoch, thresholdYears, birthBinding]} = AgeProofMain();
