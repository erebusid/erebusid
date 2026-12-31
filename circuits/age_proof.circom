pragma circom 2.0.0;

// ===========================================================================
// age_proof.circom — §5.1 (ErebusID v1.0, EIP-0001 + EIP-0002, vectors-1.1.0)
// Statement: ZK{ "birthdateDays ≤ maxBirthdateDays"; (birthdateDays, rB) }.
// The verifier learns ONE bit: age ≥ threshold. Not the birthdate, not the
// exact age, not the year.
// ===========================================================================
//
// EIP-0001: dates are CIVIL DAYS since 1900-01-01 (leap days counted);
// maxBirthdate is a PUBLIC input COMPUTED BY THE VERIFIER (its clock, its
// policy: today − N civil years, Feb 29 clamped to Feb 28). The verifier
// never receives the birthdate. The v1.0 365-day year opened the gate 4–5
// days early — that drift is gone.
//
// EIP-0002: birthBinding = P(birthdateDays, rB) — Poseidon, exactly what
// `erebusid_core::zk::zk_birth_binding` and the SDK builders compute, so
// circuit and SDK agree bit-for-bit.
//
// VALIDITY IS FORCED (EIP-0001 §2): there is NO `valid` output at all. The
// eligibility comparison is constrained (le.out === 1), so a witness under
// the threshold has NO satisfying assignment — an ineligible proof fails at
// PROVING time. Nothing to check, nothing to forget.
//
// HONEST STATUS: COMPILED — see build/ (circom 2.1.9, --prime bls12381) and
// build/README.md. Groth16 parameters come from the reference dev ceremony
// (ceremony.sh); the production multi-party ceremony (§3.2) replaces them
// before any production use.

include "deps/erebusid_smt.circom";

template AgeProofMain() {
    // Public: the verifier's cutoff (its clock, its policy) and the binding
    // the verifier received alongside the proof.
    signal input maxBirthdate;  // public: civil-days cutoff, verifier-computed
    signal input birthBinding;  // public: P(birthdateDays, rB)

    // Secret: the birthdate and the commitment randomness.
    signal input birthdateDays; // secret: civil days since 1900-01-01
    signal input rB;            // secret: Pedersen opening randomness

    // Binding: the (birthdateDays, rB) pair inside the proof is the SAME
    // pair the commitment C_birth = Com(birthdateDays; rB) opens (the
    // verifier re-checks the opening out of circuit, §5.1).
    component hb = ErebusPoseidon(2);
    hb.inputs[0] <== birthdateDays;
    hb.inputs[1] <== rB;
    hb.out === birthBinding;

    // Eligibility, CONSTRAINED: birthdateDays ≤ maxBirthdate (inclusive —
    // exactly the birthday is eligible). LessEqThan enforces the range of
    // both inputs through its internal bit decomposition.
    component le = LessEqThan(32);
    le.in[0] <== birthdateDays;
    le.in[1] <== maxBirthdate;
    le.out === 1; // EIP-0001 §2: no valid flag — proving fails otherwise
}

component main {public [maxBirthdate, birthBinding]} = AgeProofMain();
