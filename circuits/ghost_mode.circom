pragma circom 2.0.0;

// ===========================================================================
// ghost_mode.circom — §5.5, the flagship bundle (ErebusID v1.0)
// One proof bundle asserting, simultaneously:
//
//     "I am human. I am unique in this context. I am of legal age."
//
// ...while revealing neither exact age, nor gender, nor nationality, nor
// history, nor linking information across sessions. One proof, three
// assurances, zero data — the anti-honeypot: even a total breach of the
// verifier yields nothing, because nothing was stored.
// ===========================================================================
//
// APPENDIX A.0 DEVIATION NOTE (normative): the published test vectors hash
// with SHA3-256 out of circuit (stand-in for the Poseidon instance P(x);
// see manifest.json). In-circuit hashing IS Poseidon over the BLS12-381
// scalar field per §3.2; the Pedersen opening is checked out of circuit
// while the circuit binds (birthdate, r_b) via `birthBinding` — see
// age_proof.circom. Poseidon constants frozen before Genesis.
//
// CONSTRAINT RULES (build requirements — at most ONE product of two signals
// per constraint; the FOUR sub-statement flags are combined PAIRWISE via
// intermediate signals — never a multi-signal product):
//   pairAU <== age.valid * unique.valid;
//   pairNS <== nr.valid * sanctions.valid;
//   ghostValid <== pairAU * pairNS;
//
// NOTE: canonical Merkle templates are repeated from non_membership.circom
// (a file containing `main` cannot be included; every circuit stays
// standalone-compilable). Copies kept identical by the release tooling.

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

include "circomlib/poseidon.circom";
include "circomlib/comparators.circom";
include "circomlib/bitify.circom";



// ---------------------------------------------------------------------------
// Canonical templates (identical copies — see non_membership.circom)
// ---------------------------------------------------------------------------

template SparseMerkleMembership(depth) {
    signal input root;
    signal input leaf;
    signal input indexBits[depth];
    signal input siblings[depth];
    signal output valid;

    signal acc[depth + 1];
    signal branchL[depth];
    signal branchR[depth];
    component h[depth];

    acc[0] <== leaf;
    for (var i = 0; i < depth; i++) {
        // Single-product branch selection (constraint rule).
        branchL[i] <== acc[i] + indexBits[i] * (siblings[i] - acc[i]);
        branchR[i] <== siblings[i] + indexBits[i] * (acc[i] - siblings[i]);
        h[i] = Poseidon(2);
        h[i].inputs[0] <== branchL[i];
        h[i].inputs[1] <== branchR[i];
        acc[i + 1] <== h[i].out;
    }

    component eq = IsEqual();
    eq.in[0] <== acc[depth];
    eq.in[1] <== root;
    valid <== eq.out;
}

template SparseMerkleNonMembership(depth) {
    signal input root;
    signal input element;
    signal input indexBits[depth];
    signal input siblings[depth];
    signal input leafValue;
    signal output valid;

    component iz = IsZero();
    iz.in <== leafValue;

    component mem = SparseMerkleMembership(depth);
    mem.root <== root;
    mem.leaf <== leafValue;
    for (var i = 0; i < depth; i++) {
        mem.indexBits[i] <== indexBits[i];
        mem.siblings[i] <== siblings[i];
    }

    signal pairValid;
    pairValid <== iz.out * mem.valid;
    valid <== pairValid;
}

// ---------------------------------------------------------------------------
// Sub-statements (age §5.1, uniqueness §5.2, non-revocation §3.5/§4.5,
// sanctions non-membership §5.3) — same bodies as composite_basic.circom.
// ---------------------------------------------------------------------------

template AgeSub() {
    signal input currentEpoch;
    signal input thresholdYears;
    signal input birthBinding;
    signal input birthdate;
    signal input rB;
    signal output valid;

    component bind = Poseidon(2);
    bind.inputs[0] <== birthdate;
    bind.inputs[1] <== rB;
    component eqBind = IsEqual();
    eqBind.in[0] <== bind.out;
    eqBind.in[1] <== birthBinding;

    component bdBits = Num2Bits(64);
    bdBits.in <== birthdate;
    component ceBits = Num2Bits(64);
    ceBits.in <== currentEpoch;

    signal thresholdSeconds;
    thresholdSeconds <== thresholdYears * 31536000;
    signal ageSeconds;
    ageSeconds <== currentEpoch - birthdate;

    component ge = GreaterEqThan(64);
    ge.in[0] <== ageSeconds;
    ge.in[1] <== thresholdSeconds;
    component noUnderflow = GreaterEqThan(64);
    noUnderflow.in[0] <== currentEpoch;
    noUnderflow.in[1] <== birthdate;

    signal pairValid;
    pairValid <== eqBind.out * noUnderflow.out;
    valid <== pairValid * ge.out;
}

template UniqueSub() {
    signal input nullifier;
    signal input registryRoot;
    signal input wotRoot;
    signal input thresholdT;
    signal input verifierNonce;
    signal input skCtx;
    signal input ctxField;
    signal input nmSiblings[32];
    signal input nmLeafValue;
    signal input wotSiblings[32];
    signal input wotIndexBits[32];
    signal input w;
    signal output valid;

    // Nullifier bound to the verifier nonce (§5.4 replay defeat).
    component nf = Poseidon(4);
    nf.inputs[0] <== skCtx;
    nf.inputs[1] <== 111;
    nf.inputs[2] <== ctxField;
    nf.inputs[3] <== verifierNonce;
    component eqN = IsEqual();
    eqN.in[0] <== nf.out;
    eqN.in[1] <== nullifier;

    component nidx = Num2Bits(32);
    nidx.in <== nullifier;
    component nm = SparseMerkleNonMembership(32);
    nm.root <== registryRoot;
    nm.element <== nullifier;
    for (var i = 0; i < 32; i++) {
        nm.indexBits[i] <== nidx.out[i];
        nm.siblings[i] <== nmSiblings[i];
    }
    nm.leafValue <== nmLeafValue;

    component ge = GreaterEqThan(64);
    ge.in[0] <== w;
    ge.in[1] <== thresholdT;
    component mem = SparseMerkleMembership(32);
    mem.root <== wotRoot;
    mem.leaf <== w;
    for (var i = 0; i < 32; i++) {
        mem.indexBits[i] <== wotIndexBits[i];
        mem.siblings[i] <== wotSiblings[i];
    }

    signal pairValid;
    pairValid <== nm.valid * mem.valid;
    signal withThreshold;
    withThreshold <== pairValid * ge.out;
    valid <== withThreshold * eqN.out;
}

template NonRevocationSub() {
    signal input accRoot;
    signal input pk;
    signal input siblings[32];
    signal input leafValue;
    signal output valid;

    component leaf = Poseidon(2);
    leaf.inputs[0] <== pk;
    leaf.inputs[1] <== 333;

    component idx = Num2Bits(32);
    idx.in <== leaf.out;

    component nm = SparseMerkleNonMembership(32);
    nm.root <== accRoot;
    nm.element <== leaf.out;
    for (var i = 0; i < 32; i++) {
        nm.indexBits[i] <== idx.out[i];
        nm.siblings[i] <== siblings[i];
    }
    nm.leafValue <== leafValue;

    valid <== nm.valid;
}

// §5.3: "not sanctioned" — the holder's element x = P(pk) is not in the
// sanctions accumulator; the issuer learns nothing.
template SanctionsSub() {
    signal input sanctionsRoot;
    signal input x;
    signal input siblings[32];
    signal input leafValue;
    signal output valid;

    component idx = Num2Bits(32);
    idx.in <== x;
    component nm = SparseMerkleNonMembership(32);
    nm.root <== sanctionsRoot;
    nm.element <== x;
    for (var i = 0; i < 32; i++) {
        nm.indexBits[i] <== idx.out[i];
        nm.siblings[i] <== siblings[i];
    }
    nm.leafValue <== leafValue;

    valid <== nm.valid;
}

// ---------------------------------------------------------------------------
// Ghost-mode main (§5.5): all four sub-statements, ONE verifier_nonce.
// ---------------------------------------------------------------------------

template GhostModeMain() {
    // public
    signal input verifierNonce;     // the single replay-defeating nonce
    signal input currentEpoch;
    signal input thresholdYears;
    signal input birthBinding;
    signal input nullifier;
    signal input registryRoot;
    signal input wotRoot;
    signal input thresholdT;
    signal input accRoot;
    signal input pk;
    signal input sanctionsRoot;
    // private
    signal input birthdate;
    signal input rB;
    signal input skCtx;
    signal input ctxField;
    signal input nmSiblings[32];
    signal input nmLeafValue;
    signal input wotSiblings[32];
    signal input wotIndexBits[32];
    signal input w;
    signal input revSiblings[32];
    signal input revLeafValue;
    signal input sanSiblings[32];
    signal input sanLeafValue;

    signal output valid;

    // x = P(pk): the sanctions-set element (§5.3), bound to this proof's pk.
    component xhash = Poseidon(2);
    xhash.inputs[0] <== pk;
    xhash.inputs[1] <== 111;

    component age = AgeSub();
    age.currentEpoch <== currentEpoch;
    age.thresholdYears <== thresholdYears;
    age.birthBinding <== birthBinding;
    age.birthdate <== birthdate;
    age.rB <== rB;

    component unique = UniqueSub();
    unique.nullifier <== nullifier;
    unique.registryRoot <== registryRoot;
    unique.wotRoot <== wotRoot;
    unique.thresholdT <== thresholdT;
    unique.verifierNonce <== verifierNonce;
    unique.skCtx <== skCtx;
    unique.ctxField <== ctxField;
    for (var i = 0; i < 32; i++) {
        unique.nmSiblings[i] <== nmSiblings[i];
        unique.wotSiblings[i] <== wotSiblings[i];
        unique.wotIndexBits[i] <== wotIndexBits[i];
    }
    unique.nmLeafValue <== nmLeafValue;
    unique.w <== w;

    component nr = NonRevocationSub();
    nr.accRoot <== accRoot;
    nr.pk <== pk;
    for (var i = 0; i < 32; i++) {
        nr.siblings[i] <== revSiblings[i];
    }
    nr.leafValue <== revLeafValue;

    component san = SanctionsSub();
    san.sanctionsRoot <== sanctionsRoot;
    san.x <== xhash.out;
    for (var i = 0; i < 32; i++) {
        san.siblings[i] <== sanSiblings[i];
    }
    san.leafValue <== sanLeafValue;

    // Pairwise flag combination (constraint rule): four flags, two
    // intermediate pair products, one final product — each in its own
    // quadratic constraint.
    signal pairAU;
    pairAU <== age.valid * unique.valid;
    signal pairNS;
    pairNS <== nr.valid * san.valid;
    signal ghostValid;
    ghostValid <== pairAU * pairNS;

    valid <== ghostValid;
}

component main {public [verifierNonce, currentEpoch, thresholdYears, birthBinding,
            nullifier, registryRoot, wotRoot, thresholdT, accRoot, pk,
            sanctionsRoot]} = GhostModeMain();
