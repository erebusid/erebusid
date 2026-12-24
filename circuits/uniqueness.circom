pragma circom 2.0.0;

// ===========================================================================
// uniqueness.circom — §5.2 (ErebusID v1.0)
// Statement: ZK{ "this identity has exactly one live entry in context ctx";
// (sk, path) } — the circuit that replaces CAPTCHAs, phone-number
// verification and iris scans: proof of unique humanness with ZERO stored
// personal data.
// ===========================================================================
//
// APPENDIX A.0 DEVIATION NOTE (normative): the published test vectors hash
// with SHA3-256 out of circuit (stand-in for the Poseidon instance P(x);
// see manifest.json). In-circuit hashing IS Poseidon over the BLS12-381
// scalar field per §3.2; the domain-separation tags (§3.3) enter as field
// constants below. Poseidon constants frozen before the Genesis window.
//
// CONSTRAINT RULES (build requirements — at most ONE product of two signals
// per constraint; the three validity flags are combined PAIRWISE:
//   pairValid <== nm.valid * mem.valid;  isUnique <== pairValid * ge.out;
// never a three-signal product).
//
// NOTE: the canonical Merkle templates live in non_membership.circom; they
// are repeated here because the reference layout keeps every circuit
// standalone-compilable (a file containing `main` cannot be included).
// The two copies are kept textually identical by the release tooling.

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


/// Domain-separation field constants (§3.3 tags, rendered as field
/// elements; the out-of-circuit tags are b"erebus:nullifier" /
/// b"erebus:key" — the in-circuit Poseidon uses these numeric tags).

/// Canonical membership (see non_membership.circom — identical copy).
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

/// Canonical non-membership (see non_membership.circom — identical copy).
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

template UniquenessMain() {
    // public (§5.2)
    signal input nullifier;         // the registry-announced nullifier
    signal input registryRoot;      // nullifier registry root (§7.3)
    signal input wotRoot;           // web-of-trust root (§6.1)
    signal input thresholdT;        // T, as a 64-bit integer
    // private
    signal input skCtx;             // the context key (never the master!)
    signal input ctxField;          // context string as a field element
    signal input nmSiblings[32]; // registry non-membership path
    signal input nmLeafValue;       // registry slot value (must be empty)
    signal input wotSiblings[32];// WoT membership path of the attestor
    signal input wotIndexBits[32];
    signal input w;                 // claimed live-weight (64-bit, §4.3)

    signal output valid;

    // --- Nullifier derivation (§3.3 / B.1, in-circuit Poseidon form):
    // nullifier == P(sk ‖ "erebus:nullifier" ‖ ctx). ---
    component nf = Poseidon(3);
    nf.inputs[0] <== skCtx;
    nf.inputs[1] <== 111;
    nf.inputs[2] <== ctxField;
    component eqN = IsEqual();
    eqN.in[0] <== nf.out;
    eqN.in[1] <== nullifier;

    // --- Non-membership of the nullifier in the registry (§5.2: "not
    // already used"); the nullifier's low bits index its slot. ---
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

    // --- Membership against the WoT root (§5.2: attestation-weight ≥ T);
    // the leaf value is bound to the claimed weight. ---
    component wBits = Num2Bits(64);
    wBits.in <== w;
    component wleaf = Poseidon(2);
    wleaf.inputs[0] <== w;
    wleaf.inputs[1] <== 222;
    component mem = SparseMerkleMembership(32);
    mem.root <== wotRoot;
    mem.leaf <== wleaf.out;
    for (var i = 0; i < 32; i++) {
        mem.indexBits[i] <== wotIndexBits[i];
        mem.siblings[i] <== wotSiblings[i];
    }
    component ge = GreaterEqThan(64);
    ge.in[0] <== w;
    ge.in[1] <== thresholdT;

    // --- Pairwise flag combination (constraint rule) — three flags,
    // two products, each in its own constraint: ---
    signal pairValid;
    pairValid <== nm.valid * mem.valid;
    signal isUnique;
    isUnique <== pairValid * ge.out;
    signal withDerivation;
    withDerivation <== isUnique * eqN.out;

    valid <== withDerivation;
}

component main {public [nullifier, registryRoot, wotRoot, thresholdT]} = UniquenessMain();
