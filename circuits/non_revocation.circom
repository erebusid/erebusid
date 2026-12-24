pragma circom 2.0.0;

// ===========================================================================
// non_revocation.circom — §3.5 / §4.5 (ErebusID v1.0)
// Statement: ZK{ "pk ∉ revocation accumulator" } — revocation without a
// list. There is no CRL to steal, no revocation database to breach: the
// accumulator is a single public value replicated everywhere, and all
// future proofs automatically fail once a key is accumulated.
// ===========================================================================
//
// APPENDIX A.0 DEVIATION NOTE (normative): the published test vectors hash
// with SHA3-256 out of circuit (stand-in for the Poseidon instance P(x);
// see manifest.json). In-circuit hashing IS Poseidon over the BLS12-381
// scalar field per §3.2; the revocation accumulator leaf is
// leaf(pk) = Poseidon(pk, TAG). Poseidon constants frozen before Genesis.
//
// CONSTRAINT RULES (build requirements — at most ONE product of two signals
// per constraint; flags combined pairwise via intermediate signals).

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


/// In-circuit revocation-accumulator leaf tag (§4.5 out-of-circuit tag:
/// b"erebus:revoke"; the numeric field tag is frozen before Genesis).

/// The revocation accumulator leaf for a key: Poseidon(pk, TAG).
template RevokeLeaf() {
    signal input pk;
    signal output leaf;
    component h = Poseidon(2);
    h.inputs[0] <== pk;
    h.inputs[1] <== 333;
    leaf <== h.out;
}

/// Canonical membership (identical copy — see non_membership.circom; a
/// file containing `main` cannot be included, so the reference layout
/// keeps every circuit standalone-compilable).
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

/// Canonical non-membership (identical copy — see non_membership.circom).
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

/// §3.5 / §4.5 main: prove the holder's key is NOT in the revocation
/// accumulator at the published root.
template NonRevocationMain() {
    // public
    signal input accRoot;           // current revocation accumulator root
    signal input pk;                // the key proven un-revoked
    // private
    signal input siblings[32];
    signal input leafValue;         // the slot value (must be empty)

    signal output valid;

    component leaf = RevokeLeaf();
    leaf.pk <== pk;

    // The leaf slot for pk's index must be empty and must open to accRoot.
    component idx = Num2Bits(32);
    idx.in <== leaf.leaf;           // tree index derived from the leaf hash

    component nm = SparseMerkleNonMembership(32);
    nm.root <== accRoot;
    nm.element <== leaf.leaf;
    for (var i = 0; i < 32; i++) {
        nm.indexBits[i] <== idx.out[i];
        nm.siblings[i] <== siblings[i];
    }
    nm.leafValue <== leafValue;

    valid <== nm.valid;
}

component main {public [accRoot, pk]} = NonRevocationMain();
