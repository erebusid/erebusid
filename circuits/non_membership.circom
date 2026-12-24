pragma circom 2.0.0;

// ===========================================================================
// non_membership.circom — §5.3 (ErebusID v1.0)
// Statement: ZK{ "my sanctioned-set element is not in the current sanctions
// accumulator"; (x, path) }. The holder's identity is hashed to a set
// element x = P(pk); the verifier learns only "not sanctioned".
// ===========================================================================
//
// APPENDIX A.0 DEVIATION NOTE (normative): the published test vectors hash
// with SHA3-256 out of circuit (the vectors' stand-in for the Poseidon
// instance P(x); see manifest.json). The in-circuit hash IS Poseidon over
// the BLS12-381 scalar field, per §3.2. The Poseidon constants are frozen
// before the Genesis window; until then, out-of-circuit verifier tooling
// uses the SHA3 stand-in and the roots in the vectors.
//
// CONSTRAINT RULES (build requirements — each is quadratic, i.e. at most
// ONE product of two signals per constraint):
//   * Merkle branch selection is written in the single-product form
//         branchL[i] <== acc[i] + indexBits[i] * (siblings[i] - acc[i]);
//         branchR[i] <== siblings[i] + indexBits[i] * (acc[i] - siblings[i]);
//   * validity flags are combined PAIRWISE through intermediate signals;
//     never a three-signal product.
//
// Includes: circomlib (poseidon, comparators, bitify). Depth: 32 levels.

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

/// Tree depth of the reference accumulators (§7.3 registries, §3.5
/// revocation/sanctions accumulators).

/// Canonical membership: prove `leaf` opens to `root` under `indexBits`.
/// sibling_is_right-style selection is folded into the two-product-free
/// branch form above; level 0 pairs on indexBits[0] (LSB-first, matching
/// the canonical SMT layout).
template SparseMerkleMembership(depth) {
    signal input root;              // public: the published root
    signal input leaf;              // the leaf value being opened
    signal input indexBits[depth];  // binary selector, LSB-first
    signal input siblings[depth];   // sibling hash at each level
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

/// Canonical non-membership (§5.3): the leaf slot at the element's index
/// MUST be the canonical empty leaf (0) and the opening from that empty
/// slot MUST reach the published root. An element present in the tree
/// cannot satisfy both.
template SparseMerkleNonMembership(depth) {
    signal input root;              // public: the published root
    signal input element;           // the element proven absent
    signal input indexBits[depth];  // binary index of `element`, LSB-first
    signal input siblings[depth];
    signal input leafValue;         // value stored at the element's slot
    signal output valid;

    // The slot must be empty: leafValue == 0.
    component iz = IsZero();
    iz.in <== leafValue;

    // The opening from the (empty) slot must reach the root.
    component mem = SparseMerkleMembership(depth);
    mem.root <== root;
    mem.leaf <== leafValue;
    for (var i = 0; i < depth; i++) {
        mem.indexBits[i] <== indexBits[i];
        mem.siblings[i] <== siblings[i];
    }

    // Pairwise flag combination (constraint rule): one product.
    signal pairValid;
    pairValid <== iz.out * mem.valid;
    valid <== pairValid;
}

/// §5.3 main. Public: sanctionsRoot. Private: x (= P(pk), the holder's
/// sanctions-set element), the sibling path and the (empty) slot value.
template NonMembershipMain() {
    // public
    signal input sanctionsRoot;
    // private
    signal input x;                 // set element x = P(pk)
    signal input siblings[32];
    signal input leafValue;         // must be 0 (empty slot)

    signal output valid;

    // The tree index is the low 32 bits of x (LSB-first, canonical SMT).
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

component main {public [sanctionsRoot]} = NonMembershipMain();
