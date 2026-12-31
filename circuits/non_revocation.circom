pragma circom 2.0.0;

// ===========================================================================
// non_revocation.circom — §3.5 / §4.5 (ErebusID v1.0, EIP-0002 + EIP-0003,
// vectors-1.2.0)
// Statement: ZK{ "THE enrolled identity behind this session is not in the
// revocation accumulator" } — revocation without a registry of who checked
// in, and without revealing who is proving.
// ===========================================================================
//
// EIP-0002: the revocation accumulator is the sparse Poseidon tree;
// revokeLeaf = P(pkMaster, 333); the proof shows the leaf's slot (low 48
// bits) is EMPTY under the published root.
//
// EIP-0003 (this build's binding fix): the EIP-0002 leaf was keyed by
// pkMaster with pkMaster an UNBOUND secret — a revoked identity could
// present any other pkMaster and pass. The leaf is now
// revokeLeaf = P(idCommit, 333) with idCommit = P(idSecret, 555) bound
// in-circuit to the identity registry (public idRoot). The session tag is
// the EIP-0003 scoped, non-enumerable one.
//
// UNLINKABILITY: idSecret is a SECRET input; the revocation leaf never
// leaves the circuit; the session tag is fresh per (verifier, nonce) and
// enumerable by no one.
//
// HONEST STATUS: COMPILED — see build/ (circom 2.1.9, --prime bls12381);
// Groth16 parameters from the reference dev ceremony (ceremony.sh); the
// production multi-party ceremony (§3.2) replaces them before production.

include "deps/erebusid_smt.circom";


template NonRevocationMain() {
    // Public: the current revocation-accumulator root, the fresh session
    // tag and the identity-registry root.
    signal input accRoot;    // public: the revocation accumulator root
    signal input sessionTag; // public: P(idSecret, sessionScope)
    signal input idRoot;     // public: the identity-registry root

    // Secret: the identity secret and its witnesses, the verifier's
    // session material, the revocation path.
    signal input idSecret;        // secret: P(Fr(skMaster), 444)
    signal input siblingsId[48];  // secret: identity-registry path
    signal input verifierPk;      // secret in the proof (public knowledge)
    signal input verifierNonce;   // secret in the proof (public challenge)
    signal input siblings[48];    // secret: non-revocation path

    // --- identity binding (EIP-0003 §1) ---
    component idc = IdCommitment();
    idc.idSecret <== idSecret;
    component mem = SmtMembership(48);
    mem.root <== idRoot;
    mem.key <== idc.idCommit;
    mem.leaf <== 1;
    for (var i = 0; i < 48; i++) {
        mem.siblings[i] <== siblingsId[i];
    }

    // --- session binding (EIP-0003 §2) ---
    component sb = ScopedSession();
    sb.idSecret <== idSecret;
    sb.verifierPk <== verifierPk;
    sb.verifierNonce <== verifierNonce;
    sb.sessionTag === sessionTag;

    // The revocation leaf, keyed by the bound identity commitment.
    component leaf = ErebusPoseidon(2);
    leaf.inputs[0] <== idc.idCommit;
    leaf.inputs[1] <== 333; // ZK_TAG_REVOKE_LEAF (frozen, EIP-0002 §2)

    // Non-membership: the leaf's slot is EMPTY under the published root.
    component smt = SmtNonMembership(48);
    smt.root <== accRoot;
    smt.key <== leaf.out;
    for (var i = 0; i < 48; i++) {
        smt.siblings[i] <== siblings[i];
    }
}

component main {public [accRoot, sessionTag, idRoot]} = NonRevocationMain();
