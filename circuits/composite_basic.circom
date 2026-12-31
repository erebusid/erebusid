pragma circom 2.0.0;

// ===========================================================================
// composite_basic.circom — §5.4 (ErebusID v1.0, EIP-0001 + EIP-0002 +
// EIP-0003, vectors-1.2.0). Selective disclosure: ONE proof carrying the
// sub-statements the verifier needs and NOTHING else — age ∧ unique ∧
// non-revoked, session-bound, identity-bound.
// ===========================================================================
//
// EIP-0001: civil-day age with a verifier-computed maxBirthdate; validity
// is FORCED (no `valid` output).
//
// EIP-0002: Poseidon everywhere; sparse Poseidon trees.
//
// EIP-0003 (this build's binding fix): the bundle derives from the ONE
// secret idSecret whose commitment idCommit = P(idSecret, 555) is proven
// MEMBER of the identity registry (public idRoot):
//   * nullifier = P(P(idSecret, 777, ctxField), 111, ctxField) — bound;
//   * revokeLeaf = P(idCommit, 333) — bound (no revocation dodge);
//   * sessionTag = P(idSecret, P(verifierPk, nonce, 888)) — scoped,
//     non-enumerable.

include "deps/erebusid_smt.circom";


template CompositeBasicMain() {
    // Public.
    signal input registryRoot;   // public: the context's registry root
    signal input ctxField;       // public: ctx as a field element
    signal input nullifier;      // public: N = P(zkCtx, 111, ctxField)
    signal input accRoot;        // public: the revocation accumulator root
    signal input maxBirthdate;   // public: civil-days cutoff, verifier-computed
    signal input birthBinding;   // public: P(birthdateDays, rB)
    signal input sessionTag;     // public: P(idSecret, sessionScope)
    signal input idRoot;         // public: the identity-registry root

    // Secret.
    signal input idSecret;              // secret: P(Fr(skMaster), 444)
    signal input siblingsId[48];        // secret: identity-registry path
    signal input verifierPk;            // secret in the proof (public knowledge)
    signal input verifierNonce;         // secret in the proof (public challenge)
    signal input birthdateDays;         // secret: civil days since 1900-01-01
    signal input rB;                    // secret: commitment opening randomness
    signal input siblingsU[48];         // secret: uniqueness witness path
    signal input siblingsR[48];         // secret: non-revocation witness path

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

    // --- age (§5.1, EIP-0001) ---
    component hb = ErebusPoseidon(2);
    hb.inputs[0] <== birthdateDays;
    hb.inputs[1] <== rB;
    hb.out === birthBinding;
    component le = LessEqThan(32);
    le.in[0] <== birthdateDays;
    le.in[1] <== maxBirthdate;
    le.out === 1; // forced: no eligible-0 proof can be minted

    // --- uniqueness (§5.2, EIP-0002 + EIP-0003) ---
    component ck = ZkContextSecret();
    ck.idSecret <== idSecret;
    ck.ctxField <== ctxField;
    component nf = ZkNullifier();
    nf.skCtx <== ck.zkCtx;
    nf.ctxField <== ctxField;
    nf.nullifier === nullifier;
    component smtU = SmtNonMembership(48);
    smtU.root <== registryRoot;
    smtU.key <== nullifier;
    for (var i = 0; i < 48; i++) {
        smtU.siblings[i] <== siblingsU[i];
    }

    // --- non-revocation (§4.5, EIP-0002 + EIP-0003) ---
    component leaf = ErebusPoseidon(2);
    leaf.inputs[0] <== idc.idCommit;
    leaf.inputs[1] <== 333; // ZK_TAG_REVOKE_LEAF
    component smtR = SmtNonMembership(48);
    smtR.root <== accRoot;
    smtR.key <== leaf.out;
    for (var i = 0; i < 48; i++) {
        smtR.siblings[i] <== siblingsR[i];
    }
}

component main {public [registryRoot, ctxField, nullifier, accRoot, maxBirthdate, birthBinding, sessionTag, idRoot]} = CompositeBasicMain();
