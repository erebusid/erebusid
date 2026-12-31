pragma circom 2.0.0;

// ===========================================================================
// uniqueness.circom — §5.2 (ErebusID v1.0, EIP-0002 + EIP-0003,
// vectors-1.2.0)
// Statement: ZK{ "THE enrolled identity behind this session has exactly
// one live entry in context ctx" } — the circuit that replaces CAPTCHAs,
// phone verification and iris scans: proof of unique humanness with ZERO
// stored personal data.
// ===========================================================================
//
// EIP-0002: the nullifier is the IN-CIRCUIT Poseidon derivation
// N = P(skCtx, 111, ctxField) — the SHA3/Poseidon mismatch is gone.
//
// EIP-0003 (this build's binding fix):
//   * idCommit = P(idSecret, 555) is derived IN CIRCUIT and proven MEMBER
//     of the identity-registry tree under the public idRoot — the secret
//     that drives the nullifier is THE enrolled identity's secret. The
//     EIP-0002 build took skCtx and pkMaster as UNRELATED secrets, which
//     let anyone mint unlimited unique identities; that hole is closed.
//   * sessionTag = P(idSecret, P(verifierPk, nonce, 888)) — scoped and
//     NOT enumerable (the EIP-0002 tag P(pkMaster, nonce) could be
//     matched by anyone holding the nonce against the public WoT keys).
//   * skCtx is the in-circuit Poseidon zkCtx = P(idSecret, 777, ctxField)
//     — HKDF-SHA3 cannot be proven in a circuit.
//
// UNIQUENESS = NON-MEMBERSHIP: the probe slot at index N (low 48 bits,
// LSB-first) is EMPTY in the context registry tree with published root.
//
// UNLINKABILITY: idSecret is a SECRET input; the public sessionTag is
// fresh per (verifier, nonce) and derivable by no one else.
//
// HONEST STATUS: COMPILED — see build/ (circom 2.1.9, --prime bls12381);
// Groth16 parameters from the reference dev ceremony (ceremony.sh); the
// production multi-party ceremony (§3.2) replaces them before production.

include "deps/erebusid_smt.circom";


template UniquenessMain() {
    // Public: the registry state, the context, the derived nullifier, the
    // fresh session tag and the identity-registry root.
    signal input registryRoot;   // public: the context's registry root
    signal input ctxField;       // public: ctx as a field element
    signal input nullifier;      // public: N = P(zkCtx, 111, ctxField)
    signal input sessionTag;     // public: P(idSecret, sessionScope)
    signal input idRoot;         // public: the identity-registry root

    // Secret: the identity secret and its witnesses, the verifier's
    // session material.
    signal input idSecret;             // secret: P(Fr(skMaster), 444)
    signal input siblingsId[48];       // secret: identity-registry path
    signal input verifierPk;           // secret in the proof (public knowledge)
    signal input verifierNonce;        // secret in the proof (public challenge)
    signal input siblings[48];         // secret: registry non-membership path

    // --- identity binding (EIP-0003 §1) ---
    component idc = IdCommitment();
    idc.idSecret <== idSecret;
    component mem = SmtMembership(48);
    mem.root <== idRoot;
    mem.key <== idc.idCommit;
    mem.leaf <== 1; // enrolled leaves store the value 1 (§1)
    for (var i = 0; i < 48; i++) {
        mem.siblings[i] <== siblingsId[i];
    }

    // --- session binding (EIP-0003 §2) ---
    component sb = ScopedSession();
    sb.idSecret <== idSecret;
    sb.verifierPk <== verifierPk;
    sb.verifierNonce <== verifierNonce;
    sb.sessionTag === sessionTag;

    // --- nullifier derivation, bound to the same idSecret ---
    component ck = ZkContextSecret();
    ck.idSecret <== idSecret;
    ck.ctxField <== ctxField;
    component nf = ZkNullifier();
    nf.skCtx <== ck.zkCtx;
    nf.ctxField <== ctxField;
    nf.nullifier === nullifier;

    // --- uniqueness: N's slot is EMPTY under the published registry root ---
    component smt = SmtNonMembership(48);
    smt.root <== registryRoot;
    smt.key <== nullifier;
    for (var i = 0; i < 48; i++) {
        smt.siblings[i] <== siblings[i];
    }
}

component main {public [registryRoot, ctxField, nullifier, sessionTag, idRoot]} = UniquenessMain();
