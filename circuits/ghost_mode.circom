pragma circom 2.0.0;

// ===========================================================================
// ghost_mode.circom — §5.5, the flagship bundle (ErebusID v1.0, EIP-0001 +
// EIP-0002 + EIP-0003, vectors-1.2.0). ONE proof bundle asserting,
// simultaneously:
//
//     "I am a live enrolled identity. I am unique in this context. I am of
//      legal age. I am not revoked. I am not sanctioned."
//
// ...while revealing neither exact age, nor gender, nor nationality, nor
// history, nor ANY linking information across sessions — not even to the
// verifier itself. One proof, five assurances, zero data — the
// anti-honeypot: even a total breach of the verifier yields nothing,
// because nothing was stored.
// ===========================================================================
//
// EIP-0001: the age sub-statement uses CIVIL DAYS with a VERIFIER-computed
// public maxBirthdate (the v1.0 365-day year drifted 4–5 days early).
//
// EIP-0002: all derivations are Poseidon — circuit, core and SDK agree
// bit-for-bit; the registries are sparse Poseidon trees (§3); validity is
// FORCED (no `valid` output — a failing sub-statement makes proving fail).
//
// EIP-0003 (this build's binding fix): EVERYTHING derives from the one
// secret `idSecret`:
//   * idCommit = P(idSecret, 555) proven MEMBER of the identity registry
//     (public idRoot) — the EIP-0002 build used UNRELATED secrets skCtx /
//     pkMaster, letting anyone mint unlimited unique identities or dodge
//     revocation with a fresh unbound key; closed.
//   * nullifier = P(P(idSecret, 777, ctxField), 111, ctxField) — bound.
//   * revokeLeaf = P(idCommit, 333), sanctions x = P(idCommit, 111) — bound.
//   * sessionTag = P(idSecret, P(verifierPk, nonce, 888)) — scoped and
//     non-enumerable (the EIP-0002 tag was matchable against the public
//     WoT keys by anyone holding the nonce).

include "deps/erebusid_smt.circom";


template GhostModeMain() {
    // Public.
    signal input registryRoot;  // public: the context's registry root
    signal input ctxField;      // public: ctx as a field element
    signal input nullifier;     // public: N = P(zkCtx, 111, ctxField)
    signal input accRoot;       // public: the revocation accumulator root
    signal input sanctionsRoot; // public: the sanctions accumulator root
    signal input maxBirthdate;  // public: civil-days cutoff, verifier-computed
    signal input birthBinding;  // public: P(birthdateDays, rB)
    signal input sessionTag;    // public: P(idSecret, sessionScope)
    signal input idRoot;        // public: the identity-registry root

    // Secret.
    signal input idSecret;              // secret: P(Fr(skMaster), 444)
    signal input siblingsId[48];        // secret: identity-registry path
    signal input verifierPk;            // secret in the proof (public knowledge)
    signal input verifierNonce;         // secret in the proof (public challenge)
    signal input birthdateDays;         // secret: civil days since 1900-01-01
    signal input rB;                    // secret: commitment opening randomness
    signal input siblingsU[48];         // secret: uniqueness witness path
    signal input siblingsR[48];         // secret: non-revocation witness path
    signal input siblingsS[48];         // secret: sanctions witness path

    // --- identity binding (EIP-0003 §1): the WHOLE bundle is about THE
    //     enrolled identity behind idSecret ---
    component idc = IdCommitment();
    idc.idSecret <== idSecret;
    component mem = SmtMembership(48);
    mem.root <== idRoot;
    mem.key <== idc.idCommit;
    mem.leaf <== 1;
    for (var i = 0; i < 48; i++) {
        mem.siblings[i] <== siblingsId[i];
    }

    // --- session binding (EIP-0003 §2): one scoped tag binds the bundle ---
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

    // --- uniqueness (§5.2, EIP-0002 + EIP-0003): in-circuit nullifier ---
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

    // --- non-revocation (§4.5): leaf keyed by the bound idCommit ---
    component leaf = ErebusPoseidon(2);
    leaf.inputs[0] <== idc.idCommit;
    leaf.inputs[1] <== 333; // ZK_TAG_REVOKE_LEAF
    component smtR = SmtNonMembership(48);
    smtR.root <== accRoot;
    smtR.key <== leaf.out;
    for (var i = 0; i < 48; i++) {
        smtR.siblings[i] <== siblingsR[i];
    }

    // --- sanctions clearance (§5.3): x = P(idCommit, 111) ---
    component x = ErebusPoseidon(2);
    x.inputs[0] <== idc.idCommit;
    x.inputs[1] <== 111; // ZK_TAG_SANCTIONS
    component smtS = SmtNonMembership(48);
    smtS.root <== sanctionsRoot;
    smtS.key <== x.out;
    for (var i = 0; i < 48; i++) {
        smtS.siblings[i] <== siblingsS[i];
    }
}

component main {public [registryRoot, ctxField, nullifier, accRoot, sanctionsRoot, maxBirthdate, birthBinding, sessionTag, idRoot]} = GhostModeMain();
