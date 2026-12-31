pragma circom 2.0.0;

// ===========================================================================
// non_membership.circom — §5.3 (ErebusID v1.0, EIP-0002 + EIP-0003,
// vectors-1.2.0)
// Statement: ZK{ "THE enrolled identity behind this session is not in the
// sanctions accumulator"; (idSecret, paths) }. The holder's identity is
// mapped to the set element x = P(idCommit, 111) with
// idCommit = P(idSecret, 555) bound in-circuit to the identity registry;
// the verifier learns only "not sanctioned" — not the element, not the
// identity.
// ===========================================================================
//
// EIP-0002: the sanctions accumulator is the sparse Poseidon tree; the
// proof shows x's slot (low 48 bits of x) is EMPTY under the published
// root.
//
// EIP-0003 (this build's binding fix): the EIP-0002 element was
// P(pkMaster, 111) with pkMaster an UNBOUND secret — a sanctioned
// identity could present any other pkMaster and pass. The element is now
// keyed by the identity commitment, itself proven to be an enrolled
// identity under the public idRoot. The session tag is the EIP-0003
// scoped, non-enumerable one.
//
// UNLINKABILITY: idSecret is a SECRET input; x never leaves the circuit
// (only its low-48-bit slot index is used inside); the session tag is
// fresh per (verifier, nonce) and enumerable by no one.
//
// HONEST STATUS: COMPILED — see build/ (circom 2.1.9, --prime bls12381);
// Groth16 parameters from the reference dev ceremony (ceremony.sh); the
// production multi-party ceremony (§3.2) replaces them before production.

include "deps/erebusid_smt.circom";


template NonMembershipMain() {
    // Public: the current sanctions root, the fresh session tag and the
    // identity-registry root.
    signal input sanctionsRoot; // public: the sanctions accumulator root
    signal input sessionTag;    // public: P(idSecret, sessionScope)
    signal input idRoot;        // public: the identity-registry root

    // Secret: the identity secret and its witnesses, the verifier's
    // session material, the sanctions path.
    signal input idSecret;        // secret: P(Fr(skMaster), 444)
    signal input siblingsId[48];  // secret: identity-registry path
    signal input verifierPk;      // secret in the proof (public knowledge)
    signal input verifierNonce;   // secret in the proof (public challenge)
    signal input siblings[48];    // secret: sanctions non-membership path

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

    // The set element x = P(idCommit, 111), derived in circuit — it is
    // never revealed (only its low-48-bit slot index is used inside).
    component x = ErebusPoseidon(2);
    x.inputs[0] <== idc.idCommit;
    x.inputs[1] <== 111; // ZK_TAG_SANCTIONS (frozen, EIP-0002 §2)

    // Non-membership: x's slot is EMPTY under the published root.
    component smt = SmtNonMembership(48);
    smt.root <== sanctionsRoot;
    smt.key <== x.out;
    for (var i = 0; i < 48; i++) {
        smt.siblings[i] <== siblings[i];
    }
}

component main {public [sanctionsRoot, sessionTag, idRoot]} = NonMembershipMain();
