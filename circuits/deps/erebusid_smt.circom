pragma circom 2.0.0;

// ===========================================================================
// erebusid_smt.circom — shared templates (EIP-0002, vectors-1.1.0)
// The OPERATIVE sparse Poseidon Merkle tree of the network registries:
// depth DEPTH, index = the low DEPTH bits of the key field element
// (LSB-first), empty leaf 0, node = Poseidon(L, R) — exactly
// `erebusid_core::smt::SparsePoseidonTree`. circomlib is a build-time
// dependency resolved via the `circomlib/` symlink (nothing GPL is
// vendored into this Apache-2.0 repository).
//
// This file has NO main: it is included by the five top-level circuits.
// ===========================================================================

include "circomlib/poseidon.circom";
include "circomlib/bitify.circom";
include "circomlib/comparators.circom";

/// The Poseidon instance every ErebusID derivation uses: P(x_1..x_n) with
/// initialState = 0, one output (circomlib PoseidonEx semantics — the same
/// function `erebusid_core::poseidon::poseidon` computes).
template ErebusPoseidon(n) {
    signal input inputs[n];
    signal output out;
    component p = Poseidon(n);
    for (var i = 0; i < n; i++) {
        p.inputs[i] <== inputs[i];
    }
    out <== p.out;
}

/// Non-membership in a sparse Poseidon tree (EIP-0002 §3):
///   * the probe index is the low `depth` bits (LSB-first) of `key`;
///   * the leaf at that index is EMPTY (the accumulator leaf is 0);
///   * the sibling path hashes up to `root`.
/// One Poseidon per level via the swap trick (single product per line):
///   a = acc + bit·(sib − acc);  b = sib + bit·(acc − sib);
///   acc' = P(a, b)  — P(acc, sib) when bit = 0, P(sib, acc) when bit = 1.
/// Showing the empty leaf at the probe index proves `key` is NOT in the
/// tree (§5.2 uniqueness, §4.5 non-revocation, §5.3 sanctions).
template SmtNonMembership(depth) {
    signal input root;            // public: the registry root
    signal input key;             // the derived field element being probed
    signal input siblings[depth]; // secret witness from the tree
    signal output index;          // the probe index (re-derived in circuit)

    // 255 bits, NOT 254: a Poseidon output spans the whole scalar field
    // (r < 2^255), and any key >= 2^254 (~50% of keys) would fail the
    // decomposition constraint and reject a legitimate prover.
    component bits = Num2Bits(255);
    bits.in <== key;

    signal accS[depth + 1];
    accS[0] <== 0; // the empty leaf (§3: empty leaf = 0)

    signal swapA[depth]; // a = acc + bit·(sib − acc)
    signal swapB[depth]; // b = sib + bit·(acc − sib)
    component h[depth];  // acc' = P(a, b)
    for (var i = 0; i < depth; i++) {
        swapA[i] <== accS[i] + bits.out[i] * (siblings[i] - accS[i]);
        swapB[i] <== siblings[i] + bits.out[i] * (accS[i] - siblings[i]);
        h[i] = ErebusPoseidon(2);
        h[i].inputs[0] <== swapA[i];
        h[i].inputs[1] <== swapB[i];
        accS[i + 1] <== h[i].out;
    }
    accS[depth] === root; // the path binds to the published root

    // The probe index is the low `depth` bits of the key, re-derived in
    // circuit so no separate (trustable) index input is needed.
    component idx = Bits2Num(depth);
    for (var i = 0; i < depth; i++) {
        idx.in[i] <== bits.out[i];
    }
    index <== idx.out;
}

/// Membership in a sparse Poseidon tree (EIP-0003 §1, identity registry):
/// the probe slot HOLDS the (nonzero) leaf; the sibling path hashes up to
/// `root`. Used for the identity-registry proof that binds `idSecret` to
/// ONE enrolled identity without revealing which (Semaphore pattern).
template SmtMembership(depth) {
    signal input root;            // public: the registry root
    signal input key;             // the enrolled commitment being proven
    signal input leaf;            // the value stored at the probe slot (nonzero)
    signal input siblings[depth]; // secret witness from the tree

    // 255 bits, NOT 254: a Poseidon output spans the whole scalar field
    // (r < 2^255), and any key >= 2^254 (~50% of keys) would fail the
    // decomposition constraint and reject a legitimate prover.
    component bits = Num2Bits(255);
    bits.in <== key;

    signal accS[depth + 1];
    accS[0] <== leaf; // the enrolled leaf sits at the probe slot

    signal swapA[depth];
    signal swapB[depth];
    component h[depth];
    for (var i = 0; i < depth; i++) {
        swapA[i] <== accS[i] + bits.out[i] * (siblings[i] - accS[i]);
        swapB[i] <== siblings[i] + bits.out[i] * (accS[i] - siblings[i]);
        h[i] = ErebusPoseidon(2);
        h[i].inputs[0] <== swapA[i];
        h[i].inputs[1] <== swapB[i];
        accS[i + 1] <== h[i].out;
    }
    accS[depth] === root; // the path binds to the published root
}

/// EIP-0003 §1 — the identity commitment:
/// `idCommit = P(idSecret, 555)`, the PUBLIC enrollment leaf of the
/// identity-registry tree (slot = low 48 bits, value 1). Every identity
/// proof re-derives it in-circuit from the secret `idSecret` and proves
/// its membership under `idRoot` — the binding EIP-0002 lacked.
template IdCommitment() {
    signal input idSecret;    // secret
    signal output idCommit;   // committed under the identity-registry root
    component ic = ErebusPoseidon(2);
    ic.inputs[0] <== idSecret;
    ic.inputs[1] <== 555; // ZK_TAG_ID_COMMIT (frozen, EIP-0003 §1)
    idCommit <== ic.out;
}

/// EIP-0003 §1 — the Poseidon ZK context secret (replaces the HKDF
/// `skCtx` of EIP-0002, which no circuit could prove):
/// `zkCtx = P(idSecret, 777, ctxField)` — same secret as the identity
/// commitment above, per-context unlinkable.
template ZkContextSecret() {
    signal input idSecret;   // secret
    signal input ctxField;   // public
    signal output zkCtx;     // feeds ZkNullifier
    component ck = ErebusPoseidon(3);
    ck.inputs[0] <== idSecret;
    ck.inputs[1] <== 777; // ZK_TAG_CTX_SECRET (frozen, EIP-0003 §1)
    ck.inputs[2] <== ctxField;
    zkCtx <== ck.out;
}

/// EIP-0003 §2 — the verifier-scoped session binding:
/// `sessionScope = P(Fr(verifierPk), Fr(nonce), 888)` (both public
/// knowledge), `sessionTag = P(idSecret, sessionScope)` (only public
/// output).
///
/// FLAW FIXED: the EIP-0002 tag `P(pkMaster, nonce)` was enumerable —
/// the WoT graph is public, so anyone with the nonce matched the tag
/// against every registered pk and deanonymized the proof. The tag now
/// derives from the SECRET `idSecret` (not derivable from the public
/// `idCommit`); enumeration is impossible, freshness survives (one tag
/// per (verifier, nonce)).
template ScopedSession() {
    signal input idSecret;      // secret
    signal input verifierPk;    // public knowledge, secret in the proof
    signal input verifierNonce; // public challenge, secret in the proof
    signal output sessionTag;   // public: fresh per (verifier, nonce)

    component scope = ErebusPoseidon(3);
    scope.inputs[0] <== verifierPk;
    scope.inputs[1] <== verifierNonce;
    scope.inputs[2] <== 888; // ZK_TAG_SESSION_SCOPE (frozen, EIP-0003 §2)

    component tag = ErebusPoseidon(2);
    tag.inputs[0] <== idSecret;
    tag.inputs[1] <== scope.out;
    sessionTag <== tag.out;
}

/// Session binding (EIP-0002 §4, SUPERSEDED by ScopedSession — kept only
/// so the frozen EIP-0002-era reference artifacts still compile; new
/// circuits MUST use ScopedSession).
template SessionBinding() {
    signal input pkMaster;        // secret
    signal input verifierNonce;   // secret
    signal output sessionTag;     // public: fresh per session
    component st = ErebusPoseidon(2);
    st.inputs[0] <== pkMaster;
    st.inputs[1] <== verifierNonce;
    sessionTag <== st.out;
}

/// In-circuit nullifier (EIP-0002 §2): N = P(skCtx, 111, ctxField).
/// Tag 111 = ZK_TAG_NULLIFIER (frozen with the circuits; §3.3 tags rendered
/// as field constants). Exactly `erebusid_core::zk::zk_nullifier_from_context_key`.
template ZkNullifier() {
    signal input skCtx;      // secret
    signal input ctxField;   // public: ctx rendered as a field element
    signal output nullifier; // public
    component nf = ErebusPoseidon(3);
    nf.inputs[0] <== skCtx;
    nf.inputs[1] <== 111;
    nf.inputs[2] <== ctxField;
    nullifier <== nf.out;
}
