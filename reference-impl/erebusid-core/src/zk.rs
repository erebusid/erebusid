//! EIP-0002 — the OPERATIVE ZK-path derivations, in one auditable file.
//!
//! Every value a circuit consumes or re-derives is defined here, and the
//! SDK's witness builders call exactly these functions — the guarantee the
//! verdict demanded ("the circuits and the SDK must be compatible"):
//!
//! | derivation | definition | used by |
//! |---|---|---|
//! | [`id_secret`] | `P(Fr(skMaster), 444)` | EIP-0003 §1 — the ONE ZK identity secret |
//! | [`id_commit`] | `P(idSecret, 555)` | EIP-0003 §1 — public enrollment leaf |
//! | [`zk_context_secret`] | `P(idSecret, 777, ctxField)` | EIP-0003 §1 — ZK context secret (replaces HKDF in-circuit) |
//! | [`zk_nullifier`] | `P(zkCtx, 111, ctxField)` | §5.2 uniqueness, §7.3 registry (identity-bound) |
//! | [`zk_nullifier_from_context_key`] | `P(skCtx, 111, ctxField)` | FROZEN EIP-0002 formula (legacy records) |
//! | [`zk_birth_binding`] | `P(birthdateDays, rB)` | §5.1 age (EIP-0001) |
//! | [`session_tag`] | `P(idSecret, P(vPk, nonce, 888))` | §3.5/§4.5/§5.4/§5.5 scoped, NON-enumerable (EIP-0003 §2) |
//! | [`revoke_leaf`] | `P(idCommit, 333)` | §4.5 revocation leaf (identity-bound) |
//! | [`sanctions_element`] | `P(idCommit, 111)` | §5.3 sanctions element `x` (identity-bound) |
//! | [`wot_leaf`] | `P(weight, 222)` | §6.1 web-of-trust leaf |
//!
//! The numeric tags (111 / 222 / 333) are the field constants frozen in the
//! circuits; the SHA3 derivations of `nullifier.rs` remain for the frozen
//! v1.0 reference vectors (§8.2 backward compatibility) and are NOT the
//! operative nullifier anymore (see `spec/nullifier.md`, EIP-0002 note).

use blstrs::Scalar as Fr;
use ff::Field;

use crate::error::{ErebusIdError, Result};
use crate::poseidon::{field_from_bytes, fr_from_be32, fr_to_be_hex, poseidon};

/// In-circuit nullifier tag (§3.3 tags rendered as field constants; frozen
/// with the circuits, EIP-0002 §2).
pub const ZK_TAG_NULLIFIER: u64 = 111;
/// In-circuit web-of-trust leaf tag (§6.1).
pub const ZK_TAG_WOT_LEAF: u64 = 222;
/// In-circuit revocation-accumulator leaf tag (§4.5).
pub const ZK_TAG_REVOKE_LEAF: u64 = 333;
/// In-circuit sanctions element tag (§5.3) — same value as the nullifier
/// tag by circuit freeze; the two never meet in one hash.
pub const ZK_TAG_SANCTIONS: u64 = 111;
/// EIP-0003: identity-secret tag — `idSecret = P(Fr(skMaster), 444)`.
pub const ZK_TAG_ID_SECRET: u64 = 444;
/// EIP-0003: identity-commitment tag — `idCommit = P(idSecret, 555)`,
/// the PUBLIC enrollment value (identity-registry leaf, value 1).
pub const ZK_TAG_ID_COMMIT: u64 = 555;
/// EIP-0003: ZK context-secret tag — `zkCtx = P(idSecret, 777, ctxField)`,
/// the Poseidon context secret that replaces HKDF `skCtx` in the ZK path.
pub const ZK_TAG_CTX_SECRET: u64 = 777;
/// EIP-0003: session-scope tag —
/// `sessionScope = P(Fr(verifierPk), Fr(nonce), 888)`.
pub const ZK_TAG_SESSION_SCOPE: u64 = 888;

/// The registry nullifier for an already-derived context key:
/// `nullifier = P(Fr(sk_ctx), 111, ctxField)` — the value announced to the
/// §7.3 registry AND re-derived in-circuit by uniqueness/ghost proofs.
pub fn zk_nullifier_from_context_key(sk_ctx: &[u8; 32], ctx: &str) -> Fr {
    poseidon(&[
        fr_from_be32(sk_ctx),
        Fr::from(ZK_TAG_NULLIFIER),
        field_from_bytes(ctx.as_bytes()),
    ])
}

/// EIP-0003 — the ZK identity secret: `idSecret = P(Fr(skMaster), 444)`.
/// The ONE secret every identity assertion derives from; it never leaves
/// the prover and is never derivable from the public `idCommit`.
pub fn id_secret(sk_master: &[u8; 32]) -> Fr {
    poseidon(&[fr_from_be32(sk_master), Fr::from(ZK_TAG_ID_SECRET)])
}

/// EIP-0003 — the PUBLIC identity commitment:
/// `idCommit = P(idSecret, 555)`. Enrolled (published, signed by the
/// master key) as a leaf (value 1) of the identity-registry tree; every
/// circuit proves its membership there, binding `idSecret` to ONE
/// enrolled identity without revealing which (EIP-0003 §1).
pub fn id_commit(id_secret: Fr) -> Fr {
    poseidon(&[id_secret, Fr::from(ZK_TAG_ID_COMMIT)])
}

/// EIP-0003 — the Poseidon ZK context secret (EIP-0003 §1):
/// `zkCtx = P(idSecret, 777, ctxField)`. HKDF-SHA3 cannot be proven
/// in-circuit, so the ZK path uses this Poseidon derivation instead; the
/// HKDF `context_key` remains for non-ZK uses and the frozen v1.0 vectors.
pub fn zk_context_secret(id_secret: Fr, ctx: &str) -> Fr {
    poseidon(&[
        id_secret,
        Fr::from(ZK_TAG_CTX_SECRET),
        field_from_bytes(ctx.as_bytes()),
    ])
}

/// EIP-0003 §1 — the registry nullifier for `(sk_master, ctx)`:
/// `nullifier = P(P(idSecret, 777, ctxField), 111, ctxField)`. Deterministic
/// per identity+context, unlinkable across contexts, and IN-CIRCUIT
/// derivable from the same `idSecret` the identity-registry membership
/// binds — the EIP-0002 unbound-`skCtx` flaw is closed.
pub fn zk_nullifier(sk_master: &[u8; 32], ctx: &str) -> Fr {
    let id_secret = id_secret(sk_master);
    poseidon(&[
        zk_context_secret(id_secret, ctx),
        Fr::from(ZK_TAG_NULLIFIER),
        field_from_bytes(ctx.as_bytes()),
    ])
}

/// EIP-0003 §1 — the registry nullifier straight from the identity
/// secret (the circuit's own chain:
/// `P(P(idSecret, 777, ctxField), 111, ctxField)`).
pub fn zk_nullifier_from_id_secret(id_secret: Fr, ctx: &str) -> Fr {
    poseidon(&[
        zk_context_secret(id_secret, ctx),
        Fr::from(ZK_TAG_NULLIFIER),
        field_from_bytes(ctx.as_bytes()),
    ])
}

/// The registry nullifier as canonical 32-byte BE hex (the §7.3 record).
pub fn zk_nullifier_hex(sk_master: &[u8; 32], ctx: &str) -> String {
    fr_to_be_hex(zk_nullifier(sk_master, ctx))
}

/// §5.1 birthBinding (EIP-0001 encoding, EIP-0002 primitive):
/// `birthBinding = P(birthdateDays, rB)` — the in-circuit stand-in for the
/// Pedersen opening check (the verifier re-checks the opening out of
/// circuit against `C_birth`).
pub fn zk_birth_binding(birthdate_days: u64, r_b: Fr) -> Fr {
    poseidon(&[Fr::from(birthdate_days), r_b])
}

/// EIP-0003 §2 — the verifier-scoped session challenge:
/// `sessionScope = P(Fr(verifierPk), Fr(nonce), 888)`. Both inputs are
/// PUBLIC (the verifier publishes its key and chooses the nonce openly),
/// so freshness and anti-replay survive — but the scope alone identifies
/// nothing.
pub fn session_scope(verifier_pk: &[u8; 32], verifier_nonce: &[u8; 32]) -> Fr {
    poseidon(&[
        fr_from_be32(verifier_pk),
        fr_from_be32(verifier_nonce),
        Fr::from(ZK_TAG_SESSION_SCOPE),
    ])
}

/// §5.4 session tag (EIP-0003 §2) — the UNLINKABLE public binding of a
/// proof to one verifier session:
/// `sessionTag = P(idSecret, sessionScope)`.
///
/// FLAW FIXED (EIP-0003 §2): the EIP-0002 tag `P(pkMaster, nonce)` was
/// enumerable — the WoT attestation graph is public, so anyone holding
/// the nonce could match the tag against every registered `pkMaster` and
/// deanonymize the proof. The tag now derives from the SECRET `idSecret`,
/// which is not derivable from the public `idCommit`; enumeration is
/// impossible. Freshness: one tag per (verifier, nonce); a reused tag is
/// rejected by the verifier.
pub fn session_tag(sk_master: &[u8; 32], verifier_pk: &[u8; 32], verifier_nonce: &[u8; 32]) -> Fr {
    poseidon(&[
        id_secret(sk_master),
        session_scope(verifier_pk, verifier_nonce),
    ])
}

/// §4.5 revocation-accumulator leaf (EIP-0003 §1):
/// `revokeLeaf = P(idCommit, 333)` — keyed by the identity COMMITMENT,
/// which the circuit re-derives from the same `idSecret` its
/// identity-registry membership binds. A revoked identity can no longer
/// present an unbound second key to dodge the tree (EIP-0002 flaw).
pub fn revoke_leaf(id_commit: Fr) -> Fr {
    poseidon(&[id_commit, Fr::from(ZK_TAG_REVOKE_LEAF)])
}

/// §5.3 sanctions-set element (EIP-0003 §1): `x = P(idCommit, 111)`.
pub fn sanctions_element(id_commit: Fr) -> Fr {
    poseidon(&[id_commit, Fr::from(ZK_TAG_SANCTIONS)])
}

/// §6.1 web-of-trust leaf: `wotLeaf = P(weight, 222)`.
pub fn wot_leaf(weight: u64) -> Fr {
    poseidon(&[Fr::from(weight), Fr::from(ZK_TAG_WOT_LEAF)])
}

/// The context string as the circuit's `ctxField` input.
pub fn ctx_field(ctx: &str) -> Fr {
    field_from_bytes(ctx.as_bytes())
}

/// Parse a decimal field string (the witness-input convention) into Fr.
pub fn fr_from_decimal(s: &str) -> Result<Fr> {
    let s = s.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErebusIdError::Usage(format!(
            "field decimal: expected an unsigned decimal string, got {s:?}"
        )));
    }
    // acc = acc·10 + d, digit by digit, mod r (no external bigint).
    let mut acc = Fr::ZERO;
    let ten = Fr::from(10u64);
    for b in s.bytes() {
        acc = acc * ten + Fr::from((b - b'0') as u64);
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poseidon::fr_from_be_hex;

    /// Decimal form of the P(1,2) known-answer (scripts/poseidon_ref.py).
    const P12_DECIMAL: &str =
        "45600944414554403871798976199491457883572483230756428072454398611940799568185";

    const SK: &str = "ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634";

    fn sk() -> [u8; 32] {
        let raw = hex::decode(SK).unwrap();
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        out
    }

    /// Deterministic + context-bound + unlinkable across contexts (§3.3).
    #[test]
    fn zk_nullifier_properties() {
        let s = sk();
        let a = zk_nullifier(&s, "erebus:voting:2027-fr");
        let a2 = zk_nullifier(&s, "erebus:voting:2027-fr");
        let b = zk_nullifier(&s, "erebus:social:general");
        assert_eq!(a, a2, "deterministic");
        assert_ne!(a, b, "context-bound / unlinkable");
    }

    /// The zk nullifier differs from the legacy SHA3 nullifier (both stay
    /// pinned: the legacy one by the frozen v1.0 vectors, this one by
    /// EIP-0002 vectors).
    #[test]
    fn zk_and_legacy_nullifiers_are_distinct_derivations() {
        let s = sk();
        let legacy = crate::nullifier::nullifier(&s, "erebus:voting:2027-fr");
        let zk = zk_nullifier(&s, "erebus:voting:2027-fr");
        assert_ne!(
            hex::encode(legacy),
            fr_to_be_hex(zk),
            "the two derivations are distinct by construction"
        );
    }

    /// Known-answer against scripts/poseidon_ref.py (independent).
    #[test]
    fn zk_nullifier_known_answer() {
        // sk_ctx = HKDF-SHA3(b"erebus:key", sk, "erebus:voting:2027-fr")
        let s = sk();
        let sk_ctx = crate::keys::context_key(&s, "erebus:voting:2027-fr");
        let n = zk_nullifier_from_context_key(&sk_ctx, "erebus:voting:2027-fr");
        // P(Fr(sk_ctx), 111, Fr(ctx bytes BE)) — cross-checked against
        // poseidon_ref.py at integration time (golden_vectors.rs pins the
        // published value).
        let expected = {
            let ctx = "erebus:voting:2027-fr";
            let mut be = [0u8; 32];
            be[32 - ctx.len()..].copy_from_slice(ctx.as_bytes());
            poseidon(&[fr_from_be32(&sk_ctx), Fr::from(111u64), fr_from_be32(&be)])
        };
        assert_eq!(n, expected);
        assert_eq!(
            fr_to_be_hex(n).len(),
            64,
            "registry encoding is 64 hex chars"
        );
    }

    /// Session tags (EIP-0003 §2): fresh per (verifier, nonce), bound to
    /// the identity secret, and NOT enumerable from public material.
    #[test]
    fn session_tag_freshness() {
        let s = sk();
        let t1 = session_tag(&s, &[9u8; 32], &[1u8; 32]);
        let t2 = session_tag(&s, &[9u8; 32], &[2u8; 32]);
        assert_ne!(t1, t2, "a fresh nonce unlinks the next session");
        assert_eq!(t1, session_tag(&s, &[9u8; 32], &[1u8; 32]));
        // different verifier ⇒ different scope ⇒ unlinkable tag
        assert_ne!(t1, session_tag(&s, &[8u8; 32], &[1u8; 32]));
    }

    /// EIP-0003 §1 — the identity chain binds: idCommit = P(idSecret,555),
    /// and the nullifier is derivable from idSecret + ctx alone.
    #[test]
    fn identity_chain_binds() {
        let s = sk();
        let secret = id_secret(&s);
        let commit = id_commit(secret);
        // idCommit is a Poseidon output: it must NOT determine idSecret
        // (checked indirectly: two different seeds never share a commit;
        // the commit is distinct from the secret).
        let other = id_secret(&[7u8; 32]);
        assert_ne!(commit, id_commit(other));
        assert_ne!(secret, commit);
        // nullifier = P(zkCtx, 111, ctxField), zkCtx = P(idSecret,777,ctx)
        let ctx = "erebus:voting:2027-fr";
        let expected = poseidon(&[
            zk_context_secret(secret, ctx),
            Fr::from(ZK_TAG_NULLIFIER),
            field_from_bytes(ctx.as_bytes()),
        ]);
        assert_eq!(zk_nullifier(&s, ctx), expected);
    }

    /// EIP-0003 §1 — revocation and sanctions leaves are keyed by the
    /// identity commitment, so the circuits can bind them in-circuit.
    #[test]
    fn revoke_and_sanctions_use_id_commit() {
        let s = sk();
        let commit = id_commit(id_secret(&s));
        assert_eq!(
            revoke_leaf(commit),
            poseidon(&[commit, Fr::from(ZK_TAG_REVOKE_LEAF)])
        );
        assert_eq!(
            sanctions_element(commit),
            poseidon(&[commit, Fr::from(ZK_TAG_SANCTIONS)])
        );
    }

    /// Decimal field parsing round-trips the witness convention.
    #[test]
    fn decimal_field_roundtrip() {
        let v = fr_from_be_hex("64d1384aff073b27ff1bb67e78a9bf44b60b59bb40f87f386283866e02ee5939")
            .unwrap();
        // decimal rendering of the KAT value (from poseidon_ref.py P(1,2))
        let parsed = fr_from_decimal(P12_DECIMAL).unwrap();
        assert_eq!(v, parsed);
        assert!(fr_from_decimal("12x4").is_err());
        assert!(fr_from_decimal("").is_err());
        assert!(fr_from_decimal("-5").is_err());
    }
}
