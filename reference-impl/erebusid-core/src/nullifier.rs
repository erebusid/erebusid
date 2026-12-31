//! §3.3 — the nullifier scheme: deterministic, context-bound shadows of self.
//!
//! Appendix B.1 (exact):
//!
//! ```text
//! context_key(sk_master, ctx) = HKDF-SHA3-256(ikm = sk_master,
//!                                             salt = b"erebus:key",
//!                                             info = ctx, L = 32)
//! nullifier(sk_master, ctx)   = SHA3-256(sk_ctx ‖ b"erebus:nullifier" ‖ ctx)
//! ```
//!
//! Properties (§3.3): deterministic, unlinkable across contexts,
//! unforgeable without `sk`, context-bound. Uniqueness is enforced by public
//! per-context registries of *seen* nullifiers (§7.3), which store nothing
//! but hashes — [`NullifierRegistry`] is the reference model of one.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::constants::TAG_NULLIFIER;
use crate::error::{ErebusIdError, Result};

/// Appendix B.1 — the nullifier from an *already-derived* context key:
/// `SHA3-256(sk_ctx ‖ b"erebus:nullifier" ‖ ctx)`.
pub fn nullifier_from_context_key(sk_ctx: &[u8; 32], ctx: &str) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(sk_ctx)
        .chain_update(TAG_NULLIFIER)
        .chain_update(ctx.as_bytes())
        .finalize()
        .into()
}

/// §3.3 / Appendix B.1 — derive the nullifier for `(sk_master, ctx)`:
/// first the context key (§3.6), then the tagged hash above.
pub fn nullifier(sk_master: &[u8; 32], ctx: &str) -> [u8; 32] {
    let sk_ctx = crate::keys::context_key(sk_master, ctx);
    nullifier_from_context_key(&sk_ctx, ctx)
}

// ---------------------------------------------------------------------------
// Nullifier registry (§7.3)
// ---------------------------------------------------------------------------

/// One public registry record: nothing but hashes and a root snapshot
/// (§7.3: "public registries of seen nullifiers per context, which store
/// nothing but hashes").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NullifierRecord {
    /// The context the nullifier was presented in (context-bound, §3.3.4).
    pub ctx: String,
    /// The seen nullifier (a bare SHA3-256 output — no personal data).
    pub nullifier: [u8; 32],
    /// Snapshot of the context's accumulator root at record time (§3.5),
    /// so witnesses can be anchored to a published state.
    pub root: [u8; 32],
    /// Monotonic sequence number of this record within the registry.
    pub seq: u64,
}

/// Reference model of a per-context nullifier registry (§7.3). Presenting
/// the same nullifier twice in the same context is a replay and fails with
/// [`ErebusIdError::NullifierSeen`].
#[derive(Debug, Default)]
pub struct NullifierRegistry {
    records: Vec<NullifierRecord>,
    next_seq: u64,
}

impl NullifierRegistry {
    pub fn new() -> NullifierRegistry {
        NullifierRegistry {
            records: Vec::new(),
            next_seq: 0,
        }
    }

    /// Has this nullifier already been presented in `ctx`?
    pub fn seen(&self, ctx: &str, nullifier: &[u8; 32]) -> bool {
        self.records
            .iter()
            .any(|r| r.ctx == ctx && &r.nullifier == nullifier)
    }

    /// Record a fresh nullifier presentation. The same `(ctx, nullifier)`
    /// twice → [`ErebusIdError::NullifierSeen`] (the registry is append-only;
    /// nothing is ever forgotten).
    pub fn record(
        &mut self,
        ctx: &str,
        nullifier: [u8; 32],
        root: [u8; 32],
    ) -> Result<NullifierRecord> {
        if self.seen(ctx, &nullifier) {
            return Err(ErebusIdError::NullifierSeen);
        }
        let rec = NullifierRecord {
            ctx: ctx.to_string(),
            nullifier,
            root,
            seq: self.next_seq,
        };
        self.next_seq += 1;
        self.records.push(rec.clone());
        Ok(rec)
    }

    /// All records, oldest first.
    pub fn records(&self) -> &[NullifierRecord] {
        &self.records
    }

    /// Number of recorded presentations.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&hex::decode(s).unwrap());
        out
    }

    const SK: &str = "ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634";

    /// Appendix B.1 — the reference pseudocode, exactly.
    #[test]
    fn matches_appendix_b1_formula() {
        let sk = hex32(SK);
        let sk_ctx = crate::keys::context_key(&sk, "erebus:voting:2027-fr");
        let mut h = Sha3_256::new();
        h.update(sk_ctx);
        h.update(b"erebus:nullifier");
        h.update("erebus:voting:2027-fr".as_bytes());
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(
            nullifier_from_context_key(&sk_ctx, "erebus:voting:2027-fr"),
            expected
        );
        assert_eq!(nullifier(&sk, "erebus:voting:2027-fr"), expected);
    }

    /// §3.3 — property 2: unlinkable across contexts.
    #[test]
    fn nullifiers_are_context_bound() {
        let sk = hex32(SK);
        let a = nullifier(&sk, "erebus:voting:2027-fr");
        let b = nullifier(&sk, "erebus:social:general");
        assert_ne!(a, b);
        // A nullifier from one context is void in another: the registry
        // keys on (ctx, nullifier), so the same value in another context
        // is a different record.
        let mut reg = NullifierRegistry::new();
        let root = [7u8; 32];
        assert!(reg.record("ctx-a", a, root).is_ok());
        assert!(reg.record("ctx-b", a, root).is_ok()); // not a replay
        assert!(matches!(
            reg.record("ctx-a", a, root),
            Err(ErebusIdError::NullifierSeen)
        ));
    }

    /// §3.3 — property 1: deterministic.
    #[test]
    fn nullifiers_are_deterministic() {
        let sk = hex32(SK);
        assert_eq!(
            nullifier(&sk, "erebus:kyc-light:bank-eu"),
            nullifier(&sk, "erebus:kyc-light:bank-eu")
        );
    }

    /// §7.3 — registry bookkeeping: sequence numbers increment, records are
    /// append-only.
    #[test]
    fn registry_sequences_increment() {
        let sk = hex32(SK);
        let root = [1u8; 32];
        let mut reg = NullifierRegistry::new();
        let r0 = reg
            .record(
                "erebus:voting:2027-fr",
                nullifier(&sk, "erebus:voting:2027-fr"),
                root,
            )
            .unwrap();
        let r1 = reg
            .record(
                "erebus:social:general",
                nullifier(&sk, "erebus:social:general"),
                root,
            )
            .unwrap();
        assert_eq!(r0.seq, 0);
        assert_eq!(r1.seq, 1);
        assert_eq!(reg.len(), 2);
        assert_eq!(reg.records()[0].nullifier, r0.nullifier);
    }
}
