//! Nullifier registries (§7.3): a publicly replicated, **append-only** set
//! of seen nullifiers per context, implemented over the
//! `erebusid_core::accumulator::MerkleAccumulator` with published roots.
//!
//! Properties (§7.3):
//!
//! * Registries contain **only nullifiers** — 32-byte values that reveal
//!   nothing. No identity, no linkage, no attribute, ever.
//! * Double-entry is detected by non-membership proof failure (§5.2); the
//!   replica additionally refuses to record a nullifier twice
//!   ([`NullifierSeen`]).
//! * Registry roots are gossiped between nodes; conflicting roots at the
//!   same sequence number are a detectable equivocation and a
//!   **slashable offense** for the node operator ([`SlashableOffense`]).

use std::collections::BTreeSet;

use erebusid_core::accumulator::PoseidonAccumulator;
use erebusid_core::error::{ErebusIdError, Result};
use erebusid_core::poseidon::fr_from_be32;
use erebusid_core::smt::SparsePoseidonTree;
use serde::{Deserialize, Serialize};

/// Event: the nullifier for this context has already been registered —
/// the uniqueness property (§7.3) rejects the action. Surfaces to the CLI
/// as `ErebusIdError::NullifierSeen` (exit 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NullifierSeen {
    pub ctx: String,
    pub nullifier: [u8; 32],
}

/// A detected equivocation: the same node announced two different roots
/// for the same sequence number (§7.3: "a slashable offense for the node
/// operator").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashableOffense {
    /// The equivocating node (PeerId, base58) or registry publisher.
    pub node: String,
    /// Context whose registry the roots belong to.
    pub ctx: String,
    /// Sequence number both roots claimed.
    pub seq: u64,
    /// The root held by the local replica.
    pub root_local: [u8; 32],
    /// The conflicting root the node announced.
    pub root_received: [u8; 32],
}

/// One context's nullifier registry replica: an append-only set over the
/// core Merkle accumulator plus a monotonic sequence number.
///
/// Every replica replays the same public operation log and computes the
/// same roots; the sequence number is the height of that log.
///
/// EIP-0006: BOTH views now use the §3.2 in-circuit primitive —
/// the gossip root is a Poseidon Merkle accumulator ([`PoseidonAccumulator`],
/// tagged leaf/node/empty encodings) and the in-circuit view is the Poseidon
/// sparse tree. NO hash stand-in remains on the nullifier path: nullifier →
/// registry → gossip root → circuit SMT root all speak the SAME Poseidon
/// (circomlib 2.0.5 constants). The SHA3 `MerkleAccumulator` remains ONLY
/// where the published vectors pin it (§3.5 revocation/sanctions witnesses,
/// test-vectors v1.0 A.5).
pub struct ContextRegistry {
    ctx: String,
    /// EIP-0006: the §7.3 gossip view — a tagged-encoding Poseidon Merkle
    /// accumulator (same primitive family as the in-circuit view below).
    acc: PoseidonAccumulator,
    /// Seen nullifiers, in append order (the replica's own log).
    seen: Vec<[u8; 32]>,
    seq: u64,
    /// EIP-0005: the in-circuit (Poseidon) view of `seen` — the tree the
    /// submitted proofs anchor their `registryRoot` public against.
    smt: SparsePoseidonTree,
}

impl ContextRegistry {
    /// A fresh, empty registry for `ctx`.
    pub fn new(ctx: impl Into<String>) -> ContextRegistry {
        ContextRegistry {
            ctx: ctx.into(),
            acc: PoseidonAccumulator::new(),
            seen: Vec::new(),
            seq: 0,
            smt: SparsePoseidonTree::new(),
        }
    }

    /// The context this replica serves.
    pub fn ctx(&self) -> &str {
        &self.ctx
    }

    /// Record a freshly minted nullifier (append-only).
    ///
    /// Fails with [`ErebusIdError::NullifierSeen`] if the exact nullifier
    /// is already in the set — the uniqueness property that makes
    /// double-minting impossible (§3.3 property 1 via §7.3).
    pub fn record(&mut self, nullifier: &[u8; 32]) -> Result<[u8; 32]> {
        if self.acc.contains(nullifier) {
            return Err(ErebusIdError::NullifierSeen);
        }
        let root_fr = self.acc.add(nullifier)?;
        self.seen.push(*nullifier);
        self.seq += 1;
        // EIP-0005: keep the in-circuit view in lockstep (value 1 = seen).
        self.smt.set(fr_from_be32(nullifier), 1.into());
        let _ = root_fr;
        Ok(self.acc.root())
    }

    /// Has this exact nullifier been seen in this registry?
    pub fn has_seen(&self, nullifier: &[u8; 32]) -> bool {
        self.acc.contains(nullifier)
    }

    /// The current registry root.
    pub fn root(&self) -> [u8; 32] {
        self.acc.root()
    }

    /// Root and sequence number together — the pair gossiped on the wire
    /// (`root_seq`, §7.3).
    pub fn root_seq(&self) -> ([u8; 32], u64) {
        (self.acc.root(), self.seq)
    }

    /// EIP-0005: the CURRENT in-circuit (Poseidon SMT) registry root —
    /// the root a freshly submitted uniqueness proof's `registryRoot`
    /// public (publics[0]) must equal to be accepted as fresh.
    pub fn smt_root(&self) -> [u8; 32] {
        self.smt.root()
    }

    /// All seen nullifiers, in append order (for snapshotting).
    pub fn seen_nullifiers(&self) -> &[[u8; 32]] {
        &self.seen
    }

    /// The last `count` entries of this replica's log, with the sequence
    /// number the tail starts at — the reconciliation batch gossiped with
    /// the announcement (EIP-0002 §5).
    pub fn tail(&self, count: usize) -> (Vec<[u8; 32]>, u64) {
        let start = self.seen.len().saturating_sub(count);
        (self.seen[start..].to_vec(), start as u64)
    }

    /// Reconciliation (EIP-0002 §5 — the v1.0.2-review fix): adopt the
    /// announced transcript tail. `entries` is the announcer's log starting
    /// at `base_seq` (0-based append count); the local log is truncated
    /// back to `base_seq` and the announced tail replayed on a SCRATCH
    /// accumulator first. The rebuilt root must equal `expected_root` (and
    /// the final seq must match) or NOTHING changes — a replica never
    /// adopts a transcript it cannot verify. Returns Ok(true) when the
    /// replica's state actually changed.
    pub fn adopt_tail(
        &mut self,
        entries: &[[u8; 32]],
        base_seq: u64,
        expected_root: &[u8; 32],
    ) -> Result<bool> {
        if entries.is_empty() {
            return Ok(false);
        }
        let base = base_seq as usize;
        if base > self.seen.len() {
            return Err(ErebusIdError::Usage(format!(
                "reconciliation: batch starts at seq {base}, local log is {} — \
                 gap too large, resnapshot from the DHT instead",
                self.seen.len()
            )));
        }
        let mut acc = PoseidonAccumulator::new();
        let mut smt = SparsePoseidonTree::new();
        let mut seen = Vec::with_capacity(base + entries.len());
        for n in &self.seen[..base] {
            acc.add(n)?;
            smt.set(fr_from_be32(n), 1.into());
            seen.push(*n);
        }
        for n in entries {
            if acc.contains(n) {
                return Err(ErebusIdError::NullifierSeen);
            }
            acc.add(n)?;
            smt.set(fr_from_be32(n), 1.into());
            seen.push(*n);
        }
        if acc.root() != *expected_root {
            return Err(ErebusIdError::Usage(
                "reconciliation: announced transcript does not rebuild the \
                 announced root — rejected, local state unchanged"
                    .to_string(),
            ));
        }
        let changed = seen != self.seen;
        self.acc = acc;
        self.seen = seen;
        self.seq = self.seen.len() as u64;
        self.smt = smt;
        Ok(changed)
    }

    /// Detect an equivocation against a received announcement: same seq,
    /// different root ⇒ [`SlashableOffense`]. Same seq, same root ⇒
    /// agreement; different seq ⇒ a node ahead or behind (no offense).
    pub fn detect_equivocation(
        &self,
        node: &str,
        received_root: &[u8; 32],
        received_seq: u64,
    ) -> Option<SlashableOffense> {
        let (local_root, local_seq) = self.root_seq();
        if received_seq == local_seq && received_root != &local_root {
            Some(SlashableOffense {
                node: node.to_string(),
                ctx: self.ctx.clone(),
                seq: local_seq,
                root_local: local_root,
                root_received: *received_root,
            })
        } else {
            None
        }
    }
}

/// Canonical snapshot of a registry replica (the format persisted by the
/// CLI's `net registry status --state FILE`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrySnapshot {
    /// Context the registry belongs to.
    pub ctx: String,
    /// Seen nullifiers, in append order (lower-case hex).
    pub nullifiers: Vec<String>,
    /// Monotonic sequence number (== number of appended entries).
    pub seq: u64,
}

impl RegistrySnapshot {
    /// Snapshot a live replica.
    pub fn from_registry(reg: &ContextRegistry) -> RegistrySnapshot {
        RegistrySnapshot {
            ctx: reg.ctx().to_string(),
            nullifiers: reg.seen_nullifiers().iter().map(hex::encode).collect(),
            seq: reg.root_seq().1,
        }
    }
    /// Rebuild a replica from a snapshot (deterministic replay, §7.3).
    pub fn to_core(&self) -> Result<ContextRegistry> {
        let mut reg = ContextRegistry::new(&self.ctx);
        let mut seen = BTreeSet::new();
        for n in &self.nullifiers {
            let raw = hex::decode(n)
                .map_err(|e| ErebusIdError::Usage(format!("registry snapshot: {e}")))?;
            if raw.len() != 32 {
                return Err(ErebusIdError::Usage(format!(
                    "registry snapshot: nullifier must be 32 bytes, got {}",
                    raw.len()
                )));
            }
            let mut nf = [0u8; 32];
            nf.copy_from_slice(&raw);
            if !seen.insert(nf) {
                return Err(ErebusIdError::Usage(
                    "registry snapshot: duplicate nullifier".to_string(),
                ));
            }
            reg.record(&nf)?;
        }
        Ok(reg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_only_uniqueness_and_roots() {
        let mut reg = ContextRegistry::new("erebus:voting:2027-fr");
        let (r0, s0) = reg.root_seq();
        assert_eq!(s0, 0);
        let n1 = [1u8; 32];
        let n2 = [2u8; 32];
        reg.record(&n1).unwrap();
        let (r1, s1) = reg.root_seq();
        assert_eq!(s1, 1);
        assert_ne!(r0, r1);
        reg.record(&n2).unwrap();
        assert_eq!(reg.root_seq().1, 2);
        // Double-entry is rejected — §7.3.
        assert!(matches!(reg.record(&n1), Err(ErebusIdError::NullifierSeen)));
        assert_eq!(reg.root_seq().1, 2, "append-only: rejects do not bump seq");
        assert!(reg.has_seen(&n1));
    }

    #[test]
    fn equivocation_detection() {
        let mut reg = ContextRegistry::new("ctx");
        reg.record(&[1u8; 32]).unwrap();
        let (root, seq) = reg.root_seq();
        // Same seq, same root → agreement.
        assert!(reg.detect_equivocation("nodeA", &root, seq).is_none());
        // Same seq, different root → SlashableOffense (§7.3).
        let offense = reg.detect_equivocation("nodeA", &[0u8; 32], seq).unwrap();
        assert_eq!(offense.node, "nodeA");
        assert_eq!(offense.root_local, root);
        // Different seq → a lagging/leading node, not an offense.
        assert!(reg
            .detect_equivocation("nodeA", &[0u8; 32], seq + 1)
            .is_none());
    }

    #[test]
    fn snapshot_roundtrip() {
        let mut reg = ContextRegistry::new("erebus:voting:2027-fr");
        reg.record(&[1u8; 32]).unwrap();
        reg.record(&[2u8; 32]).unwrap();
        let snap = RegistrySnapshot::from_registry(&reg);
        let rebuilt = snap.to_core().unwrap();
        assert_eq!(rebuilt.root(), reg.root());
        assert_eq!(rebuilt.root_seq().1, reg.root_seq().1);
    }

    /// EIP-0002 §5 — the partitioned-replica convergence: a lagging
    /// replica adopts the announced tail and ends at the SAME root and
    /// seq, so the same nullifier can no longer be accepted in two
    /// divergent registries (the v1.0.2-review fix).
    #[test]
    fn lagging_replica_converges_via_adopt_tail() {
        let mut ahead = ContextRegistry::new("ctx");
        ahead.record(&[1u8; 32]).unwrap();
        ahead.record(&[2u8; 32]).unwrap();
        ahead.record(&[3u8; 32]).unwrap();
        let (root_a, seq_a) = ahead.root_seq();
        let (batch, base) = ahead.tail(2);
        assert_eq!(base, 1, "tail of 2 starts at seq 1");

        // The partitioned replica only saw entry 1.
        let mut lagging = ContextRegistry::new("ctx");
        lagging.record(&[1u8; 32]).unwrap();
        assert_eq!(lagging.root_seq().1, 1);

        assert!(lagging.adopt_tail(&batch, base, &root_a).unwrap());
        assert_eq!(lagging.root_seq(), (root_a, seq_a), "converged");
        // Same double-entry protection after adoption:
        assert!(matches!(
            lagging.record(&[3u8; 32]),
            Err(ErebusIdError::NullifierSeen)
        ));
    }

    /// A batch that does NOT rebuild the announced root is rejected and
    /// the replica's state is untouched (fail-closed reconciliation).
    #[test]
    fn adopt_tail_rejects_unverifiable_transcripts() {
        let mut src = ContextRegistry::new("ctx");
        src.record(&[1u8; 32]).unwrap();
        src.record(&[2u8; 32]).unwrap();
        let (root, _) = src.root_seq();
        let (batch, base) = src.tail(2);

        let mut victim = ContextRegistry::new("ctx");
        victim.record(&[1u8; 32]).unwrap();
        let before = victim.root_seq();

        // Wrong root → rejected.
        let err = victim.adopt_tail(&batch, base, &[0u8; 32]).unwrap_err();
        assert!(matches!(err, ErebusIdError::Usage(_)));
        assert_eq!(victim.root_seq(), before, "state unchanged on rejection");

        // Gap too large (batch starts beyond the local log) → rejected.
        let err2 = victim.adopt_tail(&batch, base + 10, &root).unwrap_err();
        assert!(matches!(err2, ErebusIdError::Usage(_)));
        assert_eq!(victim.root_seq(), before);

        // Correct root at the right base → adopted.
        assert!(victim.adopt_tail(&batch, base, &root).unwrap());
        assert_eq!(victim.root_seq(), (root, 2));
    }

    /// Replaying a batch containing a nullifier the replica already holds
    /// (in the overlapping prefix or the batch itself) fails closed.
    #[test]
    fn adopt_tail_rejects_duplicate_nullifiers() {
        let mut src = ContextRegistry::new("ctx");
        src.record(&[1u8; 32]).unwrap();
        src.record(&[2u8; 32]).unwrap();
        let (root, _) = src.root_seq();

        let mut victim = ContextRegistry::new("ctx");
        victim.record(&[9u8; 32]).unwrap();
        // base_seq 0 + verified root: a full, honest overwrite — adopted.
        assert!(victim
            .adopt_tail(&[[1u8; 32], [2u8; 32]], 0, &root)
            .unwrap());
        assert_eq!(victim.root_seq(), (root, 2));
        // A batch containing the same nullifier TWICE fails closed.
        let mut other = ContextRegistry::new("ctx");
        other.record(&[3u8; 32]).unwrap();
        let (root3, _) = other.root_seq();
        assert!(matches!(
            other.adopt_tail(&[[1u8; 32], [1u8; 32]], 1, &root3),
            Err(ErebusIdError::NullifierSeen)
        ));
    }
}
