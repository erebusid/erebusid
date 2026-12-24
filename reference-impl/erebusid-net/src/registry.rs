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

use erebusid_core::accumulator::MerkleAccumulator;
use erebusid_core::error::{ErebusIdError, Result};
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
pub struct ContextRegistry {
    ctx: String,
    acc: MerkleAccumulator,
    /// Seen nullifiers, in append order (the replica's own log).
    seen: Vec<[u8; 32]>,
    seq: u64,
}

impl ContextRegistry {
    /// A fresh, empty registry for `ctx`.
    pub fn new(ctx: impl Into<String>) -> ContextRegistry {
        ContextRegistry {
            ctx: ctx.into(),
            acc: MerkleAccumulator::new(),
            seen: Vec::new(),
            seq: 0,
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
        let root = self.acc.add(nullifier)?;
        self.seen.push(*nullifier);
        self.seq += 1;
        Ok(root)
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

    /// All seen nullifiers, in append order (for snapshotting).
    pub fn seen_nullifiers(&self) -> &[[u8; 32]] {
        &self.seen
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
        assert!(matches!(
            reg.record(&n1),
            Err(ErebusIdError::NullifierSeen)
        ));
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
        assert!(reg.detect_equivocation("nodeA", &[0u8; 32], seq + 1).is_none());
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
}
