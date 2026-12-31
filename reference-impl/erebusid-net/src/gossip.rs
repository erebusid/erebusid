//! Registry-root gossip and cover traffic (§7.3, §10.2).
//!
//! * Registry roots are gossiped on a per-context topic
//!   (`erebusid/registry/<ctx>/v1`); conflicting roots at the same sequence
//!   number are a detectable equivocation and a slashable offense for the
//!   node operator (§7.3) — see [`crate::registry::SlashableOffense`].
//! * **Cover traffic (§10.2):** registry gossip runs at a constant rate;
//!   every interval each node publishes exactly one 1024-byte message,
//!   padded with random bytes — either a real announcement or a
//!   same-sized cover message — so message volume leaks nothing about
//!   registry activity.
//! * **Anti-entropy (§7.4):** node-to-node synchronization tolerates
//!   partitions and heals automatically. The reference implementation
//!   announces its own roots at the constant rate and reconciles on
//!   receiving divergent roots; full set-difference sync is a documented
//!   TODO (below).

use erebusid_core::error::Result;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};

/// Topic stem for registry-root gossip: `erebusid/registry/<ctx>/v1`.
pub const REGISTRY_TOPIC_STEM: &str = "erebusid/registry";

/// Cover-traffic cadence, seconds (§10.2: "constant rate").
pub const COVER_INTERVAL_SECS: u64 = 30;

/// §10.2: "all proof submissions are padded to fixed sizes" — the
/// registry gossip frame size is fixed at 1024 bytes.
pub const COVER_FRAME_SIZE: usize = 1024;

/// The gossip topic for one context's registry roots.
pub fn registry_topic(ctx: &str) -> String {
    format!("{REGISTRY_TOPIC_STEM}/{ctx}/v1")
}

/// A registry-root announcement (the real gossip payload).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryAnnouncement {
    /// Context whose registry this root belongs to.
    pub ctx: String,
    /// The announcing node's PeerId (base58), for equivocation accounting.
    pub node: String,
    /// Registry root, 32-byte hex.
    pub root: String,
    /// Sequence number the root is anchored at (`root_seq`, §7.3).
    pub seq: u64,
    /// Reconciliation batch (EIP-0002 §5): the announcer's log tail,
    /// lower-case hex, oldest first. `entries[0]` is the entry appended at
    /// seq `base_seq`; together they rebuild `root` at `seq`. A lagging
    /// replica adopts the batch ([`crate::registry::ContextRegistry::
    /// adopt_tail`]) and converges instead of staying divergent — the
    /// v1.0.2-review fix ("a nullifier could be accepted in two divergent
    /// registries").
    #[serde(default)]
    pub entries: Vec<String>,
    /// The seq `entries[0]` was appended at (0 when the batch is empty).
    #[serde(default)]
    pub base_seq: u64,
}

/// Max entries a batch may carry: the fixed 1024-byte cover frame fits
/// 6 × 67-char hex entries plus the announcement JSON with margin (§10.2).
pub const BATCH_MAX: usize = 6;

impl RegistryAnnouncement {
    pub fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| {
            erebusid_core::error::ErebusIdError::Internal(format!("announcement: {e}"))
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<RegistryAnnouncement> {
        serde_json::from_slice(bytes)
            .map_err(|e| erebusid_core::error::ErebusIdError::Usage(format!("announcement: {e}")))
    }
}

/// Build a gossip frame for a real announcement: JSON, padded with random
/// bytes to exactly [`COVER_FRAME_SIZE`] (§10.2 fixed-size padding).
/// The JSON is length-prefixed with a 4-byte little-endian header so the
/// receiver can strip the padding deterministically.
pub fn padded_frame(announcement: &RegistryAnnouncement) -> Result<Vec<u8>> {
    let json = announcement.encode()?;
    padded_frame_from_payload(&json)
}

/// Cover frame: 1024 uniformly random bytes — indistinguishable from a
/// real frame without the header check (that is the point, §10.2).
pub fn cover_frame() -> Vec<u8> {
    let mut buf = vec![0u8; COVER_FRAME_SIZE];
    rand_core::OsRng.fill_bytes(&mut buf);
    buf
}

/// Shared padding logic for payload frames.
pub fn padded_frame_from_payload(payload: &[u8]) -> Result<Vec<u8>> {
    let header = (payload.len() as u32).to_le_bytes();
    let total = 4 + payload.len();
    if total > COVER_FRAME_SIZE {
        return Err(erebusid_core::error::ErebusIdError::Usage(format!(
            "announcement too large for the fixed {COVER_FRAME_SIZE}-byte frame: {total}"
        )));
    }
    let mut frame = Vec::with_capacity(COVER_FRAME_SIZE);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(payload);
    let mut pad = vec![0u8; COVER_FRAME_SIZE - total];
    rand_core::OsRng.fill_bytes(&mut pad);
    frame.extend_from_slice(&pad);
    debug_assert_eq!(frame.len(), COVER_FRAME_SIZE);
    Ok(frame)
}

/// Try to interpret a received frame; returns `None` for cover traffic
/// (a valid frame carries a 4-byte length header whose JSON parses).
pub fn decode_frame(bytes: &[u8]) -> Result<Option<RegistryAnnouncement>> {
    if bytes.len() != COVER_FRAME_SIZE {
        return Err(erebusid_core::error::ErebusIdError::Usage(format!(
            "gossip frame must be {COVER_FRAME_SIZE} bytes, got {}",
            bytes.len()
        )));
    }
    let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len > bytes.len().saturating_sub(4) || len == 0 {
        // Almost certainly cover traffic (uniform random header).
        return Ok(None);
    }
    match RegistryAnnouncement::decode(&bytes[4..4 + len]) {
        Ok(a) => Ok(Some(a)),
        Err(_) => Ok(None), // random padding that "parsed" a bad length
    }
}

/// Anti-entropy state (§7.4): announces local roots at the constant rate
/// and records divergent roots for reconciliation.
///
/// TODO(anti-entropy): full set-difference sync (Merkle-diff of the
/// replica logs) so that a partitioned node can fast-forward without
/// replaying the whole oplog. The constant-rate root announcement above
/// already heals the common case: any node holding a longer log can serve
/// the missing entries on request.
#[derive(Debug, Clone)]
pub struct AntiEntropy {
    /// Seconds between root announcements (the cover-traffic cadence).
    pub interval_secs: u64,
}

impl Default for AntiEntropy {
    fn default() -> Self {
        AntiEntropy {
            interval_secs: COVER_INTERVAL_SECS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_fixed_size_and_cover_decodes_to_none() {
        let a = RegistryAnnouncement {
            ctx: "erebus:voting:2027-fr".into(),
            node: "12D3KooW".into(),
            root: "00".repeat(32),
            seq: 7,
            entries: vec!["aa".repeat(32), "bb".repeat(32)],
            base_seq: 5,
        };
        let frame = padded_frame(&a).unwrap();
        assert_eq!(frame.len(), COVER_FRAME_SIZE);
        let decoded = decode_frame(&frame).unwrap().unwrap();
        assert_eq!(decoded.seq, 7);
        assert_eq!(decoded.root, "00".repeat(32));

        let cover = cover_frame();
        assert_eq!(cover.len(), COVER_FRAME_SIZE);
        assert!(decode_frame(&cover).unwrap().is_none());
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let long = vec![b'a'; COVER_FRAME_SIZE];
        let a = RegistryAnnouncement {
            ctx: String::from_utf8(long).unwrap(),
            node: "x".into(),
            root: "00".repeat(32),
            seq: 0,
            entries: Vec::new(),
            base_seq: 0,
        };
        assert!(padded_frame(&a).is_err());
    }

    #[test]
    fn batch_roundtrip_and_frame_limit() {
        // A full BATCH_MAX batch fits the fixed cover frame (§10.2).
        let mut entries = Vec::new();
        for i in 0u8..BATCH_MAX as u8 {
            entries.push(hex::encode([i; 32]));
        }
        let a = RegistryAnnouncement {
            ctx: "erebus:voting:2027-fr".into(),
            node: "12D3KooW".into(),
            root: "11".repeat(32),
            seq: BATCH_MAX as u64,
            entries: entries.clone(),
            base_seq: 0,
        };
        let frame = padded_frame(&a).unwrap();
        assert_eq!(frame.len(), COVER_FRAME_SIZE);
        let decoded = decode_frame(&frame).unwrap().unwrap();
        assert_eq!(decoded.entries, entries);
        assert_eq!(decoded.base_seq, 0);

        // A grossly oversized batch does not fit → the frame builder
        // refuses (never silently truncating the reconciliation batch).
        let mut too_big = a.clone();
        for i in 0u8..20 {
            too_big.entries.push(hex::encode([i; 32]));
        }
        assert!(padded_frame(&too_big).is_err());
    }
}
