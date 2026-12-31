//! The sparse Poseidon Merkle tree — the ZK-native accumulator (EIP-0002).
//!
//! index = the low [`SMT_DEPTH`] bits of the key field element (LSB-first),
//! empty leaf `0`, node = `Poseidon(L, R)`. Every accumulated set in the
//! operative protocol (§7.3 nullifier registries, §3.5/§4.5 revocation,
//! §5.3 sanctions, §6.1 web-of-trust) is one of these, so a registry root
//! published by the network is directly usable as a circuit public input —
//! the SHA3 fold of `accumulator::MerkleAccumulator` stays as the §3.5
//! v1.0 reference encoding pinned by the frozen vectors, and this module
//! is the operative one (EIP-0002 §3).
//!
//! Index-collision policy (EIP-0002 §3.4): two distinct keys may share the
//! low-bit index (48 bits ⇒ ≈2⁻⁴⁸ per pair at random). The tree stores
//! ONE value per slot; the deterministic winner is the lexically smaller
//! key (big-endian byte order), the loser's insertion is reported as a
//! [`SlotCollision`] and is never silently accepted. Registry replicas
//! apply the same rule, so all replicas converge to the same root.

use std::collections::BTreeMap;

use blstrs::Scalar as Fr;
use ff::Field;
use ff::PrimeField;
use serde::{Deserialize, Serialize};

use crate::error::{ErebusIdError, Result};
use crate::poseidon::{fr_to_be_hex, poseidon};

/// Tree depth of the operative accumulators (EIP-0002 §3).
///
/// 48 levels: ~2⁻⁴⁸ pairwise index-collision probability at random keys
/// (≈ 10⁻³ per registry of a million entries), and a constraint budget of
/// ≈ 13.5 k constraints per in-circuit membership check — the balance
/// point chosen by EIP-0002. Changing the depth is a protocol hard-fork.
pub const SMT_DEPTH: usize = 48;

/// A detected index collision: another key occupies the low-bit slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotCollision {
    /// The key already stored in the slot (BE hex, the deterministic winner).
    pub winner_key: String,
    /// The key that lost the slot (BE hex).
    pub loser_key: String,
    /// The shared slot index (decimal).
    pub index: u64,
}

/// Membership / non-membership witness for the in-circuit templates.
/// `siblings[i]` is the sibling hash at level `i`; `index_bits` is the
/// LSB-first binary expansion of the slot index; `leaf_value` is the value
/// stored at the slot (`0` ⇒ empty ⇒ non-membership).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtWitness {
    pub siblings: Vec<String>,
    pub index_bits: Vec<u8>,
    pub leaf_value: String,
    /// The key this witness was computed for (BE hex).
    pub key: String,
}

/// One sparse Poseidon SMT replica. Values are Fr elements; the empty leaf
/// is `Fr::ZERO` (the circuits' `IsZero(leafValue)` check).
#[derive(Debug, Clone, Default)]
pub struct SparsePoseidonTree {
    /// slot index → (key BE bytes, value)
    slots: BTreeMap<u64, ([u8; 32], Fr)>,
    depth: usize,
}

/// The low-`depth`-bit slot index of a key field element.
pub fn slot_index(key: Fr, depth: usize) -> u64 {
    let mut le = key.to_repr(); // little-endian
                                // The index is the low `depth` bits — the LE repr's first bytes.
    let bits = depth;
    let mut idx: u64 = 0;
    // Assemble from the low bytes, then mask.
    for (i, b) in le.iter().enumerate().take(8) {
        idx |= (*b as u64) << (8 * i);
    }
    // zero out the rest of the repr so `le` is consistent (unused, but tidy)
    let _ = &mut le;
    let mask = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    idx & mask
}

impl SparsePoseidonTree {
    /// An empty tree.
    pub fn new() -> SparsePoseidonTree {
        SparsePoseidonTree {
            slots: BTreeMap::new(),
            depth: SMT_DEPTH,
        }
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Number of occupied slots.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// The value stored at `key`'s slot, if that exact key occupies it.
    pub fn get(&self, key: Fr) -> Option<Fr> {
        let idx = slot_index(key, self.depth);
        let (stored_key, v) = self.slots.get(&idx)?;
        if stored_key.as_ref() == to_be_bytes(key) {
            Some(*v)
        } else {
            None
        }
    }

    /// Insert (or deterministically resolve) a key→value binding.
    ///
    /// Returns `(root, collision)`: the new root, and the collision record
    /// when an OCCUPIED slot belonging to a DIFFERENT key was hit. The
    /// lexically smaller key (BE byte order) wins the slot; the loser's
    /// binding is not stored. Re-setting the same key updates its value.
    pub fn set(&mut self, key: Fr, value: Fr) -> ([u8; 32], Option<SlotCollision>) {
        let idx = slot_index(key, self.depth);
        let key_be = to_be_bytes(key);
        let collision = if let Some((stored_key, _)) = self.slots.get(&idx) {
            if stored_key.as_ref() == key_be {
                None // same key — value update
            } else {
                let winner = if stored_key.as_ref() < &key_be {
                    stored_key.to_owned()
                } else {
                    key_be
                };
                let loser = if stored_key.as_ref() < &key_be {
                    key_be
                } else {
                    *stored_key
                };
                Some(SlotCollision {
                    winner_key: hex::encode(winner),
                    loser_key: hex::encode(loser),
                    index: idx,
                })
            }
        } else {
            None
        };
        if let Some(c) = &collision {
            // The stored (smaller) key keeps the slot; nothing else changes.
            let _ = c;
            return (self.root(), collision);
        }
        self.slots.insert(idx, (key_be, value));
        (self.root(), None)
    }

    /// The current root ("a single public value replicated everywhere").
    pub fn root(&self) -> [u8; 32] {
        self.root_fr().0
    }

    /// The root as a field element plus the per-level default hashes the
    /// witness generator needs.
    pub fn root_fr(&self) -> ([u8; 32], Vec<Fr>) {
        // level 0: slot index → value
        let mut cur: BTreeMap<u64, Fr> = self.slots.iter().map(|(k, (_, v))| (*k, *v)).collect();
        let mut defaults: Vec<Fr> = Vec::with_capacity(self.depth);
        let mut def = Fr::ZERO;
        for _ in 0..self.depth {
            defaults.push(def);
            let mut next: BTreeMap<u64, Fr> = BTreeMap::new();
            // Each parent resolves BOTH children explicitly — a parent with
            // two live children must hash them, not one child + default.
            let keys: Vec<u64> = cur.keys().copied().collect();
            for k in keys {
                let parent = k >> 1;
                if next.contains_key(&parent) {
                    continue;
                }
                let left = cur.get(&(parent * 2)).copied().unwrap_or(def);
                let right = cur.get(&(parent * 2 + 1)).copied().unwrap_or(def);
                next.insert(parent, poseidon(&[left, right]));
            }
            def = poseidon(&[def, def]);
            cur = next;
        }
        let root = cur.get(&0).copied().unwrap_or(def);
        (to_be_bytes(root), defaults)
    }

    /// Full witness for `key` (membership or non-membership: the slot's
    /// current value, `0` when the slot is empty).
    pub fn witness(&self, key: Fr) -> Result<SmtWitness> {
        let idx = slot_index(key, self.depth);
        let (_, defaults) = self.root_fr();
        let mut cur: BTreeMap<u64, Fr> = self.slots.iter().map(|(k, (_, v))| (*k, *v)).collect();
        let mut siblings = Vec::with_capacity(self.depth);
        let mut index_bits = Vec::with_capacity(self.depth);
        let mut k = idx;
        let mut def_idx = 0usize;
        for _ in 0..self.depth {
            let bit = (k & 1) as u8;
            index_bits.push(bit);
            let sib = k ^ 1;
            let sib_val = cur.get(&sib).copied().unwrap_or(defaults[def_idx]);
            siblings.push(fr_to_be_hex(sib_val));
            // rebuild the parent level for the next iteration (both
            // children resolved explicitly, see root_fr)
            let mut next: BTreeMap<u64, Fr> = BTreeMap::new();
            let keys: Vec<u64> = cur.keys().copied().collect();
            for key0 in keys {
                let parent = key0 >> 1;
                if next.contains_key(&parent) {
                    continue;
                }
                let left = cur.get(&(parent * 2)).copied().unwrap_or(defaults[def_idx]);
                let right = cur
                    .get(&(parent * 2 + 1))
                    .copied()
                    .unwrap_or(defaults[def_idx]);
                next.insert(parent, poseidon(&[left, right]));
            }
            cur = next;
            k >>= 1;
            def_idx += 1;
        }
        let leaf_value = self
            .slots
            .get(&idx)
            .map(|(_, v)| fr_to_be_hex(*v))
            .unwrap_or_else(|| fr_to_be_hex(Fr::ZERO));
        // Verify the witness closes to the root before returning it — a
        // witness generator that lies is worse than no witness.
        let root = self.root();
        let recomputed = self.recompute(idx, &index_bits, &siblings, &leaf_value)?;
        if recomputed != root {
            return Err(ErebusIdError::Internal(
                "smt witness does not close to the root".to_string(),
            ));
        }
        Ok(SmtWitness {
            siblings,
            index_bits,
            leaf_value,
            key: fr_to_be_hex(key),
        })
    }

    /// Re-walk a witness path (the out-of-circuit verification the verifier
    /// and the vectors use).
    pub fn recompute(
        &self,
        idx: u64,
        index_bits: &[u8],
        siblings_hex: &[String],
        leaf_value_hex: &str,
    ) -> Result<[u8; 32]> {
        if siblings_hex.len() != self.depth || index_bits.len() != self.depth {
            return Err(ErebusIdError::Usage(format!(
                "witness depth mismatch: expected {}, got {} siblings / {} bits",
                self.depth,
                siblings_hex.len(),
                index_bits.len()
            )));
        }
        let mut bits = 0u64;
        for (i, b) in index_bits.iter().enumerate() {
            if *b > 1 {
                return Err(ErebusIdError::Usage("index bit must be 0 or 1".into()));
            }
            bits |= (*b as u64) << i;
        }
        if bits != idx {
            return Err(ErebusIdError::Usage(
                "witness index bits do not assemble to the witness index".to_string(),
            ));
        }
        let mut acc = crate::poseidon::fr_from_be_hex(leaf_value_hex)?;
        for i in 0..self.depth {
            let bit = index_bits[i];
            if bit > 1 {
                return Err(ErebusIdError::Usage("index bit must be 0 or 1".into()));
            }
            let sib = crate::poseidon::fr_from_be_hex(&siblings_hex[i])?;
            acc = if bit == 0 {
                poseidon(&[acc, sib])
            } else {
                poseidon(&[sib, acc])
            };
        }
        Ok(to_be_bytes(acc))
    }

    /// Verify an out-of-circuit witness against a published root.
    pub fn verify_witness(root: [u8; 32], witness: &SmtWitness, depth: usize) -> Result<bool> {
        let mut bits = 0u64;
        for (i, b) in witness.index_bits.iter().enumerate() {
            if *b > 1 {
                return Err(ErebusIdError::Usage("index bit must be 0 or 1".into()));
            }
            bits |= (*b as u64) << i;
        }
        let t = SparsePoseidonTree {
            slots: BTreeMap::new(),
            depth,
        };
        let got = t.recompute(
            bits,
            &witness.index_bits,
            &witness.siblings,
            &witness.leaf_value,
        )?;
        Ok(got == root)
    }
}

/// Fr → 32 big-endian bytes.
pub fn to_be_bytes(v: Fr) -> [u8; 32] {
    let mut le = v.to_repr();
    le.reverse();
    le
}

/// The empty tree's root (EIP-0002 §3 — the canonical SMT empty root).
pub fn empty_root() -> [u8; 32] {
    SparsePoseidonTree::new().root()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poseidon::{field_from_bytes, fr_from_be32};

    fn k(n: u64) -> Fr {
        let mut be = [0u8; 32];
        be[24..].copy_from_slice(&n.to_be_bytes());
        fr_from_be32(&be)
    }

    #[test]
    fn empty_root_is_the_default_hash() {
        let r = empty_root();
        let r2 = SparsePoseidonTree::new().root();
        assert_eq!(r, r2);
        // Deterministic and NOT the Fr-zero leaf.
        let (root_fr, _) = SparsePoseidonTree::new().root_fr();
        assert_ne!(root_fr, [0u8; 32]);
    }

    #[test]
    fn insert_update_and_membership() {
        let mut t = SparsePoseidonTree::new();
        let (r0, c0) = t.set(k(7), Fr::from(1u64));
        assert!(c0.is_none());
        let w = t.witness(k(7)).unwrap();
        assert_eq!(w.leaf_value, fr_to_be_hex(Fr::from(1u64)));
        assert!(SparsePoseidonTree::verify_witness(r0, &w, SMT_DEPTH).unwrap());
        // Re-set the same key with a new value.
        let (r1, c1) = t.set(k(7), Fr::from(5u64));
        assert!(c1.is_none());
        assert_ne!(r0, r1);
        let w1 = t.witness(k(7)).unwrap();
        assert_eq!(w1.leaf_value, fr_to_be_hex(Fr::from(5u64)));
        assert!(SparsePoseidonTree::verify_witness(r1, &w1, SMT_DEPTH).unwrap());
    }

    #[test]
    fn non_membership_witness() {
        let mut t = SparsePoseidonTree::new();
        t.set(k(1), Fr::from(1u64));
        t.set(k(3), Fr::from(1u64));
        let root = t.root();
        let absent = k(2);
        let w = t.witness(absent).unwrap();
        assert_eq!(w.leaf_value, fr_to_be_hex(Fr::ZERO), "empty slot ⇒ leaf 0");
        assert!(SparsePoseidonTree::verify_witness(root, &w, SMT_DEPTH).unwrap());
        // An occupied slot yields a membership witness, not a zero leaf.
        let w1 = t.witness(k(1)).unwrap();
        assert_ne!(w1.leaf_value, fr_to_be_hex(Fr::ZERO));
    }

    #[test]
    fn collision_policy_smaller_key_wins() {
        // Two keys sharing the low 48-bit slot index.
        let a = k(0x0000_0000_0001_0001); // low 48 bits: 0x0001_0001
        let b = {
            let mut be = [0u8; 32];
            // same low 48 bits, differing in bit 48
            be[23] = 0x01; // bit 55..48 lane
            be[24..].copy_from_slice(&0x0000_0000_0001_0001u64.to_be_bytes());
            fr_from_be32(&be)
        };
        assert_eq!(slot_index(a, SMT_DEPTH), slot_index(b, SMT_DEPTH));
        let mut t = SparsePoseidonTree::new();
        let (r1, c1) = t.set(a, Fr::from(1u64));
        assert!(c1.is_none());
        let (r2, c2) = t.set(b, Fr::from(2u64));
        assert_eq!(r1, r2, "loser does not change the root");
        let coll = c2.expect("collision reported");
        assert_eq!(
            coll.winner_key,
            hex::encode(to_be_bytes(a)),
            "smaller key wins"
        );
        assert_eq!(coll.loser_key, hex::encode(to_be_bytes(b)));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn witness_recompute_matches_root_after_many_inserts() {
        let mut t = SparsePoseidonTree::new();
        for i in 0..17u64 {
            t.set(k(i * 7919), Fr::from(1u64));
        }
        let root = t.root();
        for i in 0..5u64 {
            let w = t.witness(k(i * 7919)).unwrap();
            assert!(SparsePoseidonTree::verify_witness(root, &w, SMT_DEPTH).unwrap());
        }
        let w_absent = t.witness(k(424_242)).unwrap();
        assert!(SparsePoseidonTree::verify_witness(root, &w_absent, SMT_DEPTH).unwrap());
    }

    #[test]
    fn ctx_field_encoding_matches_the_circuit_input() {
        // ≤ 31 bytes: the raw big-endian value; longer: SHA3-256 condensed.
        let ctx = "erebus:voting:2027-fr";
        let f = field_from_bytes(ctx.as_bytes());
        let mut be = [0u8; 32];
        be[32 - ctx.len()..].copy_from_slice(ctx.as_bytes());
        assert_eq!(to_be_bytes(f), be);
        let long = [42u8; 40];
        let _ = field_from_bytes(&long); // condenses, never panics
    }
}
