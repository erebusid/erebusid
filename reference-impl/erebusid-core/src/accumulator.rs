//! §3.5 — the cryptographic accumulator: revocation without a list.
//!
//! The reference implementation is the Merkle variant ("a Merkle-Patricia
//! accumulator over Poseidon, or an RSA universal accumulator — both
//! supported; the reference implementation uses the Merkle variant for
//! transparency"):
//!
//! * `leaf   = SHA3-256(b"leaf:" ‖ element)` — **exactly** the encoding of
//!   the published vectors (`accumulator.json`, A.5; the element is the raw
//!   32-byte value);
//! * `parent = SHA3-256(left ‖ right)`, the odd last node duplicated;
//! * the single-leaf root **is** the leaf hash (no duplication at the root
//!   — this is what the published `after_add_1` root pins down);
//! * empty root = `SHA3-256(b"erebusid:empty-root")`
//!   = `f7872b9e3356d4a9…` (vectors A.5).
//!
//! `remove` uses **tombstone semantics**: the removed element is struck from
//! the tree (the final root is recomputed over the remaining leaves, in
//! order) and can never be re-added — revocation is permanent (§4.5).
//!
//! The in-circuit non-membership proof (§5.3) is the circuit's job; this
//! module supplies the membership / non-membership witness data it consumes.

use std::collections::HashSet;

use blstrs::Scalar as Fr;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::constants::{TAG_EMPTY_ROOT, TAG_LEAF};
use crate::error::{ErebusIdError, Result};
use crate::poseidon::{fr_from_be32, fr_to_be_hex, poseidon};

/// `leaf = SHA3-256(b"leaf:" ‖ element)` — the published vector encoding.
pub fn leaf_hash(element: &[u8; 32]) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(TAG_LEAF)
        .chain_update(element)
        .finalize()
        .into()
}

/// §3.5 / vectors A.5 — the empty-set root.
pub fn empty_root() -> [u8; 32] {
    Sha3_256::digest(TAG_EMPTY_ROOT).into()
}

/// Root over leaf hashes with the odd-last-node-duplication rule; the
/// single-leaf root is the leaf itself; the empty root is the tagged hash.
pub fn root_of_leaves(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return empty_root();
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().expect("non-empty");
            level.push(last); // odd last node duplicated
        }
        level = level
            .chunks(2)
            .map(|pair| {
                let mut buf = Vec::with_capacity(64);
                buf.extend_from_slice(&pair[0]);
                buf.extend_from_slice(&pair[1]);
                Sha3_256::digest(&buf).into()
            })
            .collect();
    }
    level[0]
}

// ---------------------------------------------------------------------------
// Proof types
// ---------------------------------------------------------------------------

/// One sibling step on a Merkle path. `sibling_left` says whether the
/// sibling hash sits on the left of the concatenation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathStep {
    pub hash: [u8; 32],
    pub sibling_left: bool,
}

/// Membership witness for `element` at `index` (§3.5: "add(x) / remove(x)
/// update A with a public witness update").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipProof {
    pub element: [u8; 32],
    pub index: usize,
    pub path: Vec<PathStep>,
}

/// Non-membership witness (§3.5 / §5.3): the full set of leaf hashes that
/// defines the current tree, plus the root they commit to. Verification
/// recomputes the root from the leaves and checks the element's leaf is
/// absent. The ZK circuit compresses this to ~log(n) constraints; the
/// reference witness is the honest uncompressed form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonMembershipProof {
    pub element: [u8; 32],
    pub root: [u8; 32],
    pub leaf_hashes: Vec<[u8; 32]>,
}

// ---------------------------------------------------------------------------
// The accumulator
// ---------------------------------------------------------------------------

/// The dynamic accumulator `A` (§3.5): "a single public value replicated
/// everywhere". Elements are opaque 32-byte values (nullifiers, revoked
/// keys, sanctioned-set entries — whatever the context accumulates).
#[derive(Debug, Default, Clone)]
pub struct MerkleAccumulator {
    /// Current member elements, in insertion order (the order the roots
    /// published in `accumulator.json` are computed over).
    elements: Vec<[u8; 32]>,
    /// Tombstones: removed elements. Revocation is permanent (§4.5) —
    /// a tombstoned element can never be re-added.
    tombstones: HashSet<[u8; 32]>,
}

impl MerkleAccumulator {
    /// The empty accumulator (root = [`empty_root`]).
    pub fn new() -> MerkleAccumulator {
        MerkleAccumulator::default()
    }

    /// `add(x)` (§3.5). Duplicate insertion or re-insertion of a tombstoned
    /// (revoked) element is rejected.
    pub fn add(&mut self, element: &[u8; 32]) -> Result<[u8; 32]> {
        if self.tombstones.contains(element) {
            // §4.5 — all future proofs automatically fail for revoked keys.
            return Err(ErebusIdError::ProofFailure(
                "accumulator: element is revoked (tombstoned) and cannot be re-added".to_string(),
            ));
        }
        if self.contains(element) {
            return Err(ErebusIdError::Usage(
                "accumulator: element already present".to_string(),
            ));
        }
        self.elements.push(*element);
        Ok(self.root())
    }

    /// `remove(x)` (§3.5) with tombstone semantics: the element leaves the
    /// tree (order-preserving, so remaining roots stay reproducible) and is
    /// barred from re-adding.
    pub fn remove(&mut self, element: &[u8; 32]) -> Result<[u8; 32]> {
        let pos = self
            .elements
            .iter()
            .position(|e| e == element)
            .ok_or_else(|| ErebusIdError::Usage("accumulator: element not present".to_string()))?;
        self.elements.remove(pos); // order-preserving — NOT swap_remove
        self.tombstones.insert(*element);
        Ok(self.root())
    }

    /// Is `element` a current member?
    pub fn contains(&self, element: &[u8; 32]) -> bool {
        self.elements.iter().any(|e| e == element)
    }

    /// Has `element` been revoked (removed) at some point?
    pub fn is_revoked(&self, element: &[u8; 32]) -> bool {
        self.tombstones.contains(element)
    }

    /// The current accumulator root — "a single public value replicated
    /// everywhere" (§3.5).
    pub fn root(&self) -> [u8; 32] {
        let leaves: Vec<[u8; 32]> = self.elements.iter().map(leaf_hash).collect();
        root_of_leaves(&leaves)
    }

    /// The leaf hashes of all current members (prover/auditor helper).
    pub fn leaf_hashes(&self) -> Vec<[u8; 32]> {
        self.elements.iter().map(leaf_hash).collect()
    }

    /// Number of current members.
    pub fn len(&self) -> usize {
        self.elements.len()
    }

    pub fn is_empty(&self) -> bool {
        self.elements.is_empty()
    }

    /// Membership witness for `element` (§3.5).
    pub fn membership_proof(&self, element: &[u8; 32]) -> Result<MembershipProof> {
        let index = self
            .elements
            .iter()
            .position(|e| e == element)
            .ok_or_else(|| ErebusIdError::Usage("accumulator: element not present".to_string()))?;
        let mut level: Vec<[u8; 32]> = self.leaf_hashes();
        let mut idx = index;
        let mut path = Vec::new();
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                let last = *level.last().expect("non-empty");
                level.push(last);
            }
            let sib = idx ^ 1;
            path.push(PathStep {
                hash: level[sib],
                sibling_left: sib < idx,
            });
            level = level
                .chunks(2)
                .map(|pair| {
                    let mut buf = Vec::with_capacity(64);
                    buf.extend_from_slice(&pair[0]);
                    buf.extend_from_slice(&pair[1]);
                    Sha3_256::digest(&buf).into()
                })
                .collect();
            idx /= 2;
        }
        Ok(MembershipProof {
            element: *element,
            index,
            path,
        })
    }

    /// Verify a membership witness against a published root.
    ///
    /// Each path step carries its own `sibling_left` bit, so the leaf index
    /// walk is not needed here — the ordering information is baked into the
    /// proof at creation time.
    pub fn verify_membership(proof: &MembershipProof, root: &[u8; 32]) -> bool {
        let mut h = leaf_hash(&proof.element);
        for step in &proof.path {
            let mut buf = Vec::with_capacity(64);
            if step.sibling_left {
                buf.extend_from_slice(&step.hash);
                buf.extend_from_slice(&h);
            } else {
                buf.extend_from_slice(&h);
                buf.extend_from_slice(&step.hash);
            }
            h = Sha3_256::digest(&buf).into();
        }
        h == *root
    }

    /// Non-membership witness for `element` (§3.5 / §5.3): the verifier
    /// learns "not accumulated" — nothing else.
    pub fn non_membership_proof(&self, element: &[u8; 32]) -> NonMembershipProof {
        NonMembershipProof {
            element: *element,
            root: self.root(),
            leaf_hashes: self.leaf_hashes(),
        }
    }

    /// Verify a non-membership witness: the leaves must rebuild the claimed
    /// root and the element's leaf must be absent from them.
    pub fn verify_non_membership(proof: &NonMembershipProof) -> bool {
        if proof.leaf_hashes.contains(&leaf_hash(&proof.element)) {
            return false;
        }
        root_of_leaves(&proof.leaf_hashes) == proof.root
    }
}

// ---------------------------------------------------------------------------
// PoseidonAccumulator — the §7.3 registry accumulator, ONE primitive
// ---------------------------------------------------------------------------
//
// EIP-0006 — END OF THE SHA3 STAND-IN. The §7.3 nullifier registry's
// gossip root is now derived with the SAME primitive the circuits
// compute (Poseidon, circomlib 2.0.5 constants — `crate::poseidon`), so
// the whole nullifier path (nullifier → registry → gossip root →
// in-circuit SMT root) speaks one hash. Domain separation is structural,
// not accidental:
//
//   * leaf  = P([LEAF_TAG,  element_fr])            (arity 2)
//   * node  = P([NODE_TAG,  left,  right])          (arity 3)
//   * empty = P([EMPTY_TAG])                        (arity 1)
//
// No leaf encoding can ever collide with a node encoding (different
// arity + different first input), and both are disjoint from the empty
// root. The SHA3 `MerkleAccumulator` above REMAINS the normative §3.5
// published-vector primitive (test-vectors v1.0 `accumulator.json`, A.5)
// — revocation and sanctions witnesses are pinned to it by contract; it
// is no longer a protocol-decision hash anywhere on the nullifier path.

/// Domain tags, parsed as BE32 field elements (tags are chosen to be
/// well below the field order — they are ASCII strings, ≤ 31 bytes).
const POSEIDON_LEAF_TAG: &str = "erebusid:acc:leaf:v1:";
const POSEIDON_NODE_TAG: &str = "erebusid:acc:node:v1:";
const POSEIDON_EMPTY_TAG: &str = "erebusid:acc:empty:v1:";

fn tag_fr(tag: &str) -> Fr {
    let mut be = [0u8; 32];
    be[32 - tag.len()..].copy_from_slice(tag.as_bytes());
    fr_from_be32(&be)
}

/// Poseidon leaf encoding of an element (see [`PoseidonAccumulator`]).
pub fn poseidon_leaf(element: &[u8; 32]) -> Fr {
    poseidon(&[tag_fr(POSEIDON_LEAF_TAG), fr_from_be32(element)])
}

/// Poseidon internal node (see [`PoseidonAccumulator`]).
pub fn poseidon_node(left: Fr, right: Fr) -> Fr {
    poseidon(&[tag_fr(POSEIDON_NODE_TAG), left, right])
}

/// Poseidon empty-set root (see [`PoseidonAccumulator`]).
pub fn poseidon_empty_root() -> Fr {
    poseidon(&[tag_fr(POSEIDON_EMPTY_TAG)])
}

/// Root of a Poseidon leaf level with the odd-last-node-duplication rule
/// (same shape as [`root_of_leaves`]; single leaf root IS the leaf, so
/// the tree is a valid `P`-Merkle at every height ≥ 1).
pub fn poseidon_root_of_leaves(leaves: &[Fr]) -> Fr {
    if leaves.is_empty() {
        return poseidon_empty_root();
    }
    let mut level: Vec<Fr> = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().expect("non-empty");
            level.push(last);
        }
        level = level
            .chunks(2)
            .map(|pair| poseidon_node(pair[0], pair[1]))
            .collect();
    }
    level[0]
}

/// The §7.3 registry accumulator with the §3.2 in-circuit primitive
/// (EIP-0006). Same contract as [`MerkleAccumulator`]: add / remove with
/// tombstone semantics / membership + non-membership witnesses — over
/// Poseidon instead of SHA3.
#[derive(Debug, Default, Clone)]
pub struct PoseidonAccumulator {
    elements: Vec<[u8; 32]>,
    tombstones: HashSet<[u8; 32]>,
}

impl PoseidonAccumulator {
    pub fn new() -> PoseidonAccumulator {
        PoseidonAccumulator::default()
    }

    /// `add(x)`: rejects tombstoned (revoked) elements and duplicates.
    pub fn add(&mut self, element: &[u8; 32]) -> Result<Fr> {
        if self.tombstones.contains(element) {
            return Err(ErebusIdError::ProofFailure(
                "poseidon accumulator: element is revoked (tombstoned) and cannot be re-added"
                    .to_string(),
            ));
        }
        if self.contains(element) {
            return Err(ErebusIdError::Usage(
                "poseidon accumulator: element already present".to_string(),
            ));
        }
        self.elements.push(*element);
        Ok(self.root_fr())
    }

    /// `remove(x)` with permanent tombstone semantics (§4.5), order-preserving.
    pub fn remove(&mut self, element: &[u8; 32]) -> Result<Fr> {
        let pos = self
            .elements
            .iter()
            .position(|e| e == element)
            .ok_or_else(|| {
                ErebusIdError::Usage("poseidon accumulator: element not present".to_string())
            })?;
        self.elements.remove(pos);
        self.tombstones.insert(*element);
        Ok(self.root_fr())
    }

    pub fn contains(&self, element: &[u8; 32]) -> bool {
        self.elements.iter().any(|e| e == element)
    }

    pub fn is_revoked(&self, element: &[u8; 32]) -> bool {
        self.tombstones.contains(element)
    }

    /// The current root as a field element (the natural Poseidon domain).
    pub fn root_fr(&self) -> Fr {
        let leaves: Vec<Fr> = self.elements.iter().map(poseidon_leaf).collect();
        poseidon_root_of_leaves(&leaves)
    }

    /// The current root as 32-byte big-endian (the wire format).
    pub fn root(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(
            &hex::decode(fr_to_be_hex(self.root_fr())).expect("canonical hex is 32 bytes"),
        );
        out
    }

    pub fn len(&self) -> usize {
        self.elements.len()
    }

    pub fn is_empty(&self) -> bool {
        self.elements.is_empty()
    }

    /// Membership witness over the Poseidon tree (§3.5 semantics, §7.3 primitive).
    pub fn membership_proof(&self, element: &[u8; 32]) -> Result<PoseidonMembershipProof> {
        let index = self
            .elements
            .iter()
            .position(|e| e == element)
            .ok_or_else(|| {
                ErebusIdError::Usage("poseidon accumulator: element not present".to_string())
            })?;
        let mut level: Vec<Fr> = self.elements.iter().map(poseidon_leaf).collect();
        let mut idx = index;
        let mut path = Vec::new();
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                let last = *level.last().expect("non-empty");
                level.push(last);
            }
            let sib = idx ^ 1;
            path.push(PoseidonPathStep {
                hash: level[sib],
                sibling_left: sib < idx,
            });
            level = level
                .chunks(2)
                .map(|pair| poseidon_node(pair[0], pair[1]))
                .collect();
            idx /= 2;
        }
        Ok(PoseidonMembershipProof {
            element: *element,
            index,
            path,
        })
    }

    /// Verify a Poseidon membership witness against a published root.
    pub fn verify_membership(proof: &PoseidonMembershipProof, root: &Fr) -> bool {
        let mut h = poseidon_leaf(&proof.element);
        for step in &proof.path {
            h = if step.sibling_left {
                poseidon_node(step.hash, h)
            } else {
                poseidon_node(h, step.hash)
            };
        }
        h == *root
    }

    /// Non-membership witness: the leaves define the tree; the element's
    /// leaf must be absent and the leaves must rebuild the claimed root.
    pub fn non_membership_proof(&self, element: &[u8; 32]) -> PoseidonNonMembershipProof {
        PoseidonNonMembershipProof {
            element: *element,
            root: self.root_fr(),
            leaves: self.elements.iter().map(poseidon_leaf).collect(),
        }
    }

    pub fn verify_non_membership(proof: &PoseidonNonMembershipProof) -> bool {
        if proof.leaves.contains(&poseidon_leaf(&proof.element)) {
            return false;
        }
        poseidon_root_of_leaves(&proof.leaves) == proof.root
    }
}

/// Membership witness over the Poseidon accumulator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoseidonMembershipProof {
    pub element: [u8; 32],
    pub index: usize,
    pub path: Vec<PoseidonPathStep>,
}

/// One sibling step; `sibling_left` fixes the concatenation side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoseidonPathStep {
    pub hash: Fr,
    pub sibling_left: bool,
}

/// Non-membership witness over the Poseidon accumulator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoseidonNonMembershipProof {
    pub element: [u8; 32],
    pub root: Fr,
    pub leaves: Vec<Fr>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn el(b: u8) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0] = b;
        e
    }

    /// Unit-test discipline (shared contract): the single-leaf root test uses
    /// the SAME leaf encoding as the published vectors — and the same root
    /// rule: the single-leaf root is the leaf hash itself, exactly as the
    /// published `after_add_1` root pins down.
    #[test]
    fn single_leaf_root_equals_leaf_hash() {
        let element = el(1);
        let leaf = leaf_hash(&element);
        let mut acc = MerkleAccumulator::new();
        acc.add(&element).unwrap();
        assert_eq!(acc.root(), leaf);
        assert_eq!(acc.root(), root_of_leaves(&[leaf]));
        assert_ne!(acc.root(), root_of_leaves(&[leaf, leaf])); // NOT duplicated
    }

    /// Two- and three-leaf shapes: pairwise hashing, odd last duplicated.
    #[test]
    fn two_and_three_leaf_roots() {
        let (a, b, c) = (leaf_hash(&el(1)), leaf_hash(&el(2)), leaf_hash(&el(3)));
        // two leaves: H(a ‖ b)
        let mut buf = Vec::new();
        buf.extend_from_slice(&a);
        buf.extend_from_slice(&b);
        let ab: [u8; 32] = Sha3_256::digest(&buf).into();
        assert_eq!(root_of_leaves(&[a, b]), ab);
        // three leaves: duplicate c, then H( H(a‖b) ‖ H(c‖c) )
        let mut buf2 = Vec::new();
        buf2.extend_from_slice(&c);
        buf2.extend_from_slice(&c);
        let cc: [u8; 32] = Sha3_256::digest(&buf2).into();
        let mut buf3 = Vec::new();
        buf3.extend_from_slice(&ab);
        buf3.extend_from_slice(&cc);
        assert_eq!(
            root_of_leaves(&[a, b, c]),
            <[u8; 32]>::from(Sha3_256::digest(&buf3))
        );
    }

    /// §3.5 / vectors A.5 — the empty root.
    #[test]
    fn empty_root_matches_published() {
        assert_eq!(
            hex::encode(empty_root()),
            "f7872b9e3356d4a9edd7cd36ebd46e9c14d82198ee3a1fc101ba08d428c7b00f"
        );
        assert_eq!(MerkleAccumulator::new().root(), empty_root());
    }

    /// §3.5 — add/remove with public witness updates; tombstone semantics
    /// consistent with the published final root (removal is order-preserving).
    #[test]
    fn add_remove_sequence_and_tombstones() {
        let mut acc = MerkleAccumulator::new();
        let (a, b, c, d) = (el(1), el(2), el(3), el(4));
        let r1 = acc.add(&a).unwrap();
        assert_eq!(r1, leaf_hash(&a));
        acc.add(&b).unwrap();
        acc.add(&c).unwrap();
        acc.add(&d).unwrap();
        // remove b: remaining leaves keep their order (a, c, d)
        let r_final = acc.remove(&b).unwrap();
        assert_eq!(
            acc.root(),
            root_of_leaves(&[leaf_hash(&a), leaf_hash(&c), leaf_hash(&d)])
        );
        assert_eq!(acc.len(), 3);
        assert!(acc.is_revoked(&b));
        assert!(!acc.contains(&b));
        // Revocation is permanent (§4.5): re-adding fails.
        assert!(matches!(acc.add(&b), Err(ErebusIdError::ProofFailure(_))));
        let _ = r_final;
    }

    /// §3.5 — membership witnesses verify against the root; tampered paths
    /// fail.
    #[test]
    fn membership_proofs() {
        let mut acc = MerkleAccumulator::new();
        for k in 1u8..=4 {
            acc.add(&el(k)).unwrap();
        }
        let root = acc.root();
        let proof = acc.membership_proof(&el(3)).unwrap();
        assert!(MerkleAccumulator::verify_membership(&proof, &root));
        // tampered sibling hash fails
        let mut bad = proof.clone();
        bad.path[0].hash[0] ^= 1;
        assert!(!MerkleAccumulator::verify_membership(&bad, &root));
        // tampered element fails
        let mut bad2 = proof;
        bad2.element[0] ^= 1;
        assert!(!MerkleAccumulator::verify_membership(&bad2, &root));
        // membership of a non-member cannot be produced
        assert!(acc.membership_proof(&el(9)).is_err());
    }

    /// §3.5 / §5.3 — non-membership witnesses verify; membership of a removed
    /// element fails after revocation.
    #[test]
    fn non_membership_and_revoked_membership_fail() {
        let mut acc = MerkleAccumulator::new();
        for k in 1u8..=4 {
            acc.add(&el(k)).unwrap();
        }
        let proof4 = acc.membership_proof(&el(2)).unwrap();
        acc.remove(&el(2)).unwrap();
        let final_root = acc.root();

        let nm = acc.non_membership_proof(&el(9));
        assert!(MerkleAccumulator::verify_non_membership(&nm));
        // non-membership claim about a PRESENT element must fail
        let nm_bad = acc.non_membership_proof(&el(1));
        assert!(!MerkleAccumulator::verify_non_membership(&nm_bad));
        // a witness captured before revocation no longer verifies
        assert!(!MerkleAccumulator::verify_membership(&proof4, &final_root));
    }

    // -----------------------------------------------------------------------
    // EIP-0006 — PoseidonAccumulator (the §7.3 registry primitive)
    // -----------------------------------------------------------------------

    /// Domain separation is structural: leaf / node / empty encodings are
    /// pairwise distinct and pinned to the exact Poseidon outputs.
    #[test]
    fn poseidon_domain_tags_are_distinct_and_pinned() {
        let leaf = poseidon_leaf(&el(1));
        let node = poseidon_node(leaf, leaf);
        let empty = poseidon_empty_root();
        assert_ne!(leaf, node, "leaf ≠ node by tag + arity");
        assert_ne!(leaf, empty);
        assert_ne!(node, empty);
        // Pinned known-answer — cross-computed by scripts/poseidon_ref.py
        // (the independent Python implementation). A tag change is a
        // registry-root hard fork.
        assert_eq!(
            fr_to_be_hex(empty),
            "28df032c727953622af8007c60659d40c9545187ae4390785f5b76cd0a70c5a0"
        );
        assert_eq!(
            fr_to_be_hex(leaf),
            "3e8a5a81c9be325ef7adee161a1dd6087b318e966866413b910cdb620a93d922"
        );
    }

    /// Same lifecycle contract as the SHA3 accumulator: add/remove/
    /// tombstones, order-preserving removal, permanent revocation.
    #[test]
    fn poseidon_accumulator_lifecycle_and_tombstones() {
        let mut acc = PoseidonAccumulator::new();
        assert_eq!(acc.root_fr(), poseidon_empty_root(), "empty root pinned");
        let (a, b, c, d) = (el(1), el(2), el(3), el(4));
        let r1 = acc.add(&a).unwrap();
        assert_eq!(r1, poseidon_leaf(&a), "single-leaf root IS the leaf");
        acc.add(&b).unwrap();
        acc.add(&c).unwrap();
        acc.add(&d).unwrap();
        acc.remove(&b).unwrap();
        assert_eq!(
            acc.root_fr(),
            poseidon_root_of_leaves(&[poseidon_leaf(&a), poseidon_leaf(&c), poseidon_leaf(&d)]),
            "removal is order-preserving"
        );
        assert!(acc.is_revoked(&b));
        assert!(
            matches!(acc.add(&b), Err(ErebusIdError::ProofFailure(_))),
            "revocation is permanent (§4.5)"
        );
        assert!(
            matches!(acc.add(&a), Err(ErebusIdError::Usage(_))),
            "no duplicate insertion"
        );
    }

    /// Membership + non-membership witnesses verify; tampered paths fail.
    #[test]
    fn poseidon_witnesses_verify_and_tampering_fails() {
        let mut acc = PoseidonAccumulator::new();
        for k in 1u8..=5 {
            acc.add(&el(k)).unwrap();
        }
        let root = acc.root_fr();
        let proof = acc.membership_proof(&el(3)).unwrap();
        assert!(PoseidonAccumulator::verify_membership(&proof, &root));
        let mut bad = proof.clone();
        bad.path[0].hash = poseidon_leaf(&el(9)); // sibling swapped
        assert!(!PoseidonAccumulator::verify_membership(&bad, &root));
        let mut bad2 = proof;
        bad2.path[0].sibling_left = !bad2.path[0].sibling_left; // side flipped
        assert!(!PoseidonAccumulator::verify_membership(&bad2, &root));

        let nm = acc.non_membership_proof(&el(42));
        assert!(PoseidonAccumulator::verify_non_membership(&nm));
        let nm_bad = acc.non_membership_proof(&el(1));
        assert!(!PoseidonAccumulator::verify_non_membership(&nm_bad));
        // A mutated leaf set that still contains all leaves must NOT rebuild
        // the root.
        let mut tampered = nm;
        tampered.leaves[0] = poseidon_leaf(&el(99));
        assert!(!PoseidonAccumulator::verify_non_membership(&tampered));
    }

    /// EIP-0006 integration property: the registry root over the SAME log
    /// is identical whether computed via the accumulator or by an
    /// independent re-derivation with only `poseidon()` — the ONE-primitive
    /// guarantee in its strongest form (no internal helper shortcut).
    #[test]
    fn poseidon_registry_root_rederivable_from_the_raw_primitive() {
        let mut acc = PoseidonAccumulator::new();
        let elements: Vec<[u8; 32]> = (1u8..=6).map(el).collect();
        for e in &elements {
            acc.add(e).unwrap();
        }
        // Independent re-derivation, direct from `poseidon()`:
        let leaf_tag = tag_fr(POSEIDON_LEAF_TAG);
        let node_tag = tag_fr(POSEIDON_NODE_TAG);
        let leaves: Vec<Fr> = elements
            .iter()
            .map(|e| poseidon(&[leaf_tag, fr_from_be32(e)]))
            .collect();
        let mut level = leaves;
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                let last = *level.last().unwrap();
                level.push(last);
            }
            level = level
                .chunks(2)
                .map(|p| poseidon(&[node_tag, p[0], p[1]]))
                .collect();
        }
        assert_eq!(acc.root_fr(), level[0]);
        // The wire encoding is the canonical BE hex of the same field element.
        assert_eq!(
            acc.root(),
            hex::decode(fr_to_be_hex(acc.root_fr())).unwrap().as_slice()
        );
    }
}
