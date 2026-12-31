//! §6 — the web-of-trust: ErebusID's immune system.
//!
//! ```text
//! W(v) = Σ over attestation paths p: v₀ → ... → v   of   Π over hops  γ · δ(cluster)
//! ```
//!
//! with `v₀` ranging over the Genesis set, `γ = 0.7` the depth decay
//! (§6.1), and `δ(cluster)` penalizing attestors that are themselves
//! densely interconnected (§6.2). Everything here is computed from public
//! data only — "there is no moderation committee; there is mathematics".
//!
//! Heuristics implemented (§6.2):
//! 1. **Fan-out anomaly scoring** — an attestor beyond `μ + 3σ` of the
//!    out-degree distribution has its marginal contribution discounted;
//! 2. **SybilRank-style propagation** — trust seeded at the Genesis set,
//!    propagated with the same decay, normalized by out-degree (identities
//!    reached through unusually short, unusually dense paths are demoted);
//! 3. **Slashing** (§6.3) — soft: marginal contribution halved network-wide;
//!    hard: the key enters the distrust accumulator and counts for nothing.
//!    Slashing operates on *keys*, not identities.
//!
//! Bootstrap discipline (§6.4): until `median(depth) ≥ BOOTSTRAP_MEDIAN_DEPTH`,
//! the graph is not mature and registries apply the stricter genesis
//! threshold.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::constants::{BOOTSTRAP_MEDIAN_DEPTH, DEPTH_DECAY_GAMMA, FAN_OUT_SIGMA};
use crate::error::{ErebusIdError, Result};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// One attestation edge `attestor → candidate` (§4.2/§6.1: the attestation
/// graph contains only keys and signatures; the signature itself lives in
/// the attestation DHT, §7.2 — the graph model carries the edge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Attestation {
    pub attestor: [u8; 32],
    pub candidate: [u8; 32],
    /// The ceremony nonce this attestation was issued under (§4.2).
    pub nonce: [u8; 32],
}

/// Slashing state (§6.3): soft slash halves an attestor's marginal
/// contribution network-wide (first offense); hard slash puts its
/// attestation keys into the **distrust accumulator** — signatures from
/// those keys no longer count toward `W` at all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashingState {
    /// Soft-slashed keys (contribution halved).
    pub soft_slashed: BTreeSet<[u8; 32]>,
    /// Hard-slashed keys (the distrust accumulator; contribution zero).
    pub hard_slashed: BTreeSet<[u8; 32]>,
}

impl SlashingState {
    /// Soft slash, first offense (§6.3).
    pub fn soft_slash(&mut self, key: &[u8; 32]) {
        self.soft_slashed.insert(*key);
    }

    /// Hard slash, repeated or egregious offense (§6.3).
    pub fn hard_slash(&mut self, key: &[u8; 32]) {
        self.hard_slashed.insert(*key);
        self.soft_slashed.remove(key);
    }

    pub fn is_soft_slashed(&self, key: &[u8; 32]) -> bool {
        self.soft_slashed.contains(key)
    }

    pub fn is_hard_slashed(&self, key: &[u8; 32]) -> bool {
        self.hard_slashed.contains(key)
    }
}

/// The attestation graph `G = (V, E)` (§6.1) with the Genesis set (§9) and
/// the slashing state (§6.3). All scoring functions are deterministic and
/// reproducible from public data.
#[derive(Debug, Clone, Default)]
pub struct AttestationGraph {
    edges: Vec<Attestation>,
    genesis: BTreeSet<[u8; 32]>,
    slashing: SlashingState,
}

impl AttestationGraph {
    pub fn new() -> AttestationGraph {
        AttestationGraph::default()
    }

    /// Register a Genesis attestation key (§9: "Genesis Guardians are the
    /// only attestors permitted at depth 1" during bootstrap).
    pub fn add_genesis(&mut self, pk: &[u8; 32]) {
        self.genesis.insert(*pk);
    }

    pub fn genesis_set(&self) -> &BTreeSet<[u8; 32]> {
        &self.genesis
    }

    pub fn slashing_state(&self) -> &SlashingState {
        &self.slashing
    }

    /// Merge an externally maintained [`SlashingState`] into the graph
    /// (§6.3: the auditor/registry persists slashing out-of-band; scoring
    /// functions read the persisted state). Replaces the graph's current
    /// state — the caller owns the authoritative ledger.
    pub fn apply_slashing_state(&mut self, state: &SlashingState) {
        self.slashing = state.clone();
    }

    /// Record an attestation edge. A hard-slashed (distrust-accumulated,
    /// §6.3) attestor's attestations no longer count at all — they are
    /// rejected here so the graph never carries tainted edges.
    pub fn add_attestation(&mut self, att: Attestation) -> Result<()> {
        if self.slashing.is_hard_slashed(&att.attestor) {
            return Err(ErebusIdError::ProofFailure(
                "wot: attestor key is hard-slashed (distrust accumulator, §6.3)".to_string(),
            ));
        }
        if self.edges.contains(&att) {
            return Err(ErebusIdError::Usage(
                "wot: duplicate attestation edge".to_string(),
            ));
        }
        self.edges.push(att);
        Ok(())
    }

    pub fn edges(&self) -> &[Attestation] {
        &self.edges
    }

    /// All nodes (attestors ∪ candidates ∪ genesis), deterministic order.
    pub fn nodes(&self) -> BTreeSet<[u8; 32]> {
        let mut v = self.genesis.clone();
        for e in &self.edges {
            v.insert(e.attestor);
            v.insert(e.candidate);
        }
        v
    }

    /// Attestors of `v` (tails of edges into `v`), deterministic order.
    pub fn attestors_of(&self, v: &[u8; 32]) -> Vec<[u8; 32]> {
        let mut u: Vec<[u8; 32]> = self
            .edges
            .iter()
            .filter(|e| &e.candidate == v)
            .map(|e| e.attestor)
            .collect();
        u.sort_unstable();
        u.dedup();
        u
    }

    /// Distinct candidates an attestor vouched for (its fan-out, §6.2).
    pub fn vouches_by(&self, attestor: &[u8; 32]) -> Vec<[u8; 32]> {
        let mut c: Vec<[u8; 32]> = self
            .edges
            .iter()
            .filter(|e| &e.attestor == attestor)
            .map(|e| e.candidate)
            .collect();
        c.sort_unstable();
        c.dedup();
        c
    }

    // -----------------------------------------------------------------------
    // §6.2 — fan-out anomaly scoring
    // -----------------------------------------------------------------------

    /// `(μ, σ)` of the attestor fan-out distribution (distinct candidates per
    /// attestor, over all attestors with at least one vouch). `(0, 0)` for an
    /// empty graph.
    pub fn fan_out_stats(&self) -> (f64, f64) {
        let counts: Vec<f64> = self
            .distinct_attestors()
            .iter()
            .map(|a| self.vouches_by(a).len() as f64)
            .collect();
        if counts.is_empty() {
            return (0.0, 0.0);
        }
        let n = counts.len() as f64;
        let mu = counts.iter().sum::<f64>() / n;
        let var = counts.iter().map(|c| (c - mu) * (c - mu)).sum::<f64>() / n;
        (mu, var.sqrt())
    }

    /// Attestors whose fan-out exceeds `μ + FAN_OUT_SIGMA·σ` (§6.2.1).
    /// Their marginal weight contribution is discounted automatically
    /// (see [`AttestationGraph::cluster_discount`]).
    pub fn anomalous_attestors(&self) -> BTreeSet<[u8; 32]> {
        let (mu, sigma) = self.fan_out_stats();
        let mut flagged = BTreeSet::new();
        for a in self.distinct_attestors() {
            let fan_out = self.vouches_by(&a).len() as f64;
            if fan_out > mu + FAN_OUT_SIGMA * sigma {
                flagged.insert(a);
            }
        }
        flagged
    }

    /// §6.1 / §6.2 — the per-hop cluster discount `δ(u)` applied to the hop
    /// whose attestor is `u`: `1.0` normally, halved for soft-slashed or
    /// fan-out-anomalous attestors, `0.0` for hard-slashed ones.
    pub fn cluster_discount(&self, attestor: &[u8; 32]) -> f64 {
        if self.slashing.is_hard_slashed(attestor) {
            return 0.0;
        }
        let mut d = 1.0;
        if self.slashing.is_soft_slashed(attestor) {
            d *= 0.5; // §6.3 soft slash: marginal trust halved network-wide
        }
        if self.anomalous_attestors().contains(attestor) {
            d *= 0.5; // §6.2 fan-out anomaly: marginal contribution discounted
        }
        d
    }

    // -----------------------------------------------------------------------
    // §6.1 — weight DP
    // -----------------------------------------------------------------------

    /// The live-weight `W(v)` (§6.1): sum over all attestation paths from the
    /// Genesis set of the product over hops of `γ · δ(cluster)`.
    ///
    /// Computed as a layered DP over the edge list (deterministic order): the
    /// *frontier* `Δ_k(v)` holds the weight that reached `v` along exactly
    /// `k` hops, and
    /// `Δ_{k+1}(v) = Σ_{u→v} Δ_k(u) · γ · δ(u)`, `W(v) = Σ_k Δ_k(v)` —
    /// every path of length ≤ |V| is accumulated exactly once (γ < 1, so
    /// contributions — including cycles — converge geometrically).
    pub fn weight(&self, v: &[u8; 32]) -> f64 {
        // `total` accumulates W(v) = Σ_k Δ_k(v); `delta` is the frontier
        // Δ_k — weight that arrived along exactly k hops. Propagating the
        // frontier (not the accumulated total) is what keeps every path a
        // single contribution; re-propagating the total would double-count
        // the genesis seed on every round.
        let mut total: HashMap<[u8; 32], f64> = HashMap::new();
        let mut delta: HashMap<[u8; 32], f64> = HashMap::new();
        for g in &self.genesis {
            total.insert(*g, 1.0);
            delta.insert(*g, 1.0);
        }
        let rounds = self.nodes().len();
        for _ in 0..rounds {
            let mut next: HashMap<[u8; 32], f64> = HashMap::new();
            for att in &self.edges {
                let w_u = match delta.get(&att.attestor) {
                    Some(w) if *w > 0.0 => *w,
                    _ => continue,
                };
                let contribution = w_u * DEPTH_DECAY_GAMMA * self.cluster_discount(&att.attestor);
                *next.entry(att.candidate).or_insert(0.0) += contribution;
            }
            if next.is_empty() {
                break;
            }
            for (k, c) in &next {
                *total.entry(*k).or_insert(0.0) += c;
            }
            delta = next;
        }
        total.get(v).copied().unwrap_or(0.0)
    }

    // -----------------------------------------------------------------------
    // §6.2 — SybilRank-style propagation
    // -----------------------------------------------------------------------

    /// SybilRank-style trust propagation (§6.2.2): trust is seeded uniformly
    /// over the Genesis set and propagated along edges with the same decay
    /// γ, **normalized by out-degree** (an attestor spreading trust over many
    /// fresh identities gives each less); the Genesis set is re-seeded every
    /// iteration, so trust keeps flowing from the roots. Identities receiving
    /// trust through unusually short, unusually dense paths are demoted by
    /// the degree normalization. Deterministic (BTreeMap iteration order).
    pub fn sybil_rank(&self, iterations: usize) -> BTreeMap<[u8; 32], f64> {
        let mut rank: BTreeMap<[u8; 32], f64> = BTreeMap::new();
        let n_genesis = self.genesis.len().max(1) as f64;
        for g in &self.genesis {
            rank.insert(*g, 1.0 / n_genesis);
        }
        for _ in 0..iterations {
            let mut next: BTreeMap<[u8; 32], f64> = BTreeMap::new();
            for g in &self.genesis {
                *next.entry(*g).or_insert(0.0) += 1.0 / n_genesis;
            }
            for att in &self.edges {
                let u_rank = rank.get(&att.attestor).copied().unwrap_or(0.0);
                if u_rank <= 0.0 {
                    continue;
                }
                let out = self.vouches_by(&att.attestor).len().max(1) as f64;
                let share = u_rank * DEPTH_DECAY_GAMMA / out;
                *next.entry(att.candidate).or_insert(0.0) += share;
            }
            rank = next;
        }
        rank
    }

    // -----------------------------------------------------------------------
    // §6.4 — bootstrap discipline
    // -----------------------------------------------------------------------

    /// BFS depth of `v` from the Genesis set (`None` if unreachable).
    pub fn depth(&self, v: &[u8; 32]) -> Option<u64> {
        if self.genesis.contains(v) {
            return Some(0);
        }
        let mut frontier: BTreeSet<[u8; 32]> = self.genesis.clone();
        let mut seen = frontier.clone();
        let mut depth = 0u64;
        while !frontier.is_empty() {
            depth += 1;
            let mut next_frontier = BTreeSet::new();
            for att in &self.edges {
                if frontier.contains(&att.attestor) && !seen.contains(&att.candidate) {
                    if &att.candidate == v {
                        return Some(depth);
                    }
                    next_frontier.insert(att.candidate);
                }
            }
            seen.extend(next_frontier.iter());
            frontier = next_frontier;
        }
        None
    }

    /// Median depth over all reachable non-genesis identities (0 if none).
    /// The maturity definition of §6.4: "median identity depth ≥ 4".
    pub fn median_depth(&self) -> u64 {
        let mut depths: Vec<u64> = self
            .nodes()
            .iter()
            .filter(|v| !self.genesis.contains(*v))
            .filter_map(|v| self.depth(v))
            .collect();
        if depths.is_empty() {
            return 0;
        }
        depths.sort_unstable();
        depths[depths.len() / 2]
    }

    /// §6.4 — is the graph mature? Until it is, Genesis Guardians are the
    /// only attestors permitted at depth 1 and registries apply the stricter
    /// `T_genesis` threshold.
    pub fn is_mature(&self) -> bool {
        self.median_depth() >= BOOTSTRAP_MEDIAN_DEPTH
    }

    // -----------------------------------------------------------------------
    // internals
    // -----------------------------------------------------------------------

    /// Distinct attestors (tails of edges), deterministic order.
    fn distinct_attestors(&self) -> BTreeSet<[u8; 32]> {
        self.edges.iter().map(|e| e.attestor).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = b;
        k
    }

    fn att(attestor: u8, candidate: u8) -> Attestation {
        Attestation {
            attestor: key(attestor),
            candidate: key(candidate),
            nonce: [0u8; 32],
        }
    }

    /// §6.1 — geometric depth decay: γ = 0.7 per hop.
    #[test]
    fn weight_decays_geometrically() {
        let mut g = AttestationGraph::new();
        g.add_genesis(&key(1));
        g.add_attestation(att(1, 2)).unwrap(); // genesis → A
        g.add_attestation(att(2, 3)).unwrap(); // A → B
        assert!((g.weight(&key(2)) - 0.7).abs() < 1e-9);
        assert!((g.weight(&key(3)) - 0.49).abs() < 1e-9);
        assert_eq!(g.weight(&key(4)), 0.0); // unreachable: W = 0
    }

    /// §6.1 — diversity: two independent genesis paths add up.
    #[test]
    fn weights_from_multiple_paths_add() {
        let mut g = AttestationGraph::new();
        g.add_genesis(&key(1));
        g.add_genesis(&key(2));
        g.add_attestation(att(1, 3)).unwrap();
        g.add_attestation(att(2, 3)).unwrap();
        assert!((g.weight(&key(3)) - 2.0 * 0.7).abs() < 1e-9);
    }

    /// §6.2 — fan-out anomaly scoring flags the outlier and discounts it.
    #[test]
    fn fan_out_anomaly_is_flagged_and_discounted() {
        let mut g = AttestationGraph::new();
        // 21 genesis guardians, each vouching for exactly one candidate…
        for k in 0u8..21 {
            g.add_genesis(&key(k));
            g.add_attestation(att(k, 50 + k)).unwrap();
        }
        // …except genesis 0, which also vouches X (fan-out 2).
        g.add_attestation(att(0, 20)).unwrap();
        // X vouches 7 fresh identities — far beyond μ + 3σ of the
        // distribution (μ ≈ 1.33, σ ≈ 1.29, μ + 3σ ≈ 5.19 < 7).
        for k in 0u8..7 {
            g.add_attestation(att(20, 30 + k)).unwrap();
        }
        let anomalous = g.anomalous_attestors();
        assert!(
            anomalous.contains(&key(20)),
            "the 7-vouch attestor must be flagged"
        );
        assert!(!anomalous.contains(&key(0)));
        assert!((g.cluster_discount(&key(20)) - 0.5).abs() < 1e-9);
        // discounted marginal contribution: W(X's candidate) < W(normal candidate)
        let w_discounted = g.weight(&key(30));
        let w_normal = g.weight(&key(50));
        assert!(
            w_discounted < w_normal,
            "anomalous attestor's candidates must weigh less ({w_discounted} !< {w_normal})"
        );
    }

    /// §6.3 — soft slash halves; hard slash zeroes; new attestations from a
    /// hard-slashed key are rejected. Slashing operates on keys.
    #[test]
    fn slashing_semantics() {
        let mut g = AttestationGraph::new();
        g.add_genesis(&key(1));
        g.add_attestation(att(1, 2)).unwrap(); // A
        g.add_attestation(att(2, 3)).unwrap(); // C = 0.49
        assert!((g.weight(&key(3)) - 0.49).abs() < 1e-9);

        let mut g2 = g.clone();
        g2.slashing.soft_slash(&key(2));
        assert!((g2.weight(&key(3)) - 0.49 / 2.0).abs() < 1e-9);

        let mut g3 = g.clone();
        g3.slashing.hard_slash(&key(2));
        assert_eq!(g3.weight(&key(3)), 0.0);
        assert!(matches!(
            g3.add_attestation(att(2, 4)),
            Err(ErebusIdError::ProofFailure(_))
        ));
    }

    /// §6.4 — bootstrap discipline: maturity at median depth ≥ 4.
    #[test]
    fn bootstrap_maturity() {
        let mut shallow = AttestationGraph::new();
        shallow.add_genesis(&key(1));
        for k in 2u8..=4 {
            shallow.add_attestation(att(1, k)).unwrap();
        }
        assert!(!shallow.is_mature());

        let mut deep = AttestationGraph::new();
        deep.add_genesis(&key(1));
        for k in 2u8..=8 {
            deep.add_attestation(att(k - 1, k)).unwrap();
        }
        assert_eq!(deep.depth(&key(8)), Some(7));
        assert_eq!(deep.median_depth(), 4);
        assert!(deep.is_mature());
    }

    /// §6.2 — SybilRank-style propagation: trust flows from genesis, decays
    /// with depth, and is normalized by out-degree.
    #[test]
    fn sybil_rank_demotes_deep_sparse_nodes() {
        let mut g = AttestationGraph::new();
        g.add_genesis(&key(1));
        g.add_attestation(att(1, 2)).unwrap(); // direct
        g.add_attestation(att(2, 3)).unwrap(); // deeper
        g.add_attestation(att(3, 4)).unwrap(); // deepest
        let ranks = g.sybil_rank(8);
        let direct = ranks[&key(2)];
        let deep = ranks[&key(4)];
        assert!(direct > deep);
        assert!(ranks[&key(1)] > direct); // genesis still carries most trust
    }
}
