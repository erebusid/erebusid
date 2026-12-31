//! `wot` — web-of-trust scoring (§4.3 / §6.1 / §6.4).
//!
//! Everything here is a pure, deterministic function of public data
//! (§6.2: "there is no moderation committee; there is mathematics"): the
//! graph file contains only keys and signatures, and anyone can recompute
//! every score. The graph math itself lives in `erebusid-core::wot`
//! (weight propagation, cluster discount, SybilRank, slashing).
//!
//! Graph file format (canonical JSON):
//!
//! ```json
//! {
//!   "genesis_roots": ["<32-byte hex>", ...],
//!   "attestations": [{ "attestor": "<hex>", "candidate": "<hex>", "nonce": "<hex>" }]
//! }
//! ```

use super::Ctx;

use clap::Subcommand;
use erebusid_core::error::{ErebusIdError, Result};
use erebusid_core::wot::{Attestation, AttestationGraph};
use serde::{Deserialize, Serialize};

#[derive(Subcommand, Debug)]
pub enum WotArgs {
    /// Compute the live-weight W(v) of an identity in the graph (§4.3/§6.1).
    Weight {
        /// Attestation graph JSON file.
        #[arg(long, value_name = "FILE")]
        graph: std::path::PathBuf,
        /// Identity public key, 32-byte hex.
        #[arg(long, value_name = "HEX")]
        pk: String,
        /// Optional threshold T: classify the identity live / pending (§4.3).
        #[arg(long)]
        threshold: Option<f64>,
    },
    /// Bootstrap status of a graph (§6.4): median identity depth and
    /// whether the stricter bootstrap restrictions are still in force.
    BootstrapStatus {
        #[arg(long, value_name = "FILE")]
        graph: std::path::PathBuf,
    },
}

/// Graph file format (canonical JSON, hex keys).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphFile {
    /// Genesis Attestation roots (§9) — the trust anchors at depth 0.
    pub genesis_roots: Vec<String>,
    /// Public attestation edges in the order they appeared on the DHT.
    pub attestations: Vec<EdgeFile>,
}

/// One attestation edge: `attestor` vouches for `candidate` under the
/// ceremony `nonce` (§4.2 binding; the signature lives on the DHT).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeFile {
    pub attestor: String,
    pub candidate: String,
    pub nonce: String,
}

impl GraphFile {
    /// Parse hex fields and build the core graph via its public mutators
    /// (`new` / `add_genesis` / `add_attestation`); duplicate edges and
    /// malformed keys are rejected here. All scoring is in
    /// `erebusid-core::wot`.
    pub fn to_core(&self) -> Result<AttestationGraph> {
        let mut graph = AttestationGraph::new();
        for g in &self.genesis_roots {
            let pk = super::parse_hex32(g, "genesis root")?;
            graph.add_genesis(&pk);
        }
        for e in &self.attestations {
            let att = Attestation {
                attestor: super::parse_hex32(&e.attestor, "edge attestor")?,
                candidate: super::parse_hex32(&e.candidate, "edge candidate")?,
                nonce: super::parse_hex32(&e.nonce, "edge nonce")?,
            };
            // Rejects duplicate edges (Usage) and hard-slashed attestors'
            // edges (ProofFailure) — exit 1 / 2 per the taxonomy.
            graph.add_attestation(att)?;
        }
        Ok(graph)
    }
}

pub fn run(args: &WotArgs, _ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        WotArgs::Weight {
            graph,
            pk,
            threshold,
        } => {
            let gf: GraphFile = load_graph(graph)?;
            let core = gf.to_core()?;
            let pk_bytes = super::parse_hex32(pk, "public key")?;
            // Live-weight of v (§4.3 / §6.1) — deterministic from public data.
            let w = core.weight(&pk_bytes);
            let mut out = serde_json::json!({
                "pk": hex::encode(pk_bytes),
                "weight": w,
                "genesis": core.genesis_set().contains(&pk_bytes),
            });
            if let Some(t) = threshold {
                // §4.3: above T → live; below → pending (may only mint
                // nullifiers for gathering more attestations).
                out["threshold"] = serde_json::json!(t);
                out["status"] = serde_json::json!(if w >= *t { "live" } else { "pending" });
            }
            Ok(out)
        }
        WotArgs::BootstrapStatus { graph } => {
            let gf = load_graph(graph)?;
            let core = gf.to_core()?;
            // §6.4: the graph is "mature" once median identity depth ≥
            // BOOTSTRAP_MEDIAN_DEPTH; until then Genesis Guardians are the
            // only depth-1 attestors and registries require T_genesis.
            // The relaxation schedule is a protocol constant, not a
            // governance decision.
            let median = core.median_depth();
            let bootstrap_active = !core.is_mature();
            Ok(serde_json::json!({
                "median_depth": median,
                "bootstrap_median_depth": erebusid_core::constants::BOOTSTRAP_MEDIAN_DEPTH,
                "bootstrap_active": bootstrap_active,
                "mature": core.is_mature(),
            }))
        }
    }
}

fn load_graph(path: &std::path::Path) -> Result<GraphFile> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ErebusIdError::Usage(format!("cannot read graph {}: {e}", path.display())))?;
    serde_json::from_str(&text).map_err(|e| ErebusIdError::Usage(format!("graph file: {e}")))
}
