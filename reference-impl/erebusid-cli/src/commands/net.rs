//! `net` — network subcommands. Compiled only with `--features net`.
//!
//! These commands are the only places where the CLI ever touches the
//! network; every other command is pure local computation and makes **no**
//! network request — there is no telemetry, no analytics, and no update
//! check anywhere in this binary (§10.4).

use super::Ctx;

use clap::Subcommand;
use erebusid_core::error::{ErebusIdError, Result};

#[derive(Subcommand, Debug)]
pub enum NetArgs {
    /// Run an ErebusID community node: Kademlia DHT, registry gossip and
    /// identity, with constant-rate cover traffic (§7.2–§7.4, §10.2).
    Node {
        /// Multiaddr to listen on (repeatable). Default: any interface.
        #[arg(
            long = "listen",
            value_name = "MULTIADDR",
            default_value = "/ip4/0.0.0.0/tcp/0"
        )]
        listen: Vec<String>,
        /// Nullifier contexts this node replicates registries for.
        #[arg(long = "ctx", value_name = "CTX", default_values_t = vec!["erebus:voting:2027-fr".to_string()])]
        contexts: Vec<String>,
        /// Also dial the community seed nodes (§7.2) on startup.
        #[arg(long)]
        use_seed_nodes: bool,
        /// Disable the constant-rate 1024-byte cover traffic (testing only).
        #[arg(long)]
        no_cover_traffic: bool,
        /// EIP-0003 §3: persist the node keypair and registry replicas
        /// under this directory (recommended in production — closes the
        /// restart eclipse window).
        #[arg(long, value_name = "DIR")]
        state_dir: Option<std::path::PathBuf>,
        /// Distinct peers that must announce the same (base_seq, root)
        /// before a FRESH replica adopts anything (default 2; 0 disables).
        #[arg(long, value_name = "N", default_value_t = 2)]
        corroboration_quorum: usize,
        /// EIP-0004: directory holding the context verification keys
        /// (e.g. circuits/build/uniqueness/uniqueness_vkey.json's parent
        /// directory). Without it the node admits NO nullifier
        /// submissions (fail-closed: a node that cannot verify
        /// registers nothing).
        #[arg(long, value_name = "DIR")]
        vkey_dir: Option<std::path::PathBuf>,
        /// EIP-0005: the identity-registry root this node PINS (64 hex
        /// chars). Every accepted nullifier submission's `idRoot` public
        /// must equal it; without it the node admits NO submissions
        /// (fail-closed).
        #[arg(long, value_name = "HEX")]
        expected_id_root: Option<String>,
    },
    /// Print the local replica status of a context's nullifier registry
    /// (§7.3): root, sequence number, number of seen nullifiers.
    RegistryStatus {
        /// Nullifier context.
        #[arg(long)]
        ctx: String,
        /// Local registry replica state file.
        #[arg(long, value_name = "FILE")]
        state: std::path::PathBuf,
    },
}

pub fn run(args: &NetArgs, _ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        NetArgs::Node {
            listen,
            contexts,
            use_seed_nodes,
            no_cover_traffic,
            state_dir,
            corroboration_quorum,
            vkey_dir,
            expected_id_root,
        } => {
            let cfg = erebusid_net::node::NodeConfig {
                listen_addrs: listen
                    .iter()
                    .map(|a| a.parse::<erebusid_net::Multiaddr>())
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| ErebusIdError::Usage(format!("listen multiaddr: {e}")))?,
                contexts: contexts.clone(),
                use_seed_nodes: *use_seed_nodes,
                cover_traffic: !*no_cover_traffic,
                cover_interval_secs: erebusid_net::gossip::COVER_INTERVAL_SECS,
                state_dir: state_dir.clone(),
                corroboration_quorum: *corroboration_quorum,
                vkey_dir: vkey_dir.clone(),
                expected_id_root: expected_id_root.clone(),
            };
            // Blocking run loop until Ctrl-C; network failures → exit 3.
            let rt = tokio::runtime::Runtime::new()
                .map_err(|e| ErebusIdError::Internal(format!("tokio runtime: {e}")))?;
            let outcome = rt.block_on(erebusid_net::node::run_node(cfg))?;
            Ok(serde_json::json!({
                "node": "stopped",
                "reason": outcome,
            }))
        }
        NetArgs::RegistryStatus {
            ctx: context,
            state,
        } => {
            let text = std::fs::read_to_string(state).map_err(|e| {
                ErebusIdError::Usage(format!("cannot read {}: {e}", state.display()))
            })?;
            let snap: erebusid_net::registry::RegistrySnapshot = serde_json::from_str(&text)
                .map_err(|e| ErebusIdError::Usage(format!("registry state: {e}")))?;
            if snap.ctx != *context {
                return Err(ErebusIdError::Usage(format!(
                    "state file is for context {} (asked for {context})",
                    snap.ctx
                )));
            }
            let replica = snap.to_core()?;
            let (root, seq) = replica.root_seq();
            Ok(serde_json::json!({
                "context": snap.ctx,
                "root": hex::encode(root),
                "seq": seq,
                "nullifiers_seen": snap.nullifiers.len(),
            }))
        }
    }
}
