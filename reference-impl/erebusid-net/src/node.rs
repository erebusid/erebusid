//! The node: swarm builder and run loop (§7.2–§7.4).
//!
//! One swarm carries three behaviours: Kademlia (attestation DHT),
//! gossipsub (registry roots + cover traffic) and identify. The run loop
//! is driven by `tokio::select!` over swarm events, the constant-rate
//! cover-traffic timer (§10.2), the anti-entropy root announcements and
//! Ctrl-C.
//!
//! ## libp2p 0.53 patterns used here (pre-fixed after the previous build)
//!
//! 1. `libp2p::identity::Keypair` — the `libp2p::Keypair` re-export is not
//!    relied on.
//! 2. Stream protocol names are `libp2p::StreamProtocol` (`libp2p::Protocol`
//!    does not exist).
//! 3. DHT writes construct `kad::Record { key, value, publisher: None,
//!    expires: None }` and call `kad.put_record(rec, Quorum::One)` — the
//!    `MemoryStore` has no `.put` method.
//! 4. Gossipsub is configured with `gossipsub::Config::default()`
//!    (`ConfigBuilder` has no `new()`).
//! 5. `dial` and `listen_on` return plain `Result`s and are handled
//!    directly — nothing that is not a future is `.await`ed; the swarm
//!    stream is consumed via `select_next_some()`.

use std::collections::HashMap;
use std::time::Duration;

use libp2p::futures::StreamExt;
use libp2p::gossipsub;
use libp2p::identity::Keypair;
use libp2p::kad::{self, store::MemoryStore};
use libp2p::swarm::NetworkBehaviour;
use libp2p::{Multiaddr, StreamProtocol, Swarm, SwarmBuilder};

use crate::dht;
use crate::gossip::{self, RegistryAnnouncement};
use crate::registry::{ContextRegistry, RegistrySnapshot};
use crate::seed;
use crate::net_err;
use erebusid_core::error::ErebusIdError;
use erebusid_core::vouch::VouchAttestation;

/// Identify protocol version string.
const IDENTIFY_PROTOCOL: &str = "/erebusid/id/1.0.0";

/// The composed behaviour: kad + gossipsub + identify.
#[derive(NetworkBehaviour)]
pub struct ErebusBehaviour {
    /// Attestation DHT (§7.2).
    pub kad: kad::Behaviour<MemoryStore>,
    /// Registry-root gossip and cover traffic (§7.3, §10.2).
    pub gossipsub: gossipsub::Behaviour,
    /// Peer identity exchange (routing-table hygiene).
    pub identify: libp2p::identify::Behaviour,
}

/// Node configuration (CLI: `net node`).
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Listen multiaddrs (default `/ip4/0.0.0.0/tcp/0`).
    pub listen_addrs: Vec<Multiaddr>,
    /// Contexts whose nullifier registries this node replicates.
    pub contexts: Vec<String>,
    /// Dial the community seed nodes on startup (§7.2).
    pub use_seed_nodes: bool,
    /// Constant-rate 1024-byte cover traffic (§10.2). Disable for tests only.
    pub cover_traffic: bool,
    /// Cover-traffic cadence in seconds (default [`gossip::COVER_INTERVAL_SECS`]).
    pub cover_interval_secs: u64,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            listen_addrs: vec!["/ip4/0.0.0.0/tcp/0".parse().expect("valid default multiaddr")],
            contexts: vec!["erebus:voting:2027-fr".to_string()],
            use_seed_nodes: true,
            cover_traffic: true,
            cover_interval_secs: gossip::COVER_INTERVAL_SECS,
        }
    }
}

/// A running ErebusID node.
pub struct Node {
    swarm: Swarm<ErebusBehaviour>,
    /// Per-context registry replicas (§7.3).
    registries: HashMap<String, ContextRegistry>,
    node_id: String,
}

impl Node {
    /// Build the swarm: TCP + noise + yamux, kad + gossipsub + identify.
    pub fn new(cfg: &NodeConfig) -> crate::Result<Node> {
        let keypair = Keypair::generate_ed25519();
        let node_id = keypair.public().to_peer_id().to_string();

        // Gossipsub is built before the swarm builder so configuration
        // errors surface as clean Network errors (exit 3), not panics.
        // libp2p 0.53: `gossipsub::Config::default()` — `ConfigBuilder` has
        // no `new()`.
        let gs_config = gossipsub::Config::default();
        let gossipsub_behaviour = gossipsub::Behaviour::new(
            gossipsub::MessageAuthenticity::Signed(keypair.clone()),
            gs_config,
        )
        .map_err(|e| net_err(format_args!("gossipsub: {e}")))?;

        let mut registries = HashMap::new();
        for ctx in &cfg.contexts {
            registries.insert(ctx.clone(), ContextRegistry::new(ctx.clone()));
        }

        let swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .map_err(|e| net_err(format_args!("tcp transport: {e}")))?
            .with_behaviour(|key| {
                let peer_id = key.public().to_peer_id();

                // Kademlia with the ErebusID protocol name — 0.53: the
                // stream protocol is a `StreamProtocol`, not a `Protocol`.
                // 0.53/0.45: no `Config::new(protocol)` — Default + set_protocol_names.
                let mut kad_cfg = kad::Config::default();
                kad_cfg.set_protocol_names(vec![StreamProtocol::new(dht::DHT_PROTOCOL)]);
                kad_cfg.set_query_timeout(Duration::from_secs(60));
                let store = MemoryStore::new(peer_id);
                let kad_behaviour = kad::Behaviour::with_config(peer_id, store, kad_cfg);

                let identify_behaviour = libp2p::identify::Behaviour::new(
                    libp2p::identify::Config::new(
                        IDENTIFY_PROTOCOL.to_string(),
                        key.public(),
                    ),
                );

                Ok(ErebusBehaviour {
                    kad: kad_behaviour,
                    gossipsub: gossipsub_behaviour,
                    identify: identify_behaviour,
                })
            })
            .map_err(|e| net_err(format_args!("behaviour: {e}")))?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();

        Ok(Node {
            swarm,
            registries,
            node_id,
        })
    }

    /// PeerId of this node (base58), for logs and equivocation accounting.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Listen on every configured address. `listen_on` returns a plain
    /// `Result` — handled directly, never `.await`ed.
    pub fn listen(&mut self, addrs: &[Multiaddr]) -> crate::Result<()> {
        for addr in addrs {
            self.swarm
                .listen_on(addr.clone())
                .map_err(|e| net_err(format_args!("listen_on {addr}: {e}")))?;
        }
        Ok(())
    }

    /// Subscribe to the registry topics of all configured contexts (§7.3).
    pub fn subscribe_registries(&mut self, contexts: &[String]) -> crate::Result<()> {
        for ctx in contexts {
            let topic = gossipsub::IdentTopic::new(gossip::registry_topic(ctx));
            self.swarm
                .behaviour_mut()
                .gossipsub
                .subscribe(&topic)
                .map_err(|e| net_err(format_args!("subscribe {ctx}: {e}")))?;
        }
        Ok(())
    }

    /// Dial the community seed nodes (§7.2). Failures are logged, not
    /// fatal: any single seed may be down (removing one is a commit away).
    pub fn dial_seeds(&mut self) {
        for addr in seed::seed_multiaddrs() {
            // 0.53: `dial` returns a plain Result — handle it directly.
            if let Err(e) = self.swarm.dial(addr.clone()) {
                eprintln!("[seed] dial {addr} failed: {e}");
            }
        }
    }

    /// Publish the attestations for `pk` into the DHT (§7.2). The record
    /// JSON is validated locally before it leaves the node.
    pub fn publish_attestations(
        &mut self,
        pk: &[u8; 32],
        attestations: &[VouchAttestation],
    ) -> crate::Result<()> {
        let record = dht::AttestationDhtRecord {
            pk: hex::encode(pk),
            attestations: attestations.iter().map(dht::AttestationEnvelope::from_core).collect(),
            published: now_secs(),
        };
        // Verify locally that every envelope really signs for pk (§7.2
        // "signature validation before acceptance" applies to our own
        // records too).
        let value = dht::encode_record(&record)?;
        dht::decode_and_validate(&dht::record_key(pk), &value)?;

        let key = dht::record_key(pk);
        // libp2p 0.53: construct a `kad::Record` and call `put_record` with
        // a quorum — the MemoryStore has no `.put` method.
        let rec = kad::Record {
            key: kad::RecordKey::new(&key),
            value,
            publisher: None,
            expires: None,
        };
        self.swarm
            .behaviour_mut()
            .kad
            .put_record(rec, kad::Quorum::One)
            .map_err(|e| net_err(format_args!("put_record: {e}")))?;
        Ok(())
    }

    /// Start a DHT lookup for the attestations of `pk` (§7.2). Results
    /// arrive as kad query-progressed events and are validated by
    /// [`dht::decode_and_validate`] before acceptance.
    pub fn lookup_attestations(&mut self, pk: &[u8; 32]) {
        let key = dht::record_key(pk);
        self.swarm.behaviour_mut().kad.get_record(kad::RecordKey::new(&key));
    }

    /// Publish this node's registry roots on the gossip topics (§7.3).
    pub fn announce_registry_roots(&mut self) -> crate::Result<()> {
        let ctxs: Vec<String> = self.registries.keys().cloned().collect();
        for ctx in ctxs {
            let (root, seq) = self.registries[&ctx].root_seq();
            let announcement = RegistryAnnouncement {
                ctx: ctx.clone(),
                node: self.node_id.clone(),
                root: hex::encode(root),
                seq,
            };
            let topic = gossipsub::IdentTopic::new(gossip::registry_topic(&ctx));
            // Every frame is padded to the fixed 1024-byte size (§10.2).
            let frame = gossip::padded_frame(&announcement)?;
            self.swarm
                .behaviour_mut()
                .gossipsub
                .publish(topic, frame)
                .map_err(|e| net_err(format_args!("publish {ctx}: {e}")))?;
        }
        Ok(())
    }

    /// One constant-rate cover-traffic message (§10.2). Failure to publish
    /// cover traffic is not fatal (the gossip mesh may not be up yet).
    pub fn send_cover_traffic(&mut self) {
        if let Some(ctx) = self.registries.keys().next().cloned() {
            let topic = gossipsub::IdentTopic::new(gossip::registry_topic(&ctx));
            let frame = gossip::cover_frame();
            let _ = self
                .swarm
                .behaviour_mut()
                .gossipsub
                .publish(topic, frame);
        }
    }

    /// Append a nullifier to a local registry replica (§7.3). Refuses
    /// double-entry with `NullifierSeen` (exit 2 at the CLI).
    pub fn record_nullifier(&mut self, ctx: &str, nullifier: &[u8; 32]) -> crate::Result<[u8; 32]> {
        let reg = self
            .registries
            .get_mut(ctx)
            .ok_or_else(|| ErebusIdError::Usage(format!("unknown context {ctx}")))?;
        reg.record(nullifier)
    }

    /// Snapshot a registry replica (for `net registry status`).
    pub fn registry_snapshot(&self, ctx: &str) -> crate::Result<RegistrySnapshot> {
        let reg = self
            .registries
            .get(ctx)
            .ok_or_else(|| ErebusIdError::Usage(format!("unknown context {ctx}")))?;
        Ok(RegistrySnapshot::from_registry(reg))
    }

    /// Handle one swarm event.
    fn handle_event(&mut self, ev: libp2p::swarm::SwarmEvent<ErebusBehaviourEvent>) {
        use libp2p::kad::{GetRecordOk, QueryResult};
        use libp2p::swarm::SwarmEvent;

        match ev {
            SwarmEvent::NewListenAddr { address, .. } => {
                println!("[node {}] listening on {address}", self.node_id);
            }
            SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                // Routing-table seeding: every established connection is a
                // kad candidate (§7.2 "any node may join").
                self.swarm
                    .behaviour_mut()
                    .kad
                    .add_address(&peer_id, endpoint.get_remote_address().clone());
            }
            SwarmEvent::Behaviour(ErebusBehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
                result,
                ..
            })) => {
                if let QueryResult::GetRecord(Ok(GetRecordOk::FoundRecord(rec))) = result {
                    // Signature validation before acceptance (§7.2): the
                    // record key must hash-bind to its pk, and every
                    // envelope signature must verify, or the record is
                    // rejected outright. `kad::RecordKey` (= record::Key)
                    // exposes its raw bytes via `AsRef<[u8]>` (libp2p-kad
                    // 0.45; there is no `as_byte_slice`).
                    match dht::decode_and_validate(rec.record.key.as_ref(), &rec.record.value) {
                        Ok(record) => {
                            println!(
                                "[dht] validated attestation record for {} ({} attestations)",
                                record.pk,
                                record.attestations.len()
                            );
                        }
                        Err(e) => eprintln!("[dht] rejected record: {e}"),
                    }
                }
            }
            SwarmEvent::Behaviour(ErebusBehaviourEvent::Gossipsub(gossipsub::Event::Message {
                message,
                ..
            })) => match gossip::decode_frame(&message.data) {
                Ok(Some(announcement)) => {
                    if let Some(reg) = self.registries.get(&announcement.ctx) {
                        if let Ok(root) = decode_root(&announcement.root) {
                            // Conflicting roots at the same seq are a
                            // slashable offense (§7.3).
                            if let Some(offense) =
                                reg.detect_equivocation(&announcement.node, &root, announcement.seq)
                            {
                                eprintln!(
                                    "[registry] SLASHABLE EQUIVOCATION by {} on {} at seq {} \
                                     (local {}, received {})",
                                    offense.node,
                                    offense.ctx,
                                    offense.seq,
                                    hex::encode(offense.root_local),
                                    hex::encode(offense.root_received),
                                );
                            }
                        }
                    }
                }
                Ok(None) => { /* cover traffic — by design, §10.2 */ }
                Err(e) => eprintln!("[gossip] bad frame: {e}"),
            },
            _ => {}
        }
    }

    /// The node run loop: swarm events + cover traffic + root
    /// announcements + Ctrl-C (§7.4 "gossip, not hubs").
    pub async fn run(&mut self, cfg: &NodeConfig) -> crate::Result<&'static str> {
        self.listen(&cfg.listen_addrs)?;
        self.subscribe_registries(&cfg.contexts)?;
        if cfg.use_seed_nodes {
            self.dial_seeds();
        }

        let mut cover = tokio::time::interval(Duration::from_secs(
            cfg.cover_interval_secs.max(1),
        ));
        let mut announce = tokio::time::interval(Duration::from_secs(
            cfg.cover_interval_secs.max(1),
        ));

        loop {
            tokio::select! {
                // The swarm stream — properly a future, consumed via
                // select_next_some (StreamExt from libp2p::futures).
                ev = self.swarm.select_next_some() => self.handle_event(ev),
                _ = cover.tick(), if cfg.cover_traffic => self.send_cover_traffic(),
                _ = announce.tick() => {
                    // Root announcements failing while the mesh forms is
                    // expected; retry on the next tick (anti-entropy §7.4).
                    if let Err(e) = self.announce_registry_roots() {
                        eprintln!("[registry] announce: {e}");
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    return Ok("interrupted");
                }
            }
        }
    }
}

/// Decode a hex registry root from an announcement.
fn decode_root(s: &str) -> crate::Result<[u8; 32]> {
    let raw = hex::decode(s)
        .map_err(|e| ErebusIdError::Usage(format!("announcement root: {e}")))?;
    if raw.len() != 32 {
        return Err(ErebusIdError::Usage(format!(
            "announcement root: expected 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Unix seconds now (announcement timestamps).
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Build a node from a config and run it to completion (Ctrl-C or fatal
/// network error). The CLI maps network errors to exit code 3.
pub async fn run_node(cfg: NodeConfig) -> crate::Result<&'static str> {
    let mut node = Node::new(&cfg)?;
    node.run(&cfg).await
}
