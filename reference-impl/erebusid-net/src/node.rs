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

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;

use libp2p::futures::StreamExt;
use libp2p::gossipsub;
use libp2p::identity::Keypair;
use libp2p::kad::{self, store::MemoryStore};
use libp2p::swarm::NetworkBehaviour;
use libp2p::{Multiaddr, StreamProtocol, Swarm, SwarmBuilder};

use crate::dht;
use crate::gossip::{self, RegistryAnnouncement};
use crate::net_err;
use crate::registry::{ContextRegistry, RegistrySnapshot};
use crate::seed;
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
    /// EIP-0003 §3: persist the node keypair and the registry replicas
    /// under this directory (`node.key`, `<ctx>.registry.json`). Without
    /// it a restart starts from seq 0 and trusts the first announcement —
    /// exactly the eclipse window this option closes.
    pub state_dir: Option<PathBuf>,
    /// EIP-0003 §3: distinct peers that must announce the SAME
    /// `(base_seq, root)` before a FRESH replica (no persisted state)
    /// adopts anything. 0 disables (tests); production default 2.
    pub corroboration_quorum: usize,
    /// EIP-0004: directory holding the context verification keys
    /// (`uniqueness_vkey.json`). REQUIRED for nullifier-submission
    /// validation — without it, proof-carrying submissions are rejected
    /// fail-closed (a node that cannot verify admits nothing).
    pub vkey_dir: Option<PathBuf>,
    /// EIP-0005: the identity-registry root this node PINS (64 hex
    /// chars). Every accepted nullifier submission's `idRoot` public
    /// (publics[4] of the uniqueness statement) must equal it. Unset ⇒
    /// NO submission is admitted (fail-closed: a node that cannot name
    /// the live identity tree ingests nothing).
    pub expected_id_root: Option<String>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            listen_addrs: vec!["/ip4/0.0.0.0/tcp/0"
                .parse()
                .expect("valid default multiaddr")],
            contexts: vec!["erebus:voting:2027-fr".to_string()],
            use_seed_nodes: true,
            cover_traffic: true,
            cover_interval_secs: gossip::COVER_INTERVAL_SECS,
            state_dir: None,
            corroboration_quorum: 0,
            vkey_dir: None,
            expected_id_root: None,
        }
    }
}

/// A running ErebusID node.
pub struct Node {
    swarm: Swarm<ErebusBehaviour>,
    /// Per-context registry replicas (§7.3).
    registries: HashMap<String, ContextRegistry>,
    node_id: String,
    /// First bound listen address (loopback tests + diagnostics).
    listen_addr: Option<Multiaddr>,
    /// EIP-0003 §3: persistence directory (None = memory-only, tests).
    state_dir: Option<PathBuf>,
    /// EIP-0003 §3: announced roots already REJECTED for
    /// (node, seq, root) — closes the O(n) scratch-rebuild amplifier
    /// (a peer re-sending a bad transcript is ignored instantly).
    rejected: HashSet<(String, u64, [u8; 32])>,
    /// EIP-0003 §3: corroboration ledger for FRESH replicas —
    /// (ctx, base_seq, root) → distinct announcing peers.
    pending: HashMap<(String, u64, [u8; 32]), HashSet<String>>,
    /// Quorum before a fresh replica adopts (0 = disabled).
    quorum: usize,
    /// EIP-0004: verification-key directory + per-context vkey cache.
    vkey_dir: Option<PathBuf>,
    vkeys: HashMap<String, String>,
    /// EIP-0005: the pinned identity-registry root (parsed from
    /// `NodeConfig::expected_id_root` at construction — a malformed pin
    /// fails at startup, never at ingestion time).
    expected_id_root: Option<[u8; 32]>,
}

impl Node {
    /// Build the swarm: TCP + noise + yamux, kad + gossipsub + identify.
    pub fn new(cfg: &NodeConfig) -> crate::Result<Node> {
        // EIP-0003 §3: persist the node identity — a regenerated keypair
        // per restart made long-term equivocation accounting impossible.
        let keypair = match &cfg.state_dir {
            Some(dir) => {
                std::fs::create_dir_all(dir)
                    .map_err(|e| net_err(format_args!("state dir: {e}")))?;
                let key_path = dir.join("node.key");
                if key_path.exists() {
                    let raw = std::fs::read(&key_path)
                        .map_err(|e| net_err(format_args!("node.key: {e}")))?;
                    Keypair::from_protobuf_encoding(&raw)
                        .map_err(|e| net_err(format_args!("node.key: {e}")))?
                } else {
                    let kp = Keypair::generate_ed25519();
                    let bytes = kp
                        .to_protobuf_encoding()
                        .map_err(|e| net_err(format_args!("node.key: {e}")))?;
                    std::fs::write(&key_path, bytes)
                        .map_err(|e| net_err(format_args!("node.key: {e}")))?;
                    kp
                }
            }
            None => Keypair::generate_ed25519(),
        };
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
            // EIP-0003 §3: reload a persisted replica if one exists.
            if let Some(dir) = &cfg.state_dir {
                let path = dir.join(format!("{}.registry.json", sanitize_ctx(ctx)));
                if path.exists() {
                    match std::fs::read(&path)
                        .map_err(|e| net_err(format_args!("registry state: {e}")))
                        .and_then(|raw| {
                            serde_json::from_slice::<RegistrySnapshot>(&raw)
                                .map_err(|e| net_err(format_args!("registry state: {e}")))
                        })
                        .and_then(|snap| snap.to_core())
                    {
                        Ok(reg) => {
                            eprintln!(
                                "[registry] {ctx}: restored {} entries (seq {}) from {}",
                                reg.root_seq().1,
                                reg.root_seq().1,
                                path.display(),
                            );
                            registries.insert(ctx.clone(), reg);
                            continue;
                        }
                        Err(e) => {
                            eprintln!("[registry] {ctx}: corrupt state ignored: {e}");
                        }
                    }
                }
            }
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
                // §7.2: an ErebusID node JOINS the DHT — it listens and
                // therefore SERVES it (server mode): incoming FIND_VALUE /
                // PUT_RECORD requests are answered and records are stored.
                // Without this the swarm stayed in auto/client mode and
                // never answered any peer's lookup (found by the live
                // proof-carrying-ingestion test: the record sat in the
                // publisher's store and no requester ever saw it).
                // (libp2p-kad 0.45: `set_mode` lives on the Behaviour.)
                // Audit hardening: the DHT store is BOUNDED — an
                // unbounded MemoryStore let any peer inflate node memory
                // by publishing garbage records (DoS). Caps follow the
                // libp2p defaults, tightened: 32k records, 4 KiB each.
                let store_cfg = kad::store::MemoryStoreConfig {
                    max_records: 32_768,
                    max_value_bytes: 4 * 1024,
                    ..kad::store::MemoryStoreConfig::default()
                };
                let store = MemoryStore::with_config(peer_id, store_cfg);
                let mut kad_behaviour = kad::Behaviour::with_config(peer_id, store, kad_cfg);
                kad_behaviour.set_mode(Some(kad::Mode::Server));

                let identify_behaviour = libp2p::identify::Behaviour::new(
                    libp2p::identify::Config::new(IDENTIFY_PROTOCOL.to_string(), key.public()),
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
            listen_addr: None,
            state_dir: cfg.state_dir.clone(),
            rejected: HashSet::new(),
            pending: HashMap::new(),
            quorum: cfg.corroboration_quorum,
            vkey_dir: cfg.vkey_dir.clone(),
            vkeys: HashMap::new(),
            expected_id_root: match &cfg.expected_id_root {
                None => None,
                Some(s) => {
                    let raw = hex::decode(s.trim())
                        .map_err(|e| net_err(format_args!("expected_id_root hex: {e}")))?;
                    if raw.len() != 32 {
                        return Err(net_err(format_args!(
                            "expected_id_root: expected 32 bytes, got {}",
                            raw.len()
                        )));
                    }
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&raw);
                    Some(out)
                }
            },
        })
    }

    /// PeerId of this node (base58), for logs and equivocation accounting.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// The first bound listen address, once the swarm reports it — the
    /// address live-network tests dial peers with.
    pub fn listen_addr(&self) -> Option<&Multiaddr> {
        self.listen_addr.as_ref()
    }

    /// Dial one peer by multiaddr (live-network tests + operator tooling;
    /// `dial_seeds` is the §7.2 batch form of this).
    pub fn dial_peer(&mut self, addr: &Multiaddr) -> crate::Result<()> {
        self.swarm
            .dial(addr.clone())
            .map_err(|e| net_err(format_args!("dial {addr}: {e}")))
    }

    /// Pump swarm events for `duration` (drives the same [`Self::handle_event`]
    /// pipeline the production run loop uses). Returns the number of events
    /// processed. This is the test/integration entry point: the network
    /// really speaks (TCP loopback), the harness just bounds the wait.
    pub async fn pump(&mut self, duration: std::time::Duration) -> crate::Result<usize> {
        let mut n = 0usize;
        let deadline = tokio::time::Instant::now() + duration;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout_at(deadline, self.swarm.select_next_some()).await {
                Ok(ev) => {
                    self.handle_event(ev);
                    n += 1;
                }
                Err(_) => break, // deadline reached
            }
        }
        Ok(n)
    }

    /// Current sequence number of a context's local replica (liveness
    /// checks in integration tests and status output).
    pub fn registry_seq(&self, ctx: &str) -> Option<u64> {
        self.registries.get(ctx).map(|r| r.root_seq().1)
    }

    /// Current gossip root of a context's local replica ([u8;32]).
    pub fn registry_root(&self, ctx: &str) -> Option<[u8; 32]> {
        self.registries.get(ctx).map(|r| r.root())
    }

    /// Number of currently established connections (diagnostics, live
    /// integration tests, operator status output).
    pub fn established_connections(&self) -> u32 {
        self.swarm
            .network_info()
            .connection_counters()
            .num_established()
    }

    /// Diagnostics: how many records the DHT store currently holds
    /// (mutable access because libp2p-kad 0.45 exposes the store only
    /// mutably). Live-integration tests and operator status use it.
    pub fn kad_record_count(&mut self) -> usize {
        use libp2p::kad::store::RecordStore as _;
        self.swarm.behaviour_mut().kad.store_mut().records().count()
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
            attestations: attestations
                .iter()
                .map(dht::AttestationEnvelope::from_core)
                .collect(),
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
        self.swarm
            .behaviour_mut()
            .kad
            .get_record(kad::RecordKey::new(&key));
    }

    /// Publish a proof-carrying nullifier submission into the DHT
    /// (EIP-0004). The record is validated locally before it leaves the
    /// node — the publisher plays by the same gate as the receiver.
    pub fn publish_nullifier_submission(
        &mut self,
        sub: &dht::NullifierSubmission,
        vkey_json: &str,
    ) -> crate::Result<()> {
        let key = dht::nullifier_record_key(&sub.nullifier)?;
        let value = dht::encode_nullifier_submission(sub)?;
        // self-check: what we publish is what any node would accept
        dht::decode_and_validate_nullifier(&key, &value, vkey_json).map_err(|e| {
            ErebusIdError::Usage(format!("refusing to publish an invalid submission: {e}"))
        })?;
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
            .map(|_message_id| ())
            .map_err(|e| net_err(format_args!("put_record: {e}")))
    }

    /// Start a DHT lookup for a nullifier submission keyed by its 64-hex
    /// nullifier (the EIP-0004 ingestion path). Results arrive as kad
    /// query-progressed events, pass the proof gate, the EIP-0005
    /// freshness gates, and only then touch a registry.
    pub fn lookup_nullifier_submission(&mut self, nullifier_hex: &str) -> crate::Result<()> {
        let key = dht::nullifier_record_key(nullifier_hex)?;
        self.swarm
            .behaviour_mut()
            .kad
            .get_record(kad::RecordKey::new(&key));
        Ok(())
    }

    /// Publish this node's registry roots on the gossip topics (§7.3).
    /// Each announcement carries this node's log tail (EIP-0002 §5) so a
    /// lagging replica can close its gap and converge on the same root.
    pub fn announce_registry_roots(&mut self) -> crate::Result<()> {
        let ctxs: Vec<String> = self.registries.keys().cloned().collect();
        for ctx in ctxs {
            let reg = &self.registries[&ctx];
            let (root, seq) = reg.root_seq();
            let (tail, base_seq) = reg.tail(gossip::BATCH_MAX);
            let announcement = RegistryAnnouncement {
                ctx: ctx.clone(),
                node: self.node_id.clone(),
                root: hex::encode(root),
                seq,
                entries: tail.iter().map(hex::encode).collect(),
                base_seq,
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
            let _ = self.swarm.behaviour_mut().gossipsub.publish(topic, frame);
        }
    }

    /// Publish a pre-built frame on a context's registry topic. Used by the
    /// production paths (announcements, cover traffic) and by the live
    /// network integration tests to inject frames through the REAL
    /// gossipsub pipeline — no test-only wire code exists anywhere.
    pub fn publish_registry_frame(&mut self, ctx: &str, frame: &[u8]) -> crate::Result<()> {
        let topic = gossipsub::IdentTopic::new(gossip::registry_topic(ctx));
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic, frame)
            .map(|_message_id| ())
            .map_err(|e| net_err(format_args!("publish {ctx}: {e}")))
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
                if self.listen_addr.is_none() {
                    self.listen_addr = Some(address.clone());
                }
                println!("[node {}] listening on {address}", self.node_id);
            }
            SwarmEvent::ConnectionEstablished {
                peer_id, endpoint, ..
            } => {
                // Routing-table seeding: every established connection is a
                // kad candidate (§7.2 "any node may join").
                self.swarm
                    .behaviour_mut()
                    .kad
                    .add_address(&peer_id, endpoint.get_remote_address().clone());
            }
            SwarmEvent::Behaviour(ErebusBehaviourEvent::Kad(
                kad::Event::OutboundQueryProgressed { result, .. },
            )) => {
                // clippy pulls both ways here (match → "collapse into the
                // outer match", if-let → "use match to destructure"): the
                // two-level structure mirrors the two-level event, allow it.
                #[allow(clippy::collapsible_match)]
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
                        // EIP-0004: not an attestation record — try a
                        // proof-carrying nullifier submission (fail-closed:
                        // without a loaded vkey, nothing is admitted).
                        Err(attestation_err) => {
                            match self.validate_nullifier_submission(
                                rec.record.key.as_ref(),
                                &rec.record.value,
                            ) {
                                Ok((ctx, nullifier)) => {
                                    let ingested = self
                                        .registries
                                        .get_mut(&ctx)
                                        .map(|reg| reg.record(&nullifier));
                                    match ingested {
                                        Some(Ok(_)) => {
                                            println!(
                                                "[dht] VERIFIED nullifier submission ingested into {ctx} (proof-checked, EIP-0004)"
                                            );
                                            self.persist_registry(
                                                &ctx,
                                                &RegistrySnapshot::from_registry(
                                                    self.registries.get(&ctx).expect("just used"),
                                                ),
                                            );
                                        }
                                        Some(Err(e)) => {
                                            eprintln!("[dht] submission refused by registry: {e}")
                                        }
                                        None => {
                                            eprintln!("[dht] submission for unknown context {ctx}")
                                        }
                                    }
                                }
                                Err(sub_err) => {
                                    eprintln!(
                                        "[dht] rejected record: attestation: {attestation_err}; \
                                         nullifier-submission: {sub_err}"
                                    )
                                }
                            }
                        }
                    }
                }
            }
            SwarmEvent::Behaviour(ErebusBehaviourEvent::Gossipsub(gossipsub::Event::Message {
                message,
                ..
            })) => match gossip::decode_frame(&message.data) {
                Ok(Some(announcement)) => 'announce: {
                    // EIP-0003 §3 — SENDER BINDING: the announcement's
                    // `node` field is self-claimed; gossipsub (Signed
                    // mode) authenticates `message.source`. A mismatch is
                    // impersonation (or equivocation framing) — drop it.
                    if let Some(src) = &message.source {
                        if announcement.node != src.to_string() {
                            eprintln!(
                                "[registry] dropped announcement: claimed node {} \
                                 does not match authenticated source {}",
                                announcement.node, src
                            );
                            break 'announce;
                        }
                    }
                    let Ok(root) = decode_root(&announcement.root) else {
                        break 'announce;
                    };
                    // EIP-0003 §3: already-rejected (node, seq, root)
                    // transcripts are ignored instantly — no O(n) scratch
                    // rebuild per resent message.
                    if self.is_rejected(&announcement.node, announcement.seq, &root) {
                        break 'announce;
                    }
                    // PHASE 1 (single mutable borrow): decide what to do.
                    enum Outcome {
                        /// equivocation evidence — refuse and score
                        Equivocation(crate::registry::SlashableOffense),
                        /// inconsistent seq/base_seq/len transcript
                        Inconsistent,
                        /// needs more corroborating peers (fresh replica)
                        NeedsCorroboration,
                        /// nothing to do (not ahead / empty batch)
                        Idle,
                        /// adopted — the updated snapshot to persist
                        Adopted(RegistrySnapshot),
                    }
                    let outcome = match self.registries.get_mut(&announcement.ctx) {
                        None => Outcome::Idle,
                        Some(reg) => {
                            if let Some(offense) =
                                reg.detect_equivocation(&announcement.node, &root, announcement.seq)
                            {
                                Outcome::Equivocation(offense)
                            } else if announcement.seq
                                != announcement.base_seq + announcement.entries.len() as u64
                            {
                                // EIP-0003 §3 — SEQ CONSISTENCY: `seq` is
                                // the announcer's log length; a tail
                                // starting at `base_seq` must end exactly
                                // there. Without this check a
                                // `base_seq = 0` announcement claiming
                                // `seq = 10^9` rolled replicas back to an
                                // attacker-chosen registry.
                                Outcome::Inconsistent
                            } else if reg.root_seq().1 == 0 && self.quorum > 0 && {
                                let key = (announcement.ctx.clone(), announcement.base_seq, root);
                                let peers = self.pending.entry(key).or_default();
                                if let Some(src) = &message.source {
                                    peers.insert(src.to_string());
                                }
                                peers.len() < self.quorum
                            } {
                                // EIP-0003 §3: a FRESH replica (seq 0) adopts
                                // only after `corroboration_quorum` DISTINCT
                                // peers announce the same (base_seq, root).
                                Outcome::NeedsCorroboration
                            } else if announcement.seq > reg.root_seq().1
                                && !announcement.entries.is_empty()
                            {
                                match reconcile_from(&announcement, &root, reg) {
                                    // Anti-entropy reconciliation (EIP-0002
                                    // §5): a lagging replica adopts the
                                    // announced tail (verified against the
                                    // announced root on a scratch
                                    // accumulator) and converges.
                                    Ok(true) => {
                                        Outcome::Adopted(RegistrySnapshot::from_registry(reg))
                                    }
                                    Ok(false) => Outcome::Idle,
                                    Err(_) => Outcome::Inconsistent,
                                }
                            } else {
                                Outcome::Idle
                            }
                        }
                    };
                    // PHASE 2 (no borrow held): log, score, persist.
                    match outcome {
                        Outcome::Idle => {}
                        Outcome::NeedsCorroboration => {}
                        Outcome::Equivocation(offense) => {
                            // Conflicting roots at the same seq are a
                            // slashable offense (§7.3). EIP-0003 §3: the
                            // announcement is REFUSED outright — the
                            // flagged message can no longer drive state.
                            eprintln!(
                                "[registry] SLASHABLE EQUIVOCATION by {} on {} at seq {} \
                                 (local {}, received {}) — announcement refused",
                                offense.node,
                                offense.ctx,
                                offense.seq,
                                hex::encode(offense.root_local),
                                hex::encode(offense.root_received),
                            );
                            // Audit hardening (EIP-0003 §3.4 residual):
                            // the offense is PERSISTED as evidence —
                            // stderr alone vanished on restart, and
                            // slashing needs a durable record.
                            self.persist_offense(&offense);
                            self.remember_rejected(&announcement.node, announcement.seq, &root);
                        }
                        Outcome::Inconsistent => {
                            eprintln!(
                                "[registry] rejected announcement from {}: seq {} \
                                 != base_seq {} + {} entries (or transcript failed) — refused",
                                announcement.node,
                                announcement.seq,
                                announcement.base_seq,
                                announcement.entries.len()
                            );
                            self.remember_rejected(&announcement.node, announcement.seq, &root);
                        }
                        Outcome::Adopted(snap) => {
                            eprintln!(
                                "[registry] {} reconciled to seq {} root {} \
                                 (adopted {} entries from {})",
                                announcement.ctx,
                                announcement.seq,
                                &announcement.root[..16],
                                announcement.entries.len(),
                                announcement.node,
                            );
                            self.persist_registry(&announcement.ctx, &snap);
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

        let mut cover = tokio::time::interval(Duration::from_secs(cfg.cover_interval_secs.max(1)));
        let mut announce =
            tokio::time::interval(Duration::from_secs(cfg.cover_interval_secs.max(1)));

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

impl Node {
    /// EIP-0004 §2 — validate a DHT value as a proof-carrying nullifier
    /// submission: schema, key binding, publics consistency and the
    /// Groth16 proof itself (via `erebusid_core::groth16`, bls12-381
    /// pairings). Fail-closed: no vkey for the context ⇒ rejected.
    fn validate_nullifier_submission(
        &mut self,
        key: &[u8],
        value: &[u8],
    ) -> crate::Result<(String, [u8; 32])> {
        let sub: dht::NullifierSubmission = serde_json::from_slice(value)
            .map_err(|e| ErebusIdError::Usage(format!("submission schema: {e}")))?;
        let vkey = match self.vkeys.entry(sub.ctx.clone()) {
            std::collections::hash_map::Entry::Occupied(o) => o.get().clone(),
            std::collections::hash_map::Entry::Vacant(v) => {
                let dir = self.vkey_dir.as_ref().ok_or_else(|| {
                    ErebusIdError::Usage(
                        "no vkey_dir configured — a node that cannot verify \
                         admits no nullifier submissions (EIP-0004)"
                            .to_string(),
                    )
                })?;
                let path = dir.join("uniqueness_vkey.json");
                let json = std::fs::read_to_string(&path)
                    .map_err(|e| ErebusIdError::Usage(format!("{}: {e}", path.display())))?;
                v.insert(json).clone()
            }
        };
        let decoded = dht::decode_and_validate_nullifier(key, value, &vkey)?;
        // EIP-0005: a valid proof proves a statement about SOME roots —
        // not that those roots are the CURRENT ones. The freshness gate
        // runs after the proof gate and before any registry contact.
        self.check_submission_freshness(&decoded)?;
        let raw = hex::decode(&decoded.nullifier)
            .map_err(|e| ErebusIdError::Usage(format!("nullifier hex: {e}")))?;
        let mut nf = [0u8; 32];
        nf.copy_from_slice(&raw);
        Ok((decoded.ctx, nf))
    }

    /// EIP-0005 §2 — ROOT FRESHNESS, two fail-closed gates:
    ///
    /// 5. **Registry freshness** — the proof's `registryRoot` public
    ///    (publics[0]) must equal the CURRENT in-circuit (Poseidon SMT)
    ///    root of the local replica for the context. A submission
    ///    anchored at an older root is a replay across a registry epoch;
    ///    a node with no local view for the context (not synced yet)
    ///    admits nothing — reconcile first (EIP-0002).
    /// 6. **Identity pinning** — the proof's `idRoot` public (publics[4])
    ///    must equal the node's pinned `expected_id_root`. An unpinned
    ///    node admits nothing: it cannot tell the live identity tree
    ///    from a poisoned one.
    fn check_submission_freshness(&self, sub: &dht::NullifierSubmission) -> crate::Result<()> {
        check_freshness(&self.registries, self.expected_id_root, sub)
    }

    /// EIP-0003 §3: record a rejected (node, seq, root) transcript —
    /// capped so a flood of distinct garbage cannot grow memory.
    fn remember_rejected(&mut self, node: &str, seq: u64, root: &[u8; 32]) {
        if self.rejected.len() >= 4096 {
            self.rejected.clear(); // blunt cap; a full cache is an attack signal anyway
        }
        self.rejected.insert((node.to_string(), seq, *root));
    }

    /// EIP-0003 §3: was this (node, seq, root) already rejected?
    fn is_rejected(&self, node: &str, seq: u64, root: &[u8; 32]) -> bool {
        self.rejected.contains(&(node.to_string(), seq, *root))
    }

    /// Persist a slashable offense as JSONL evidence in the state
    /// directory (`offenses.jsonl`), with the wall-clock time the local
    /// node observed it. Best-effort: a failed write is logged, and the
    /// refusal + rejection cache still apply.
    fn persist_offense(&self, offense: &crate::registry::SlashableOffense) {
        let Some(dir) = &self.state_dir else { return };
        let path = dir.join("offenses.jsonl");
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let line = serde_json::json!({
            "observed_at": ts,
            "node": offense.node,
            "ctx": offense.ctx,
            "seq": offense.seq,
            "root_local": hex::encode(offense.root_local),
            "root_received": hex::encode(offense.root_received),
        });
        use std::io::Write;
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            Ok(mut f) => {
                if let Err(e) = writeln!(f, "{line}") {
                    eprintln!("[registry] offense persist: {e}");
                }
            }
            Err(e) => eprintln!("[registry] offense persist: {e}"),
        }
    }

    /// EIP-0003 §3: persist a registry replica (best-effort; a failure to
    /// save is logged, never fatal — the in-memory replica stays valid).
    fn persist_registry(&self, ctx: &str, snap: &RegistrySnapshot) {
        let Some(dir) = &self.state_dir else { return };
        let path = dir.join(format!("{}.registry.json", sanitize_ctx(ctx)));
        match serde_json::to_vec(snap) {
            Ok(bytes) => {
                if let Err(e) = std::fs::write(&path, bytes) {
                    eprintln!("[registry] persist {ctx}: {e}");
                }
            }
            Err(e) => eprintln!("[registry] persist {ctx}: serialize: {e}"),
        }
    }
}

/// EIP-0005 §2 — ROOT FRESHNESS, two fail-closed gates (free function so
/// tests can exercise the policy without a libp2p swarm):
///
/// 5. **Registry freshness** — the proof's `registryRoot` public
///    (publics[0]) must equal the CURRENT in-circuit (Poseidon SMT)
///    root of the local replica for the context. A submission anchored
///    at an older root is a replay across a registry epoch; a node with
///    no local view for the context (not synced yet) admits nothing —
///    reconcile first (EIP-0002).
/// 6. **Identity pinning** — the proof's `idRoot` public (publics[4])
///    must equal the node's pinned `expected_id_root`. An unpinned node
///    admits nothing: it cannot tell the live identity tree from a
///    poisoned one.
fn check_freshness(
    registries: &HashMap<String, ContextRegistry>,
    expected_id_root: Option<[u8; 32]>,
    sub: &dht::NullifierSubmission,
) -> crate::Result<()> {
    let publics = sub
        .public
        .as_array()
        .ok_or_else(|| ErebusIdError::Usage("EIP-0005: public is not an array".to_string()))?;
    if publics.len() != 5 {
        return Err(ErebusIdError::Usage(format!(
            "EIP-0005: the uniqueness statement has exactly 5 public \
             inputs (registryRoot, ctxField, nullifier, sessionTag, \
             idRoot), got {}",
            publics.len()
        )));
    }
    let field_root = |i: usize, name: &str| -> crate::Result<[u8; 32]> {
        let s = publics[i].as_str().ok_or_else(|| {
            ErebusIdError::Usage(format!(
                "EIP-0005: publics[{i}] ({name}) is not a decimal field \
                 element"
            ))
        })?;
        let fr = erebusid_core::zk::fr_from_decimal(s)
            .map_err(|e| ErebusIdError::Usage(format!("EIP-0005: publics[{i}] ({name}): {e}")))?;
        let be = hex::decode(erebusid_core::poseidon::fr_to_be_hex(fr))
            .map_err(|e| ErebusIdError::Usage(format!("EIP-0005: {name}: {e}")))?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&be);
        Ok(out)
    };
    let registry_root = field_root(0, "registryRoot")?;
    let id_root = field_root(4, "idRoot")?;

    // Gate 5 — registry freshness against the local replica view.
    let reg = registries.get(&sub.ctx).ok_or_else(|| {
        ErebusIdError::Usage(format!(
            "EIP-0005: no local registry view for {} — reconcile \
             (EIP-0002) before ingesting submissions",
            sub.ctx
        ))
    })?;
    let local_root = reg.smt_root();
    if local_root != registry_root {
        return Err(ErebusIdError::ProofFailure(format!(
            "EIP-0005: STALE registryRoot — proof anchored at {}, \
             local view is {} (replay across registry epochs)",
            hex::encode(registry_root),
            hex::encode(local_root)
        )));
    }

    // Gate 6 — identity pinning.
    let pinned = expected_id_root.ok_or_else(|| {
        ErebusIdError::Usage(
            "EIP-0005: no expected_id_root pinned — a node that cannot \
             name the live identity tree admits no submissions"
                .to_string(),
        )
    })?;
    if pinned != id_root {
        return Err(ErebusIdError::ProofFailure(format!(
            "EIP-0005: idRoot {} does not match the pinned identity \
             root {}",
            hex::encode(id_root),
            hex::encode(pinned)
        )));
    }
    Ok(())
}

/// Filesystem-safe context identifier (contexts are UTF-8 strings).
fn sanitize_ctx(ctx: &str) -> String {
    ctx.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Decode a hex registry root from an announcement.
fn decode_root(s: &str) -> crate::Result<[u8; 32]> {
    let raw =
        hex::decode(s).map_err(|e| ErebusIdError::Usage(format!("announcement root: {e}")))?;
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

/// Reconciliation entry point (EIP-0002 §5): decode the announcement's
/// batch and hand it to the replica's `adopt_tail` (which verifies the
/// transcript against the announced root on a scratch accumulator before
/// touching any state).
#[cfg(test)]
pub(crate) fn reconcile_from_for_tests(
    announcement: &RegistryAnnouncement,
    root: &[u8; 32],
    reg: &mut crate::registry::ContextRegistry,
) -> crate::Result<bool> {
    reconcile_from(announcement, root, reg)
}

fn reconcile_from(
    announcement: &RegistryAnnouncement,
    root: &[u8; 32],
    reg: &mut crate::registry::ContextRegistry,
) -> crate::Result<bool> {
    if announcement.entries.len() > gossip::BATCH_MAX {
        return Err(ErebusIdError::Usage(format!(
            "reconciliation: batch of {} exceeds BATCH_MAX {}",
            announcement.entries.len(),
            gossip::BATCH_MAX
        )));
    }
    let mut entries = Vec::with_capacity(announcement.entries.len());
    for (i, e) in announcement.entries.iter().enumerate() {
        let raw = hex::decode(e)
            .map_err(|err| ErebusIdError::Usage(format!("reconciliation entry[{i}]: {err}")))?;
        if raw.len() != 32 {
            return Err(ErebusIdError::Usage(format!(
                "reconciliation entry[{i}]: expected 32 bytes, got {}",
                raw.len()
            )));
        }
        let mut nf = [0u8; 32];
        nf.copy_from_slice(&raw);
        entries.push(nf);
    }
    // EIP-0003 §3 — SEQ CONSISTENCY: `seq` is the announcer's log length;
    // a tail starting at `base_seq` must end exactly there. Enforced here
    // (the single choke point every announcement passes) and again in the
    // gossip handler's decision arm.
    if announcement.seq != announcement.base_seq + announcement.entries.len() as u64 {
        return Err(ErebusIdError::Usage(format!(
            "reconciliation: seq {} != base_seq {} + {} entries — inconsistent transcript",
            announcement.seq,
            announcement.base_seq,
            announcement.entries.len()
        )));
    }
    reg.adopt_tail(&entries, announcement.base_seq, root)
}

#[cfg(test)]
mod eip0003_tests {
    use super::*;

    fn announcement(base_seq: u64, seq: u64, entries: usize, node: &str) -> RegistryAnnouncement {
        RegistryAnnouncement {
            ctx: "erebus:voting:2027-fr".to_string(),
            node: node.to_string(),
            root: "00".repeat(32),
            seq,
            base_seq,
            entries: (0..entries).map(|i| format!("{i:064x}")).collect(),
        }
    }

    /// EIP-0003 §3 — a `base_seq = 0` announcement claiming a huge `seq`
    /// must be rejected BEFORE touching the replica (the rollback hole).
    #[test]
    fn seq_length_mismatch_is_rejected() {
        let mut reg = crate::registry::ContextRegistry::new("erebus:voting:2027-fr".to_string());
        let ann = announcement(0, 1_000_000_000, 1, "attacker");
        let root = [0u8; 32];
        assert!(reconcile_from_for_tests(&ann, &root, &mut reg).is_err());
        assert_eq!(reg.root_seq().1, 0, "state untouched");
    }

    /// A consistent tail passes the seq gate (mechanics themselves stay in
    /// registry.rs, already covered there).
    #[test]
    fn consistent_tail_passes_seq_gate() {
        let mut reg = crate::registry::ContextRegistry::new("erebus:voting:2027-fr".to_string());
        // one entry, base 0, seq 1: rebuilds some root — may fail the root
        // check, but the SEQ gate must not be the reason.
        let ann = announcement(0, 1, 1, "peer");
        let err: ErebusIdError = match reconcile_from_for_tests(&ann, &[9u8; 32], &mut reg) {
            Err(e) => e,
            Ok(_) => panic!("expected the root check to fail"),
        };
        let msg = err.to_string();
        assert!(
            !msg.contains("inconsistent transcript"),
            "seq gate must pass for a consistent announcement, got: {msg}"
        );
    }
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

// ===========================================================================
// EIP-0005 tests — root freshness. The demo material mirrors
// scripts/zk_demo_inputs.py deterministically (labels → SHA3 → Poseidon),
// so the Rust replica's SMT root can be asserted BIT-FOR-BIT equal to the
// circuit demo's `registryRoot` public before the gate itself is tested.
// ===========================================================================
#[cfg(test)]
mod eip0005_tests {
    use super::*;

    use crate::registry::ContextRegistry;
    use blstrs::Scalar as Fr;
    use sha3::{Digest, Sha3_256};

    const DEMO_CTX: &str = "erebusid:demo:2026-12-30";

    /// `field_from_bytes` (≤31 bytes: big-endian integer, left-padded to
    /// 32 bytes — the poseidon.rs BE encoding).
    fn demo_ctx_field() -> Fr {
        let mut be = [0u8; 32];
        be[32 - DEMO_CTX.len()..].copy_from_slice(DEMO_CTX.as_bytes());
        erebusid_core::poseidon::fr_from_be32(&be)
    }

    /// fr32(label) = Fr(SHA3-256(label)) — the demo's master secrets.
    fn fr_from_label(label: &[u8]) -> Fr {
        let d: [u8; 32] = Sha3_256::digest(label).into();
        erebusid_core::poseidon::fr_from_be32(&d)
    }

    /// nullifier(skMaster, ctx) = P(P(idSecret, 777, ctx), 111, ctx),
    /// exactly zk_demo_inputs.py::nullifier_of.
    fn demo_nullifier(sk_master: Fr) -> [u8; 32] {
        let ctx = demo_ctx_field();
        let secret = erebusid_core::poseidon(&[sk_master, 444u64.into()]);
        let zk_ctx = erebusid_core::poseidon(&[secret, 777u64.into(), ctx]);
        let nf = erebusid_core::poseidon(&[zk_ctx, 111u64.into(), ctx]);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hex::decode(erebusid_core::poseidon::fr_to_be_hex(nf)).expect("hex"));
        out
    }

    fn demo_artifact(rel: &str) -> String {
        let p = std::path::PathBuf::from("../../circuits/build").join(rel);
        std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("cannot read {} ({e}); run the ceremony first", p.display()))
    }

    /// The demo's five publics as decimal strings.
    fn demo_publics() -> Vec<String> {
        let v: serde_json::Value = serde_json::from_str(&demo_artifact("uniqueness/public.json"))
            .expect("public.json parses");
        v.as_array()
            .expect("public is an array")
            .iter()
            .map(|x| x.as_str().expect("decimal string").to_string())
            .collect()
    }

    /// A submission-shaped record over the REAL demo proof + publics.
    fn demo_submission() -> dht::NullifierSubmission {
        let publics = demo_publics();
        let proof: serde_json::Value =
            serde_json::from_str(&demo_artifact("uniqueness/proof.json")).expect("proof.json");
        let public: serde_json::Value =
            serde_json::from_str(&demo_artifact("uniqueness/public.json")).expect("public.json");
        dht::NullifierSubmission {
            ctx: DEMO_CTX.to_string(),
            nullifier: publics[2].clone(),
            proof,
            public,
        }
    }

    /// decimal public → 32-byte BE (the gate's own decoding path).
    fn pub_root(publics: &[String], i: usize) -> [u8; 32] {
        let fr = erebusid_core::zk::fr_from_decimal(&publics[i]).expect("decimal");
        let mut out = [0u8; 32];
        out.copy_from_slice(&hex::decode(erebusid_core::poseidon::fr_to_be_hex(fr)).expect("hex"));
        out
    }

    /// The demo registry replica: the two OTHER identities' nullifiers,
    /// recorded in the same append order zk_demo_inputs.py seeded the tree.
    fn demo_registries() -> HashMap<String, ContextRegistry> {
        let mut regs = HashMap::new();
        let mut reg = ContextRegistry::new(DEMO_CTX.to_string());
        let o1 = demo_nullifier(fr_from_label(b"erebusid:demo-2026-12-30:other-1"));
        let o2 = demo_nullifier(fr_from_label(b"erebusid:demo-2026-12-30:other-2"));
        reg.record(&o1).expect("o1");
        reg.record(&o2).expect("o2");
        regs.insert(DEMO_CTX.to_string(), reg);
        regs
    }

    /// The cross-language claim itself: replaying the demo's public log
    /// into the Rust Poseidon tree reproduces the circuit demo's
    /// `registryRoot` BIT FOR BIT (EIP-0005's freshness comparison is
    /// meaningless unless the two views of the log agree).
    #[test]
    fn rust_smt_root_matches_the_circuit_demo_bit_for_bit() {
        let regs = demo_registries();
        let publics = demo_publics();
        let reg = regs.get(DEMO_CTX).expect("ctx present");
        assert_eq!(reg.smt_root(), pub_root(&publics, 0));
    }

    #[test]
    fn fresh_submission_passes_both_gates() {
        let regs = demo_registries();
        let publics = demo_publics();
        let pin = pub_root(&publics, 4);
        check_freshness(&regs, Some(pin), &demo_submission()).expect("fresh");
    }

    #[test]
    fn stale_registry_root_is_rejected_and_state_untouched() {
        let mut regs = demo_registries();
        let publics = demo_publics();
        let pin = pub_root(&publics, 4);
        // One more honest entry → a NEW epoch: the demo proof is now a
        // replay across registry epochs and must be refused.
        let reg = regs.get_mut(DEMO_CTX).expect("ctx present");
        reg.record(&[9u8; 32]).expect("extra entry");
        let before = reg.smt_root();
        let err = check_freshness(&regs, Some(pin), &demo_submission()).unwrap_err();
        assert!(matches!(err, ErebusIdError::ProofFailure(_)), "{err}");
        let reg = regs.get(DEMO_CTX).expect("ctx present");
        assert_eq!(reg.smt_root(), before, "the gate never touches state");
    }

    #[test]
    fn id_root_not_pinned_is_rejected() {
        let regs = demo_registries();
        let err = check_freshness(&regs, None, &demo_submission()).unwrap_err();
        assert!(matches!(err, ErebusIdError::Usage(_)), "{err}");
        assert!(err.to_string().contains("expected_id_root"));
    }

    #[test]
    fn wrong_pinned_id_root_is_rejected() {
        let regs = demo_registries();
        let err = check_freshness(&regs, Some([7u8; 32]), &demo_submission()).unwrap_err();
        assert!(matches!(err, ErebusIdError::ProofFailure(_)), "{err}");
    }

    #[test]
    fn unknown_context_is_rejected() {
        let regs = HashMap::new();
        let publics = demo_publics();
        let pin = pub_root(&publics, 4);
        let err = check_freshness(&regs, Some(pin), &demo_submission()).unwrap_err();
        assert!(matches!(err, ErebusIdError::Usage(_)), "{err}");
        assert!(err.to_string().contains("no local registry view"));
    }

    #[test]
    fn wrong_public_count_is_rejected() {
        let regs = demo_registries();
        let publics = demo_publics();
        let pin = pub_root(&publics, 4);
        let mut sub = demo_submission();
        sub.public = serde_json::json!([publics[0], publics[1], publics[2], publics[3]]);
        let err = check_freshness(&regs, Some(pin), &sub).unwrap_err();
        assert!(matches!(err, ErebusIdError::Usage(_)), "{err}");
        assert!(err.to_string().contains("exactly 5 public"));
    }
}
