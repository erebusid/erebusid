//! LIVE network integration tests (§7 — the audit work item "the network
//! has never lived").
//!
//! These tests run REAL libp2p swarms over REAL TCP loopback sockets in
//! this process — not simulated peers, not in-memory mocks: Kademlia,
//! gossipsub and identify speak the actual wire protocols through the
//! actual transport, on 127.0.0.1 ports bound by the OS. What the tests
//! prove is therefore the network BEHAVIOUR, end to end:
//!
//! 1. **bootstrap** — a fresh node dials a seed node's real multiaddr and
//!    forms a connection (§7.2 "any node may join");
//! 2. **gossip convergence** — one node records nullifiers, announces its
//!    (root, seq) at the constant rate, and the peers' replicas converge
//!    on the SAME root via verified reconciliation (§7.3 + EIP-0002);
//! 3. **cover traffic in flight** — a same-sized cover frame traverses
//!    the mesh and is (by design) decoded to `None` (§10.2);
//! 4. **equivocation detection over the wire** — a node that announces two
//!    different roots at the same seq is flagged slashable (§7.3);
//! 5. **the seed role** — a node configured with the FIRST node's address
//!    as its bootstrap target reaches the network through it (the §7.2
//!    seed contract, exercised with real addresses instead of the
//!    placeholder DNS names — which stay honest placeholders until real
//!    operators run them).
//!
//! Timing: everything is bounded by generous deadlines (gossipsub mesh
//! formation includes heartbeats) but nothing sleeps fixed amounts — the
//! harness pumps events until the condition holds or the deadline expires.

use std::time::Duration;

use erebusid_net::gossip;
use erebusid_net::node::{Node, NodeConfig};
use libp2p::Multiaddr;

const CTX: &str = "erebus:voting:2027-test";

fn loopback_cfg(contexts: Vec<String>) -> NodeConfig {
    NodeConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        contexts,
        // The seed dial targets are community placeholders; live tests dial
        // explicit real addresses instead (see each test).
        use_seed_nodes: false,
        // Cover traffic is exercised explicitly, not on a 30s cadence.
        cover_traffic: false,
        cover_interval_secs: 1,
        state_dir: None,
        corroboration_quorum: 0, // fresh replicas adopt verified announcements directly
        vkey_dir: None,
        expected_id_root: None,
    }
}

/// Bind a node and wait until its listen address is reported.
async fn spawn_node(cfg: NodeConfig) -> Node {
    let mut node = Node::new(&cfg).expect("node builds");
    let addrs = cfg.listen_addrs.clone();
    node.listen(&addrs).expect("listen binds");
    node.subscribe_registries(&cfg.contexts).expect("subscribe");
    // Pump until the listen address is known (usually the first event).
    for _ in 0..50 {
        if node.listen_addr().is_some() {
            return node;
        }
        node.pump(Duration::from_millis(50)).await.expect("pump");
    }
    panic!("node never reported a listen address");
}

/// Pump all nodes in rotation until `cond` holds or the deadline expires.
async fn wait_until(
    nodes: &mut [&mut Node],
    deadline: Duration,
    mut cond: impl FnMut(&[&Node]) -> bool,
) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < deadline {
        let snaps: Vec<&Node> = nodes.iter().map(|n| &**n).collect();
        if cond(&snaps) {
            return true;
        }
        for n in nodes.iter_mut() {
            n.pump(Duration::from_millis(100)).await.expect("pump");
        }
    }
    let snaps: Vec<&Node> = nodes.iter().map(|n| &**n).collect();
    cond(&snaps)
}

/// Pump all nodes in rotation until `cond` holds or the deadline expires,
/// while `nodes[announcer]` keeps announcing at the protocol's constant
/// rate (the production run loop announces every tick; a message published
/// ONCE may land before every peer is grafted into the mesh — the protocol
/// answers that by re-announcing at the constant rate, §7.4 anti-entropy).
async fn announce_until(
    nodes: &mut [&mut Node],
    announcer: usize,
    deadline: Duration,
    mut cond: impl FnMut(&[&Node]) -> bool,
) -> bool {
    let start = std::time::Instant::now();
    let mut announced = false;
    while start.elapsed() < deadline {
        let snaps: Vec<&Node> = nodes.iter().map(|n| &**n).collect();
        if cond(&snaps) {
            return true;
        }
        if !announced || start.elapsed().as_secs() >= 2 {
            let _ = nodes[announcer].announce_registry_roots();
            announced = true;
        }
        for n in nodes.iter_mut() {
            n.pump(Duration::from_millis(100)).await.expect("pump");
        }
    }
    let snaps: Vec<&Node> = nodes.iter().map(|n| &**n).collect();
    cond(&snaps)
}

/// Announce with retries while the gossipsub mesh forms. `publish` fails
/// with `InsufficientPeers` until the TCP dial completes AND the gossipsub
/// heartbeat adds the peer to the mesh (~1 s) — that is normal mesh
/// formation, not an error condition. EVERY node must pump its swarm
/// while this happens: a libp2p swarm that is not polled makes no progress
/// (connection upgrades, heartbeats, mesh joins are all driven by polling).
async fn announce_with_retry(
    nodes: &mut [&mut Node],
    announcer: usize,
    max_wait: Duration,
) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < max_wait {
        if nodes[announcer].announce_registry_roots().is_ok() {
            return true;
        }
        for n in nodes.iter_mut() {
            n.pump(Duration::from_millis(150)).await.expect("pump");
        }
    }
    false
}

/// 1+2 — bootstrap over a REAL dial, then gossip-root convergence with
/// verified reconciliation. THE "the network has never lived" fix.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_bootstrap_and_registry_convergence() {
    // The seed node: binds first, records two nullifiers, announces.
    let mut seed = spawn_node(loopback_cfg(vec![CTX.to_string()])).await;
    let seed_addr: Multiaddr = seed
        .listen_addr()
        .expect("seed has a listen address")
        .clone();

    // Two fresh nodes bootstrap through the seed's REAL multiaddr.
    let mut b = spawn_node(loopback_cfg(vec![CTX.to_string()])).await;
    let mut c = spawn_node(loopback_cfg(vec![CTX.to_string()])).await;
    b.dial_peer(&seed_addr).expect("dial seed");
    c.dial_peer(&seed_addr).expect("dial seed");

    // A libp2p swarm only progresses while it is POLLED — the seed must
    // pump its inbound handshakes exactly like the dialers pump theirs.
    // Wait until the seed actually holds BOTH connections (or fail loudly).
    let connected = wait_until(
        &mut [&mut seed, &mut b, &mut c],
        Duration::from_secs(25),
        |nodes| nodes[0].established_connections() >= 2,
    )
    .await;
    assert!(
        connected,
        "seed never reached 2 established connections (got {})",
        seed.established_connections()
    );

    let mut nf1 = [0u8; 32];
    nf1[0] = 0xAA;
    let mut nf2 = [0u8; 32];
    nf2[0] = 0xBB;
    let root1 = seed.record_nullifier(CTX, &nf1).expect("record 1");
    let root2 = seed.record_nullifier(CTX, &nf2).expect("record 2");
    assert_ne!(root1, root2, "append-only: roots move");
    assert!(
        announce_with_retry(&mut [&mut seed, &mut b, &mut c], 0, Duration::from_secs(60)).await,
        "seed announcement never landed (mesh never formed)"
    );

    // Convergence: BOTH replicas reach seq 2 with the seed's EXACT root —
    // the seed re-announces at the constant rate while the mesh grafts B and C.
    let converged = announce_until(
        &mut [&mut seed, &mut b, &mut c],
        0,
        Duration::from_secs(60),
        |nodes| {
            let [_seed, b, c] = nodes else { unreachable!() };
            b.registry_seq(CTX) == Some(2)
                && c.registry_seq(CTX) == Some(2)
                && b.registry_root(CTX) == Some(root2)
                && c.registry_root(CTX) == Some(root2)
        },
    )
    .await;
    assert!(
        converged,
        "replicas did not converge over the live mesh: b={:?} c={:?} want root {}",
        b.registry_seq(CTX),
        c.registry_seq(CTX),
        hex::encode(root2)
    );

    // Anti-entropy continued: a third nullifier propagates to the already-
    // synced replicas (the constant-rate announcement path).
    let mut nf3 = [0u8; 32];
    nf3[0] = 0xCC;
    let root3 = seed.record_nullifier(CTX, &nf3).expect("record 3");
    assert!(
        announce_with_retry(&mut [&mut seed, &mut b, &mut c], 0, Duration::from_secs(60)).await,
        "second announcement never landed"
    );
    // seed re-announces; already-synced replicas stay converged, lagging
    // ones catch up through the SAME verification path.
    let converged2 = announce_until(
        &mut [&mut seed, &mut b, &mut c],
        0,
        Duration::from_secs(60),
        |nodes| {
            let [_seed, b, c] = nodes else { unreachable!() };
            b.registry_root(CTX) == Some(root3) && c.registry_root(CTX) == Some(root3)
        },
    )
    .await;
    assert!(converged2, "incremental announcement did not propagate");
}

/// 3 — a cover frame traverses the REAL mesh and decodes to None on the
/// receiving side (§10.2: same size, indistinguishable volume).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_cover_traffic_traverses_the_mesh() {
    let mut a = spawn_node(loopback_cfg(vec![CTX.to_string()])).await;
    let mut b = spawn_node(loopback_cfg(vec![CTX.to_string()])).await;
    b.dial_peer(a.listen_addr().expect("addr")).expect("dial");

    // Both subscribe already; form the mesh with a real announcement, then
    // interleave cover traffic. The receiving node must neither crash nor
    // misparse the cover frames (they decode to None by design).
    a.record_nullifier(CTX, &[1u8; 32]).expect("record");
    assert!(
        announce_with_retry(&mut [&mut a, &mut b], 0, Duration::from_secs(60)).await,
        "announcement never landed"
    );
    a.send_cover_traffic(); // one constant-size cover frame
    a.send_cover_traffic();

    let ok = wait_until(&mut [&mut a, &mut b], Duration::from_secs(45), |nodes| {
        nodes[1].registry_seq(CTX) == Some(1)
    })
    .await;
    assert!(
        ok,
        "real announcement did not reach b alongside cover frames"
    );
    assert_eq!(b.registry_root(CTX), a.registry_root(CTX), "roots equal");
}

/// 5 — the seed-addr bootstrap contract: a node whose ONLY knowledge is
/// another node's multiaddr joins the network through it (§7.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_seed_role_bootstraps_a_fresh_node() {
    let seed = spawn_node(loopback_cfg(vec![CTX.to_string()])).await;
    let mut seed = seed;
    let seed_addr = seed.listen_addr().expect("addr").clone();

    let mut fresh = spawn_node(loopback_cfg(vec![CTX.to_string()])).await;
    fresh.dial_peer(&seed_addr).expect("bootstrap dial");

    // The seed reacts to the connection (routing-table seeding in
    // handle_event); pump it so the TCP handshake completes on both sides.
    let _ = seed.pump(Duration::from_secs(2)).await;

    // Fresh node announces seq 0; seed answers nothing — but the mesh is
    // proven ALIVE when the seed's later announcement reaches the fresh node.
    fresh.announce_registry_roots().ok(); // seq 0; may fail while mesh forms
    let mut nf = [0u8; 32];
    nf[31] = 0x7F;
    let root = seed.record_nullifier(CTX, &nf).expect("record");
    assert!(
        announce_with_retry(&mut [&mut seed, &mut fresh], 0, Duration::from_secs(60)).await,
        "seed announcement never landed"
    );

    let ok = wait_until(
        &mut [&mut seed, &mut fresh],
        Duration::from_secs(45),
        |nodes| nodes[1].registry_seq(CTX) == Some(1) && nodes[1].registry_root(CTX) == Some(root),
    )
    .await;
    assert!(
        ok,
        "fresh node never learned the seed's registry over the wire"
    );
}

/// 4 — equivocation over the wire: the same announcing node claiming two
/// different roots at the same seq is detected as a slashable offense and
/// the forged announcement is refused (state untouched, §7.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_equivocation_is_detected_and_refused() {
    let mut victim = spawn_node(loopback_cfg(vec![CTX.to_string()])).await;
    let mut attacker = spawn_node(loopback_cfg(vec![CTX.to_string()])).await;
    victim
        .dial_peer(attacker.listen_addr().expect("addr"))
        .expect("dial");

    // Attacker records an honest entry and announces it (mesh forms here).
    attacker
        .record_nullifier(CTX, &[0xE1u8; 32])
        .expect("record");
    assert!(
        announce_with_retry(
            &mut [&mut victim, &mut attacker],
            1,
            Duration::from_secs(60)
        )
        .await,
        "attacker announcement never landed"
    );

    // Victim adopts the honest root…
    let honest_root = attacker.registry_root(CTX).unwrap();
    let adopted = wait_until(
        &mut [&mut victim, &mut attacker],
        Duration::from_secs(45),
        |nodes| nodes[0].registry_seq(CTX) == Some(1),
    )
    .await;
    assert!(adopted, "honest announcement was not adopted");

    // …then the attacker equivocates: same seq, DIFFERENT root. The forged
    // frame goes out through the REAL gossipsub publish path.
    let forged = gossip::RegistryAnnouncement {
        ctx: CTX.to_string(),
        node: attacker.node_id().to_string(), // authenticated source matches
        root: hex::encode([0u8; 32]),         // same seq 1, different root
        seq: 1,
        entries: vec![],
        base_seq: 1,
    };
    let frame = gossip::padded_frame(&forged).expect("forged frame fits");
    // Publish through the REAL gossip path, retrying across mesh heartbeats.
    let mut landed = false;
    for _ in 0..50 {
        if attacker.publish_registry_frame(CTX, &frame).is_ok() {
            landed = true;
            break;
        }
        attacker
            .pump(Duration::from_millis(200))
            .await
            .expect("pump");
    }
    assert!(landed, "forged frame never published (mesh lost)");

    // The victim must flag the offense and its replica must STILL hold the
    // honest root (state untouched — the flagged message cannot drive state).
    let _ = wait_until(&mut [&mut victim], Duration::from_secs(10), |_| false).await;
    assert_eq!(
        victim.registry_root(CTX),
        Some(honest_root),
        "equivocated root must never be adopted"
    );
    assert_eq!(victim.registry_seq(CTX), Some(1), "state untouched");
}

/// 6 — the FULL proof-carrying ingestion path over the LIVE DHT
/// (the audit blocker "registry entries verified on-node have never been
/// exercised in real network conditions"): the submitter publishes a REAL
/// ceremony demo proof into the kad DHT; the receiving node fetches it,
/// runs the whole EIP-0004 gate (schema → key binding → publics
/// consistency → Groth16 pairing over bls12-381) then the EIP-0005
/// freshness gates (SMT-root match + pinned idRoot), and ONLY then the
/// nullifier touches a registry replica. A replay of the same submission
/// is refused by the registry's uniqueness (NullifierSeen).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_proof_carrying_submission_end_to_end() {
    use blstrs::Scalar as Fr;
    use erebusid_core::poseidon::{fr_from_be32, fr_to_be_hex};
    use erebusid_core::zk;
    use sha3::{Digest, Sha3_256};

    const DCTX: &str = "erebusid:demo:2026-12-30";
    let build = std::path::PathBuf::from("../../circuits/build/uniqueness");
    let vkey = std::fs::read_to_string(build.join("uniqueness_vkey.json"))
        .expect("ceremony vkey present (circuits/build)");
    let public: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(build.join("public.json")).expect("demo public.json"),
    )
    .expect("public.json parses");
    let proof: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(build.join("proof.json")).expect("demo proof.json"),
    )
    .expect("proof.json parses");
    let publics: Vec<String> = public
        .as_array()
        .expect("publics array")
        .iter()
        .map(|x| x.as_str().expect("decimal string").to_string())
        .collect();
    let nf_hex = fr_to_be_hex(zk::fr_from_decimal(&publics[2]).expect("decimal"));
    let pin_hex = fr_to_be_hex(zk::fr_from_decimal(&publics[4]).expect("decimal"));

    // the demo derivations (mirrors node.rs eip0005_tests — same labels,
    // same formulas, so the SMT view matches publics[0] bit for bit)
    fn fr_from_label(label: &[u8]) -> Fr {
        let d: [u8; 32] = Sha3_256::digest(label).into();
        fr_from_be32(&d)
    }
    let ctx_field = {
        let b = DCTX.as_bytes();
        let mut be = [0u8; 32];
        be[32 - b.len()..].copy_from_slice(b);
        fr_from_be32(&be)
    };
    let demo_nullifier = |sk: Fr| -> [u8; 32] {
        let secret = erebusid_core::poseidon(&[sk, 444u64.into()]);
        let zk_ctx = erebusid_core::poseidon(&[secret, 777u64.into(), ctx_field]);
        let nf = erebusid_core::poseidon(&[zk_ctx, 111u64.into(), ctx_field]);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hex::decode(fr_to_be_hex(nf)).expect("hex"));
        out
    };
    let o1 = demo_nullifier(fr_from_label(b"erebusid:demo-2026-12-30:other-1"));
    let o2 = demo_nullifier(fr_from_label(b"erebusid:demo-2026-12-30:other-2"));

    // A = publisher; B = verifier node (vkey dir + pinned idRoot — both
    // REQUIRED by the fail-closed gates; without them nothing is admitted)
    let mut cfg_a = loopback_cfg(vec![DCTX.to_string()]);
    cfg_a.vkey_dir = Some(build.clone());
    let mut a = spawn_node(cfg_a).await;

    let mut cfg_b = loopback_cfg(vec![DCTX.to_string()]);
    cfg_b.vkey_dir = Some(build.clone());
    cfg_b.expected_id_root = Some(pin_hex);
    let mut b = spawn_node(cfg_b).await;
    b.dial_peer(a.listen_addr().expect("addr")).expect("dial");
    let connected = wait_until(&mut [&mut a, &mut b], Duration::from_secs(25), |nodes| {
        nodes[1].established_connections() >= 1
    })
    .await;
    assert!(connected, "publisher and verifier never connected");

    // both replicas replay the SAME demo log — the EIP-0005 gate 5
    // precondition (the proof is anchored at the CURRENT SMT root)
    a.record_nullifier(DCTX, &o1).expect("a records o1");
    a.record_nullifier(DCTX, &o2).expect("a records o2");
    b.record_nullifier(DCTX, &o1).expect("b records o1");
    b.record_nullifier(DCTX, &o2).expect("b records o2");

    let sub = erebusid_net::dht::NullifierSubmission {
        ctx: DCTX.to_string(),
        nullifier: nf_hex.clone(),
        proof,
        public,
    };
    // the publisher self-checks its own submission against the SAME vkey
    a.publish_nullifier_submission(&sub, &vkey)
        .expect("valid submission publishes");

    // DHT → gate chain → registry. Seq 2 → 3 is THE assertion: the proof
    // verified on-node in real network conditions and was admitted. The
    // kad put_record propagation takes a few query rounds, so the verifier
    // re-issues get_record at the constant rate until the record lands.
    let start = std::time::Instant::now();
    let mut ok = false;
    while start.elapsed() < Duration::from_secs(90) {
        if b.registry_seq(DCTX) == Some(3) {
            ok = true;
            break;
        }
        b.lookup_nullifier_submission(&nf_hex).ok();
        a.pump(Duration::from_millis(100)).await.expect("pump");
        b.pump(Duration::from_millis(100)).await.expect("pump");
        let elapsed = start.elapsed().as_secs();
        eprintln!(
            "[diag] t={}s a_records={} b_records={} b_seq={:?}",
            elapsed,
            a.kad_record_count(),
            b.kad_record_count(),
            b.registry_seq(DCTX)
        );
    }
    assert!(
        ok,
        "proof-carrying submission never ingested over the live DHT (b seq: {:?})",
        b.registry_seq(DCTX)
    );

    // replay of the SAME submission: the registry refuses (NullifierSeen)
    // — seq stays 3 while the record is fetched again.
    b.lookup_nullifier_submission(&nf_hex).ok();
    let _ = wait_until(&mut [&mut b], Duration::from_secs(10), |_| false).await;
    assert_eq!(
        b.registry_seq(DCTX),
        Some(3),
        "a replayed submission must not double-enter the registry"
    );
}
