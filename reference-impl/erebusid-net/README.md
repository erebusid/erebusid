# erebusid-net

Networking layer of the ErebusID reference implementation — §7 of the
whitepaper. Depends on `erebusid-core` for nullifier and accumulator
types; errors use the shared [`ErebusIdError`] taxonomy (`Network` → CLI
exit code 3).

## Modules

| module        | whitepaper | contents |
|---|---|---|
| `dht`         | §7.2 | attestation DHT record format, `pk → records`, signature validation **before** acceptance |
| `gossip`      | §7.3, §10.2 | registry-root topics, 1024-byte padded frames, constant-rate cover traffic, anti-entropy state |
| `registry`    | §7.3 | append-only per-context nullifier registries over the core Merkle accumulator, `root()/root_seq()`, equivocation detection → `SlashableOffense` |
| `transport`   | §7.4 | `ErebusTransport` trait, `TokioTcpTransport` default, honest obfs4 skeleton behind `obfs4-transport` |
| `seed`        | §7.2 | community-maintained `SEED_NODES` (documented placeholders) |
| `node`        | §7.2–§7.4 | swarm builder (kad + gossipsub + identify), run loop, Ctrl-C |

## Implemented vs. TODO

Implemented:

* Kademlia DHT with the `/erebusid/kad/1.0.0` protocol name; records are
  canonical JSON, validated (key binding + every attestation signature)
  before acceptance — junk cannot ride along.
* Registry gossip on `erebusid/registry/<ctx>/v1` with fixed-size
  (1024-byte) padded frames and same-size random cover traffic at a
  constant rate (§10.2); conflicting roots at the same sequence number are
  reported as a slashable equivocation (§7.3).
* Append-only registry replicas with `NullifierSeen` rejection and
  deterministic snapshot replay.
* TCP transport with dial timeout; graceful Ctrl-C shutdown.

TODO (honest integration points, never faked):

* `obfs4-transport` feature — handshake/framing skeleton only; every
  operation returns `Network` until a real obfs4 line of work is wired in
  (§7.4). No fake crypto in any configuration.
* Full anti-entropy set-difference sync (constant-rate root announcements
  already heal the common case, §7.4).
* DNS transport wiring — seed placeholders use `/dns4/…`; dial failures to
  unresolvable seeds are logged, not fatal.
* Seed node addresses are placeholders pending the community bootstrap
  record (§7.2 — "removing any single seed is a commit away").

## libp2p 0.53 patterns used (pre-fixed from the previous build)

1. **Keypair** — `libp2p::identity::Keypair` (the `libp2p::Keypair`
   re-export is not relied on).
2. **Stream protocols** — `libp2p::StreamProtocol::new("/erebusid/kad/1.0.0")`
   (`libp2p::Protocol` does not exist).
3. **DHT writes** — `kad::Record { key, value, publisher: None, expires:
   None }` + `behaviour_mut().kad.put_record(rec, Quorum::One)`; the
   `MemoryStore` has no `.put` method.
4. **Gossipsub config** — `gossipsub::Config::default()` (`ConfigBuilder`
   has no `new()`); behaviour built via
   `gossipsub::Behaviour::new(MessageAuthenticity::Signed(pk), cfg)`.
5. **Non-futures are not awaited** — `dial` and `listen_on` return plain
   `Result`s handled directly; the swarm stream is consumed with
   `select_next_some()` inside `tokio::select!`.
