//! # erebusid-net
//!
//! Networking layer of the ErebusID reference implementation (§7):
//!
//! | module        | role                                                              |
//! |---------------|-------------------------------------------------------------------|
//! | [`dht`]       | attestation DHT — `pk → attestation records` (§7.2)               |
//! | [`gossip`]    | registry-root topics, cover traffic, anti-entropy (§7.3/§10.2)    |
//! | [`registry`]  | append-only per-context nullifier registries (§7.3)               |
//! | [`transport`] | pluggable transports: the trait seam + the working TCP default (§7.4) |
//! | [`seed`]      | community-maintained seed nodes (§7.2)                            |
//! | [`node`]      | swarm builder + run loop (kad + gossipsub + identify)             |
//!
//! ## Design principles (§7.1)
//!
//! 1. **No central service.** Every component has a non-centralized
//!    implementation; running a node requires no account, no token, no
//!    permission.
//! 2. **Store proofs, not people.** Public infrastructure holds only
//!    hashes, roots and accumulators.
//! 3. **Censorship is a routing problem, not a permission problem.**
//!
//! Errors use the shared [`ErebusIdError`] taxonomy; network failures map
//! to `ErebusIdError::Network` (CLI exit 3).

#![forbid(unsafe_code)]

pub mod dht;
pub mod gossip;
pub mod node;
pub mod registry;
pub mod seed;
pub mod transport;

pub use erebusid_core::error::{ErebusIdError, Result};
pub use libp2p::Multiaddr;

/// Convenience constructor for `ErebusIdError::Network`.
pub fn net_err(msg: impl std::fmt::Display) -> ErebusIdError {
    ErebusIdError::Network(msg.to_string())
}
