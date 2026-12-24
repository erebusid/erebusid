//! Community seed nodes (§7.2).
//!
//! > "Any node may join; bootstrap via community-run seed nodes whose
//! > addresses are hard-coded into the reference client and mirrored in
//! > the source repository (removing any single seed is a commit away)."
//! > — §7.2
//!
//! **The addresses below are placeholders** pending the community's first
//! bootstrap record. They follow the maintenance contract:
//!
//! * community-maintained — any node operator may propose additions or
//!   removals via a normal pull request (no permission needed, §7.1);
//! * mirrored in the source repository — removing a seed is a commit away,
//!   so no single seed can capture discovery;
//! * `/dns4/…` placeholders are resolvable hostnames, not IPs, so operators
//!   can move their machines without touching this file.
//!
//! TODO(seed): replace with the published bootstrap record once the first
//! seed operators are confirmed; keep ≥ 3 seeds across ≥ 3 jurisdictions.

/// Placeholder seed multiaddrs (§7.2). See the module docs above.
pub const SEED_NODES: &[&str] = &[
    "/dns4/seed-1.erebusid.community/tcp/4001",
    "/dns4/seed-2.erebusid.community/tcp/4001",
    "/dns4/seed-3.erebusid.community/tcp/4001",
];

/// Parse [`SEED_NODES`] into libp2p multiaddrs, skipping entries the
/// current build cannot parse (e.g. DNS names when DNS resolution is not
/// wired into the swarm — see the TODO in `node.rs`).
pub fn seed_multiaddrs() -> Vec<libp2p::Multiaddr> {
    SEED_NODES
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_list_is_nonempty_and_documented() {
        assert!(!SEED_NODES.is_empty(), "§7.2 requires at least one seed");
        for s in SEED_NODES {
            assert!(s.starts_with("/dns4/") && s.contains("/tcp/"), "{s}");
        }
    }
}
