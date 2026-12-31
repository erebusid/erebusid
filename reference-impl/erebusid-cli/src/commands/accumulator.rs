//! `accumulator` — Merkle accumulator operations (§3.5 / §4.5).
//!
//! The accumulator is "a single public value replicated everywhere": every
//! replica replays the same public operation log and computes the same
//! roots. This command maintains a local replica as a JSON state file
//! (`AccumulatorState`), rebuilds the `erebusid-core::MerkleAccumulator`
//! from it, and prints the resulting root — byte-identical to the published
//! vectors A.5 (`leaf = SHA3-256(b"leaf:" ‖ element)`, odd last node
//! duplicated).
//!
//! Removals are tombstoned (§4.5): an element that has ever been removed
//! can never re-mint a non-membership proof.

use super::Ctx;

use clap::Subcommand;
use erebusid_core::accumulator::MerkleAccumulator;
use erebusid_core::error::{ErebusIdError, Result};
use serde::{Deserialize, Serialize};

#[derive(Subcommand, Debug)]
pub enum AccumulatorArgs {
    /// Add an element (public witness update; re-adding is a no-op).
    Add {
        /// Element to accumulate, 32-byte hex.
        #[arg(long, value_name = "HEX")]
        element: String,
        /// Replica state file (created if absent, rewritten on success).
        #[arg(long, value_name = "FILE")]
        state: std::path::PathBuf,
    },
    /// Remove an element — tombstoned (§4.5); fails if not accumulated.
    Remove {
        #[arg(long, value_name = "HEX")]
        element: String,
        #[arg(long, value_name = "FILE")]
        state: std::path::PathBuf,
    },
    /// Print the current root — "the single public value".
    Root {
        #[arg(long, value_name = "FILE")]
        state: Option<std::path::PathBuf>,
    },
    /// Generate and verify a membership witness for an element.
    VerifyMembership {
        #[arg(long, value_name = "HEX")]
        element: String,
        /// Root to verify against, 32-byte hex (a holder needs only this).
        #[arg(long, value_name = "HEX")]
        root: String,
        #[arg(long, value_name = "FILE")]
        state: std::path::PathBuf,
    },
    /// Generate and verify a non-membership witness (§5.3 classical
    /// stand-in): the attempted opening must not reach the root, and the
    /// element must not be tombstoned.
    VerifyNonMembership {
        #[arg(long, value_name = "HEX")]
        element: String,
        #[arg(long, value_name = "FILE")]
        state: std::path::PathBuf,
    },
}

/// Local replica state (canonical JSON: lower-case hex elements).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AccumulatorState {
    /// Currently accumulated elements, in insertion order.
    pub elements: Vec<String>,
    /// Tombstones: elements that were once accumulated and removed (§4.5).
    pub tombstones: Vec<String>,
}

impl AccumulatorState {
    /// Rebuild the core accumulator: insert the current elements in order,
    /// then add+remove each tombstone so removal semantics are reproduced.
    pub fn rebuild(&self) -> Result<MerkleAccumulator> {
        let mut acc = MerkleAccumulator::new();
        for e in &self.elements {
            let bytes = super::parse_hex32(e, "accumulator element")?;
            acc.add(&bytes)?;
        }
        for t in &self.tombstones {
            let bytes = super::parse_hex32(t, "tombstone element")?;
            acc.add(&bytes)?;
            acc.remove(&bytes)?;
        }
        Ok(acc)
    }
}

pub fn run(args: &AccumulatorArgs, _ctx: &Ctx) -> Result<serde_json::Value> {
    match args {
        AccumulatorArgs::Add { element, state } => {
            let bytes = super::parse_hex32(element, "element")?;
            let mut st = load_state(Some(state))?;
            let mut acc = st.rebuild()?;
            if acc.contains(&bytes) {
                // §3.5: "re-adding an accumulated element is a no-op".
                return Ok(serde_json::json!({
                    "added": false,
                    "root": hex::encode(acc.root()),
                }));
            }
            let root = acc.add(&bytes)?;
            st.elements.push(hex::encode(bytes));
            save_state(state, &st)?;
            Ok(serde_json::json!({
                "added": true,
                "root": hex::encode(root),
            }))
        }
        AccumulatorArgs::Remove { element, state } => {
            let bytes = super::parse_hex32(element, "element")?;
            let mut st = load_state(Some(state))?;
            let mut acc = st.rebuild()?;
            // Fails with KeyError (exit 2) if not currently accumulated,
            // and records the §4.5 tombstone inside the core accumulator.
            let root = acc.remove(&bytes)?;
            let hexel = hex::encode(bytes);
            st.elements.retain(|e| *e != hexel);
            if !st.tombstones.contains(&hexel) {
                st.tombstones.push(hexel);
            }
            save_state(state, &st)?;
            Ok(serde_json::json!({
                "removed": true,
                "root": hex::encode(root),
            }))
        }
        AccumulatorArgs::Root { state } => {
            let st = load_state(state.as_ref())?;
            let acc = st.rebuild()?;
            Ok(serde_json::json!({
                "root": hex::encode(acc.root()),
                "size": acc.len(),
            }))
        }
        AccumulatorArgs::VerifyMembership {
            element,
            root,
            state,
        } => {
            let bytes = super::parse_hex32(element, "element")?;
            let root_bytes = super::parse_hex32(root, "root")?;
            let st = load_state(Some(state))?;
            let acc = st.rebuild()?;
            let proof = acc.membership_proof(&bytes)?;
            // Associated check — a root-holder needs only the root (§3.5).
            let valid = MerkleAccumulator::verify_membership(&proof, &root_bytes);
            Ok(serde_json::json!({
                "element": hex::encode(bytes),
                "valid": valid,
            }))
        }
        AccumulatorArgs::VerifyNonMembership { element, state } => {
            let bytes = super::parse_hex32(element, "element")?;
            let st = load_state(Some(state))?;
            let acc = st.rebuild()?;
            let proof = acc.non_membership_proof(&bytes);
            let valid = MerkleAccumulator::verify_non_membership(&proof);
            Ok(serde_json::json!({
                "element": hex::encode(bytes),
                "valid": valid,
            }))
        }
    }
}

fn load_state(path: Option<&std::path::PathBuf>) -> Result<AccumulatorState> {
    let Some(path) = path else {
        return Ok(AccumulatorState::default());
    };
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s)
            .map_err(|e| ErebusIdError::Usage(format!("accumulator state: {e}"))),
        Err(_) if !path.as_path().exists() => Ok(AccumulatorState::default()),
        Err(e) => Err(ErebusIdError::Internal(format!(
            "cannot read {}: {e}",
            path.display()
        ))),
    }
}

fn save_state(path: &std::path::Path, state: &AccumulatorState) -> Result<()> {
    let json = serde_json::to_string_pretty(state).map_err(super::internal)?;
    std::fs::write(path, json)
        .map_err(|e| ErebusIdError::Internal(format!("cannot write {}: {e}", path.display())))
}
