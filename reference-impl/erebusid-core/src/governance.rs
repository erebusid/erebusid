//! §8 — Governance of Darkness: signaling, tallies, and EIPs.
//!
//! §8.1: "ErebusID has no foundation, no company, no token, no CEO, and no
//! benevolent dictator." Protocol evolution happens through signed signals
//! from live identities, tallied against the web-of-trust weight `W(v)`
//! (§6.1, imported from [`crate::wot`]).
//!
//! §8.2: signaling is done with **context keys** (§3.6), so participation in
//! governance never de-anonymizes a voter. A signal is an Ed25519 signature
//! (under the voter's per-epoch governance context key) over
//! `epoch_be64 ‖ class_tag ‖ approve`.
//!
//! §8.3 activation rules (implemented exactly):
//! - **Parameter soft-fork**: ≥ 2/3 of measured live identity weight.
//! - **Cryptographic hard-fork**: ≥ 2/3 **and** a security write-up hash and
//!   a reproducible test-vector manifest hash carried in the signal
//!   ([`SignalClass::CryptographicHardFork`]). Backward compatibility is
//!   mandatory — old proofs remain verifiable forever.
//! - **Constitutional change**: ≥ 3/4 **and** two consecutive epochs of
//!   signaling ([`GovernanceLedger`]), making impulsive capture structurally
//!   impossible.
//!
//! **Honest note (§8.2):** Sybil-weight is the attack surface of this whole
//! mechanism — a captured graph can vote itself anything. §6 (weight decay,
//! cluster discount, slashing) is the defense, not governance arithmetic.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::constants::{
    GOV_CONSTITUTIONAL_THRESHOLD, GOV_HARD_FORK_THRESHOLD, GOV_PARAM_THRESHOLD, TAG_GOVERNANCE,
};
use crate::error::{ErebusIdError, Result};
use crate::keys::verify_ed25519;
use crate::wot::AttestationGraph;

// ---------------------------------------------------------------------------
// Signal classes (§8.2 activation classes)
// ---------------------------------------------------------------------------

/// The class of a governance signal (§8.2). Every class names the EIP it
/// signals; the hard-fork class additionally carries the mandatory
/// artifacts (security write-up hash + reproducible test-vector manifest
/// hash, §8.3 "requires support as above *plus* a security write-up and
/// reproducible test vectors").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalClass {
    /// Constants, thresholds, decay rates (§8.2 "Parameter soft-fork").
    ParameterSoftFork {
        /// The EIP this signal refers to, e.g. `"EIP-7"`.
        eip: String,
    },
    /// New primitives, new circuits (§8.2 "Cryptographic hard-fork").
    /// The two hashes are the mandatory artifacts of §8.3.
    CryptographicHardFork {
        eip: String,
        /// Hash of the security write-up (§8.3).
        write_up_hash: [u8; 32],
        /// Hash of the reproducible test-vector manifest (§8.3).
        test_vector_manifest_hash: [u8; 32],
    },
    /// Modifications to the governance section itself (§8.2
    /// "Constitutional change"); requires two consecutive epochs.
    ConstitutionalChange { eip: String },
}

impl SignalClass {
    /// One-byte discriminant used inside the signed `class_tag`.
    pub fn tag_byte(&self) -> u8 {
        match self {
            SignalClass::ParameterSoftFork { .. } => 0x01,
            SignalClass::CryptographicHardFork { .. } => 0x02,
            SignalClass::ConstitutionalChange { .. } => 0x03,
        }
    }

    /// The EIP id this signal refers to.
    pub fn eip(&self) -> &str {
        match self {
            SignalClass::ParameterSoftFork { eip } => eip,
            SignalClass::CryptographicHardFork { eip, .. } => eip,
            SignalClass::ConstitutionalChange { eip } => eip,
        }
    }

    /// Human-readable class name (also the `Tally` JSON label).
    pub fn name(&self) -> &'static str {
        match self {
            SignalClass::ParameterSoftFork { .. } => "parameter-soft-fork",
            SignalClass::CryptographicHardFork { .. } => "cryptographic-hard-fork",
            SignalClass::ConstitutionalChange { .. } => "constitutional-change",
        }
    }

    /// The §8.3 weight threshold for this class.
    pub fn threshold(&self) -> f64 {
        match self {
            SignalClass::ParameterSoftFork { .. } => GOV_PARAM_THRESHOLD,
            SignalClass::CryptographicHardFork { .. } => GOV_HARD_FORK_THRESHOLD,
            SignalClass::ConstitutionalChange { .. } => GOV_CONSTITUTIONAL_THRESHOLD,
        }
    }

    /// §8.3 hard-fork artifact check: the write-up and test-vector manifest
    /// hashes must be present *and* non-zero (an all-zero hash carries no
    /// artifact). Parameter/constitutional signals have no extra artifacts.
    pub fn hard_fork_artifacts_present(&self) -> bool {
        match self {
            SignalClass::ParameterSoftFork { .. } | SignalClass::ConstitutionalChange { .. } => {
                true
            }
            SignalClass::CryptographicHardFork {
                write_up_hash,
                test_vector_manifest_hash,
                ..
            } => {
                write_up_hash.iter().any(|&b| b != 0)
                    && test_vector_manifest_hash.iter().any(|&b| b != 0)
            }
        }
    }

    /// The signed `class_tag` (§8.2): discriminant byte ‖ EIP id (UTF-8),
    /// plus the hard-fork artifact hashes so a signal is bound to exactly
    /// one proposal and its exact artifacts.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.tag_byte()];
        out.extend_from_slice(self.eip().as_bytes());
        if let SignalClass::CryptographicHardFork {
            write_up_hash,
            test_vector_manifest_hash,
            ..
        } = self
        {
            out.extend_from_slice(write_up_hash);
            out.extend_from_slice(test_vector_manifest_hash);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Governance signals (§8.2)
// ---------------------------------------------------------------------------

/// One signed governance signal (§8.2): an Ed25519 signature under the
/// voter's governance **context key** (§3.6 — signaling never
/// de-anonymizes a voter) over `epoch_be64 ‖ class_tag ‖ approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceSignal {
    /// The Ed25519 public key of the voter's governance context key.
    pub voter_pk: [u8; 32],
    /// The signaling epoch (§8.2 "over a fixed epoch").
    pub epoch: u64,
    /// What is being signaled (§8.2 activation classes).
    pub class: SignalClass,
    /// `true` = approve, `false` = reject.
    pub approve: bool,
    /// Ed25519 signature over [`governance_message`] (hex in JSON).
    #[serde(with = "crate::serde_hex64")]
    pub sigma: [u8; 64],
}

/// The signed message of a governance signal:
/// `epoch_be64 ‖ class_tag ‖ approve_byte` (§8.2), domain-separated with
/// [`TAG_GOVERNANCE`].
pub fn governance_message(epoch: u64, class: &SignalClass, approve: bool) -> Vec<u8> {
    let mut msg = Vec::with_capacity(8 + 1 + class.encode().len() + TAG_GOVERNANCE.len());
    msg.extend_from_slice(TAG_GOVERNANCE);
    msg.extend_from_slice(&epoch.to_be_bytes());
    msg.extend_from_slice(&class.encode());
    msg.push(if approve { 1 } else { 0 });
    msg
}

/// Sign a governance signal with a **context key** (§8.2: signaling is done
/// with context keys). `sk_ctx` is the 32-byte Ed25519 seed of the context
/// key (e.g. `context_key(sk_master, "erebus:governance")`).
pub fn sign_signal(
    sk_ctx: &[u8; 32],
    epoch: u64,
    class: SignalClass,
    approve: bool,
) -> GovernanceSignal {
    use ed25519_dalek::{Signer, SigningKey};
    let signing = SigningKey::from_bytes(sk_ctx);
    let voter_pk = signing.verifying_key().to_bytes();
    let sigma = signing
        .sign(&governance_message(epoch, &class, approve))
        .to_bytes();
    GovernanceSignal {
        voter_pk,
        epoch,
        class,
        approve,
        sigma,
    }
}

/// Verify one signal's Ed25519 signature (§8.2). A signal with a bad sigma
/// is rejected — it never enters a tally or the epoch ledger.
pub fn verify_signal(signal: &GovernanceSignal) -> bool {
    verify_ed25519(
        &signal.voter_pk,
        &governance_message(signal.epoch, &signal.class, signal.approve),
        &signal.sigma,
    )
}

// ---------------------------------------------------------------------------
// Epoch ledger — two consecutive epochs (§8.3 constitutional rule)
// ---------------------------------------------------------------------------

/// Per-epoch record of *verified approving* voters (§8.3: "two consecutive
/// epochs of signaling"). Only signals whose signature verified are
/// recorded here.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GovernanceLedger {
    /// epoch → set of approving voter keys.
    pub epochs: BTreeMap<u64, BTreeSet<[u8; 32]>>,
}

impl GovernanceLedger {
    pub fn new() -> GovernanceLedger {
        GovernanceLedger::default()
    }

    /// Verify and record one signal. A bad sigma is rejected with
    /// [`ErebusIdError::ProofFailure`]; a valid *approval* is added to the
    /// epoch's approval set (rejections are not tracked in the ledger).
    pub fn record(&mut self, signal: &GovernanceSignal) -> Result<bool> {
        if !verify_signal(signal) {
            return Err(ErebusIdError::ProofFailure(
                "governance: signal signature verification failed (§8.2)".to_string(),
            ));
        }
        if signal.approve {
            self.epochs
                .entry(signal.epoch)
                .or_default()
                .insert(signal.voter_pk);
            return Ok(true);
        }
        Ok(false)
    }

    /// The verified approving-voter set of `epoch` (empty if none).
    pub fn approval_set(&self, epoch: u64) -> BTreeSet<[u8; 32]> {
        self.epochs.get(&epoch).cloned().unwrap_or_default()
    }

    /// §8.3 — did `epoch` *and* `epoch - 1` both see signaling (non-empty
    /// approval sets)? The weight thresholds themselves are checked by
    /// [`tally_with_ledger`].
    pub fn has_two_consecutive_epochs(&self, epoch: u64) -> bool {
        if epoch == 0 {
            return false;
        }
        !self.approval_set(epoch).is_empty() && !self.approval_set(epoch - 1).is_empty()
    }
}

// ---------------------------------------------------------------------------
// Tally (§8.3)
// ---------------------------------------------------------------------------

/// The result of tallying governance signals over the live web of trust.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tally {
    /// Class name (`parameter-soft-fork` | `cryptographic-hard-fork` |
    /// `constitutional-change`).
    pub class: String,
    /// The EIP the signals refer to.
    pub eip: String,
    /// The signaling epoch.
    pub epoch: u64,
    /// Total measured live identity weight Σ W(v) over the graph (§6.1).
    pub total_live_weight: f64,
    /// Σ W(voter) over verified approving voters.
    pub approval_weight: f64,
    /// `approval_weight / total_live_weight`.
    pub approval_ratio: f64,
    /// The §8.3 threshold for this class (2/3, 2/3, 3/4).
    pub required_threshold: f64,
    /// Verified approving voter keys.
    pub approvals: BTreeSet<[u8; 32]>,
    /// Verified rejecting voter keys.
    pub rejections: BTreeSet<[u8; 32]>,
    /// Signals whose signature failed verification (excluded).
    pub invalid_signatures: usize,
    /// Constitutional rule only: two consecutive epochs signaled (§8.3).
    pub consecutive_epochs_satisfied: bool,
    /// Final §8.3 activation decision.
    pub activated: bool,
}

/// Tally one epoch's signals against the live graph (§8.3). For a
/// constitutional change this checks the weight threshold only — pass the
/// [`GovernanceLedger`] to [`tally_with_ledger`] for the two-epoch rule.
pub fn tally(signals: &[GovernanceSignal], graph: &AttestationGraph) -> Result<Tally> {
    tally_with_ledger(signals, None, graph)
}

/// [`tally`] with the constitutional two-consecutive-epochs ledger (§8.3).
pub fn tally_with_ledger(
    signals: &[GovernanceSignal],
    ledger: Option<&GovernanceLedger>,
    graph: &AttestationGraph,
) -> Result<Tally> {
    if signals.is_empty() {
        return Err(ErebusIdError::Usage(
            "governance: no signals to tally".to_string(),
        ));
    }
    // All signals in one tally must refer to the same proposal, class and
    // epoch — a mixed batch is a caller error.
    let (class, epoch) = (&signals[0].class, signals[0].epoch);
    for s in signals {
        if s.class != *class || s.epoch != epoch {
            return Err(ErebusIdError::Usage(
                "governance: mixed classes/EIPs/epochs in one tally — tally one proposal per epoch"
                    .to_string(),
            ));
        }
    }

    let mut approvals = BTreeSet::new();
    let mut rejections = BTreeSet::new();
    let mut invalid_signatures = 0usize;
    for s in signals {
        if !verify_signal(s) {
            invalid_signatures += 1;
            continue;
        }
        if s.approve {
            approvals.insert(s.voter_pk);
        } else {
            rejections.insert(s.voter_pk);
        }
    }

    // Total live weight: Σ W(v) over every node of the graph (§6.1; weights
    // are computed from public data only, so any node can audit this).
    let total_live_weight: f64 = graph.nodes().iter().map(|v| graph.weight(v)).sum();
    let approval_weight: f64 = approvals.iter().map(|v| graph.weight(v)).sum();
    let approval_ratio = if total_live_weight > 0.0 {
        approval_weight / total_live_weight
    } else {
        0.0
    };
    let threshold = class.threshold();
    let consecutive_epochs_satisfied = ledger
        .map(|l| l.has_two_consecutive_epochs(epoch))
        .unwrap_or(false);

    // §8.3 activation rules, exactly.
    let activated = match class {
        SignalClass::ParameterSoftFork { .. } => approval_ratio >= GOV_PARAM_THRESHOLD,
        SignalClass::CryptographicHardFork { .. } => {
            approval_ratio >= GOV_HARD_FORK_THRESHOLD && class.hard_fork_artifacts_present()
        }
        SignalClass::ConstitutionalChange { .. } => {
            approval_ratio >= GOV_CONSTITUTIONAL_THRESHOLD && consecutive_epochs_satisfied
        }
    };

    Ok(Tally {
        class: class.name().to_string(),
        eip: class.eip().to_string(),
        epoch,
        total_live_weight,
        approval_weight,
        approval_ratio,
        required_threshold: threshold,
        approvals,
        rejections,
        invalid_signatures,
        consecutive_epochs_satisfied,
        activated,
    })
}

// ---------------------------------------------------------------------------
// EIPs (§8.2)
// ---------------------------------------------------------------------------

/// An ErebusID Improvement Proposal (§8.2): "any person (identified by key,
/// not by name) publishes an EIP as a markdown document in the proposal
/// repository."
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eip {
    /// `"EIP-<n>"`.
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Activation class (§8.2.3).
    pub class: EipClass,
    /// Lifecycle status (§8.2 steps 1–3).
    pub status: EipStatus,
    /// Unix timestamp the review window opened (§8.2 step 2).
    pub review_opened_at: Option<u64>,
}

/// The activation class of an EIP (§8.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EipClass {
    /// Constants, thresholds, decay rates.
    ParameterSoftFork,
    /// New primitives, new circuits (+ write-up and test vectors).
    CryptographicHardFork,
    /// Modifications to §8 itself (3/4 + two epochs).
    ConstitutionalChange,
}

impl EipClass {
    pub fn name(&self) -> &'static str {
        match self {
            EipClass::ParameterSoftFork => "parameter-soft-fork",
            EipClass::CryptographicHardFork => "cryptographic-hard-fork",
            EipClass::ConstitutionalChange => "constitutional-change",
        }
    }

    /// Map from a signal's class (same classification, §8.2.3).
    pub fn from_signal_class(class: &SignalClass) -> EipClass {
        match class {
            SignalClass::ParameterSoftFork { .. } => EipClass::ParameterSoftFork,
            SignalClass::CryptographicHardFork { .. } => EipClass::CryptographicHardFork,
            SignalClass::ConstitutionalChange { .. } => EipClass::ConstitutionalChange,
        }
    }
}

/// The EIP lifecycle (§8.2): `Draft → Review → (Activation | Rejected)`,
/// with a review window of at least [`crate::constants::EIP_REVIEW_WINDOW_DAYS`] days.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EipStatus {
    /// §8.2 step 1 — published draft.
    Draft,
    /// §8.2 step 2 — discussion window open (≥ 90 days).
    Review,
    /// §8.2 step 3 — activated per the §8.3 rules of its class.
    Activated,
    /// Objections won on the merits.
    Rejected,
}

impl Eip {
    /// A fresh proposal in the `Draft` state (§8.2 step 1).
    pub fn new(id: impl Into<String>, title: impl Into<String>, class: EipClass) -> Eip {
        Eip {
            id: id.into(),
            title: title.into(),
            class,
            status: EipStatus::Draft,
            review_opened_at: None,
        }
    }

    /// §8.2 step 2 — open the review window (`Draft → Review`). The window
    /// is "a discussion window (minimum 90 days)" (`crate::constants::EIP_REVIEW_WINDOW_DAYS`).
    pub fn open_review(&mut self, now: u64) -> Result<()> {
        if self.status != EipStatus::Draft {
            return Err(ErebusIdError::Usage(format!(
                "EIP {}: review can only open from Draft (current status {:?})",
                self.id, self.status
            )));
        }
        self.status = EipStatus::Review;
        self.review_opened_at = Some(now);
        Ok(())
    }

    /// Has the 90-day review window elapsed by `now`?
    pub fn review_window_elapsed(&self, now: u64) -> bool {
        let secs =
            crate::constants::EIP_REVIEW_WINDOW_DAYS * crate::constants::SECONDS_PER_YEAR / 365;
        match self.review_opened_at {
            Some(opened) => now.saturating_sub(opened) >= secs,
            None => false,
        }
    }

    /// §8.2 step 3 — activate (`Review → Activated`). Only allowed once the
    /// review window has elapsed; whether the §8.3 *weight* thresholds were
    /// met is the caller's [`tally`] decision.
    pub fn activate(&mut self, now: u64) -> Result<()> {
        if self.status != EipStatus::Review {
            return Err(ErebusIdError::Usage(format!(
                "EIP {}: activation requires the Review state (current status {:?})",
                self.id, self.status
            )));
        }
        if !self.review_window_elapsed(now) {
            return Err(ErebusIdError::Usage(format!(
                "EIP {}: review window of 90 days not elapsed (§8.2)",
                self.id
            )));
        }
        self.status = EipStatus::Activated;
        Ok(())
    }

    /// §8.2 step 3 — reject (`Review → Rejected`).
    pub fn reject(&mut self) -> Result<()> {
        if self.status != EipStatus::Review {
            return Err(ErebusIdError::Usage(format!(
                "EIP {}: rejection requires the Review state (current status {:?})",
                self.id, self.status
            )));
        }
        self.status = EipStatus::Rejected;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    /// A context key for tests: deterministic Ed25519 signing key whose
    /// public key is registered as a graph node.
    fn ctx_key(seed_byte: u8) -> ([u8; 32], [u8; 32]) {
        let mut sk = [0u8; 32];
        sk[0] = seed_byte;
        sk[31] = seed_byte;
        let pk = SigningKey::from_bytes(&sk).verifying_key().to_bytes();
        (sk, pk)
    }

    fn graph_with(
        voters: &[[u8; 32]],
        extra_edge_attestor: &[u8; 32],
        extra_edge_candidate: &[u8; 32],
    ) -> AttestationGraph {
        let mut g = AttestationGraph::new();
        for v in voters {
            g.add_genesis(v);
        }
        g.add_attestation(crate::wot::Attestation {
            attestor: *extra_edge_attestor,
            candidate: *extra_edge_candidate,
            nonce: [0u8; 32],
        })
        .unwrap();
        g
    }

    /// §8.3 — threshold arithmetic on a small synthetic graph: two genesis
    /// voters (W = 1 each) plus one vouched identity A (W = 0.7). Total live
    /// weight = 2.7. Approval weight 2.0 → ratio ≈ 0.7407: passes the 2/3
    /// parameter threshold, fails the 3/4 constitutional threshold.
    #[test]
    fn param_passes_constitutional_fails_at_2_of_3_weights() {
        let (sk1, pk1) = ctx_key(0x11);
        let (sk2, pk2) = ctx_key(0x22);
        let (_sk_a, pk_a) = ctx_key(0x33); // attestor seed is re-derived below
                                           // A is vouched by pk2 → W(A) = 0.7; total = 1 + 1 + 0.7 = 2.7.
        let graph = graph_with(&[pk1, pk2], &pk2, &pk_a);
        assert!((graph.weight(&pk_a) - 0.7).abs() < 1e-9);

        let class = |eip: &str| SignalClass::ParameterSoftFork {
            eip: eip.to_string(),
        };
        let sig1 = sign_signal(&sk1, 7, class("EIP-1"), true);
        let sig2 = sign_signal(&sk2, 7, class("EIP-1"), true);

        let t = tally(&[sig1.clone(), sig2.clone()], &graph).unwrap();
        assert!((t.approval_ratio - 2.0 / 2.7).abs() < 1e-9);
        assert!(
            t.activated,
            "2/3 of 2.7 ≈ 0.741 ≥ 2/3 → parameter activates"
        );

        // The same approval weight against the 3/4 constitutional threshold.
        let c_class = |eip: &str| SignalClass::ConstitutionalChange {
            eip: eip.to_string(),
        };
        let c1 = sign_signal(&sk1, 7, c_class("EIP-2"), true);
        let c2 = sign_signal(&sk2, 7, c_class("EIP-2"), true);
        let t2 = tally(&[c1, c2], &graph).unwrap();
        assert!((t2.approval_ratio - 2.0 / 2.7).abs() < 1e-9);
        assert!(
            !t2.activated,
            "0.741 < 3/4 → constitutional does not activate"
        );

        // All three voters approving → weight 2.7/2.7 = 1.0 ≥ 3/4 — but one
        // epoch of signaling (no ledger) still does not activate (§8.3).
        let e7: Vec<GovernanceSignal> = [0x11u8, 0x22, 0x33]
            .iter()
            .map(|&b| sign_signal(&ctx_key(b).0, 7, c_class("EIP-2"), true))
            .collect();
        let t3 = tally(&e7, &graph).unwrap();
        assert!((t3.approval_ratio - 1.0).abs() < 1e-9);
        assert!(!t3.activated, "one epoch of signaling is not enough (§8.3)");

        // With two consecutive epochs of signaling in the ledger, it
        // activates: ≥ 3/4 weight AND epochs e and e−1 both signaled.
        let e6: Vec<GovernanceSignal> = [0x11u8, 0x22, 0x33]
            .iter()
            .map(|&b| sign_signal(&ctx_key(b).0, 6, c_class("EIP-2"), true))
            .collect();
        let mut ledger = GovernanceLedger::new();
        for s in e7.iter().chain(e6.iter()) {
            ledger.record(s).unwrap();
        }
        let t4 = tally_with_ledger(&e7, Some(&ledger), &graph).unwrap();
        assert!(t4.consecutive_epochs_satisfied);
        assert!(t4.activated, "3/4 weight + two consecutive epochs (§8.3)");
    }

    /// §8.3 — hard-fork: 2/3 weight passes only with the write-up and
    /// test-vector manifest hashes present; zero hashes carry no artifact.
    #[test]
    fn hard_fork_requires_artifacts() {
        let (sk1, pk1) = ctx_key(0x11);
        let (sk2, pk2) = ctx_key(0x22);
        let graph = graph_with(&[pk1, pk2], &pk1, &pk1); // A = attestor itself
        let mut wu = [0u8; 32];
        wu[0] = 0xAB;
        let mut tv = [0u8; 32];
        tv[0] = 0xCD;

        let with = sign_signal(
            &sk1,
            3,
            SignalClass::CryptographicHardFork {
                eip: "EIP-3".into(),
                write_up_hash: wu,
                test_vector_manifest_hash: tv,
            },
            true,
        );
        let with2 = sign_signal(
            &sk2,
            3,
            SignalClass::CryptographicHardFork {
                eip: "EIP-3".into(),
                write_up_hash: wu,
                test_vector_manifest_hash: tv,
            },
            true,
        );
        let t = tally(&[with, with2], &graph).unwrap();
        assert!((t.approval_ratio - 1.0).abs() < 1e-9);
        assert!(t.activated, "2/3 weight + artifacts present");

        let zeroed = sign_signal(
            &sk1,
            3,
            SignalClass::CryptographicHardFork {
                eip: "EIP-3".into(),
                write_up_hash: [0u8; 32],
                test_vector_manifest_hash: tv,
            },
            true,
        );
        let zeroed2 = sign_signal(
            &sk2,
            3,
            SignalClass::CryptographicHardFork {
                eip: "EIP-3".into(),
                write_up_hash: [0u8; 32],
                test_vector_manifest_hash: tv,
            },
            true,
        );
        let t0 = tally(&[zeroed, zeroed2], &graph).unwrap();
        assert!(!t0.activated, "an all-zero write-up hash is no artifact");
    }

    /// §8.2 — signature verification: a tampered sigma is rejected and the
    /// signal never enters the tally.
    #[test]
    fn bad_sigma_rejected() {
        let (sk1, pk1) = ctx_key(0x11);
        let graph = graph_with(&[pk1], &pk1, &pk1);
        let mut sig = sign_signal(
            &sk1,
            1,
            SignalClass::ParameterSoftFork {
                eip: "EIP-4".into(),
            },
            true,
        );
        assert!(verify_signal(&sig));
        sig.sigma[0] ^= 1;
        assert!(!verify_signal(&sig));
        let t = tally(&[sig], &graph).unwrap();
        assert_eq!(t.invalid_signatures, 1);
        assert_eq!(t.approvals.len(), 0);
        assert!(!t.activated);
    }

    /// §8.2 — the signed message binds epoch, class, EIP id and the approve
    /// byte: changing any of them breaks the signature.
    #[test]
    fn message_binding() {
        let (sk, _pk) = ctx_key(0x44);
        let sig = sign_signal(
            &sk,
            9,
            SignalClass::ParameterSoftFork {
                eip: "EIP-5".into(),
            },
            true,
        );
        assert!(verify_signal(&sig));
        // Different epoch → different message → invalid.
        assert!(!verify_ed25519(
            &sig.voter_pk,
            &governance_message(10, &sig.class, true),
            &sig.sigma
        ));
        // Different class tag → invalid.
        let other = SignalClass::ConstitutionalChange {
            eip: "EIP-5".into(),
        };
        assert!(!verify_ed25519(
            &sig.voter_pk,
            &governance_message(9, &other, true),
            &sig.sigma
        ));
    }

    /// §8.2 — the EIP lifecycle Draft → Review → Activation/Rejected with
    /// the 90-day review window enforced.
    #[test]
    fn eip_lifecycle_enforces_review_window() {
        const DAY: u64 = crate::constants::SECONDS_PER_YEAR / 365;
        let mut eip = Eip::new("EIP-9", "Raise γ to 0.75", EipClass::ParameterSoftFork);
        assert_eq!(eip.status, EipStatus::Draft);
        assert!(eip.activate(0).is_err(), "cannot activate from Draft");
        eip.open_review(1_000_000).unwrap();
        assert_eq!(eip.status, EipStatus::Review);
        assert!(!eip.review_window_elapsed(1_000_000 + 89 * DAY));
        assert!(
            eip.activate(1_000_000 + 89 * DAY).is_err(),
            "window is 90 days"
        );
        assert!(eip.review_window_elapsed(1_000_000 + 90 * DAY));
        eip.activate(1_000_000 + 90 * DAY).unwrap();
        assert_eq!(eip.status, EipStatus::Activated);
    }
}
