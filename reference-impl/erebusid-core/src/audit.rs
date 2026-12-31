//! §6.2 item 3 — random audits: any live identity may be challenged to
//! re-prove liveness — a fresh uniqueness proof for a random context.
//! Failure moves the identity to **pending** and **slashes its attestors**
//! (§6.3).
//!
//! The random context follows Appendix A.2's example format:
//! `erebus:audit:liveness-<year>` (e.g. `erebus:audit:liveness-2026`), a
//! fresh per-audit context, so the derived nullifier is unlinkable to every
//! other context of the same identity (§3.3).
//!
//! **Honest scope.** The production liveness proof is the uniqueness ZK
//! proof (uniqueness circuit; no ceremony yet, §9.5). This module implements
//! the *out-of-circuit reference evaluation* of exactly that check (the
//! same discipline as `keys::age_eligible` for the age circuit): re-derive
//! the nullifier for the random context, bind it to the challenged subject
//! key, and check **registry non-membership** — then record it. Failure
//! produces [`AuditOutcome::Slashed`]: the subject is marked pending and
//! its direct attestors are soft-slashed (§6.3, first offense — marginal
//! weight halved network-wide via [`crate::wot::SlashingState::soft_slash`]).

use std::collections::BTreeSet;

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{ErebusIdError, Result};
use crate::nullifier::{nullifier, NullifierRegistry};
use crate::wot::{AttestationGraph, SlashingState};

/// Appendix A.2 — the random-audit context format:
/// `erebus:audit:liveness-<year>`.
pub const AUDIT_CTX_PREFIX: &str = "erebus:audit:liveness-";

/// §6.2.3 — a liveness challenge for a random context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivenessChallenge {
    /// The challenged identity's master public key.
    pub subject_pk: [u8; 32],
    /// The random context, format `erebus:audit:liveness-<year>` (A.2).
    pub random_ctx: String,
    /// Unix timestamp the challenge was issued.
    pub issued_at: u64,
}

impl LivenessChallenge {
    /// Issue a challenge for `year` (context per Appendix A.2).
    pub fn new(subject_pk: [u8; 32], year: u32, issued_at: u64) -> LivenessChallenge {
        LivenessChallenge {
            subject_pk,
            random_ctx: Self::ctx_for_year(year),
            issued_at,
        }
    }

    /// The A.2 context string for a year:
    /// `erebus:audit:liveness-<year>`.
    pub fn ctx_for_year(year: u32) -> String {
        format!("{AUDIT_CTX_PREFIX}{year}")
    }

    /// The context must be well-formed: the A.2 prefix followed by a
    /// non-negative year. A malformed challenge is a caller error, not a
    /// liveness failure.
    pub fn validate(&self) -> Result<()> {
        let year = self
            .random_ctx
            .strip_prefix(AUDIT_CTX_PREFIX)
            .ok_or_else(|| {
                ErebusIdError::Usage(format!(
                    "audit: random_ctx must be `{AUDIT_CTX_PREFIX}<year>` (A.2), got {:?}",
                    self.random_ctx
                ))
            })?;
        if year.is_empty() || !year.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErebusIdError::Usage(format!(
                "audit: random_ctx year must be numeric, got {year:?}"
            )));
        }
        Ok(())
    }
}

/// The identity's answer to a challenge: a fresh nullifier for the random
/// context (the out-of-circuit reference evaluation of the uniqueness
/// proof — see the module docs for the honest scope).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivenessResponse {
    /// The challenged subject key (echoed).
    pub subject_pk: [u8; 32],
    /// The challenged random context (echoed).
    pub random_ctx: String,
    /// The fresh nullifier for the random context.
    pub nullifier: [u8; 32],
    /// The subject's master seed — used only here to re-derive the nullifier
    /// and the subject key, out-of-circuit. In production the uniqueness
    /// circuit proves the same statement without revealing it (§9.5: no
    /// ceremony yet).
    pub sk_master: [u8; 32],
}

impl LivenessResponse {
    /// Produce the response for a challenge (holder side).
    pub fn respond(
        challenge: &LivenessChallenge,
        sk_master: &[u8; 32],
    ) -> Result<LivenessResponse> {
        challenge.validate()?;
        Ok(LivenessResponse {
            subject_pk: challenge.subject_pk,
            random_ctx: challenge.random_ctx.clone(),
            nullifier: nullifier(sk_master, &challenge.random_ctx),
            sk_master: *sk_master,
        })
    }
}

/// The outcome of a random audit (§6.2.3 / §6.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AuditOutcome {
    /// The identity re-proved liveness: the nullifier was fresh and the
    /// registry non-membership check passed; the nullifier is now recorded.
    Live {
        /// The fresh nullifier presented.
        nullifier: [u8; 32],
        /// Its sequence number in the registry.
        record_seq: u64,
    },
    /// The liveness proof failed (§6.2.3): the identity moves to **pending**
    /// and its direct attestors are **soft-slashed** (§6.3 — marginal trust
    /// halved network-wide, first offense).
    Slashed {
        /// Why the audit failed.
        reason: String,
        /// The subject was moved to pending.
        subject_pending: bool,
        /// The attestors soft-slashed (hex in JSON).
        attestors_soft_slashed: Vec<[u8; 32]>,
    },
}

/// Bookkeeping of the audit subsystem: identities currently in the
/// **pending** state (§6.2.3 "failure moves the identity to pending").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLedger {
    /// Identities pending re-verification.
    pub pending: BTreeSet<[u8; 32]>,
}

impl AuditLedger {
    pub fn is_pending(&self, pk: &[u8; 32]) -> bool {
        self.pending.contains(pk)
    }

    /// §6.2.3 — move an identity to pending.
    pub fn mark_pending(&mut self, pk: &[u8; 32]) {
        self.pending.insert(*pk);
    }
}

/// §6.2.3 — verify a liveness response against a challenge:
///
/// 1. the response is bound to *this* challenge (same subject key and
///    random context — a stale or wrong-context answer is a failed audit);
/// 2. the nullifier re-derives from `sk_master` and the Ed25519 subject key
///    re-derives from the same seed;
/// 3. registry **non-membership** (§7.3: a fresh uniqueness proof — a
///    replayed nullifier is not fresh);
/// 4. on success the nullifier is recorded in the registry.
///
/// On any failure → [`AuditOutcome::Slashed`]: the subject is marked
/// pending and each direct attestor of the subject is soft-slashed via
/// [`SlashingState::soft_slash`] (§6.3). The caller persists the slashing
/// state and the ledger.
pub fn verify_liveness_response(
    challenge: &LivenessChallenge,
    response: &LivenessResponse,
    registry: &mut NullifierRegistry,
    graph: &AttestationGraph,
    slashing: &mut SlashingState,
    ledger: &mut AuditLedger,
) -> Result<AuditOutcome> {
    challenge.validate()?;

    // Failure path (§6.3): pending + soft-slash of the direct attestors.
    let mut fail = |reason: String| -> AuditOutcome {
        ledger.mark_pending(&challenge.subject_pk);
        let attestors: Vec<[u8; 32]> = graph.attestors_of(&challenge.subject_pk);
        for a in &attestors {
            slashing.soft_slash(a);
        }
        AuditOutcome::Slashed {
            reason,
            subject_pending: true,
            attestors_soft_slashed: attestors,
        }
    };

    // 1. The response must answer *this* challenge — a stale or
    //    wrong-context answer fails the audit (§6.2.3).
    if response.random_ctx != challenge.random_ctx {
        return Ok(fail(format!(
            "response bound to a different context ({:?} ≠ {:?}) — stale or wrong audit",
            response.random_ctx, challenge.random_ctx
        )));
    }
    if response.subject_pk != challenge.subject_pk {
        return Ok(fail(
            "response answers for a different subject key than the challenged one".to_string(),
        ));
    }

    // 2. Re-derivation (out-of-circuit reference evaluation). `sk_master`
    //    is the 32-byte Ed25519 *seed* (§3.6 / Algorithm 4.1): the master
    //    public key derives from it exactly as RFC 8032 specifies —
    //    `pk = Ed25519_public(sk)` — via the SigningKey, never by reading
    //    the seed itself as a compressed curve point.
    let vk = VerifyingKey::from(&SigningKey::from_bytes(&response.sk_master));
    if vk.to_bytes() != response.subject_pk {
        return Ok(fail(
            "re-derived master public key does not match the challenged subject".to_string(),
        ));
    }
    let rederived = nullifier(&response.sk_master, &challenge.random_ctx);
    if rederived != response.nullifier {
        return Ok(fail("nullifier re-derivation mismatch".to_string()));
    }

    // 3. Registry non-membership — the proof must be *fresh* (§6.2.3, §7.3).
    if registry.seen(&challenge.random_ctx, &rederived) {
        return Ok(fail(
            "nullifier already seen in the audit context — not a fresh uniqueness proof"
                .to_string(),
        ));
    }

    // 4. Record the fresh presentation (§7.3 append-only registry). No
    //    accumulator snapshot is anchored by the audit path itself; the
    //    root field carries the zero sentinel.
    let rec = registry.record(&challenge.random_ctx, rederived, [0u8; 32])?;
    Ok(AuditOutcome::Live {
        nullifier: rederived,
        record_seq: rec.seq,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::MasterKey;
    use crate::wot::Attestation;

    fn sk(b: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = b;
        s[31] = b;
        s
    }

    fn mk(b: u8) -> MasterKey {
        MasterKey::from_seed(&sk(b))
    }

    /// Vectors A.2 — the audit context family and its golden nullifier for
    /// the published master key (`erebus:audit:liveness-2026`).
    #[test]
    fn audit_context_matches_golden_vector() {
        let golden =
            hex::decode("ed6fa4dcfe787a244fb568a86214be72a1bb966b7ca90b8fccb63b5eeb24c634")
                .unwrap();
        let mut gsk = [0u8; 32];
        gsk.copy_from_slice(&golden);
        assert_eq!(
            hex::encode(nullifier(&gsk, "erebus:audit:liveness-2026")),
            "74127e155e7525771221497bc1e41773f5ff57bfd556cffdef263f394836f7a6"
        );
        assert_eq!(
            LivenessChallenge::ctx_for_year(2026),
            "erebus:audit:liveness-2026"
        );
    }

    /// §6.2.3 — a correct, fresh nullifier passes: outcome `Live`, the
    /// nullifier is recorded, nothing is slashed.
    #[test]
    fn correct_nullifier_passes() {
        let subject = mk(0x61);
        let challenge = LivenessChallenge::new(subject.pk(), 2026, 1_800_000_000);
        let response = LivenessResponse::respond(&challenge, &subject.seed()).unwrap();

        let mut registry = NullifierRegistry::new();
        let graph = AttestationGraph::new();
        let mut slashing = SlashingState::default();
        let mut ledger = AuditLedger::default();

        let outcome = verify_liveness_response(
            &challenge,
            &response,
            &mut registry,
            &graph,
            &mut slashing,
            &mut ledger,
        )
        .unwrap();
        match &outcome {
            AuditOutcome::Live {
                nullifier,
                record_seq,
            } => {
                assert_eq!(*nullifier, response.nullifier);
                assert_eq!(*record_seq, 0);
            }
            other => panic!("expected Live, got {other:?}"),
        }
        assert_eq!(registry.len(), 1);
        assert!(!ledger.is_pending(&subject.pk()));
        assert!(slashing.soft_slashed.is_empty());
    }

    /// §6.2.3 / §6.3 — a stale (wrong-context) answer fails the audit →
    /// `Slashed`: the subject is marked pending and its direct attestors
    /// are soft-slashed (marginal weight halved, §6.3).
    #[test]
    fn wrong_context_fails_and_slashes_attestors() {
        let subject = mk(0x62);
        let attestor = mk(0x63);
        let mut graph = AttestationGraph::new();
        graph
            .add_attestation(Attestation {
                attestor: attestor.pk(),
                candidate: subject.pk(),
                nonce: [0u8; 32],
            })
            .unwrap();

        let challenge = LivenessChallenge::new(subject.pk(), 2026, 1_800_000_000);
        // The subject answers the 2025 audit against the 2026 challenge —
        // a stale response.
        let stale_challenge = LivenessChallenge::new(subject.pk(), 2025, 1_700_000_000);
        let stale_response = LivenessResponse::respond(&stale_challenge, &subject.seed()).unwrap();

        let mut registry = NullifierRegistry::new();
        let mut slashing = SlashingState::default();
        let mut ledger = AuditLedger::default();

        let outcome = verify_liveness_response(
            &challenge,
            &stale_response,
            &mut registry,
            &graph,
            &mut slashing,
            &mut ledger,
        )
        .unwrap();
        match &outcome {
            AuditOutcome::Slashed {
                reason,
                subject_pending,
                attestors_soft_slashed,
            } => {
                assert!(reason.contains("different context"));
                assert!(subject_pending);
                assert_eq!(*attestors_soft_slashed, vec![attestor.pk()]);
            }
            other => panic!("expected Slashed, got {other:?}"),
        }
        assert!(ledger.is_pending(&subject.pk()));
        assert!(slashing.is_soft_slashed(&attestor.pk()));
        // §6.3 — the soft slash halves the attestor's marginal contribution.
        // `verify_liveness_response` keeps the slashing state external (the
        // graph is read-only to the auditor); applying the returned state to
        // the graph is the registry's persistence step, exactly as §6.3
        // prescribes ("marginal trust halved network-wide").
        let mut slashed_graph = graph.clone();
        slashed_graph.apply_slashing_state(&slashing);
        assert!((slashed_graph.cluster_discount(&attestor.pk()) - 0.5).abs() < 1e-9);
        // The un-slashed graph still shows full discount.
        assert!((graph.cluster_discount(&attestor.pk()) - 1.0).abs() < 1e-9);
        // Nothing was recorded: a failed audit is not a fresh presentation.
        assert_eq!(registry.len(), 0);
    }

    /// §6.2.3 — a replayed nullifier is not a fresh uniqueness proof →
    /// `Slashed`.
    #[test]
    fn replayed_nullifier_slashes() {
        let subject = mk(0x64);
        let challenge = LivenessChallenge::new(subject.pk(), 2027, 1_800_000_000);
        let response = LivenessResponse::respond(&challenge, &subject.seed()).unwrap();

        let mut registry = NullifierRegistry::new();
        let graph = AttestationGraph::new();
        let mut slashing = SlashingState::default();
        let mut ledger = AuditLedger::default();

        // First audit passes and records the nullifier.
        let first = verify_liveness_response(
            &challenge,
            &response,
            &mut registry,
            &graph,
            &mut slashing,
            &mut ledger,
        )
        .unwrap();
        assert!(matches!(first, AuditOutcome::Live { .. }));

        // The same response replayed for a fresh challenge of the same
        // context is not fresh — Slashed.
        let outcome = verify_liveness_response(
            &challenge,
            &response,
            &mut registry,
            &graph,
            &mut slashing,
            &mut ledger,
        )
        .unwrap();
        assert!(matches!(outcome, AuditOutcome::Slashed { .. }));
        assert!(ledger.is_pending(&subject.pk()));
    }
}
