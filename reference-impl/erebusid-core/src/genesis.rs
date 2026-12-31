//! §9 — Genesis Attestations: the roots of the trust graph and the
//! destruction of the power that created them.
//!
//! §9.1: a Genesis Attestation is issued under the Genesis key `pk_genesis`,
//! exactly **100** are issued ([`GENESIS_SUPPLY`]), and the capability is
//! burned — not merely discontinued. §9.5: after the Genesis window closes,
//! `sk_genesis` signs one final public farewell message
//! ([`GENESIS_FAREWELL`]) and is destroyed; any message signed after
//! transcript publication is INVALID BY DEFINITION.
//!
//! §9.4: a Guardian may designate, in advance and in signed form, one heir
//! attestation, activated only upon a liveness-proven death via the dead
//! man's switch (§4.4 — [`crate::rotation::DeadManSwitch`]).
//!
//! **Honest limits (documented, §9.5):** the secure-deletion ceremony
//! ("provably destroyed") is outside cryptographic reach — code cannot
//! witness the physical destruction of a key. [`verify_burn`] verifies the
//! part that *is* cryptographically checkable: the signed farewell.

use serde::{Deserialize, Serialize};

use crate::constants::{GENESIS_SUPPLY, TAG_HEIR};
use crate::error::{ErebusIdError, Result};
use crate::keys::{verify_ed25519, MasterKey};
use crate::rotation::DeadManSwitch;

// ---------------------------------------------------------------------------
// Genesis attestations (§9.1–§9.3)
// ---------------------------------------------------------------------------

/// A Genesis Attestation (§9.1): an attestation issued under `pk_genesis`
/// (§9.3: issuer = the destroyed Genesis key; total supply exactly 100,
/// forever; non-transferable — bound to one key like all attestations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisAttestation {
    /// `pk_genesis` — the (post-window destroyed) issuer key.
    pub issuer: [u8; 32],
    /// The Genesis Guardian this attestation created.
    pub subject: [u8; 32],
    /// Unix timestamp of issuance (inside the Genesis window).
    pub issued_at: u64,
}

/// The Genesis keybook (§9.1): the public list of the 100 Genesis Guardian
/// keys. `add` enforces the supply cap — the 101st key is refused, because
/// "No more can ever exist: the capability is burned, not merely
/// discontinued" (§9.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisKeybook {
    keys: Vec<[u8; 32]>,
}

impl GenesisKeybook {
    pub fn new() -> GenesisKeybook {
        GenesisKeybook::default()
    }

    /// Register one Genesis Guardian public key. Fails once
    /// [`GENESIS_SUPPLY`] (= 100, §9.1) keys are present, or on duplicates
    /// (each attestation is bound to exactly one key, §9.3).
    pub fn add(&mut self, pk: [u8; 32]) -> Result<usize> {
        if self.keys.len() >= GENESIS_SUPPLY {
            return Err(ErebusIdError::Usage(format!(
                "genesis keybook: supply cap of {GENESIS_SUPPLY} reached — no further Genesis \
                 Attestations can ever exist (§9.1: the capability is burned)"
            )));
        }
        if self.keys.contains(&pk) {
            return Err(ErebusIdError::Usage(
                "genesis keybook: duplicate Guardian key (§9.3: non-transferable, one key each)"
                    .to_string(),
            ));
        }
        self.keys.push(pk);
        Ok(self.keys.len())
    }

    /// Number of registered Guardians.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Is the full Genesis supply issued?
    pub fn is_full(&self) -> bool {
        self.keys.len() == GENESIS_SUPPLY
    }

    /// The public Guardian list (§9.2: "the list of Genesis public keys is
    /// public; what the Guardians do with their roots is their own
    /// sovereignty").
    pub fn keys(&self) -> &[[u8; 32]] {
        &self.keys
    }
}

/// §9.2 — how the 100 attestations were distributed, "chosen at launch and
/// documented immutably in the genesis record itself", in descending order
/// of the launch's preference for cryptographic fairness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DistributionMechanism {
    /// §9.2.1 — the puzzle in the whitepaper; "The first 100 solvers, in
    /// order of solution proof, receive the attestation. Competence is the
    /// filter."
    GenesisChallenge,
    /// §9.2.2 — "the first 100 valid activation requests after genesis
    /// time, verifiable by registry order."
    TimeOrderedLottery,
    /// §9.2.3 — "encrypted delivery to 100 individuals selected for public
    /// cryptographic or civil-liberties work. Credibility is the filter."
    CuratedDelivery,
}

impl DistributionMechanism {
    /// The §9.2 description, for the immutable genesis record.
    pub fn description(&self) -> &'static str {
        match self {
            DistributionMechanism::GenesisChallenge => {
                "Genesis Challenge: first 100 solvers by solution proof — competence is the filter (§9.2.1)"
            }
            DistributionMechanism::TimeOrderedLottery => {
                "Time-ordered lottery: first 100 valid activation requests by registry order (§9.2.2)"
            }
            DistributionMechanism::CuratedDelivery => {
                "Curated hand-delivery to 100 selected individuals — credibility is the filter (§9.2.3)"
            }
        }
    }
}

// ---------------------------------------------------------------------------
// §9.5 — the burning of the key
// ---------------------------------------------------------------------------

/// The exact final message of TRANSCRIPT 9.5, step 1:
/// `"The window is closed. I will not sign again. — K.H."`
pub const GENESIS_FAREWELL: &str = "The window is closed. I will not sign again. — K.H.";

/// TRANSCRIPT 9.5 — GENESIS KEY DESTRUCTION (§9.5), the verifiable part.
/// `destruction_proof` records the documented secure-deletion ceremony; it
/// is **not** cryptographically verifiable (see [`verify_burn`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnTranscript {
    /// The final public message signed by `sk_genesis` — must equal
    /// [`GENESIS_FAREWELL`] exactly.
    pub final_message: String,
    /// Opaque record of the destruction ceremony (§9.5 step 2: "the
    /// destruction process is documented and reproducible"). Out of
    /// cryptographic reach — carried for the public transcript only.
    pub destruction_proof: Vec<u8>,
}

/// §9.5 — verify a burn transcript. Two checks, exactly the ones
/// cryptography can make:
///
/// 1. `final_message` equals [`GENESIS_FAREWELL`] **exactly** (byte for
///    byte — any other text is not the farewell of TRANSCRIPT 9.5);
/// 2. `sigma` verifies under `pk_genesis` over the message.
///
/// The destruction proof (step 2 of the transcript) is **out of
/// cryptographic reach**: code cannot witness the physical deletion of a
/// key, and this function does not pretend otherwise. What remains true by
/// definition (§9.5 step 3): any message signed by `sk_genesis` after the
/// transcript is published is invalid regardless of its cryptographic
/// validity — "The creator renounces creation."
pub fn verify_burn(
    transcript: &BurnTranscript,
    pk_genesis: &[u8; 32],
    sigma: &[u8; 64],
) -> Result<bool> {
    if transcript.final_message != GENESIS_FAREWELL {
        return Ok(false);
    }
    Ok(verify_ed25519(
        pk_genesis,
        transcript.final_message.as_bytes(),
        sigma,
    ))
}

// ---------------------------------------------------------------------------
// §9.4 — heritability (optional, opt-in per Guardian)
// ---------------------------------------------------------------------------

/// §9.4 — a Guardian's advance, signed designation of one heir attestation.
/// "Heritability is a choice of the Guardian, not a protocol guarantee —
/// the void honors no wills but cryptographic ones."
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeirDesignation {
    /// The Genesis Guardian's attestation key (signs the designation).
    pub guardian_pk: [u8; 32],
    /// The heir's key that will be activated.
    pub heir_pk: [u8; 32],
    /// Ed25519 signature over `heir_pk ‖ activated_at_be64` with
    /// [`TAG_HEIR`] (hex in JSON).
    #[serde(with = "crate::serde_hex64")]
    pub sigma: [u8; 64],
}

/// The signed message of a heir designation: `heir_pk ‖ activated_at_be64`
/// with the [`TAG_HEIR`] domain tag (§9.4).
pub fn heir_message(heir_pk: &[u8; 32], activated_at: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(TAG_HEIR.len() + 32 + 8);
    msg.extend_from_slice(TAG_HEIR);
    msg.extend_from_slice(heir_pk);
    msg.extend_from_slice(&activated_at.to_be_bytes());
    msg
}

/// Sign a heir designation with the Guardian's master key (§9.4).
pub fn sign_heir_designation(
    sk_guardian: &MasterKey,
    heir_pk: [u8; 32],
    activated_at: u64,
) -> HeirDesignation {
    HeirDesignation {
        guardian_pk: sk_guardian.pk(),
        heir_pk,
        sigma: sk_guardian.sign(&heir_message(&heir_pk, activated_at)),
    }
}

/// Verify a heir designation's signature (§9.4).
pub fn verify_heir_designation(designation: &HeirDesignation, activated_at: u64) -> bool {
    verify_ed25519(
        &designation.guardian_pk,
        &heir_message(&designation.heir_pk, activated_at),
        &designation.sigma,
    )
}

/// §9.4 — activate a heir attestation. Requires:
///
/// 1. the designation's signature verifies (else
///    [`ErebusIdError::ProofFailure`]);
/// 2. a **liveness-proven death or disappearance** via the dead man's
///    switch (§4.4): the Guardian's [`DeadManSwitch`] must be expired at
///    `now_ts` — while the Guardian is live (window not yet expired) the
///    activation is blocked.
///
/// Returns the heir key on success.
pub fn activate_heir(
    designation: &HeirDesignation,
    activated_at: u64,
    guardian_switch: &DeadManSwitch,
    now_ts: u64,
) -> Result<[u8; 32]> {
    if !verify_heir_designation(designation, activated_at) {
        return Err(ErebusIdError::ProofFailure(
            "heir designation: guardian signature invalid (§9.4)".to_string(),
        ));
    }
    if !guardian_switch.is_expired(now_ts) {
        return Err(ErebusIdError::ProofFailure(
            "heir activation blocked: the guardian's dead-man-switch window has not expired — \
             the guardian is still live (§9.4 / §4.4)"
                .to_string(),
        ));
    }
    Ok(designation.heir_pk)
}

// ---------------------------------------------------------------------------
// §9.2 — the Genesis window: a REAL, fail-closed enrollment window
// ---------------------------------------------------------------------------

/// The Genesis enrollment window (§9.2): Genesis Attestations are issued
/// ONLY while the window is open, and the boundary is enforced the only
/// way a boundary can be enforced — fail-closed at both ends.
///
/// * before `opened_at`  → refused (window not opened yet);
/// * during the window   → issuance allowed, keybook supply cap enforced
///   (exactly 100, [`GENESIS_SUPPLY`]);
/// * after `closed_at`   → refused FOREVER. A closed window does not
///   "soft-close": every later issuance is invalid by definition, which
///   is the code-level mirror of §9.5's "the window is closed" farewell.
///
/// `opened_at`/`closed_at` are part of the immutable genesis record
/// (§9.2: "documented immutably in the genesis record itself"), so a
/// node replaying the enrollment log can re-derive every admission
/// decision and DETECT a transcript that claims an out-of-window issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisWindow {
    /// Unix seconds the window opened.
    pub opened_at: u64,
    /// Unix seconds the window closed (inclusive end — the last valid
    /// issuance timestamp is `closed_at` itself).
    pub closed_at: u64,
}

impl GenesisWindow {
    /// Open the window. Fails closed on a malformed record: the window
    /// must be non-empty and `closed_at` must be reachable.
    pub fn open(opened_at: u64, closed_at: u64) -> Result<GenesisWindow> {
        if closed_at <= opened_at {
            return Err(ErebusIdError::Usage(format!(
                "genesis window: closed_at ({closed_at}) must be strictly after \
                 opened_at ({opened_at}) — a window that never really opens is \
                 refused, not defaulted"
            )));
        }
        Ok(GenesisWindow {
            opened_at,
            closed_at,
        })
    }

    /// Is issuance valid at `now_ts`? (The single admission predicate.)
    pub fn is_open_at(&self, now_ts: u64) -> bool {
        now_ts >= self.opened_at && now_ts <= self.closed_at
    }

    /// Issue a Genesis Attestation at `now_ts`: out-of-window requests are
    /// refused (§9.2), duplicates and the 101st key are refused (§9.1/§9.3).
    /// This is the REAL enrollment path — window + keybook enforced
    /// together; the distribution `mechanism` is recorded in the genesis
    /// record the caller publishes (§9.2).
    pub fn enroll(
        &self,
        keybook: &mut GenesisKeybook,
        _mechanism: DistributionMechanism,
        guardian_pk: [u8; 32],
        now_ts: u64,
    ) -> Result<GenesisAttestation> {
        if now_ts < self.opened_at {
            return Err(ErebusIdError::Usage(format!(
                "genesis enrollment: window opens at {} — issuance at {now_ts} \
                 is before the window (§9.2)",
                self.opened_at
            )));
        }
        if now_ts > self.closed_at {
            return Err(ErebusIdError::Usage(format!(
                "genesis enrollment: window CLOSED at {} — issuance at {now_ts} \
                 is invalid by definition (§9.5: the window is closed)",
                self.closed_at
            )));
        }
        keybook.add(guardian_pk)?;
        Ok(GenesisAttestation {
            issuer: genesis_issuer_marker(),
            subject: guardian_pk,
            issued_at: now_ts,
        })
    }

    /// Audit a published genesis record: every attestation must have been
    /// issued INSIDE the window. Returns the list of violating indices —
    /// an empty list is the only passing state (fail-closed replay).
    pub fn audit_transcript(&self, attestations: &[GenesisAttestation]) -> Vec<usize> {
        attestations
            .iter()
            .enumerate()
            .filter(|(_, a)| a.issued_at < self.opened_at || a.issued_at > self.closed_at)
            .map(|(i, _)| i)
            .collect()
    }
}

/// The issuer field of a Genesis Attestation: the Genesis key's public
/// marker. In production this is `pk_genesis` (§9.1); the marker exists so
/// records are self-describing before the key is published.
pub fn genesis_issuer_marker() -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"erebusid:genesis-issuer:v1:");
    h.update(GENESIS_SUPPLY.to_be_bytes());
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sk(b: u8) -> MasterKey {
        let mut seed = [0u8; 32];
        seed[0] = b;
        seed[31] = b;
        MasterKey::from_seed(&seed)
    }

    /// §9.1 — the keybook enforces the exact supply of 100; the 101st key
    /// is refused, forever.
    #[test]
    fn keybook_caps_at_100() {
        let mut kb = GenesisKeybook::new();
        for i in 0..GENESIS_SUPPLY {
            let mut pk = [0u8; 32];
            pk[0] = (i % 256) as u8;
            pk[1] = (i / 256) as u8;
            kb.add(pk).unwrap();
        }
        assert_eq!(kb.len(), GENESIS_SUPPLY);
        assert!(kb.is_full());
        // The 101st Guardian cannot exist (§9.1).
        assert!(matches!(kb.add([0xFF; 32]), Err(ErebusIdError::Usage(_))));
        // Duplicates are refused too (§9.3: one key each).
        let mut kb2 = GenesisKeybook::new();
        kb2.add([7u8; 32]).unwrap();
        assert!(kb2.add([7u8; 32]).is_err());
    }

    /// §9.5 — the farewell must match EXACTLY and the signature must verify
    /// under `pk_genesis`.
    #[test]
    fn burn_verification() {
        let genesis = sk(0x42);
        let pk = genesis.pk();
        let sigma = genesis.sign(GENESIS_FAREWELL.as_bytes());
        let good = BurnTranscript {
            final_message: GENESIS_FAREWELL.to_string(),
            destruction_proof: vec![1, 2, 3],
        };
        assert!(verify_burn(&good, &pk, &sigma).unwrap());

        // A single-character difference is not the farewell of §9.5.
        for tampered in [
            "The window is closed. I will not sign again. — K.H", // missing dot
            "The window is closed. I will not sign again. — K.H.\n", // extra newline
            "the window is closed. i will not sign again. — K.H.", // lower case
            "The window is closed. I will not sign again. — A.N.", // other author
        ] {
            let bad = BurnTranscript {
                final_message: tampered.to_string(),
                destruction_proof: Vec::new(),
            };
            assert!(!verify_burn(&bad, &pk, &sigma).unwrap(), "{tampered:?}");
        }

        // A valid farewell signed by the wrong key (or a tampered sigma)
        // fails.
        let impostor = sk(0x43);
        assert!(!verify_burn(&good, &pk, &impostor.sign(GENESIS_FAREWELL.as_bytes())).unwrap());
        let mut bad_sigma = sigma;
        bad_sigma[0] ^= 1;
        assert!(!verify_burn(&good, &pk, &bad_sigma).unwrap());
    }

    /// §9.4 — heir activation is blocked while the guardian is alive
    /// (dead-man window not expired) and works only after a liveness-proven
    /// death; the designation signature must verify.
    #[test]
    fn heir_activation_requires_proven_death() {
        let guardian = sk(0x51);
        let heir = sk(0x52);
        let heir_pk = heir.pk();
        let activated_at = 1_800_000_000u64;
        let d = sign_heir_designation(&guardian, heir_pk, activated_at);
        assert!(verify_heir_designation(&d, activated_at));

        // Window default 12 months (§4.4): the guardian is still live.
        let dms = DeadManSwitch::new(activated_at);
        assert!(matches!(
            activate_heir(&d, activated_at, &dms, activated_at + 11_000_000),
            Err(ErebusIdError::ProofFailure(_))
        ));
        // 12 months of silence later: the death is liveness-proven.
        let heir_now =
            activate_heir(&d, activated_at, &dms, activated_at + dms.window_seconds()).unwrap();
        assert_eq!(heir_now, heir_pk);

        // A designation claiming the real Guardian but signed by an impostor
        // never verifies: `verify_heir_designation` checks the signature
        // under the claimed `guardian_pk` field (§9.4), so an impostor's
        // sigma over the same message fails it. (A designation genuinely
        // signed by another key is a valid designation *by that key* — the
        // guardian identity is the signature key itself.)
        let impostor = sk(0x53);
        let forged = HeirDesignation {
            guardian_pk: guardian.pk(),
            heir_pk,
            sigma: impostor.sign(&heir_message(&heir_pk, activated_at)),
        };
        assert!(!verify_heir_designation(&forged, activated_at));
        assert!(matches!(
            activate_heir(&forged, activated_at, &dms, u64::MAX),
            Err(ErebusIdError::ProofFailure(_))
        ));
    }

    // -----------------------------------------------------------------------
    // §9.2 — the REAL Genesis window (fail-closed enrollment)
    // -----------------------------------------------------------------------

    /// The REAL enrollment flow: a window opens, 100 Guardians enroll in
    /// order, the 101st is refused (§9.1), and EVERY request after the
    /// window closes is refused — before, during-edge and after (§9.5).
    #[test]
    fn genesis_window_enrollment_end_to_end() {
        let window = GenesisWindow::open(1_800_000_000, 1_800_086_400).unwrap();
        let mut kb = GenesisKeybook::new();

        // Before the window: refused even for a valid key.
        let early = sk(0x01).pk();
        let err = window
            .enroll(
                &mut kb,
                DistributionMechanism::GenesisChallenge,
                early,
                1_799_999_999,
            )
            .unwrap_err();
        assert!(err.to_string().contains("before the window"), "{err}");

        // During the window: the full supply of 100 enrolls.
        for i in 0..GENESIS_SUPPLY {
            let mut seed = [0u8; 32];
            seed[0] = (i % 256) as u8;
            seed[1] = (i / 256) as u8;
            let pk = MasterKey::from_seed(&seed).pk();
            let ts = window.opened_at + (i as u64) * 100; // inside the window
            let att = window
                .enroll(&mut kb, DistributionMechanism::GenesisChallenge, pk, ts)
                .unwrap_or_else(|e| panic!("guardian {i} must enroll: {e}"));
            assert_eq!(att.subject, pk);
            assert_eq!(att.issued_at, ts);
            assert_eq!(kb.len(), i + 1);
        }
        assert!(kb.is_full());

        // The 101st Guardian cannot exist, even inside the window (§9.1).
        let late_comer = sk(0xAA).pk();
        let err = window
            .enroll(
                &mut kb,
                DistributionMechanism::GenesisChallenge,
                late_comer,
                window.closed_at,
            )
            .unwrap_err();
        assert!(err.to_string().contains("supply cap"), "{err}");

        // After the window: refused FOREVER — even a key never seen.
        let mut kb2 = GenesisKeybook::new();
        let err = window
            .enroll(
                &mut kb2,
                DistributionMechanism::TimeOrderedLottery,
                early,
                window.closed_at + 1,
            )
            .unwrap_err();
        assert!(err.to_string().contains("window CLOSED"), "{err}");
        assert!(kb2.is_empty(), "a closed window enrolls NOTHING");

        // The boundary itself is inclusive: the LAST second still works.
        let mut kb3 = GenesisKeybook::new();
        let edge = sk(0xBB).pk();
        assert!(window
            .enroll(
                &mut kb3,
                DistributionMechanism::CuratedDelivery,
                edge,
                window.closed_at
            )
            .is_ok());
    }

    /// A malformed window fails closed at construction — never "defaults"
    /// into something usable.
    #[test]
    fn genesis_window_refuses_malformed_bounds() {
        assert!(GenesisWindow::open(100, 100).is_err(), "empty window");
        assert!(GenesisWindow::open(200, 100).is_err(), "inverted window");
        assert!(GenesisWindow::open(100, 101).is_ok());
    }

    /// Transcript audit: replaying the enrollment log re-derives every
    /// admission decision — an out-of-window record is DETECTED (fail-closed
    /// replay, §9.2 immutable genesis record).
    #[test]
    fn genesis_window_audits_out_of_window_records() {
        let window = GenesisWindow::open(1_000, 2_000).unwrap();
        let atts = vec![
            GenesisAttestation {
                issuer: genesis_issuer_marker(),
                subject: [1; 32],
                issued_at: 1_000,
            },
            GenesisAttestation {
                issuer: genesis_issuer_marker(),
                subject: [2; 32],
                issued_at: 1_500,
            },
            GenesisAttestation {
                issuer: genesis_issuer_marker(),
                subject: [3; 32],
                issued_at: 2_000,
            },
            GenesisAttestation {
                issuer: genesis_issuer_marker(),
                subject: [4; 32],
                issued_at: 1_999,
            }, // fine
            GenesisAttestation {
                issuer: genesis_issuer_marker(),
                subject: [5; 32],
                issued_at: 999,
            }, // BEFORE
            GenesisAttestation {
                issuer: genesis_issuer_marker(),
                subject: [6; 32],
                issued_at: 2_001,
            }, // AFTER
        ];
        let violations = window.audit_transcript(&atts);
        assert_eq!(violations, vec![4, 5], "exactly the out-of-window indices");
        // A clean transcript passes with no violations.
        let clean = &atts[..4];
        assert!(window.audit_transcript(clean).is_empty());
    }
}
