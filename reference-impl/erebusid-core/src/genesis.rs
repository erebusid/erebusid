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
pub fn verify_burn(transcript: &BurnTranscript, pk_genesis: &[u8; 32], sigma: &[u8; 64]) -> Result<bool> {
    if transcript.final_message != GENESIS_FAREWELL {
        return Ok(false);
    }
    Ok(verify_ed25519(pk_genesis, transcript.final_message.as_bytes(), sigma))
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
        assert!(matches!(
            kb.add([0xFF; 32]),
            Err(ErebusIdError::Usage(_))
        ));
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
            "The window is closed. I will not sign again. — K.H",      // missing dot
            "The window is closed. I will not sign again. — K.H.\n",   // extra newline
            "the window is closed. i will not sign again. — K.H.",     // lower case
            "The window is closed. I will not sign again. — A.N.",     // other author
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
        let heir_now = activate_heir(&d, activated_at, &dms, activated_at + dms.window_seconds())
            .unwrap();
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
}
