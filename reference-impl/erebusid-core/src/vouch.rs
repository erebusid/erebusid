//! Algorithm 4.2 — the vouching ceremony.
//!
//! ```text
//! Candidate:   nonce ← random(32)
//!              request_i  = Sign_sk_candidate(pk_attestor_i ‖ nonce ‖ "erebus:vouch-request")
//! Attestor i:  verifies the candidate is a real, distinct human
//!              (out-of-band, in person or by long-standing pseudonymous
//!              reputation — the ceremony itself cannot do this)
//!              attestation_i = Sign_sk_attestor(pk_candidate ‖ nonce ‖ "erebus:vouch")
//! ```
//!
//! * **Binding** — each attestation commits to the candidate's public key
//!   and the nonce; it cannot be replayed for another key or identity.
//! * **Non-transferability** — an attestation is valid for exactly one
//!   `(pk_candidate, nonce)`; selling or lending it is cryptographically
//!   meaningless.
//! * Default parameters: **3-of-5** — 5 candidate attestors, at least 3
//!   must sign ([`VOUCH_THRESHOLD`] of [`VOUCH_CANDIDATES`]).

use serde::{Deserialize, Serialize};

use crate::constants::{TAG_VOUCH, TAG_VOUCH_REQUEST, VOUCH_CANDIDATES, VOUCH_THRESHOLD};
use crate::error::{ErebusIdError, Result};
use crate::keys::MasterKey;

/// Nonce length (Algorithm 4.2: `nonce ← random(32)`).
pub const NONCE_LEN: usize = 32;

/// `Sign_sk_candidate(pk_attestor ‖ nonce ‖ "erebus:vouch-request")`.
pub fn request_message(pk_attestor: &[u8; 32], nonce: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(32 + 32 + TAG_VOUCH_REQUEST.len());
    msg.extend_from_slice(pk_attestor);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(TAG_VOUCH_REQUEST);
    msg
}

/// `Sign_sk_attestor(pk_candidate ‖ nonce ‖ "erebus:vouch")`.
pub fn attestation_message(pk_candidate: &[u8; 32], nonce: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(32 + 32 + TAG_VOUCH.len());
    msg.extend_from_slice(pk_candidate);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(TAG_VOUCH);
    msg
}

/// The candidate's request to attestor `pk_attestor` (Algorithm 4.2, first
/// line). Bound to exactly one attestor key and one nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VouchRequest {
    pub pk_candidate: [u8; 32],
    pub pk_attestor: [u8; 32],
    pub nonce: [u8; 32],
    #[serde(with = "crate::serde_hex64")]
    pub sig: [u8; 64],
}

/// The attestor's published attestation (Algorithm 4.2, last line); goes to
/// the attestation DHT (§7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VouchAttestation {
    pub pk_attestor: [u8; 32],
    pub pk_candidate: [u8; 32],
    pub nonce: [u8; 32],
    #[serde(with = "crate::serde_hex64")]
    pub sig: [u8; 64],
}

impl VouchRequest {
    /// Candidate side: build and sign the request to `pk_attestor`.
    /// `nonce` should come from a CSPRNG; the same nonce is used for the
    /// whole ceremony.
    pub fn build(
        sk_candidate: &MasterKey,
        pk_attestor: &[u8; 32],
        nonce: &[u8; 32],
    ) -> VouchRequest {
        VouchRequest {
            pk_candidate: sk_candidate.pk(),
            pk_attestor: *pk_attestor,
            nonce: *nonce,
            sig: sk_candidate.sign(&request_message(pk_attestor, nonce)),
        }
    }

    /// Verify the candidate's request signature (attestor side, before the
    /// out-of-band human check).
    pub fn verify(&self) -> bool {
        crate::keys::verify_ed25519(
            &self.pk_candidate,
            &request_message(&self.pk_attestor, &self.nonce),
            &self.sig,
        )
    }
}

impl VouchAttestation {
    /// Attestor side: verify the candidate's request is well-formed and
    /// addressed to us, then issue the attestation.
    ///
    /// The human verification ("real, distinct human") is deliberately
    /// out-of-band and out of scope here (§4.2).
    pub fn issue(sk_attestor: &MasterKey, request: &VouchRequest) -> Result<VouchAttestation> {
        if request.pk_attestor != sk_attestor.pk() {
            return Err(ErebusIdError::KeyError(
                "vouch: request is addressed to a different attestor key".to_string(),
            ));
        }
        if !request.verify() {
            return Err(ErebusIdError::ProofFailure(
                "vouch: candidate request signature invalid".to_string(),
            ));
        }
        Ok(VouchAttestation {
            pk_attestor: sk_attestor.pk(),
            pk_candidate: request.pk_candidate,
            nonce: request.nonce,
            sig: sk_attestor.sign(&attestation_message(
                &request.pk_candidate,
                &request.nonce,
            )),
        })
    }

    /// Verify the attestation signature and its binding to the request.
    pub fn verify(&self) -> bool {
        crate::keys::verify_ed25519(
            &self.pk_attestor,
            &attestation_message(&self.pk_candidate, &self.nonce),
            &self.sig,
        )
    }
}

/// §4.2 — threshold check: how many **distinct, valid** attestors signed for
/// exactly this `(pk_candidate, nonce)`?
///
/// * more than [`VOUCH_CANDIDATES`] attestations → [`ErebusIdError::Usage`];
/// * fewer than [`VOUCH_THRESHOLD`] distinct valid ones →
///   [`ErebusIdError::WeightBelowThreshold`].
pub fn check_vouch_threshold(
    request: &VouchRequest,
    attestations: &[VouchAttestation],
) -> Result<()> {
    if attestations.len() > VOUCH_CANDIDATES {
        return Err(ErebusIdError::Usage(format!(
            "vouch: at most {VOUCH_CANDIDATES} attestations may be submitted, got {}",
            attestations.len()
        )));
    }
    let mut valid_attestors: Vec<[u8; 32]> = Vec::new();
    for att in attestations {
        if att.pk_candidate != request.pk_candidate
            || att.nonce != request.nonce
            || !att.verify()
        {
            continue; // replay for another key/nonce, or bad signature
        }
        if !valid_attestors.contains(&att.pk_attestor) {
            valid_attestors.push(att.pk_attestor);
        }
    }
    if valid_attestors.len() < VOUCH_THRESHOLD {
        return Err(ErebusIdError::WeightBelowThreshold);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn ceremony_3_of_5() {
        let candidate = MasterKey::from_seed(&seed(1));
        let attestors: Vec<MasterKey> = (2..7u8).map(|b| MasterKey::from_seed(&seed(b))).collect();
        let nonce = [9u8; 32];

        // Algorithm 4.2: the candidate signs ONE REQUEST PER ATTESTOR —
        // `request_i = Sign_sk_candidate(pk_attestor_i ‖ nonce ‖ …)`.
        // Each request is addressed to exactly the attestor key that will
        // attest (shared-contract regression rule; the previous build built
        // a single request addressed to attestors[0] and made every other
        // attestor fail its `KeyError` address check).
        let requests: Vec<VouchRequest> = attestors
            .iter()
            .map(|a| VouchRequest::build(&candidate, &a.pk(), &nonce))
            .collect();
        for request in &requests {
            assert!(request.verify());
        }

        // Each attestor signs its OWN request (5 attestations).
        let atts: Vec<VouchAttestation> = attestors
            .iter()
            .zip(requests.iter())
            .map(|(a, req)| VouchAttestation::issue(a, req).unwrap())
            .collect();
        // 5 distinct valid attestors ≥ 3 — and every attestation's
        // pk_attestor matches the key that signed (same key in request and
        // attestation).
        assert!(check_vouch_threshold(&requests[0], &atts).is_ok());

        // Two attestations are not enough.
        assert!(matches!(
            check_vouch_threshold(&requests[0], &atts[..2]),
            Err(ErebusIdError::WeightBelowThreshold)
        ));

        // Tampered signatures do not count (Algorithm 4.2: only distinct,
        // valid attestors tally). One tampered sig leaves 4 valid ≥ 3 —
        // still above the 3-of-5 threshold, so the ceremony passes; tampering
        // three drops the valid set to 2 < 3 → `WeightBelowThreshold`.
        let mut atts_one_bad = atts.clone();
        atts_one_bad[0].sig[0] ^= 1;
        assert!(!atts_one_bad[0].verify());
        assert!(check_vouch_threshold(&requests[0], &atts_one_bad).is_ok());

        let mut atts_tampered = atts.clone();
        for a in atts_tampered.iter_mut().take(3) {
            a.sig[0] ^= 1;
            assert!(!a.verify());
        }
        assert!(matches!(
            check_vouch_threshold(&requests[0], &atts_tampered),
            Err(ErebusIdError::WeightBelowThreshold)
        ));

        // An attestation replayed for another nonce does not count.
        let mut replay = VouchAttestation::issue(&attestors[0], &requests[0]).unwrap();
        replay.nonce = [8u8; 32];
        assert!(!replay.verify());
    }

    #[test]
    fn misaddressed_request_is_rejected() {
        let candidate = MasterKey::from_seed(&seed(1));
        let attestor = MasterKey::from_seed(&seed(2));
        let other = MasterKey::from_seed(&seed(3));
        let nonce = [7u8; 32];
        let request = VouchRequest::build(&candidate, &other.pk(), &nonce);
        assert!(matches!(
            VouchAttestation::issue(&attestor, &request),
            Err(ErebusIdError::KeyError(_))
        ));
    }
}
