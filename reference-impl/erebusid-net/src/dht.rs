//! Attestation DHT (§7.2): a Kademlia DHT mapping `pk → attestation records`,
//! with ErebusID-specific record validation — **signatures are verified
//! before a record is accepted**, so junk cannot poison the routing table's
//! value space.
//!
//! Wire format: canonical JSON (lower-case hex keys/signatures) of the
//! record below. The value stored under key `H("attestation-dht:" ‖ pk)`
//! is exactly this JSON; any node can serve it, any node can verify it.

use erebusid_core::error::{ErebusIdError, Result};
use erebusid_core::vouch::VouchAttestation;
use serde::{Deserialize, Serialize};

/// Stream protocol name of the ErebusID Kademlia DHT (§7.2: "identical to
/// the standard, with ErebusID-specific record types").
///
/// libp2p 0.53 note: stream protocol names are `libp2p::StreamProtocol`
/// values — `libp2p::Protocol` does not exist.
pub const DHT_PROTOCOL: &str = "/erebusid/kad/1.0.0";

/// Domain separation for DHT record keys.
pub const TAG_DHT_KEY: &[u8] = b"attestation-dht:";

/// One attestation published to the DHT, wire format (canonical JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationDhtRecord {
    /// Subject of the attestations, 32-byte hex — the DHT key binds to it.
    pub pk: String,
    /// All attestations observed for `pk`, newest last.
    pub attestations: Vec<AttestationEnvelope>,
    /// Unix seconds when this record version was published.
    pub published: u64,
}

/// One attestation envelope (the §4.2 `attestation_i` object).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationEnvelope {
    pub pk_attestor: String,
    pub pk_candidate: String,
    pub nonce: String,
    /// 64-byte Ed25519 signature, lower-case hex (canonical JSON form).
    pub sig: String,
}

impl AttestationEnvelope {
    pub fn from_core(a: &VouchAttestation) -> AttestationEnvelope {
        AttestationEnvelope {
            pk_attestor: hex::encode(a.pk_attestor),
            pk_candidate: hex::encode(a.pk_candidate),
            nonce: hex::encode(a.nonce),
            sig: hex::encode(a.sig),
        }
    }

    pub fn to_core(&self) -> Result<VouchAttestation> {
        fn pk32(s: &str, what: &str) -> Result<[u8; 32]> {
            let raw = hex::decode(s)
                .map_err(|e| ErebusIdError::Usage(format!("{what}: invalid hex: {e}")))?;
            if raw.len() != 32 {
                return Err(ErebusIdError::Usage(format!(
                    "{what}: expected 32 bytes, got {}",
                    raw.len()
                )));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(&raw);
            Ok(out)
        }
        let mut sig = [0u8; 64];
        let raw = hex::decode(&self.sig)
            .map_err(|e| ErebusIdError::Usage(format!("sig: invalid hex: {e}")))?;
        if raw.len() != 64 {
            return Err(ErebusIdError::Usage(format!(
                "sig: expected 64 bytes, got {}",
                raw.len()
            )));
        }
        sig.copy_from_slice(&raw);
        Ok(VouchAttestation {
            pk_attestor: pk32(&self.pk_attestor, "pk_attestor")?,
            pk_candidate: pk32(&self.pk_candidate, "pk_candidate")?,
            nonce: pk32(&self.nonce, "nonce")?,
            sig,
        })
    }
}

/// The DHT key bytes for a subject: `H("attestation-dht:" ‖ pk)` — used as
/// the `kad::RecordKey`. (libp2p 0.53: records are put with
/// `kad::Record { key, value, publisher: None, expires: None }` and
/// `put_record(rec, Quorum::One)`; the `MemoryStore` has no `.put` method.)
pub fn record_key(pk: &[u8; 32]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(TAG_DHT_KEY);
    h.update(pk);
    h.finalize().into()
}

/// Encode a record for DHT storage (canonical JSON bytes).
pub fn encode_record(record: &AttestationDhtRecord) -> Result<Vec<u8>> {
    serde_json::to_vec(record)
        .map_err(|e| ErebusIdError::Internal(format!("dht record encode: {e}")))
}

/// Decode and **validate** a DHT record before acceptance (§7.2):
///
/// 1. the JSON parses into the record schema;
/// 2. the record's pk hashes (with [`TAG_DHT_KEY`]) to the DHT key it was
///    found under — the key binds the record;
/// 3. **every** attestation envelope's Ed25519 signature verifies, and is
///    bound to exactly this `(pk_candidate, nonce)` — anything failing
///    validation rejects the whole record (junk cannot ride along).
pub fn decode_and_validate(key: &[u8], value: &[u8]) -> Result<AttestationDhtRecord> {
    let record: AttestationDhtRecord = serde_json::from_slice(value)
        .map_err(|e| ErebusIdError::Usage(format!("dht record: {e}")))?;
    let pk_bytes =
        hex::decode(&record.pk).map_err(|e| ErebusIdError::Usage(format!("record pk: {e}")))?;
    if pk_bytes.len() != 32 {
        return Err(ErebusIdError::Usage(
            "dht record: pk must be 32 bytes".to_string(),
        ));
    }
    if record_key(&pk_bytes_as_array(&pk_bytes)?) != key {
        return Err(ErebusIdError::ProofFailure(
            "dht record: pk does not match the record key".to_string(),
        ));
    }
    let mut key_pk = [0u8; 32];
    key_pk.copy_from_slice(&pk_bytes);
    for env in &record.attestations {
        let att = env.to_core()?;
        if att.pk_candidate != key_pk {
            return Err(ErebusIdError::ProofFailure(
                "dht record: attestation bound to a different candidate".to_string(),
            ));
        }
        if !att.verify() {
            return Err(ErebusIdError::ProofFailure(
                "dht record: attestation signature invalid".to_string(),
            ));
        }
    }
    Ok(record)
}

fn pk_bytes_as_array(bytes: &[u8]) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use erebusid_core::keys::MasterKey;
    use erebusid_core::vouch::VouchRequest;

    #[test]
    fn record_roundtrip_and_validation() {
        let candidate = MasterKey::from_seed(&[1u8; 32]);
        let attestor = MasterKey::from_seed(&[2u8; 32]);
        let nonce = [9u8; 32];
        let request = VouchRequest::build(&candidate, &attestor.pk(), &nonce);
        let att = VouchAttestation::issue(&attestor, &request).unwrap();

        let pk = candidate.pk();
        let record = AttestationDhtRecord {
            pk: hex::encode(pk),
            attestations: vec![AttestationEnvelope::from_core(&att)],
            published: 1_800_000_000,
        };
        let value = encode_record(&record).unwrap();
        let decoded = decode_and_validate(&record_key(&pk), &value).unwrap();
        assert_eq!(decoded.attestations.len(), 1);

        // A tampered signature rejects the WHOLE record.
        let mut bad = record.clone();
        bad.attestations[0].sig = hex::encode([0u8; 64]);
        let value = encode_record(&bad).unwrap();
        assert!(decode_and_validate(&record_key(&pk), &value).is_err());

        // A record whose pk does not hash to the record key rejects.
        let other = MasterKey::from_seed(&[3u8; 32]).pk();
        let value = encode_record(&record).unwrap();
        assert!(decode_and_validate(&record_key(&other), &value).is_err());

        // The record key is a digest, not the raw pk.
        assert_ne!(record_key(&pk)[..], pk[..]);
    }
}

// ---------------------------------------------------------------------------
// EIP-0004 — PROOF-CARRYING NULLIFIER SUBMISSIONS
//
// The EIP-0003 review's poisoning vector ("any peer computes a valid
// (entries, root) pair for six arbitrary 32-byte values and every replica
// appends them") is closed at INGESTION: a nullifier submission published
// to the DHT must carry a Groth16 uniqueness proof that verifies against
// the context's verification key (`erebusid_core::groth16`, bls12-381
// pairings, ~4 ms) and hash-binds to its own DHT key. A submission
// without a valid proof is rejected before it can reach any registry.
// ---------------------------------------------------------------------------

/// Domain separation for nullifier-submission DHT record keys.
pub const TAG_NULLIFIER_KEY: &[u8] = b"nullifier-submission:";

/// A nullifier submission published under
/// `H("nullifier-submission:" ‖ nullifier)` (EIP-0004).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NullifierSubmission {
    /// Context the nullifier belongs to (must match a registry replica).
    pub ctx: String,
    /// The claimed nullifier, 32-byte lower-case hex (the §7.3 record).
    pub nullifier: String,
    /// The snarkjs `proof.json` for the uniqueness statement, raw.
    pub proof: serde_json::Value,
    /// The matching `public.json`, raw (publics[2] must equal `nullifier`).
    pub public: serde_json::Value,
}

/// DHT key for a nullifier submission: hash-binds the record to exactly
/// this nullifier.
pub fn nullifier_record_key(nullifier_hex: &str) -> Result<[u8; 32]> {
    use sha3::{Digest, Sha3_256};
    let raw = hex::decode(nullifier_hex)
        .map_err(|e| ErebusIdError::Usage(format!("nullifier hex: {e}")))?;
    if raw.len() != 32 {
        return Err(ErebusIdError::Usage(format!(
            "nullifier must be 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut h = Sha3_256::new();
    h.update(TAG_NULLIFIER_KEY);
    h.update(&raw);
    Ok(h.finalize().into())
}

/// Encode a nullifier submission for DHT storage.
pub fn encode_nullifier_submission(sub: &NullifierSubmission) -> Result<Vec<u8>> {
    serde_json::to_vec(sub).map_err(|e| ErebusIdError::Internal(format!("submission encode: {e}")))
}

/// Decode and **validate** a nullifier submission before acceptance
/// (EIP-0004 §2). Every step fails closed:
///
/// 1. the JSON parses into the submission schema;
/// 2. the nullifier hash-binds to the DHT key it was found under;
/// 3. the proof's public input for the nullifier (publics[2] of the
///    uniqueness statement) equals the claimed nullifier;
/// 4. **the Groth16 proof verifies** against the context's verification
///    key — no proof, no entry.
pub fn decode_and_validate_nullifier(
    key: &[u8],
    value: &[u8],
    vkey_json: &str,
) -> Result<NullifierSubmission> {
    let sub: NullifierSubmission = serde_json::from_slice(value)
        .map_err(|e| ErebusIdError::Usage(format!("nullifier submission: {e}")))?;
    if sub.nullifier.len() != 64
        || hex::decode(&sub.nullifier)
            .map_err(|e| ErebusIdError::Usage(format!("nullifier hex: {e}")))?
            .len()
            != 32
    {
        return Err(ErebusIdError::Usage(
            "nullifier submission: nullifier must be 64 hex chars".to_string(),
        ));
    }
    if nullifier_record_key(&sub.nullifier)? != key {
        return Err(ErebusIdError::ProofFailure(
            "nullifier submission: nullifier does not match the record key".to_string(),
        ));
    }
    // publics[2] is the uniqueness statement's nullifier (EIP-0003 §1:
    // [registryRoot, ctxField, nullifier, sessionTag, idRoot]).
    let publics = sub.public.as_array().ok_or_else(|| {
        ErebusIdError::Usage("nullifier submission: public is not an array".to_string())
    })?;
    if publics.len() < 3 {
        return Err(ErebusIdError::Usage(format!(
            "nullifier submission: expected ≥3 public inputs, got {}",
            publics.len()
        )));
    }
    let claimed = publics[2].as_str().ok_or_else(|| {
        ErebusIdError::Usage("nullifier submission: publics[2] not a string".to_string())
    })?;
    let claimed_fr = erebusid_core::zk::fr_from_decimal(claimed)?;
    if erebusid_core::poseidon::fr_to_be_hex(claimed_fr) != sub.nullifier {
        return Err(ErebusIdError::ProofFailure(
            "nullifier submission: proof's nullifier public does not match              the claimed nullifier"
                .to_string(),
        ));
    }
    // THE gate: the Groth16 proof must verify against the context vkey,
    // over the submission's FULL public inputs (not just the nullifier).
    if !erebusid_core::groth16::verify_json(
        vkey_json,
        &sub.proof.to_string(),
        &sub.public.to_string(),
    )? {
        return Err(ErebusIdError::ProofFailure(
            "nullifier submission: Groth16 proof FAILED verification".to_string(),
        ));
    }
    Ok(sub)
}

#[cfg(test)]
mod eip0004_tests {
    use super::*;

    fn build_artifact(rel: &str) -> String {
        let p = std::path::PathBuf::from("../../circuits/build").join(rel);
        std::fs::read_to_string(&p).unwrap_or_else(|e| {
            panic!(
                "cannot read {} ({e}); run circuits/ceremony.sh first",
                p.display()
            )
        })
    }

    /// EIP-0004 — a REAL uniqueness proof, published as a DHT submission,
    /// passes the gate.
    #[test]
    fn real_proof_passes_the_gate() {
        let vkey = build_artifact("uniqueness/uniqueness_vkey.json");
        let proof: serde_json::Value =
            serde_json::from_str(&build_artifact("uniqueness/proof.json")).unwrap();
        let public: serde_json::Value =
            serde_json::from_str(&build_artifact("uniqueness/public.json")).unwrap();
        let nullifier = public[2].as_str().unwrap().to_string();
        // replicate what the submitter publishes: nullifier as 64-hex.
        let nf_fr = erebusid_core::zk::fr_from_decimal(&nullifier).unwrap();
        let nf_hex = erebusid_core::poseidon::fr_to_be_hex(nf_fr);
        let sub = NullifierSubmission {
            ctx: "erebus:voting:2027-fr".to_string(),
            nullifier: nf_hex.clone(),
            proof,
            public,
        };
        let key = nullifier_record_key(&nf_hex).unwrap();
        let value = encode_nullifier_submission(&sub).unwrap();
        let decoded = decode_and_validate_nullifier(&key, &value, &vkey).expect("must pass");
        assert_eq!(decoded.nullifier, nf_hex);
    }

    /// A tampered proof (one coordinate flipped) is REJECTED.
    #[test]
    fn tampered_proof_is_rejected() {
        let vkey = build_artifact("uniqueness/uniqueness_vkey.json");
        let mut proof: serde_json::Value =
            serde_json::from_str(&build_artifact("uniqueness/proof.json")).unwrap();
        // flip the last decimal digit of pi_a.x — any mutation must be
        // rejected, whatever check fires first (coordinates, binding,
        // or the pairing itself)
        {
            let s = proof["pi_a"][0].as_str().unwrap().to_string();
            let mut chars: Vec<char> = s.chars().collect();
            let last = chars.last_mut().unwrap();
            *last = if *last == '0' { '1' } else { '0' };
            proof["pi_a"][0] = serde_json::Value::String(chars.into_iter().collect());
        }
        let public: serde_json::Value =
            serde_json::from_str(&build_artifact("uniqueness/public.json")).unwrap();
        let nf_fr = erebusid_core::zk::fr_from_decimal(public[2].as_str().unwrap()).unwrap();
        let nf_hex = erebusid_core::poseidon::fr_to_be_hex(nf_fr);
        let sub = NullifierSubmission {
            ctx: "erebus:voting:2027-fr".to_string(),
            nullifier: nf_hex,
            proof,
            public,
        };
        let key = nullifier_record_key(&sub.nullifier).unwrap();
        let value = encode_nullifier_submission(&sub).unwrap();
        let err = decode_and_validate_nullifier(&key, &value, &vkey);
        assert!(err.is_err(), "a tampered proof MUST be rejected");
    }

    /// A submission whose proof nullifier differs from the claimed one
    /// (proof transplanting) is REJECTED before the pairing check.
    #[test]
    fn transplanted_proof_is_rejected() {
        let vkey = build_artifact("uniqueness/uniqueness_vkey.json");
        let proof: serde_json::Value =
            serde_json::from_str(&build_artifact("uniqueness/proof.json")).unwrap();
        let public: serde_json::Value =
            serde_json::from_str(&build_artifact("uniqueness/public.json")).unwrap();
        let sub = NullifierSubmission {
            ctx: "erebus:voting:2027-fr".to_string(),
            // a DIFFERENT nullifier than the proof's publics[2]
            nullifier: "11".repeat(32),
            proof,
            public,
        };
        let key = nullifier_record_key(&sub.nullifier).unwrap();
        let value = encode_nullifier_submission(&sub).unwrap();
        let err = decode_and_validate_nullifier(&key, &value, &vkey).unwrap_err();
        assert!(err.to_string().contains("does not match"), "got: {err}");
    }
}
