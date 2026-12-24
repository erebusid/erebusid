//! Serde helpers for 64-byte Ed25519 signatures (§3.2).
//!
//! `serde` only implements `Serialize`/`Deserialize` for fixed-size arrays
//! up to 32 bytes, so signature fields (`[u8; 64]`) need explicit handling.
//! The wire form is lower-case hex — the canonical JSON encoding used by
//! `spec/identity.md` and the published test vectors.

use serde::{Deserialize, Deserializer, Serializer};

pub fn serialize<S: Serializer>(v: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&hex::encode(v))
}

pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
    // The wire form is a lower-case hex string (canonical JSON of the specs).
    let s = String::deserialize(d)?;
    let v = hex::decode(&s).map_err(serde::de::Error::custom)?;
    if v.len() != 64 {
        return Err(serde::de::Error::invalid_length(
            v.len(),
            &"a 64-byte Ed25519 signature",
        ));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&v);
    Ok(out)
}
