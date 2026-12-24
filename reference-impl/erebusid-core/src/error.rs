//! The shared error taxonomy (`ErebusIdError`) — also the source of the CLI
//! exit codes shared by `erebusid-cli`.
//!
//! | variant                                              | CLI exit | meaning |
//! |------------------------------------------------------|----------|---------|
//! | (success)                                            | 0        | operation completed |
//! | [`ErebusIdError::Usage`]                             | 1        | bad arguments / malformed input |
//! | [`ErebusIdError::KeyError`] / [`ErebusIdError::ProofFailure`] / [`ErebusIdError::NullifierSeen`] / [`ErebusIdError::WeightBelowThreshold`] / [`ErebusIdError::RegistryFull`] | 2 | cryptographic or protocol failure |
//! | [`ErebusIdError::Network`]                           | 3        | DHT / gossip / transport failure |
//! | [`ErebusIdError::Internal`] / [`ErebusIdError::PqEnvelopeUnavailable`] / [`ErebusIdError::CircuitUnavailable`] / [`ErebusIdError::PqSnarkUnavailable`] | 4 | environment or internal error |

use thiserror::Error;

/// Every fallible operation of `erebusid-core` returns `Result<T, ErebusIdError>`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErebusIdError {
    /// Bad arguments / malformed input. **CLI exit code 1.**
    #[error("usage: {0}")]
    Usage(String),

    /// Key-related protocol failure (wrong key, misaddressed request, …).
    /// **CLI exit code 2.**
    #[error("key error: {0}")]
    KeyError(String),

    /// A proof or signature failed to verify. **CLI exit code 2.**
    #[error("proof failure: {0}")]
    ProofFailure(String),

    /// The nullifier was already seen in this context — a replay (§3.3).
    /// **CLI exit code 2.**
    #[error("nullifier already seen in this context")]
    NullifierSeen,

    /// Not enough attestations / weight below the activation threshold (§4.3).
    /// **CLI exit code 2.**
    #[error("weight below threshold")]
    WeightBelowThreshold,

    /// The Genesis Challenge registry is full — the 101st solver arrived
    /// after the 100 Genesis ranks were taken (§9.1/§9.2: "Exactly 100 …
    /// No more can ever exist"). **CLI exit code 2.**
    #[error("challenge registry full (100 solvers already registered, §9.2)")]
    RegistryFull,

    /// DHT / gossip / transport failure. **CLI exit code 3.**
    #[error("network: {0}")]
    Network(String),

    /// Environment or internal error. **CLI exit code 4.**
    #[error("internal: {0}")]
    Internal(String),

    /// The hybrid PQ envelope (ML-KEM-768, §3.2/§10.3) is not compiled in —
    /// the `ml-kem` cargo feature is off and no PQ math is invented.
    /// **CLI exit code 4.**
    #[error("post-quantum hybrid envelope unavailable (build with the `ml-kem` feature)")]
    PqEnvelopeUnavailable,

    /// The Groth16 circuit for this proof does not exist yet (no trusted-setup
    /// ceremony, §9.5). Integration point: never faked as a pass.
    /// **CLI exit code 4.**
    #[error("ZK circuit unavailable (trusted-setup ceremony pending, §9.5)")]
    CircuitUnavailable,

    /// The §10.3 v3 row promises PQ-native SNARKs (e.g., lattice-based), but
    /// no production-ready lattice-based SNARK with a published, audited
    /// pure-Rust implementation exists today. The `v3-pq` frozen-circuit
    /// registry reserves the slot and fails closed with this documented
    /// integration-point error (`v3::PqNativeSnarkVerifier`, §10.4) — it
    /// never fakes a pass, and the day a credible crate is published the
    /// slot's verifier is the only thing that changes.
    /// **CLI exit code 4.**
    #[error("PQ-native SNARK unavailable (no production-ready lattice-based SNARK in pure Rust yet; §10.3 v3 row)")]
    PqSnarkUnavailable,
}

impl ErebusIdError {
    /// The CLI exit code for this error (0 is success and never produced here).
    pub fn exit_code(&self) -> i32 {
        match self {
            ErebusIdError::Usage(_) => 1,
            ErebusIdError::KeyError(_)
            | ErebusIdError::ProofFailure(_)
            | ErebusIdError::NullifierSeen
            | ErebusIdError::WeightBelowThreshold
            | ErebusIdError::RegistryFull => 2,
            ErebusIdError::Network(_) => 3,
            ErebusIdError::Internal(_)
            | ErebusIdError::PqEnvelopeUnavailable
            | ErebusIdError::CircuitUnavailable
            | ErebusIdError::PqSnarkUnavailable => 4,
        }
    }
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, ErebusIdError>;

#[cfg(test)]
mod tests {
    use super::*;

    /// The error taxonomy of the shared API contract: exit codes.
    #[test]
    fn exit_codes_match_contract() {
        assert_eq!(ErebusIdError::Usage("x".into()).exit_code(), 1);
        assert_eq!(ErebusIdError::KeyError("x".into()).exit_code(), 2);
        assert_eq!(ErebusIdError::ProofFailure("x".into()).exit_code(), 2);
        assert_eq!(ErebusIdError::NullifierSeen.exit_code(), 2);
        assert_eq!(ErebusIdError::WeightBelowThreshold.exit_code(), 2);
        assert_eq!(ErebusIdError::RegistryFull.exit_code(), 2);
        assert_eq!(ErebusIdError::Network("x".into()).exit_code(), 3);
        assert_eq!(ErebusIdError::Internal("x".into()).exit_code(), 4);
        assert_eq!(ErebusIdError::PqEnvelopeUnavailable.exit_code(), 4);
        assert_eq!(ErebusIdError::CircuitUnavailable.exit_code(), 4);
        assert_eq!(ErebusIdError::PqSnarkUnavailable.exit_code(), 4);
    }
}
