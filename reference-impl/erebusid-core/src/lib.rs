//! # erebusid-core
//!
//! Reference implementation of the ErebusID self-sovereign identity protocol,
//! v1.0 (normative spec: *ErebusID Whitepaper v1.0*; shared contract:
//! `api_contract.md`; published vectors: `test-vectors/v1.0/`).
//!
//! > "The protocol belongs to those who verify it." — §12
//!
//! ## Module map (§11.3)
//!
//! | module          | role                                                        |
//! |-----------------|-------------------------------------------------------------|
//! | [`constants`]   | γ=0.7, thresholds, schedules — every magic number, all tags |
//! | [`keys`]        | master/context key hierarchy (§3.6), hybrid PQ envelope     |
//! | [`nullifier`]   | §3.3 — deterministic, context-bound shadows                 |
//! | [`commit`]      | Pedersen commitments over G1 of BLS12-381 (§3.4)            |
//! | [`accumulator`] | Merkle accumulator with non-membership (§3.5)               |
//! | [`wot`]         | attestation graph, weights, SybilRank, slashing (§6)        |
//! | [`rotation`]    | rotation transcripts, Shamir recovery, dead man's switch    |
//! | [`vouch`]       | Algorithm 4.2 — the 3-of-5 vouching ceremony                |
//! | [`puzzle`]      | §9.2 — the Genesis Challenge (preface commitment, registry) |
//! | [`v2`]          | §10.3 v2 era — ML-DSA-65 + PQ-only envelope (`v2-pq` feat.) |
//! | [`v3`]          | §10.3 v3 era — SLH-DSA-128s + §10.4 frozen circuits (`v3-pq` feat.) |
//!
//! ## Design discipline (§10.4)
//!
//! All key-dependent hashing uses SHA3-256; all signatures are Ed25519
//! (RFC 8032) via `ed25519-dalek`; all group arithmetic is BLS12-381 via
//! `blstrs`. Nothing is invented: wherever a primitive is not yet available
//! (Groth16 circuits, ML-KEM-768), the corresponding function returns a
//! documented integration-point error ([`ErebusIdError::CircuitUnavailable`],
//! [`ErebusIdError::PqEnvelopeUnavailable`]) instead of faking a pass.
//! The published test vectors in `test-vectors/v1.0/` are normative —
//! `tests/golden_vectors.rs` re-asserts every one of them.
#![forbid(unsafe_code)]

pub mod accumulator;
pub mod audit;
pub mod commit;
pub mod constants;
pub mod error;
pub mod genesis;
pub mod governance;
pub mod groth16;
#[cfg(feature = "hw")]
pub mod hw;
pub mod keys;
pub mod nullifier;
pub mod poseidon;
pub mod puzzle;
pub mod rotation;
pub mod serde_hex64;
pub mod smt;
#[cfg(all(feature = "v2-pq", not(target_arch = "wasm32")))]
pub mod v2;
#[cfg(all(feature = "v3-pq", not(target_arch = "wasm32")))]
pub mod v3;
pub mod vouch;
pub mod wot;
pub mod zk;

// ---------------------------------------------------------------------------
// Re-exports: the stable public surface other crates (net / cli / sdk) use.
// ---------------------------------------------------------------------------

pub use accumulator::{
    MembershipProof, MerkleAccumulator, NonMembershipProof, PathStep, PoseidonAccumulator,
    PoseidonMembershipProof, PoseidonNonMembershipProof, PoseidonPathStep,
};
pub use audit::{AuditLedger, AuditOutcome, LivenessChallenge, LivenessResponse};
pub use commit::Commitment;
pub use constants::{
    BOOTSTRAP_MEDIAN_DEPTH, DEAD_MAN_SWITCH_MONTHS, DEFAULT_AGE_THRESHOLD_YEARS, DEPTH_DECAY_GAMMA,
    EIP_REVIEW_WINDOW_DAYS, FAN_OUT_SIGMA, GENESIS_SUPPLY, GOV_CONSTITUTIONAL_THRESHOLD,
    GOV_HARD_FORK_THRESHOLD, GOV_PARAM_THRESHOLD, GUARDIANS_DEFAULT, SECONDS_PER_YEAR,
    SHAMIR_THRESHOLD, TAG_EMPTY_ROOT, TAG_GENESIS_CHALLENGE, TAG_GOVERNANCE, TAG_HEIR,
    TAG_H_GENERATOR, TAG_KEY_SALT, TAG_LEAF, TAG_NULLIFIER, TAG_PQ_COMBINER, TAG_PQ_COMBINER_V2,
    TAG_REVOKE, TAG_ROTATE, TAG_SHAMIR, TAG_VOUCH, TAG_VOUCH_REQUEST, VOUCH_CANDIDATES,
    VOUCH_THRESHOLD,
};
pub use error::ErebusIdError;
pub use genesis::{
    activate_heir, genesis_issuer_marker, verify_burn, verify_heir_designation, BurnTranscript,
    DistributionMechanism, GenesisAttestation, GenesisKeybook, GenesisWindow, HeirDesignation,
    GENESIS_FAREWELL,
};
pub use governance::{
    sign_signal, tally, tally_with_ledger, verify_signal, Eip, EipClass, EipStatus,
    GovernanceLedger, GovernanceSignal, SignalClass, Tally,
};
#[cfg(feature = "hw")]
pub use hw::{
    HardwareWallet, LedgerTransport, TrezorBridgeClient, LEDGER_CLA, LEDGER_INS_GET_PUBLIC_KEY,
    LEDGER_INS_SIGN, LEDGER_SW_OK, TREZOR_BRIDGE_URL,
};
pub use keys::{
    civil_age_gate, civil_date_from_days, civil_days_from_date, context_key, enroll,
    hybrid_envelope, max_birthdate_days, verify_ed25519, Identity, MasterKey,
};
pub use nullifier::{nullifier, nullifier_from_context_key, NullifierRecord, NullifierRegistry};
pub use poseidon::{poseidon, poseidon2};
pub use puzzle::{
    meets_target, proof_hash, verify_preimage, ChallengeRegistry, COMMITMENT, MAX_SOLVERS,
    SPACE_BITS,
};
pub use rotation::{RotationTranscript, Share};
pub use smt::{SlotCollision, SmtWitness, SparsePoseidonTree, SMT_DEPTH};
#[cfg(all(feature = "v2-pq", not(target_arch = "wasm32")))]
pub use v2::{
    envelope_v2_pq_only, mldsa65_keypair, mldsa65_sign, mldsa65_verify, mldsa_binding,
    open_envelope_v2, pq_only_combine, sign_rotation_transcript_v2, verify_rotation_transcript_v2,
    PqEnvelopeV2Blob, MLDSA65_SIG_BYTES, MLDSA65_SK_BYTES, MLDSA65_VK_BYTES,
};
#[cfg(all(feature = "v3-pq", not(target_arch = "wasm32")))]
pub use v3::{
    slhdsa128s_keypair, slhdsa128s_sign, slhdsa128s_verify, source_commitment_of, CircuitVerifier,
    Ed25519V1SlotVerifier, FrozenCircuit, FrozenCircuitRegistry, PqNativeSnarkVerifier,
    SLHDSA128S_SIG_BYTES, SLHDSA128S_SK_BYTES, SLHDSA128S_VK_BYTES,
};
pub use wot::{Attestation, AttestationGraph, SlashingState};
pub use zk::{
    ctx_field, fr_from_decimal, id_commit, id_secret, revoke_leaf, sanctions_element,
    session_scope, session_tag, wot_leaf, zk_birth_binding, zk_context_secret, zk_nullifier,
    zk_nullifier_from_context_key, zk_nullifier_hex, ZK_TAG_CTX_SECRET, ZK_TAG_ID_COMMIT,
    ZK_TAG_ID_SECRET, ZK_TAG_NULLIFIER, ZK_TAG_REVOKE_LEAF, ZK_TAG_SANCTIONS, ZK_TAG_SESSION_SCOPE,
    ZK_TAG_WOT_LEAF,
};
