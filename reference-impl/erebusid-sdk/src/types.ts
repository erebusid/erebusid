/**
 * erebusid-sdk — TypeScript declarations (hand-written; the wasm bindgen
 * surface mirrors these exactly, all JSON is camelCase).
 *
 * Protocol reference: ErebusID Whitepaper v1.0 (§3.2–§3.6, §5, §10.3).
 *
 * Security posture (see README):
 *   - no eval, ever;
 *   - no global state: every function is pure over its arguments;
 *   - no key retention: key material is dropped (zeroized) on return.
 */

/** Result of a context-key derivation. SENSITIVE — treat like a signing key. */
export interface ContextKeyResult {
  /** The context key, 64 lower-case hex chars (32 bytes). */
  skCtx: string;
}

/** Result of a nullifier derivation. Safe to publish (§7.3). */
export interface NullifierResult {
  /** The nullifier, 64 lower-case hex chars (32 bytes). */
  nullifier: string;
}

/** Result of a Pedersen commitment (§3.4). */
export interface CommitResult {
  /** Uncompressed `x ‖ y` (96 bytes) of the point, lower-case hex (A.4). */
  commitment: string;
  /** The point satisfies the G1 curve equation. */
  onCurve: boolean;
}

/** Inputs for the §5.1 age-range proof (circom witness, camelCase). */
export interface AgeProofInputs {
  /** Public: birthdate commitment, uncompressed hex. */
  cBirth: string;
  /** Public: epoch and threshold, decimal field strings. */
  currentEpoch: string;
  thresholdYears: string;
  /** Private witness: birthdate and randomness, decimal field strings. */
  birthdate: string;
  rB: string;
  /** thresholdYears * 31_536_000 (§5.1). */
  thresholdSeconds: string;
  /** currentEpoch − birthdate (circuit: ageSeconds ≥ thresholdSeconds). */
  ageSeconds: string;
  /** Public in-circuit binding hash of (birthdate, rB) — Appendix A.0 deviation. */
  birthBinding: string;
}

/** Inputs for the §5.2 uniqueness (anti-Sybil) proof. */
export interface UniquenessInputs {
  /** Private witness: context key, decimal field + hex. */
  skCtx: string;
  skCtxHex: string;
  /** Private witness: context string as a field element. */
  ctxField: string;
  /** Public/derived: the nullifier, decimal field + hex. */
  nullifier: string;
  nullifierHex: string;
  /** Public roots: nullifier registry and web-of-trust (§5.2). */
  registryRoot: string;
  wotRoot: string;
  /** Public: verifier-supplied session nonce defeating replay (§5.4). */
  verifierNonce: string;
}

/**
 * Inputs for the §5.5 ghost-mode bundle — one proof asserting
 * "human, unique in ctx, of legal age", revealing nothing.
 */
export interface GhostModeInputs {
  /** Uniqueness sub-statement (§5.2). */
  nullifier: string;
  nullifierHex: string;
  registryRoot: string;
  wotRoot: string;
  /** Age sub-statement (§5.1). */
  cBirth: string;
  thresholdYears: string;
  currentEpoch: string;
  birthBinding: string;
  /** Revocation accumulator root (§3.5). */
  accRoot: string;
  /** Sanctions accumulator root (§5.3). */
  sanctionsRoot: string;
  /** The single verifier nonce binding every sub-statement (§5.4). */
  verifierNonce: string;
}

/** Result of the accumulator root computation (§3.5). */
export interface RootResult {
  /** 64 lower-case hex chars (32 bytes). */
  root: string;
}

/**
 * Derive the context key for `(skMaster, ctx)` — §3.6 / Appendix B.1.
 * @param skMaster 32-byte hex master secret (zeroized on return).
 */
export function deriveContextKey(skMasterHex: string, ctx: string): ContextKeyResult;

/**
 * Derive the nullifier for `(skMaster, ctx)` — §3.3 / Appendix B.1.
 * @param skMaster 32-byte hex master secret (zeroized on return).
 */
export function deriveNullifier(skMasterHex: string, ctx: string): NullifierResult;

/**
 * Pedersen commitment `C = g^m · h^r` in G1 of BLS12-381 (§3.4).
 * @param m     committed value (non-negative integer)
 * @param rHex  randomness, 32-byte hex (reduced mod the group order)
 */
export function commit(m: bigint, rHex: string): CommitResult;

/**
 * Verify an Ed25519 signature over `message` under `pk` (§3.2).
 * Never throws; returns false on any malformed key or signature.
 */
export function verifyEd25519(pkHex: string, message: Uint8Array, sigHex: string): boolean;

/**
 * Merkle accumulator root from leaf elements (§3.5 / vectors A.5):
 * `leaf = SHA3-256("leaf:" ‖ element)`, `parent = SHA3-256(l ‖ r)`, odd
 * last node duplicated; the empty set is the published empty-root.
 * @param leavesHex array of 32-byte hex elements
 */
export function accumulatorRootFromLeaves(leavesHex: string[]): RootResult;

/** Build §5.1 age-proof inputs (see {@link AgeProofInputs}). */
export function buildAgeProofInputs(
  birthdate: bigint,
  rBHex: string,
  currentEpoch: bigint,
  thresholdYears: bigint
): AgeProofInputs;

/** Build §5.2 uniqueness-proof inputs (see {@link UniquenessInputs}). */
export function buildUniquenessInputs(
  skMasterHex: string,
  ctx: string,
  registryRootHex: string,
  wotRootHex: string,
  verifierNonceHex: string
): UniquenessInputs;

/** Build §5.5 ghost-mode bundle inputs (see {@link GhostModeInputs}). */
export function buildGhostModeInputs(
  skMasterHex: string,
  ctx: string,
  birthdate: bigint,
  rBHex: string,
  currentEpoch: bigint,
  thresholdYears: bigint,
  registryRootHex: string,
  wotRootHex: string,
  accRootHex: string,
  sanctionsRootHex: string,
  verifierNonceHex: string
): GhostModeInputs;
