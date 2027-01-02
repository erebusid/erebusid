/**
 * erebusid-sdk — TypeScript declarations (hand-written; the wasm bindgen
 * surface mirrors these exactly, all JSON is camelCase).
 *
 * Protocol reference: ErebusID Whitepaper v1.0 as amended by EIP-0001,
 * EIP-0002 and EIP-0003 (identity binding + scoped session tags).
 *
 * Security posture (see README):
 *   - no eval, ever;
 *   - no global state: every function is pure over its arguments;
 *   - no key retention: key material is dropped (zeroized) on return.
 *
 * EIP-0003 notes:
 *   - every identity assertion derives from ONE secret `idSecret`
 *     = P(Fr(skMaster), 444); its public commitment
 *     `idCommit = P(idSecret, 555)` is enrolled in the identity registry;
 *   - builders FAIL CLOSED when the identity is not enrolled, already
 *     registered, revoked, sanctioned or under age;
 *   - `sessionTag` is scoped per (verifier, nonce) and is NOT enumerable
 *     from public material.
 */

/** Field-element arguments are JS BigInt (decimal strings are rejected). */
export type FieldArg = bigint;

/** Result of a context-key derivation. SENSITIVE — treat like a signing key. */
export interface ContextKeyResult {
  /** The context key, 64 lower-case hex chars (32 bytes). */
  skCtx: string;
}

/**
 * Result of a nullifier derivation. Safe to publish (§7.3).
 *
 * Plain object returned by BOTH `deriveNullifier` (SHA3, §3.3) and
 * `deriveZkNullifier` (the EIP-0002 operative Poseidon nullifier) —
 * same container since 1.1.1 (1.1.0 leaked a JS `Map`, with an
 * undocumented extra `ctxField` on the zk variant). The context field
 * element used by the circuits is a witness-builder output
 * (`UniquenessInputs.ctxField`, `CompositeBasicInputs.ctxField`, …),
 * not a nullifier field.
 */
export interface NullifierResult {
  /** The nullifier, 64 lower-case hex chars (32 bytes). */
  nullifier: string;
}

/**
 * EIP-0003 — the public identity commitment (enrollment value), returned
 * by `identityCommitment` as a plain object (1.1.0 leaked a JS `Map`).
 */
export interface IdentityCommitmentResult {
  /** `idCommit = P(idSecret, 555)`, 64 lower-case hex chars. */
  idCommit: string;
}

/** Result of a Pedersen commitment (§3.4). */
export interface CommitResult {
  /** Uncompressed `x ‖ y` (96 bytes) of the point, lower-case hex (A.4). */
  commitment: string;
  /** The point satisfies the G1 curve equation. */
  onCurve: boolean;
}

/** Ed25519 verification result — never throws. */
export interface VerifyResult {
  /** True only for a well-formed key, message and signature. */
  valid: boolean;
}

/** §5.1 age-range proof inputs (EIP-0001 civil-day encoding). */
export interface AgeProofInputs {
  /** Private: civil days since 1900-01-01 (decimal string). */
  birthdateDays: string;
  /** Private: commitment opening randomness (decimal string). */
  rB: string;
  /** Public: the VERIFIER-computed civil-days cutoff (decimal string). */
  maxBirthdate: string;
  /** Public: `P(birthdateDays, rB)` (decimal string). */
  birthBinding: string;
}

/** §5.2 uniqueness-proof inputs (EIP-0003 identity-bound). */
export interface UniquenessInputs {
  /** Public: the context registry root (BE hex). */
  registryRoot: string;
  /** Public: ctx as a field element (decimal). */
  ctxField: string;
  /** Public: `P(zkCtx, 111, ctxField)` (decimal). */
  nullifier: string;
  /** Public: `P(idSecret, sessionScope)` (decimal) — non-enumerable. */
  sessionTag: string;
  /** Public: the identity-registry root (BE hex). */
  idRoot: string;
  /** Private: `P(Fr(skMaster), 444)` (decimal). */
  idSecret: string;
  /** Private: 48 identity-registry membership siblings (decimal). */
  siblingsId: string[];
  /** Private: the verifier's session public key (decimal). */
  verifierPk: string;
  /** Private: the verifier's session nonce (decimal). */
  verifierNonce: string;
  /** Private: 48 non-membership siblings (decimal, leaf-first). */
  siblings: string[];
}

/** §4.5 non-revocation inputs (EIP-0003 identity-bound). */
export interface NonRevocationInputs {
  accRoot: string;
  sessionTag: string;
  idRoot: string;
  idSecret: string;
  siblingsId: string[];
  verifierPk: string;
  verifierNonce: string;
  siblings: string[];
}

/** §5.3 non-membership (sanctions) inputs (EIP-0003 identity-bound). */
export interface NonMembershipInputs {
  sanctionsRoot: string;
  sessionTag: string;
  idRoot: string;
  idSecret: string;
  siblingsId: string[];
  verifierPk: string;
  verifierNonce: string;
  siblings: string[];
}

/** §5.4 composite-basic inputs (age ∧ unique ∧ non-revoked). */
export interface CompositeBasicInputs {
  registryRoot: string;
  ctxField: string;
  nullifier: string;
  accRoot: string;
  maxBirthdate: string;
  birthBinding: string;
  sessionTag: string;
  idRoot: string;
  idSecret: string;
  siblingsId: string[];
  verifierPk: string;
  verifierNonce: string;
  birthdateDays: string;
  rB: string;
  siblingsU: string[];
  siblingsR: string[];
}

/** §5.5 ghost-mode bundle inputs (age ∧ unique ∧ non-revoked ∧ non-sanctioned). */
export interface GhostModeInputs extends CompositeBasicInputs {
  sanctionsRoot: string;
  siblingsS: string[];
}
