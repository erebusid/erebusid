# erebusid-sdk

WebAssembly SDK for ErebusID v1.0 — install with
`npm install erebusid-sdk`. See
[examples/age-gate.md](examples/age-gate.md) for the age gate — five
lines of code, nothing else.

Integer inputs to `commit` and the builders must be JavaScript `bigint`
values in the unsigned 64-bit range (`0n` through `18446744073709551615n`).
Invalid types throw `TypeError`; negative or out-of-range values throw
`RangeError`. Values are checked before conversion, never truncated.
The witness JSON the builders return carries 254-bit field elements as
DECIMAL STRINGS (the circom prover convention) — never convert them to JS
numbers. Roots and nullifiers on the wire are 32-byte lowercase hex.

## Surface

Exactly the contract surface, all functions pure, all JSON camelCase
(declarations in `src/types.ts`):

| function | whitepaper | notes |
|---|---|---|
| `deriveContextKey(skMaster, ctx)` | §3.6, B.1 | SENSITIVE result; zeroized on return |
| `deriveNullifier(skMaster, ctx)` | §3.3, B.1 | safe to publish (§7.3) |
| `commit(m, r)` | §3.4 | Pedersen in G1 of BLS12-381, vector format |
| `verifyEd25519(pk, msg, sig)` | §3.2 | never throws, never panics |
| `accumulatorRootFromLeaves(leaves)` | §3.5 | vector encoding A.5, cross-checked vs core |
| `buildAgeProofInputs(birthdateDays, rB, maxBirthdate)` | §5.1 | EIP-0001/0002 witness — the compiled age_proof input JSON; fails closed if ineligible |
| `buildUniquenessInputs(skMaster, ctx, registryNullifiers, verifierNonce, pkMaster)` | §5.2 | EIP-0002 witness: Poseidon nullifier + SMT non-membership path computed FROM the registry nullifiers you pass; fails closed with `NullifierSeen` |
| `buildNonRevocationInputs(pk, nonce, revokedPks)` / `buildNonMembershipInputs(pk, nonce, sanctionedPks)` | §4.5/§5.3 | EIP-0002 witnesses against the revocation / sanctions accumulators |
| `buildCompositeBasicInputs(...)` | §5.4 | age ∧ unique ∧ non-revoked, one nonce |
| `buildGhostModeInputs(...)` | §5.5 | flagship bundle: + sanctions clearance; all sibling paths included |
| `civilDaysFromDate(y,m,d)` / `maxBirthdateDays(today,years)` | §5.1 | EIP-0001 civil-day arithmetic — the VERIFIER's cutoff helpers |
| `deriveZkNullifier(skMaster, ctx)` | §3.3 | EIP-0002 operative Poseidon nullifier (registry record) |

## Security posture

* **No eval** — pure functions only; no code is constructed or executed.
* **No global state** — nothing is cached or memoized between calls.
* **No key retention** — key material exists only inside the call frame
  and is zeroized on return. Nothing is ever sent anywhere: the SDK makes
  **no network requests, no telemetry, no analytics, no update checks —
  ever** (§10.4).
* All cryptography is `erebusid-core`; the one SDK-local computation (the
  SHA3-256 Merkle fold) uses the core constants and is re-asserted against
  the published vectors by `tests/vectors.rs`.

## Build

```bash
wasm-pack build --target web --out-name erebusid --release
# → erebusid.js + erebusid_bg.wasm + erebusid.d.ts (matches package.json)
```

`--out-name erebusid` is required: the Rust crate is `erebusid-sdk`, but
the npm package must expose `erebusid.js` / `erebusid_bg.wasm` (§11.1).
Note: the `blst` C layer (BLS12-381) needs `clang` for the wasm32 target —
preinstalled on GitHub runners; on a fresh machine, `apt install clang`
first.

## Publishing to npm

```bash
npm login                          # npmjs.com account, one-time
npm pack                           # → erebusid-sdk-1.0.2.tgz (files list in package.json)
npm publish erebusid-sdk-1.0.2.tgz --access public --otp <your-2fa-code>
```

The `release` CI job (tag-triggered) builds and packs the same tarball and
attaches it to the GitHub release; publishing to the registry stays a
deliberate human act with 2FA — it is never automated (§10.4). After the
package is published, consumers can install it with:

```js
import { deriveNullifier } from "erebusid-sdk";
```

## Integration rules (normative for integrators)

1. **Public inputs belong to the verifier.** `maxBirthdate` (the age
   cutoff), the registry roots (`registryRoot`, `accRoot`, `sanctionsRoot`,
   `idRoot`) and the session challenge are set by the code that VERIFIES
   the proof — never taken from the client. The verifier computes
   `maxBirthdate` with `civilDaysFromDate`/`maxBirthdateDays` from ITS
   clock (EIP-0001, shipped).
2. **Witness inputs are secrets.** `idSecret`, `birthdateDays` and `rB`
   (like all key material) never leave the device: no logging, no server
   serialization — they flow into the local prover only.
3. **JS memory caveat (honest).** Strings crossing the WASM boundary
   cannot be scrubbed from JS memory (GC-managed, immutable). Prefer the
   byte-array API and zeroize after use; the long-term mitigation is
   non-extractable key isolation (dedicated worker / enclave).
4. **Validity is FORCED in-circuit (shipped, EIP-0001 §2).** There is no
   `valid` signal to check: a witness whose sub-statements fail (minor,
   already registered, revoked, sanctioned) has NO satisfying assignment
   and proving fails outright. Nothing to check, nothing to forget.
5. **Merkle root binding (EIP-0001 §(a) — status: PLANNED, not shipped).**
   The odd-last-duplication fold admits shape collisions
   (`[a,b,c] ≡ [a,b,c,c]`); the count-bound root
   `SHA3-256("erebusid:root:" ‖ leaf-count ‖ folded)` is specified but
   NOT implemented in `erebusid-core` yet — EIP-0001's §(a) claims are
   therefore marked superseded-until-implemented (see EIP-0001 status
   banner). The OPERATIVE registry trees are the sparse Poseidon SMTs
   (EIP-0002 §3), which do not use that fold.
6. **Age threshold must be civil (shipped, EIP-0001).** The verifier
   computes `maxBirthdate` (today minus N civil years, Feb 29 clamped to
   Feb 28) and the circuit proves `birthdate ≤ maxBirthdate` — the
   verifier never learns the birthdate. Dates are days since
   1900-01-01 (always positive), which also fixes pre-1970 birthdates.
7. **`package.json` after build.** `wasm-pack` rewrites several fields
   (including `sideEffects: ["./snippets/*"]` when snippets are
   generated) — that is correct and required. Always inspect the
   generated manifest with `npm pack --dry-run` before publishing.
8. **EIP-0003 identity binding (shipped).** Every identity assertion
   derives from `idSecret`; builders fail closed unless the identity's
   `idCommit` is enrolled in the identity registry. The scoped
   `sessionTag` must be checked for freshness by the verifier (reject a
   reused tag for the same `(verifierPk, nonce)` scope).

## Tests (golden vectors)

```bash
cargo test -p erebusid-sdk          # A.1–A.5 re-assertions, native target
```

The vectors are normative (§8.3: "pass all published test vectors"); a
failing re-assertion is a hard error — the code bends to the vectors,
never the reverse.

## Honest limitation

ZK **proving** is not in the SDK: the Groth16 trusted-setup ceremony has
not yet happened (§9.5), so the input builders prepare witnesses for the
circuits in `circuits/` but no proof is generated or verified yet. No pass
is ever faked.
