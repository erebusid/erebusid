# erebusid-sdk

WebAssembly SDK for ErebusID v1.0 — install with
`npm install erebusid-sdk`. See
[examples/age-gate.md](examples/age-gate.md) for the three-line age gate.

Integer inputs to `commit`, `buildAgeProofInputs`, and
`buildGhostModeInputs` must be JavaScript `bigint` values in the unsigned
64-bit range (`0n` through `18446744073709551615n`). Invalid types throw
`TypeError`; negative or out-of-range values throw `RangeError`. Values are
checked before conversion, never truncated.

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
| `buildAgeProofInputs(...)` | §5.1 | circom witness inputs |
| `buildUniquenessInputs(...)` | §5.2 | circom witness inputs (B.2) |
| `buildGhostModeInputs(...)` | §5.5 | flagship bundle inputs |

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

1. **Public inputs belong to the verifier.** `currentEpoch`, the age
   threshold and the accumulator root are set by the code that VERIFIES
   the proof — never taken from the client. Reject any proof whose
   `currentEpoch` differs from the verifier's clock by more than 300 s.
2. **Witness inputs are secrets.** `AgeProofInputs.birthdate` and `.rB`
   (like all key material) never leave the device: no logging, no server
   serialization — they flow into the local prover only.
3. **JS memory caveat (honest).** Strings crossing the WASM boundary
   cannot be scrubbed from JS memory (GC-managed, immutable). Prefer the
   byte-array API and zeroize after use; the long-term mitigation is
   non-extractable key isolation (dedicated worker / enclave).
4. **A proof of `valid = 0` still verifies.** Groth16 proves the
   computation, not the outcome: the verifier MUST check that the public
   validity signal is `1`. (Planned EIP: constrain `valid === 1`
   in-circuit, so a non-eligible witness fails at proving time.)
5. **Merkle root binding (planned EIP, future vector revision).** The current
   odd-last-duplication fold admits shape collisions
   (`[a,b,c] ≡ [a,b,c,c]`). Corrected root:
   `SHA3-256("erebusid:root:" ‖ leaf-count as 8-byte BIG-ENDIAN ‖ folded)`.
   Until vectors are regenerated, verify only against roots whose leaf
   count is known out-of-band.
6. **Age threshold must be civil (planned EIP).** The 365-day year
   drifts 4–5 days over 18 years. Revision: the verifier computes
   `maxBirthdate` (today minus N civil years) and the circuit proves
   `birthdate ≤ maxBirthdate` — the verifier never learns the birthdate.
   Dates will be encoded as days since 1900-01-01 (always positive),
   which also fixes pre-1970 birthdates (negative Unix epochs).
7. **`package.json` after build.** `wasm-pack` rewrites several fields
   (including `sideEffects: ["./snippets/*"]` when snippets are
   generated) — that is correct and required. Always inspect the
   generated manifest with `npm pack --dry-run` before publishing.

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
