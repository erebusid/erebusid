# erebusid-sdk

WebAssembly SDK for ErebusID v1.0 — the §11.1 promise: "`npm install
erebusid` — three lines to integrate into any site." See
[examples/age-gate.md](examples/age-gate.md) for the three-line age gate.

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

## Publishing to npm (how `npm install erebusid` becomes real)

```bash
npm login                          # npmjs.com account, one-time
npm pack                           # → erebusid-1.0.0.tgz (files list in package.json)
npm publish erebusid-1.0.0.tgz --access public --otp <your-2fa-code>
```

The `release` CI job (tag-triggered) builds and packs the same tarball and
attaches it to the GitHub release; publishing to the registry stays a
deliberate human act with 2FA — it is never automated (§10.4). After the
first `npm publish`, consumers get exactly the §11.1 promise:

```js
import { deriveNullifier } from "erebusid";
```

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
