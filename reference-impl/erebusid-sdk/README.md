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
wasm-pack build --target web --release   # produces erebusid_bg.wasm + JS glue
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
