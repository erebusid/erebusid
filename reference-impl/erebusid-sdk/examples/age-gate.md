# Age gate in three lines

The §11.1 promise: "`npm install erebusid` — three lines to integrate into
any site." Verifying that a visitor is of legal age, learning **nothing
else** (§5.1 — not the birthdate, not the exact age, not the year):

```ts
import init, { buildAgeProofInputs } from "erebusid";
await init();
const inputs = buildAgeProofInputs(birthdate /* from the user's wallet */, rB, Date.now() / 1000 | 0, 18);
```

Hand `inputs` to your proving routine (Groth16 over `circuits/age_proof.circom`)
and verify the ~200-byte proof server-side — no database is required by
design (§7.5: "NO database is required"). The site never sees the
birthdate; the SDK never retains `rB` (no key retention, no global state).

That is the whole integration: an age gate with zero stored personal data.
