# Age gate in five lines of code

The §11.1 promise: "`npm install erebusid-sdk` — five lines of code to
integrate into any site." Verifying that a visitor is of legal age, learning
**nothing else** (§5.1 — not the birthdate, not the exact age, not the
year):

```ts
import init, { buildAgeProofInputs, civilDaysFromDate, maxBirthdateDays } from "erebusid-sdk";
await init();

// VERIFIER side: the cutoff comes from ITS clock (EIP-0001) — never
// accept a maxBirthdate the client computed.
const today = civilDaysFromDate(2026, 12, 27);   // verifier's own clock
const maxBirthdate = maxBirthdateDays(today, 18); // today minus 18 civil years

// HOLDER side: (birthdateDays, rB) are the committed opening — secrets.
const inputs = buildAgeProofInputs(birthdateDays, rB, maxBirthdate);
```

`buildAgeProofInputs` FAILS CLOSED when the birthdate misses the cutoff
(validity is constrained in-circuit, EIP-0001 §2 — there is no `valid`
signal to check). Hand `inputs` to your proving routine (Groth16 over
`circuits/age_proof.circom`) and verify the ~200-byte proof server-side —
no database is required by design (§7.5). The site never sees the
birthdate; the SDK never retains `rB` (no key retention, no global state).

For an identity-bound age gate (uniqueness + non-revocation + age in ONE
proof, EIP-0003), use `buildCompositeBasicInputs` or the ghost-mode
bundle instead — see `src/types.ts` for the exact witness shapes.

That is the whole integration: an age gate with zero stored personal data.
