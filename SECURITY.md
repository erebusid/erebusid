# Security Policy — ErebusID v1.0

> "The protocol belongs to those who verify it." — §12

## Reporting a vulnerability

Report vulnerabilities **privately, by PGP-encrypted email, to**:

```
kaito@erebusid.dpdns.org
```

PGP fingerprint (whitepaper preface — not yet generated):

```
0xXXXXXXXXXXXXXXXX
```

This placeholder is copied verbatim from the whitepaper preface
("0xXXXXXXXXXXXXXXXX *(fingerprint to be generated)*"). Until the
fingerprint is published there, **treat every key claiming to be the
project key as unverified**: fetch the fingerprint from this file, the
whitepaper PDF, and the signed release manifest, and require all three to
agree before sending key material. Reports to the address above without a
published fingerprint are accepted at the sender's own risk — send a
short, non-sensitive summary first and ask for the key to be confirmed.

Do **not** open a public issue, post to a forum, or discuss a suspected
vulnerability in public before a fix is available and coordinated. Public
discussion of an unpatched vulnerability is the one behavior this project
treats as hostile.

**What to include** — the more of this, the faster the triage:

* affected component and version (crate, circuit, spec section, commit);
* a minimal reproducible case (test vector, transcript, or command line);
* the impact you believe it enables, in terms of the threat model (§2);
* whether the finding is protocol-level or implementation-level.

## Response commitments

| stage | commitment |
|---|---|
| **Acknowledgement** | within **7 days** of receipt, you get an encrypted acknowledgement with a tracking tag |
| Assessment | a severity assessment (protocol-level / implementation-level, exploited-in-theory vs exploited-in-practice) within 30 days |
| Fix & disclosure | coordinated disclosure: the fix ships first; full public write-up follows, crediting the reporter by key (never by name unless they ask) |

If 7 days pass without an acknowledgement, the encrypted mail may have
been lost — resend once; if still no acknowledgement, disclosure after a
further 90 days is considered responsible, by the same standard the
protocol applies to itself (§9.5: silence is a signal).

## No bounty (§8.1)

There is **no bug bounty program**. ErebusID has no foundation, no
company, no token, no CEO (§8.1) — and therefore no treasury, no bounty
budget, and no legal entity able to pay one. What this project offers
instead is what §8.1 offers for everything else: full credit in the
disclosure write-up, the respect of the people who verify things, and a
protocol that takes its own security assumptions seriously enough to
document them honestly.

This is stated plainly so nobody discovers it after doing the work.

## Scope

### In scope

* the protocol itself: the nullifier scheme (§3.3), the vouching ceremony
  (§4.2), rotation and recovery (§4.4), the accumulator semantics (§3.5),
  the web-of-trust scoring and slashing (§6);
* the reference implementation: `erebusid-core`, `erebusid-net`,
  `erebusid-cli`, `erebusid-sdk`, and the six reference circuits;
* the cryptographic assumptions: any real-world break of Ed25519,
  SHA3-256, BLS12-381, Poseidon parameters, or Groth16 setups in use;
* the test vectors: any inconsistency between vectors, spec, and code
  (the vectors are normative — a mismatch is a vulnerability).

### Out of scope

* **Endpoint security (§2.4)** — the compromise of the holder's device,
  malware on the verifier, physical extraction of key material, and
  phishing the human are explicitly non-goals. A protocol whose failure
  mode is identity theft cannot also be your antivirus. Cold-storage
  discipline (§11) is the holder's responsibility and the docs say so.
* Availability attacks on community-run infrastructure (a DHT node can
  always be DDoSed; that is a routing problem, §7.1).
* The Genesis key destruction ceremony after Transcript 9.5 is published —
  any post-transcript signature is invalid **by definition** (§9.5); that
  is a social fact, not a code bug.

## Severity expectations (§2 threat model)

The threat model distinguishes global adversaries (state-level, §2.1)
from graph adversaries (Sybil farmers, §2.1). Findings are judged against
the goals of §2.3 (unlinkability G1, attribute privacy G3, uniqueness) and
the non-goals of §2.4. A break of unlinkability or uniqueness is
protocol-critical regardless of implementation quality; a memory-safety
bug is implementation-critical even if hard to reach.

## Hardening commitments of the reference implementation (§10.4)

* constant-time operations on all key-dependent paths;
* reproducible builds from source; release artifacts signed with the
  project release key — which is **separate from the Genesis key**;
* every trusted-setup transcript published; the reference verifier accepts
  proofs under any ceremony transcript the community has validated;
* no telemetry, no analytics, no update checks — ever. A client that
  phones home is itself a vulnerability and will not be merged.
