# ceremony-kit — the production distributed-trust ceremony

The scripts that turn the v1.1 single-machine **rehearsal**
(`circuits/ceremony_mp.sh`) into the real ceremony the whitepaper requires
(§3.2 / §10.4): three physically independent parties, an external beacon
nobody in the ceremony controls, and a hash-checked published transcript.

| File | Role |
| --- | --- |
| `PROTOCOL.md` | the exact production procedure (read this first) |
| `party-phase1.sh` | one party's phase-1 contribution, on their machine |
| `party-phase2.sh` | one party's phase-2 (zkey) contribution, on their machine |
| `coordinator-verify.sh` | coordinator: verify the whole published chain (no entropy) |
| `fetch-external-beacon.sh` | the external beacon: plan / collect / verify a drand round |
| `ceremony-manifest.example.json` | the manifest the coordinator publishes and signs |

## Quick check (local — rehearsal of the KIT, not a ceremony)

```bash
# 1. plan a real external beacon round and collect it (~1 min later)
bash fetch-external-beacon.sh plan 60
bash fetch-external-beacon.sh collect <BEACON_ROUND> beacon.json
bash fetch-external-beacon.sh verify beacon.json
```

Everything else follows `PROTOCOL.md` exactly; a party script refuses to run
unless the incoming artifact's hash matches the published one, and the
coordinator script refuses a transcript whose links do not re-verify.

## Honest status

* The repository's shipped keys (test-vectors v1.1) are from the
  single-machine rehearsal. `CEREMONY-STATUS.md` (repo root) tracks the
  production ceremony checklist; nothing in this kit is a substitute for
  running it with three independent parties.
* The coordinator contributes no entropy and can therefore stall but not
  bias the ceremony; every link is hash-checked against party attestations.
