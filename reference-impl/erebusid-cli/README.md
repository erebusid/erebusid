# erebusid-cli

The command-line client of the ErebusID reference implementation
(whitepaper §11.1). Node operators and power users.

> This binary performs **no telemetry, no analytics, and no update checks —
> ever** (§10.4). The only network traffic it can produce is the explicit
> `net` subcommands, compiled behind the default-off `net` feature.

## Build

```bash
cargo build --release --locked                 # pure cryptographic client
cargo build --release --locked --features net  # + networking subcommands
```

## Key handling (§10.4)

The master key is 32 bytes, given as 64 lower-case hex characters. It is
read from `--key-file FILE` or the `EREBUSID_KEY` environment variable and
is **never accepted on the command line** — argv leaks through process
listings and shell history. `init` writes the key file with `0600`
permissions and prints the cold-storage warning on every run.

## Commands

| command | whitepaper | purpose |
|---|---|---|
| `init --key-file F` | Algorithm 4.1 | generate identity; write 0600 key file |
| `keys context-key --ctx C` | §3.6, B.1 | derive the context key (sensitive) |
| `keys nullifier --ctx C` | §3.3, B.1 | derive the context nullifier |
| `commit commit --m N --r HEX` | §3.4 | Pedersen commitment in G1 |
| `commit verify-commitment` | §3.4 | verify an opening |
| `sign sign --ctx C --message M` | §3.2 | sign under a **context key** |
| `sign verify --pk --message --sig` | §3.2 | verify an Ed25519 signature |
| `vouch vouch-request --attestor PK…` | Algorithm 4.2 | candidate request bundle (one nonce) |
| `vouch vouch --request FILE` | Algorithm 4.2 | attestor issues an attestation |
| `vouch verify-vouching --request F --attestation F…` | §4.2 | 3-of-5 threshold check |
| `accumulator add/remove/root` | §3.5 | public witness updates |
| `accumulator verify-membership / verify-non-membership` | §3.5/§5.3 | witness verification |
| `wot weight --graph G --pk PK [--threshold T]` | §4.3/§6.1 | live-weight W(v), live/pending |
| `wot bootstrap-status --graph G` | §6.4 | median depth, bootstrap active |
| `rotation verify --transcript F` | Appendix B.3 | honest cross-signature check, then re-blinding |
| `rotation revoke [--time T]` | §4.5 | self-revocation object |
| `net node --listen MA` | §7.2–7.4 | run a community node (feature `net`) |
| `net registry status --ctx C --state F` | §7.3 | local registry replica status |

## Exit codes

Exit codes are the stable interface of the CLI, exactly per the shared
API contract (unit-tested in `src/main.rs`):

| exit | meaning | error variants |
|---|---|---|
| 0 | operation completed | — |
| 1 | bad arguments / malformed input | `Usage`, clap parse errors |
| 2 | cryptographic or protocol failure | `KeyError`, `ProofFailure`, `NullifierSeen`, `WeightBelowThreshold` |
| 3 | DHT / gossip / transport failure | `Network` |
| 4 | environment or internal error | `Internal`, `PqEnvelopeUnavailable`, `CircuitUnavailable` |

Two honest integration points surface as exit 4: `rotation verify` reaches
the ZK re-blinding check and fails closed with `CircuitUnavailable` until
the Groth16 ceremony (§9.5) produces parameters; `init` reports
`PqEnvelopeUnavailable` if the optional `ml-kem` feature is not linked
(§10.3). Neither is ever faked.

## Output

`--json` prints canonical JSON (lower-case hex, the encoding of
`spec/identity.md`); otherwise output is human key/value text. Sensitive
derivations (`keys context-key`) print warnings on stderr.
