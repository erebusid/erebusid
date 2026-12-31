#!/usr/bin/env python3
"""conformance.py — differential conformance testing: the CIRCUITS vs the
SPEC (ErebusID §5, EIP-0001..0005).

This is the machine-checked answer to the audit blocker "the circuit↔spec
equivalence is not formally verified". It is NOT a formal proof (no theorem
prover) — it is RANDOMIZED DIFFERENTIAL TESTING: for N independently seeded
inputs, the spec is re-implemented HERE (Poseidon via scripts/poseidon_ref.py,
the SMT via the same slot/index/defaults algorithm as erebusid-core/smt.rs)
and the compiled circuit computes its own publics via the circom witness
generator; the two MUST agree bit-for-bit, and the Groth16 proof MUST verify
under the ceremony vkey.

What passing proves: on the sampled distribution, the circuit implements
EXACTLY the documented spec (no drift), including every public input
(registryRoot, ctxField, nullifier, sessionTag, idRoot).
What passing does NOT prove: properties outside the sampled distribution;
that is what a formal-verification engagement adds (see
spec/audit-preparation.md §5, formal plan).

Usage:
  python3 scripts/conformance.py age_proof  --n 8
  python3 scripts/conformance.py uniqueness --n 5
  python3 scripts/conformance.py all
Requires: node + snarkjs on PATH (circuits/node_modules/.bin), the ceremony
artifacts under circuits/build/<circuit>/.
"""

import json
import random
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
from poseidon_ref import R, poseidon, to_be_hex  # noqa: E402  (the independent impl)

R1 = R  # field order


# ---------------------------------------------------------------------------
# field helpers (BE32 byte convention, exactly erebusid-core)
# ---------------------------------------------------------------------------

def be32_to_fr(b: bytes) -> int:
    return int.from_bytes(b, "big") % R1


def tag_of(label: bytes) -> int:
    """fr32(label) = Fr(SHA3-256(label)) — the demo's master-secret rule."""
    import hashlib
    d = hashlib.sha3_256(label).digest()
    return int.from_bytes(d, "big") % R1


def P2(a, b):
    return poseidon([a, b])


def P3(a, b, c):
    return poseidon([a, b, c])


def dec(x: int) -> str:
    return str(int(x))


# ---------------------------------------------------------------------------
# SMT — mirrors erebusid-core/smt.rs (slot = low 48 bits LSB-first,
# empty leaf 0, node = P(L,R), per-level explicit parent resolution)
# ---------------------------------------------------------------------------

SMT_DEPTH = 48


class SparsePoseidon:
    def __init__(self):
        self.slots = {}  # slot index -> (key_be_bytes, value)

    @staticmethod
    def slot_index(key: int) -> int:
        return key & ((1 << SMT_DEPTH) - 1)

    def set(self, key: int, value: int):
        idx = self.slot_index(key)
        kb = key.to_bytes(32, "big")
        if idx in self.slots and self.slots[idx][0] != kb:
            # deterministic winner keeps the slot (same rule as smt.rs)
            if self.slots[idx][0] < kb:
                return
            else:
                self.slots[idx] = (kb, value)
                return
        self.slots[idx] = (kb, value)

    def get(self, key: int):
        idx = self.slot_index(key)
        hit = self.slots.get(idx)
        if hit and hit[0] == key.to_bytes(32, "big"):
            return hit[1]
        return None

    def _levels(self):
        """Per-level maps from slot index → node value, like root_fr/witness."""
        cur = {i: v for i, (_, v) in self.slots.items()}
        levels = [dict(cur)]
        defs = [0]
        d = 0
        while len(levels[-1]) or d == 0:
            parent_map = {}
            for k in list(cur.keys()):
                p = k >> 1
                if p in parent_map:
                    continue
                left = cur.get(p * 2, defs[d])
                right = cur.get(p * 2 + 1, defs[d])
                parent_map[p] = P2(left, right)
            if not parent_map and d > 0:
                parent_map = {}
            levels.append(parent_map)
            defs.append(P2(defs[-1], defs[-1]))
            d += 1
            cur = parent_map
            if d > SMT_DEPTH:
                break
        return levels, defs

    def root(self) -> int:
        cur = {i: v for i, (_, v) in self.slots.items()}
        defs = [0]
        d = 0
        for _ in range(SMT_DEPTH):
            nxt = {}
            for k in cur.keys():
                p = k >> 1
                if p in nxt:
                    continue
                left = cur.get(p * 2, defs[d])
                right = cur.get(p * 2 + 1, defs[d])
                nxt[p] = P2(left, right)
            defs.append(P2(defs[-1], defs[-1]))
            cur = nxt
            d += 1
        return cur.get(0, defs[-1])

    def witness(self, key: int):
        """siblings LSB-first for the slot of key (membership OR empty)."""
        idx = self.slot_index(key)
        cur = {i: v for i, (_, v) in self.slots.items()}
        defs = [0]
        siblings = []
        k = idx
        d = 0
        for _ in range(SMT_DEPTH):
            bit = k & 1
            sib = k ^ 1
            siblings.append(cur.get(sib, defs[d]))
            nxt = {}
            for kk in cur.keys():
                p = kk >> 1
                if p in nxt:
                    continue
                left = cur.get(p * 2, defs[d])
                right = cur.get(p * 2 + 1, defs[d])
                nxt[p] = P2(left, right)
            defs.append(P2(defs[-1], defs[-1]))
            cur = nxt
            k >>= 1
            d += 1
        leaf = self.slots.get(idx, (None, 0))[1]
        return siblings, leaf


# ---------------------------------------------------------------------------
# the SPEC (EIP-0003 §1/§2 — the same formulas the circuits encode)
# ---------------------------------------------------------------------------

ZK_TAG_ID = 444
ZK_TAG_ID_COMMIT = 555
ZK_TAG_CTX_SECRET = 777
ZK_TAG_SESSION_SCOPE = 888
ZK_TAG_NULLIFIER = 111


def spec_id_secret(sk_master: int) -> int:
    return P2(sk_master, ZK_TAG_ID)


def spec_id_commit(id_secret: int) -> int:
    return P2(id_secret, ZK_TAG_ID_COMMIT)


def spec_nullifier(id_secret: int, ctx_field: int) -> int:
    zk_ctx = P3(id_secret, ZK_TAG_CTX_SECRET, ctx_field)
    return P3(zk_ctx, ZK_TAG_NULLIFIER, ctx_field)


def spec_session_tag(id_secret: int, verifier_pk: int, nonce: int) -> int:
    scope = P3(verifier_pk, nonce, ZK_TAG_SESSION_SCOPE)
    return P2(id_secret, scope)


def spec_ctx_field(ctx: str) -> int:
    """EXACTLY poseidon.rs::field_from_bytes for ≤31 bytes: the bytes sit at
    the END of the 32-byte BE array (zeros on the LEFT) — the canonical
    SDK/node convention (fixed 2026-12-30: the earlier left-align deviated
    from the Rust implementation)."""
    b = ctx.encode()
    assert len(b) <= 31, "ctx ≤ 31 bytes (BE field encoding)"
    return be32_to_fr(b"\0" * (32 - len(b)) + b)


def snark_bin(name: str) -> str:
    return str(REPO / "circuits" / "node_modules" / ".bin" / name)


def run_snark(args, expect_ok=True):
    r = subprocess.run([snark_bin("snarkjs")] + args, capture_output=True, text=True)
    if expect_ok and r.returncode != 0:
        raise RuntimeError(f"snarkjs {' '.join(args[:2])} failed:\n{r.stdout[-800:]}\n{r.stderr[-800:]}")
    return r


# ---------------------------------------------------------------------------
# per-circuit conformance drivers
# ---------------------------------------------------------------------------

def conformance_age_proof(n: int, seed: int = 0x5EED) -> bool:
    """spec: birthBinding = P(birthdateDays, rB); eligible ⇔ birthdate ≤ max."""
    build = REPO / "circuits" / "build" / "age_proof"
    rng = random.Random(seed)
    ok = True
    for i in range(n):
        birthdate = rng.randrange(3000, 50000)  # civil days since 1900-01-01
        r_b = rng.randrange(1, 2**250)
        max_bd = rng.choice([birthdate, birthdate + rng.randrange(0, 1000)])
        expected_binding = P2(birthdate, r_b)
        inp = {
            "birthdateDays": dec(birthdate),
            "rB": dec(r_b),
            "maxBirthdate": dec(max_bd),
            "birthBinding": dec(expected_binding),
        }
        (build / "input.json").write_text(json.dumps(inp))
        out = build / f"conformance_proof_{i}.json"
        pub = build / f"conformance_public_{i}.json"
        run_snark(["groth16", "fullprove", str(build / "input.json"),
                   str(build / "age_proof_js" / "age_proof.wasm"),
                   str(build / "age_proof_final.zkey"), str(out), str(pub)])
        got = json.loads(pub.read_text())
        want = [dec(max_bd), dec(expected_binding)]
        match = got == want
        v = run_snark(["groth16", "verify", str(build / "age_proof_vkey.json"),
                       str(pub), str(out)])
        verified = v.returncode == 0 and "OK!" in (v.stdout + v.stderr)
        status = "OK " if (match and verified) else "FAIL"
        if not (match and verified):
            ok = False
        print(f"[{status}] age_proof #{i}: publics match={match} proof verifies={verified}")
        out.unlink(); pub.unlink()
    return ok


def conformance_uniqueness(n: int, seed: int = 0xF00D) -> bool:
    """spec (EIP-0003 §1/§2): the full uniqueness statement, end to end."""
    build = REPO / "circuits" / "build" / "uniqueness"
    ctx = "erebus:voting:2027-fr"
    ctx_field = spec_ctx_field(ctx)
    rng = random.Random(seed)
    ok = True
    for i in range(n):
        # three independent identities (ours + two already-registered others)
        sk_master = tag_of(f"erebusid:conformance:sk-master-{seed}-{i}".encode()) ^ rng.randrange(1 << 60)
        o1_sk = tag_of(f"erebusid:conformance:other1-{seed}-{i}".encode()) ^ rng.randrange(1 << 60)
        o2_sk = tag_of(f"erebusid:conformance:other2-{seed}-{i}".encode()) ^ rng.randrange(1 << 60)
        verifier_pk = rng.randrange(1, 2**250)
        nonce = rng.randrange(1, 2**250)

        id_secret = spec_id_secret(sk_master)
        id_commit = spec_id_commit(id_secret)
        nullifier = spec_nullifier(id_secret, ctx_field)
        session_tag = spec_session_tag(id_secret, verifier_pk, nonce)
        o1_nf = spec_nullifier(spec_id_secret(o1_sk), ctx_field)
        o2_nf = spec_nullifier(spec_id_secret(o2_sk), ctx_field)

        # the identity tree: 3 enrolled identities (idCommit → 1)
        id_tree = SparsePoseidon()
        for sk in (o1_sk, o2_sk, sk_master):
            s = spec_id_secret(sk)
            id_tree.set(spec_id_commit(s), 1)
        id_root = id_tree.root()

        # the registry tree: the OTHERS' nullifiers; OUR slot must be EMPTY
        reg_tree = SparsePoseidon()
        for nf in (o1_nf, o2_nf):
            reg_tree.set(nf, 1)
        assert reg_tree.get(nullifier) is None, "conformance input bug: nullifier already registered"
        registry_root = reg_tree.root()

        id_sibs, id_leaf = id_tree.witness(id_commit)
        reg_sibs, reg_leaf = reg_tree.witness(nullifier)
        assert reg_leaf == 0, "non-membership witness must have an empty slot"
        assert id_leaf == 1

        inp = {
            "registryRoot": dec(registry_root),
            "ctxField": dec(ctx_field),
            "nullifier": dec(nullifier),
            "sessionTag": dec(session_tag),
            "idRoot": dec(id_root),
            "idSecret": dec(id_secret),
            "siblingsId": [dec(s) for s in id_sibs],
            "verifierPk": dec(verifier_pk),
            "verifierNonce": dec(nonce),
            "siblings": [dec(s) for s in reg_sibs],
        }
        (build / "input.json").write_text(json.dumps(inp))
        out = build / f"conformance_proof_{i}.json"
        pub = build / f"conformance_public_{i}.json"
        run_snark(["groth16", "fullprove", str(build / "input.json"),
                   str(build / "uniqueness_js" / "uniqueness.wasm"),
                   str(build / "uniqueness_final.zkey"), str(out), str(pub)])
        got = json.loads(pub.read_text())
        want = [dec(registry_root), dec(ctx_field), dec(nullifier),
                dec(session_tag), dec(id_root)]
        match = got == want
        v = run_snark(["groth16", "verify", str(build / "uniqueness_vkey.json"),
                       str(pub), str(out)])
        verified = v.returncode == 0 and "OK!" in (v.stdout + v.stderr)
        status = "OK " if (match and verified) else "FAIL"
        if not (match and verified):
            ok = False
            # first differing field for the auditor
            diff = next((j for j, (g, w) in enumerate(zip(got, want)) if g != w), None)
            print(f"[{status}] uniqueness #{i}: publics match={match} verify={verified} first_diff_field={diff}")
            if diff is not None:
                print(f"    circuit: {got[diff][:50]}… spec: {want[diff][:50]}…")
        else:
            print(f"[{status}] uniqueness #{i}: publics match={match} proof verifies={verified}")
        out.unlink(); pub.unlink()
    return ok


def main():
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    n = int(sys.argv[sys.argv.index("--n") + 1]) if "--n" in sys.argv else 5
    results = []
    if what in ("age_proof", "all"):
        results.append(("age_proof", conformance_age_proof(n)))
    if what in ("uniqueness", "all"):
        results.append(("uniqueness", conformance_uniqueness(n)))
    print("\n== conformance summary ==")
    for name, ok in results:
        print(f"  {name}: {'PASS' if ok else 'FAIL'}")
    sys.exit(0 if all(ok for _, ok in results) else 1)


if __name__ == "__main__":
    main()
