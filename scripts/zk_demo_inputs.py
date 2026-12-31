#!/usr/bin/env python3
"""zk_demo_inputs.py — INDEPENDENT generator of the six demo witness inputs
(circuits/build/<circuit>/input.json + the age_proof negative case).

This is the tool the demo transcripts reference as the witness provenance:
it shares NO code with the circuits or the Rust implementation. It uses
`scripts/poseidon_ref.py` (which parses the round constants directly out of
`poseidon_constants.rs`, the single source of truth) and re-implements the
sparse Poseidon SMT exactly as `erebusid-core::smt` (slot = low 48 bits
LSB-first, empty leaf 0, node = P(L, R)) — the same algorithm
`scripts/conformance.py` differential-tests bit-for-bit against the
compiled circuits.

All demo material is DETERMINISTIC and derived from public ASCII labels —
none of it is secret: the demo identity is a fixture, not a persona.

Usage:  python3 scripts/zk_demo_inputs.py
Writes: circuits/build/<c>/input.json (6 circuits)
        circuits/build/age_proof/input_negative.json (MUST fail witness gen)
"""

import hashlib
import json
import sys
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
from poseidon_ref import R, poseidon  # noqa: E402  (the independent impl)

BUILD = REPO / "circuits" / "build"

# --- frozen tags (EIP-0002 §2 / EIP-0003 §1-2) -----------------------------
TAG_ID = 444
TAG_ID_COMMIT = 555
TAG_CTX_SECRET = 777
TAG_SESSION_SCOPE = 888
TAG_NULLIFIER = 111
TAG_REVOKE_LEAF = 333
TAG_SANCTIONS = 111  # frozen value shared with the nullifier tag (EIP-0002 §2)

SMT_DEPTH = 48


def P2(a, b):
    return poseidon([a, b])


def P3(a, b, c):
    return poseidon([a, b, c])


def tag_of(label: bytes) -> int:
    """fr32(label) = Fr(SHA3-256(label)) — the demo master-secret rule."""
    return int.from_bytes(hashlib.sha3_256(label).digest(), "big") % R


def ctx_field_of(ctx: str) -> int:
    """EXACTLY poseidon.rs::field_from_bytes for ≤31 bytes: the bytes are
    placed at the END of the 32-byte BE array (zeros on the LEFT) — the
    canonical SDK/node convention, mirrored here so demo proofs and
    production proofs derive ctxField identically."""
    b = ctx.encode()
    assert len(b) <= 31, "ctx ≤ 31 bytes (BE field encoding)"
    return int.from_bytes(b"\0" * (32 - len(b)) + b, "big") % R


def dec(x: int) -> str:
    return str(int(x))


# ---------------------------------------------------------------------------
# the sparse Poseidon SMT — EXACTLY erebusid-core::smt / conformance.py
# ---------------------------------------------------------------------------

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
            if self.slots[idx][0] < kb:
                return
            self.slots[idx] = (kb, value)
            return
        self.slots[idx] = (kb, value)

    def get(self, key: int):
        idx = self.slot_index(key)
        hit = self.slots.get(idx)
        if hit and hit[0] == key.to_bytes(32, "big"):
            return hit[1]
        return None

    def root(self) -> int:
        cur = {i: v for i, (_, v) in self.slots.items()}
        defs = [0]
        for _ in range(SMT_DEPTH):
            nxt = {}
            for k in cur.keys():
                p = k >> 1
                if p in nxt:
                    continue
                left = cur.get(p * 2, defs[-1])
                right = cur.get(p * 2 + 1, defs[-1])
                nxt[p] = P2(left, right)
            defs.append(P2(defs[-1], defs[-1]))
            cur = nxt
        return cur.get(0, defs[-1])

    def witness(self, key: int):
        """siblings LSB-first for the slot of key (membership OR empty)."""
        idx = self.slot_index(key)
        cur = {i: v for i, (_, v) in self.slots.items()}
        defs = [0]
        siblings = []
        k = idx
        for _ in range(SMT_DEPTH):
            sib = k ^ 1
            siblings.append(cur.get(sib, defs[-1]))
            nxt = {}
            for kk in cur.keys():
                p = kk >> 1
                if p in nxt:
                    continue
                left = cur.get(p * 2, defs[-1])
                right = cur.get(p * 2 + 1, defs[-1])
                nxt[p] = P2(left, right)
            defs.append(P2(defs[-1], defs[-1]))
            cur = nxt
            k >>= 1
        leaf = self.slots.get(idx, (None, 0))[1]
        return siblings, leaf


# ---------------------------------------------------------------------------
# the spec derivations (EIP-0003) — the same formulas the circuits encode
# ---------------------------------------------------------------------------

def id_secret(sk_master: int) -> int:
    return P2(sk_master, TAG_ID)


def id_commit(isec: int) -> int:
    return P2(isec, TAG_ID_COMMIT)


def zk_ctx(isec: int, ctx_field: int) -> int:
    return P3(isec, TAG_CTX_SECRET, ctx_field)


def nullifier(isec: int, ctx_field: int) -> int:
    return P3(zk_ctx(isec, ctx_field), TAG_NULLIFIER, ctx_field)


def session_tag(isec: int, vpk: int, nonce: int) -> int:
    return P2(isec, P3(vpk, nonce, TAG_SESSION_SCOPE))


def revoke_leaf(commit: int) -> int:
    return P2(commit, TAG_REVOKE_LEAF)


def sanctions_element(commit: int) -> int:
    return P2(commit, TAG_SANCTIONS)


# ---------------------------------------------------------------------------
# deterministic demo fixtures (public ASCII labels — a fixture, not a persona)
# ---------------------------------------------------------------------------

SK_MASTER = tag_of(b"erebusid:demo-2026-12-30:sk-master")
OTHER_1 = tag_of(b"erebusid:demo-2026-12-30:other-1")
OTHER_2 = tag_of(b"erebusid:demo-2026-12-30:other-2")
VERIFIER_PK = tag_of(b"erebusid:demo-2026-12-30:verifier-pk")
VERIFIER_NONCE = tag_of(b"erebusid:demo-2026-12-30:verifier-nonce")
R_B = tag_of(b"erebusid:demo-2026-12-30:rB")

CTX = "erebusid:demo:2026-12-30"  # 24 bytes ≤ 31 (field_from_bytes encoding)
CTX_FIELD = ctx_field_of(CTX)

BASE = date(1900, 1, 1)
BIRTHDATE_DAYS = (date(1990, 6, 15) - BASE).days      # ≈ 36 ans au 2026-12-30
MAX_BIRTHDATE_DAYS = (date(2008, 12, 30) - BASE).days  # 18 ans exactement le jour de la démo
NEG_BIRTHDATE_DAYS = (date(2009, 6, 1) - BASE).days    # mineur → le witness DOIT échouer


def main() -> None:
    my_isec = id_secret(SK_MASTER)
    my_commit = id_commit(my_isec)
    my_nf = nullifier(my_isec, CTX_FIELD)
    my_revoke = revoke_leaf(my_commit)
    my_sanc = sanctions_element(my_commit)
    my_tag = session_tag(my_isec, VERIFIER_PK, VERIFIER_NONCE)

    # --- trees -------------------------------------------------------------
    id_tree = SparsePoseidon()
    for sk in (OTHER_1, OTHER_2, SK_MASTER):
        id_tree.set(id_commit(id_secret(sk)), 1)  # enrolled leaves store 1
    rev_tree = SparsePoseidon()
    for sk in (OTHER_1, OTHER_2):
        rev_tree.set(revoke_leaf(id_commit(id_secret(sk))), 1)
    san_tree = SparsePoseidon()
    for sk in (OTHER_1, OTHER_2):
        san_tree.set(sanctions_element(id_commit(id_secret(sk))), 1)
    reg_tree = SparsePoseidon()
    for sk in (OTHER_1, OTHER_2):
        reg_tree.set(nullifier(id_secret(sk), CTX_FIELD), 1)

    # --- sanity (fail loudly BEFORE the ceremony spends hours) -------------
    assert CTX_FIELD < R and len(CTX.encode()) <= 31
    assert id_tree.get(my_commit) == 1, "our idCommit must be enrolled"
    for tree, key in ((reg_tree, my_nf), (rev_tree, my_revoke), (san_tree, my_sanc)):
        assert tree.get(key) is None, "our probe slot must be EMPTY"
    id_sibs, id_leaf = id_tree.witness(my_commit)
    assert id_leaf == 1
    reg_sibs, reg_leaf = reg_tree.witness(my_nf)
    assert reg_leaf == 0
    rev_sibs, rev_leaf = rev_tree.witness(my_revoke)
    assert rev_leaf == 0
    san_sibs, san_leaf = san_tree.witness(my_sanc)
    assert san_leaf == 0
    assert len(id_sibs) == len(reg_sibs) == len(rev_sibs) == len(san_sibs) == SMT_DEPTH
    for a, b in ((my_commit, id_commit(id_secret(OTHER_1))),
                 (my_nf, nullifier(id_secret(OTHER_1), CTX_FIELD)),
                 (my_revoke, revoke_leaf(id_commit(id_secret(OTHER_1)))),
                 (my_sanc, sanctions_element(id_commit(id_secret(OTHER_1))))):
        assert SparsePoseidon.slot_index(a) != SparsePoseidon.slot_index(b), "slot collision"

    id_root, reg_root = id_tree.root(), reg_tree.root()
    acc_root, san_root = rev_tree.root(), san_tree.root()
    birth_binding = P2(BIRTHDATE_DAYS, R_B)

    def sib_json(sibs):
        return [dec(s) for s in sibs]

    # --- per-circuit inputs (signal names = the .circom mains) -------------
    inputs = {
        "age_proof": {
            "birthdateDays": dec(BIRTHDATE_DAYS),
            "rB": dec(R_B),
            "maxBirthdate": dec(MAX_BIRTHDATE_DAYS),
            "birthBinding": dec(birth_binding),
        },
        "uniqueness": {
            "registryRoot": dec(reg_root),
            "ctxField": dec(CTX_FIELD),
            "nullifier": dec(my_nf),
            "sessionTag": dec(my_tag),
            "idRoot": dec(id_root),
            "idSecret": dec(my_isec),
            "siblingsId": sib_json(id_sibs),
            "verifierPk": dec(VERIFIER_PK),
            "verifierNonce": dec(VERIFIER_NONCE),
            "siblings": sib_json(reg_sibs),
        },
        "non_revocation": {
            "accRoot": dec(acc_root),
            "sessionTag": dec(my_tag),
            "idRoot": dec(id_root),
            "idSecret": dec(my_isec),
            "siblingsId": sib_json(id_sibs),
            "verifierPk": dec(VERIFIER_PK),
            "verifierNonce": dec(VERIFIER_NONCE),
            "siblings": sib_json(rev_sibs),
        },
        "non_membership": {
            "sanctionsRoot": dec(san_root),
            "sessionTag": dec(my_tag),
            "idRoot": dec(id_root),
            "idSecret": dec(my_isec),
            "siblingsId": sib_json(id_sibs),
            "verifierPk": dec(VERIFIER_PK),
            "verifierNonce": dec(VERIFIER_NONCE),
            "siblings": sib_json(san_sibs),
        },
        "composite_basic": {
            "registryRoot": dec(reg_root),
            "ctxField": dec(CTX_FIELD),
            "nullifier": dec(my_nf),
            "accRoot": dec(acc_root),
            "maxBirthdate": dec(MAX_BIRTHDATE_DAYS),
            "birthBinding": dec(birth_binding),
            "sessionTag": dec(my_tag),
            "idRoot": dec(id_root),
            "idSecret": dec(my_isec),
            "siblingsId": sib_json(id_sibs),
            "verifierPk": dec(VERIFIER_PK),
            "verifierNonce": dec(VERIFIER_NONCE),
            "birthdateDays": dec(BIRTHDATE_DAYS),
            "rB": dec(R_B),
            "siblingsU": sib_json(reg_sibs),
            "siblingsR": sib_json(rev_sibs),
        },
        "ghost_mode": {
            "registryRoot": dec(reg_root),
            "ctxField": dec(CTX_FIELD),
            "nullifier": dec(my_nf),
            "accRoot": dec(acc_root),
            "sanctionsRoot": dec(san_root),
            "maxBirthdate": dec(MAX_BIRTHDATE_DAYS),
            "birthBinding": dec(birth_binding),
            "sessionTag": dec(my_tag),
            "idRoot": dec(id_root),
            "idSecret": dec(my_isec),
            "siblingsId": sib_json(id_sibs),
            "verifierPk": dec(VERIFIER_PK),
            "verifierNonce": dec(VERIFIER_NONCE),
            "birthdateDays": dec(BIRTHDATE_DAYS),
            "rB": dec(R_B),
            "siblingsU": sib_json(reg_sibs),
            "siblingsR": sib_json(rev_sibs),
            "siblingsS": sib_json(san_sibs),
        },
    }

    for cir, inp in inputs.items():
        out = BUILD / cir
        out.mkdir(parents=True, exist_ok=True)
        (out / "input.json").write_text(json.dumps(inp, indent=1) + "\n")
        print(f"[OK] {cir}: input.json ({len(inp)} signaux)")

    neg = BUILD / "age_proof"
    (neg / "input_negative.json").write_text(json.dumps({
        "birthdateDays": dec(NEG_BIRTHDATE_DAYS),
        "rB": dec(R_B),
        "maxBirthdate": dec(MAX_BIRTHDATE_DAYS),
        "birthBinding": dec(P2(NEG_BIRTHDATE_DAYS, R_B)),
    }, indent=1) + "\n")
    print("[OK] age_proof: input_negative.json (birthdate MINEUR — witness refusé)")

    print("\n== dérived values (reference) ==")
    print(f"  ctx = {CTX} → ctxField = {dec(CTX_FIELD)[:44]}…")
    print(f"  idRoot      = {dec(id_root)[:44]}…")
    print(f"  registryRoot= {dec(reg_root)[:44]}…")
    print(f"  accRoot     = {dec(acc_root)[:44]}…")
    print(f"  sanctionsRoot={dec(san_root)[:44]}…")
    print(f"  nullifier   = {dec(my_nf)[:44]}…")
    print(f"  birthdateDays={BIRTHDATE_DAYS} ≤ maxBirthdate={MAX_BIRTHDATE_DAYS} "
          f"(négatif: {NEG_BIRTHDATE_DAYS} > max → doit échouer)")


if __name__ == "__main__":
    main()
