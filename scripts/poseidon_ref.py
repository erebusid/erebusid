#!/usr/bin/env python3
"""poseidon_ref.py — independent Python implementation of the ErebusID
Poseidon hash (circomlib 2.0.5 structure over the BLS12-381 scalar field).

This is the tool the Rust `poseidon.rs` known-answer tests and the
circuit↔spec conformance suite reference: it parses the round constants
directly out of `reference-impl/erebusid-core/src/poseidon_constants.rs`
(the single source of truth) and recomputes `P(inputs)` from scratch, so
it shares no code with the Rust implementation or the compiled circuits.

Usage:
    python3 scripts/poseidon_ref.py 1 2 3              # decimal inputs
    python3 scripts/poseidon_ref.py --hex 0x01 0x02    # BE hex inputs
    python3 scripts/poseidon_ref.py --selftest         # known-answer checks
    python3 scripts/poseidon_ref.py --acc-empty        # EIP-0006 empty root
    python3 scripts/poseidon_ref.py --acc-root aabb... # EIP-0006 acc root

Requires: pure Python only (native bigints with explicit reduction).
"""

import argparse
import re
import sys
from pathlib import Path

# BLS12-381 scalar field order r.
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001

CORE = (
    Path(__file__).resolve().parent.parent / "reference-impl" / "erebusid-core" / "src"
)


def parse_constants(t: int):
    """Parse C_t, S_t, M_t, P_t out of poseidon_constants.rs (hex strings)."""
    src = (CORE / "poseidon_constants.rs").read_text()

    def grab(name: str) -> str:
        idx = src.find(f"{name}:")
        if idx < 0:
            raise SystemExit(f"constant {name} not found in poseidon_constants.rs")
        # Skip the type annotation: values start at the "= [" assignment.
        assign = src.find("= [", idx)
        if assign < 0:
            raise SystemExit(f"constant {name}: no value block found")
        start = src.index("[", assign)
        depth, i = 0, start
        while True:
            c = src[i]
            if c == "[":
                depth += 1
            elif c == "]":
                depth -= 1
                if depth == 0:
                    return src[start : i + 1]
            i += 1

    def hexlist(text: str):
        vals = re.findall(r"0x([0-9a-fA-F]+)", text)
        if not vals:
            vals = re.findall(r'"([0-9a-fA-F]{4,})"', text)
        return [int(v, 16) for v in vals]

    c_raw = hexlist(grab(f"C_{t}"))
    s_raw = hexlist(grab(f"S_{t}"))

    def grab_matrix(name: str):
        text = grab(name)
        rows = []
        for rowm in re.finditer(r"\[([^\[\]]+)\]", text):
            vals = []
            for tok in re.findall(r"0x([0-9a-fA-F]+)|\"([0-9a-fA-F]{4,})\"", rowm.group(1)):
                vals.append(int(tok[0] or tok[1], 16))
            if vals:
                rows.append(vals)
        return rows

    m = grab_matrix(f"M_{t}")
    p = grab_matrix(f"P_{t}")
    return c_raw, s_raw, m, p


def fr(x: int) -> int:
    return x % R


def pow5(x: int) -> int:
    x2 = fr(x * x)
    x4 = fr(x2 * x2)
    return fr(x4 * x)


def poseidon(inputs):
    """Poseidon exactly as circomlib poseidon.circom (initialState = 0)."""
    if isinstance(inputs, (int, str)):
        inputs = [inputs]
    inputs = [
        fr(int(str(i), 16) if str(i).startswith("0x") else int(i)) for i in inputs
    ]
    n = len(inputs)
    assert 1 <= n <= 4, "arity 1..=4 (t = 2..=5)"
    t = n + 1
    rounds_f = 8
    c, s, m, p = parse_constants(t)
    n_rounds_p = len(c) - t * rounds_f
    assert n_rounds_p > 0, "round constants malformed"

    st = [0] + inputs  # initialState = 0, then the inputs
    # ark[0]: state[i] += C[i] (initialState 0 sits in slot 0).
    for i in range(t):
        st[i] = fr(st[i] + c[i])

    def sigma_all():
        for i in range(t):
            st[i] = pow5(st[i])

    def mix(mat):
        return [fr(sum(mat[j][i] * st[j] for j in range(t))) for i in range(t)]

    # Full rounds, first half
    for r in range(rounds_f // 2 - 1):
        sigma_all()
        for i in range(t):
            st[i] = fr(st[i] + c[(r + 1) * t + i])
        st = mix(m)
    # Mid full round (mix with the pre-partial matrix P)
    sigma_all()
    for i in range(t):
        st[i] = fr(st[i] + c[(rounds_f // 2) * t + i])
    st = mix(p)
    # Partial rounds: only st[0] goes through Sigma
    for r in range(n_rounds_p):
        st[0] = pow5(st[0])
        st[0] = fr(st[0] + c[(rounds_f // 2 + 1) * t + r])
        row = (2 * t - 1) * r
        new = fr(sum(s[row + i] * st[i] for i in range(t)))
        rest = [fr(st[i] + st[0] * s[row + t + i - 1]) for i in range(1, t)]
        st = [new] + rest
    # Full rounds, second half
    for r in range(rounds_f // 2 - 1):
        sigma_all()
        for i in range(t):
            st[i] = fr(st[i] + c[(rounds_f // 2 + 1) * t + n_rounds_p + r * t + i])
        st = mix(m)
    # Final full round: Sigma everywhere, then mix with M column 0
    sigma_all()
    return fr(sum(m[j][0] * st[j] for j in range(t)))


def to_be_hex(x: int) -> str:
    return fr(x).to_bytes(32, "big").hex()


def from_be_hex(h: str) -> int:
    return int(h.strip().lower().removeprefix("0x"), 16)


def be32_to_fr(b: bytes) -> int:
    return int.from_bytes(b, "big") % R


# ---------------------------------------------------------------------------
# EIP-0006 accumulator encodings — mirror of erebusid-core accumulator.rs
# (kept in lockstep by the conformance suite, not by shared code).
# ---------------------------------------------------------------------------
TAG_LEAF = b"erebusid:acc:leaf:v1:"
TAG_NODE = b"erebusid:acc:node:v1:"
TAG_EMPTY = b"erebusid:acc:empty:v1:"


def acc_leaf(element_be32: bytes) -> int:
    # Tags are encoded as BE field integers, left-padded to 32 bytes —
    # exactly erebusid-core `field_from_bytes`/`fr_from_be32` convention.
    return poseidon([be32_to_fr(TAG_LEAF), be32_to_fr(element_be32)])


def acc_node(left: int, right: int) -> int:
    return poseidon([be32_to_fr(TAG_NODE), left, right])


def acc_empty() -> int:
    return poseidon([be32_to_fr(TAG_EMPTY)])


def acc_root_of(elements: list) -> int:
    if not elements:
        return acc_empty()
    level = [acc_leaf(e) for e in elements]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [acc_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def selftest():
    """Known-answer checks against the values pinned in poseidon.rs tests."""
    checks = [
        (["1", "2"], "64d1384aff073b27ff1bb67e78a9bf44b60b59bb40f87f386283866e02ee5939"),
        (
            ["1", "2", "3"],
            "273f0694c44cd42536c953917f4be0f82c4b655973659e21d8c1952e16afb511",
        ),
        (["0", "0"], "6c2bac92f1ffd53ea9c3166480d221f6d8b716ce67ba22b751781cbd305bfc7b"),
        (
            ["12345", "67890"],
            "3b46df37507cb7a9bce1535c2952199ec2f79399a9fec5cddafa06daf8f7ef00",
        ),
    ]
    for args, want in checks:
        got = to_be_hex(poseidon([int(a) for a in args]))
        status = "OK " if got == want else "FAIL"
        print(f"[{status}] P({', '.join(args)}) = {got}" + ("" if got == want else f" (want {want})"))
        assert got == want, f"selftest mismatch on P({args})"
    print("poseidon_ref.py selftest: all known-answer checks PASS")


def main():
    ap = argparse.ArgumentParser(description="ErebusID Poseidon reference (Python)")
    ap.add_argument("inputs", nargs="*", help="decimal field inputs, e.g. 1 2 3")
    ap.add_argument("--hex", nargs="*", help="32-byte big-endian hex inputs")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--acc-root", nargs="*", help="EIP-0006 accumulator root of hex elements")
    ap.add_argument("--acc-empty", action="store_true", help="print the EIP-0006 empty root")
    args = ap.parse_args()

    if args.selftest:
        selftest()
    elif args.acc_empty:
        print(to_be_hex(acc_empty()))
    elif args.acc_root is not None:
        print(to_be_hex(acc_root_of([bytes.fromhex(h) for h in args.acc_root])))
    elif args.hex is not None:
        print(to_be_hex(poseidon([from_be_hex(h) for h in args.hex])))
    elif args.inputs:
        print(to_be_hex(poseidon([int(x) for x in args.inputs])))
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
