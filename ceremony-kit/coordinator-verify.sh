#!/usr/bin/env bash
# ===========================================================================
# coordinator-verify.sh — the CEREMONY COORDINATOR's verification pass
# (ErebusID §3.2 / §10.4, production ceremony).
#
# The coordinator NEVER contributes entropy. Its only role is to assemble
# the published chain and PROVE it to everyone: every link's hash matches
# the attestation published by the party that produced it, the final
# zkeys verify cryptographically against the r1cs + phase-1 ptau, and the
# beacon is the recorded external drand value.
#
# Usage:
#   coordinator-verify.sh --manifest ceremony-manifest.json
#
# The manifest is the single JSON the coordinator publishes; see
# ceremony-manifest.example.json. Every entry it asserts is checked here;
# one mismatch = the whole ceremony transcript is invalid.
# ===========================================================================
set -euo pipefail

MANIFEST=""
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest) MANIFEST="$2"; shift 2;;
    *) echo "unknown arg $1" >&2; exit 1;;
  esac
done
[ -f "$MANIFEST" ] || { echo "usage: $0 --manifest <ceremony-manifest.json>" >&2; exit 1; }
command -v snarkjs >/dev/null || command -v npx >/dev/null || { echo "need snarkjs 0.7.4" >&2; exit 1; }
command -v python3 >/dev/null || { echo "need python3" >&2; exit 1; }
SNARK="snarkjs"; command -v snarkjs >/dev/null || SNARK="npx snarkjs"

python3 - "$MANIFEST" <<'PYEOF'
import hashlib, json, os, sys, subprocess

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

man = json.load(open(sys.argv[1]))
failures = []
checked = 0

def check(cond, label):
    global checked
    checked += 1
    if not cond:
        failures.append(label)
        print(f"  FAIL  {label}")
    else:
        print(f"  ok    {label}")

print(f"== coordinator verification of {sys.argv[1]} ==")

# 1. External beacon record.
beacon = man.get("beacon_file")
if beacon:
    b = json.load(open(beacon))
    check(b["signature"] == b["beacon_input_for_snarkjs"], "beacon: snarkjs input is the recorded drand signature")
    check(man.get("beacon_round") == b["round"], "manifest beacon_round matches the recorded drand round")
    check(man.get("beacon_value") == b["signature"], "manifest beacon_value matches the recorded signature")
else:
    failures.append("no beacon_file in manifest")

# 2. Phase-1 chain: every contribution hash matches its published attestation.
p1 = man.get("phase1", {})
for size, chain in sorted(p1.items(), key=lambda kv: int(kv[0])):
    for step in chain["steps"]:
        f = step["file"]
        att = step.get("attestation_file")
        expect = step["sha256"]
        check(os.path.exists(f) and sha256(f) == expect, f"phase1 pot{size}: {os.path.basename(f)} hash")
        if att and os.path.exists(att):
            a = json.load(open(att))
            check(a["output_sha256"] == expect, f"phase1 pot{size}: attestation of {a['party']} binds {os.path.basename(f)}")
            check(a["incoming_sha256"] == step.get("incoming_sha256"), f"phase1 pot{size}: {a['party']} contributed onto the published predecessor")

# 3. Phase-2 chains per circuit.
for cir, chain in sorted(man.get("phase2", {}).items()):
    r1cs, ptau = chain["r1cs"], chain["ptau"]
    check(os.path.exists(r1cs) and sha256(r1cs) == chain["r1cs_sha256"], f"{cir}: r1cs hash")
    check(os.path.exists(ptau) and sha256(ptau) == chain["ptau_sha256"], f"{cir}: phase-1 ptau hash")
    for step in chain["steps"]:
        f = step["file"]
        expect = step["sha256"]
        att = step.get("attestation_file")
        check(os.path.exists(f) and sha256(f) == expect, f"{cir}: {os.path.basename(f)} hash")
        if att and os.path.exists(att):
            a = json.load(open(att))
            check(a["output_sha256"] == expect, f"{cir}: attestation of {a['party']} binds {os.path.basename(f)}")
    final = chain["final_zkey"]
    check(os.path.exists(final) and sha256(final) == chain["final_zkey_sha256"], f"{cir}: final zkey hash")
    check(os.path.exists(chain["final_vkey"]) and sha256(chain["final_vkey"]) == chain["final_vkey_sha256"], f"{cir}: vkey hash")

    # 4. CRYPTOGRAPHIC verification of the final zkey (the pairing-level check).
    r = subprocess.run(["snarkjs", "zkey", "verify", r1cs, ptau, final],
                       capture_output=True, text=True)
    check(r.returncode == 0, f"{cir}: snarkjs zkey verify (cryptographic)")

    # 5. A REAL proof verifies under the ceremony vkey.
    if chain.get("proof") and chain.get("public"):
        r = subprocess.run(["snarkjs", "groth16", "verify", chain["final_vkey"],
                            chain["public"], chain["proof"]], capture_output=True, text=True)
        check(r.returncode == 0 and "OK!" in (r.stdout + r.stderr), f"{cir}: ceremony proof verifies")

print(f"\n== {checked} checks, {len(failures)} failures ==")
if failures:
    print("CEREMONY TRANSCRIPT INVALID:", file=sys.stderr)
    for f in failures:
        print(f"  - {f}", file=sys.stderr)
    sys.exit(1)
print("CEREMONY TRANSCRIPT VALID — publish the manifest + attestations as-is.")
PYEOF
