#!/usr/bin/env bash
# ===========================================================================
# circuits/demo.sh — end-to-end ZK demonstration (EIP-0002 §6).
#
# For each compiled circuit: compute the witness from the Python-generated
# input JSON, produce a REAL Groth16 proof under the dev parameters (ceremony.sh), and
# VERIFY it against the exported vkey. Plus the negative test: the minor
# birthdate witness (input_negative.json) must FAIL to compute — a proof of
# valid = 0 cannot exist (EIP-0001 §2).
#
# Run AFTER ceremony.sh. Requires: node (witness gen), snarkjs.
# ===========================================================================
set -uo pipefail

CIRCUITS_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD="$CIRCUITS_DIR/build"
DEMO_LOG="$BUILD/demo.log"

CIRCUITS="age_proof uniqueness non_revocation non_membership composite_basic ghost_mode"
pass=0; fail=0

echo "== ErebusID ZK demo — $(date -u +%Y-%m-%dT%H:%M:%SZ) ==" | tee "$DEMO_LOG"

# Negative test FIRST: an ineligible birthdate must fail witness generation.
if [ -f "$BUILD/age_proof/age_proof_js/age_proof.wasm" ]; then
    if node "$BUILD/age_proof/age_proof_js/generate_witness.js" \
        "$BUILD/age_proof/age_proof_js/age_proof.wasm" \
        "$BUILD/age_proof/input_negative.json" \
        /tmp/should_not_exist.wtns 2>/tmp/negative.err; then
        echo "FAIL   age_proof negative test: an INELIGIBLE witness computed!" | tee -a "$DEMO_LOG"
        fail=$((fail+1))
    else
        echo "PASS   age_proof negative: ineligible birthdate rejected at witness time" | tee -a "$DEMO_LOG"
        pass=$((pass+1))
    fi
fi

for name in $CIRCUITS; do
    out="$BUILD/$name"
    wasm="$out/${name}_js/${name}.wasm"
    gen="$out/${name}_js/generate_witness.js"
    # canonical final zkey (ceremony.sh / ceremony_mp.sh output); the
    # legacy _0001 naming is still accepted
    zkey="$out/${name}_final.zkey"
    [ -f "$zkey" ] || zkey="$out/${name}_0001.zkey"
    vkey="$out/${name}_vkey.json"
    input="$out/input.json"
    for f in "$wasm" "$gen" "$zkey" "$vkey" "$input"; do
        if [ ! -f "$f" ]; then echo "SKIP   $name (missing $(basename "$f"))" | tee -a "$DEMO_LOG"; continue 2; fi
    done
    if node "$gen" "$wasm" "$input" "$out/witness.wtns" 2>>"$DEMO_LOG" \
       && snarkjs groth16 prove "$zkey" "$out/witness.wtns" "$out/proof.json" "$out/public.json" 2>>"$DEMO_LOG" \
       && snarkjs groth16 verify "$vkey" "$out/public.json" "$out/proof.json" 2>>"$DEMO_LOG"; then
        pub=$(python3 -c "import json;print(len(json.load(open('$out/public.json'))))")
        echo "PASS   $name: witness + Groth16 proof + verify OK ($pub public inputs)" | tee -a "$DEMO_LOG"
        pass=$((pass+1))
    else
        echo "FAIL   $name: see $DEMO_LOG" | tee -a "$DEMO_LOG"
        fail=$((fail+1))
    fi
done

echo "== demo summary: $pass passed, $fail failed ==" | tee -a "$DEMO_LOG"
[ "$fail" -eq 0 ]
