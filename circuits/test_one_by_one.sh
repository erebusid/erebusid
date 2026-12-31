#!/usr/bin/env bash
# test_one_by_one.sh — per-circuit fast validation, NO long ceremony.
#
# For each circuit, INDIVIDUALLY:
#   1. WITNESS: generate the witness from the Python-mirror input JSON with
#      the compiled wasm calculator — validates the entire EIP-0003
#      arithmetic chain (identity binding, registry membership, scoped
#      session tag, nullifier, non-membership paths) in seconds.
#   2. GROTH16 (only when final.zkey already exists): prove + verify the
#      witness — a full end-to-end cryptographic demonstration.
#   3. age_proof: NEGATIVE test — the minor witness MUST fail (validity is
#      forced, EIP-0001 §2).
#
# Missing zkeys are reported, never generated here: generating a pot16
# zkey takes ~10 min of machine time and is a separate, one-command job:
#   bash circuits/ceremony.sh composite_basic
set -u
cd "$(dirname "$0")"
export PATH="$PWD/node_modules/.bin:$PATH"
LOG=build/test-one-by-one.log
: > "$LOG"
pass=0; fail=0

witness() {  # c — returns 0 ONLY when the witness actually computes
  local c=$1
  # generate_witness.js exits 0 even on a usage error — check the output
  # file, not the exit code.
  rm -f "$BUILD/$c/witness_test.wtns"
  node "$BUILD/$c/${c}_js/generate_witness.js" "$BUILD/$c/${c}_js/${c}.wasm" \
       "$BUILD/$c/input.json" "$BUILD/$c/witness_test.wtns" >>"$LOG" 2>&1 \
    && [ -s "$BUILD/$c/witness_test.wtns" ]
}

for c in age_proof uniqueness non_revocation non_membership composite_basic ghost_mode; do
  BUILD=build
  echo "== $c =="
  if witness "$c" "$BUILD/$c/input.json"; then
    echo "   witness: PASS (EIP-0003 chain validates)"
    pass=$((pass+1))
  else
    echo "   witness: FAIL — see $LOG"
    fail=$((fail+1))
    continue
  fi
  rm -f "$BUILD/$c/witness_test.wtns"
  if [ -s "$BUILD/$c/${c}_final.zkey" ]; then
    if snarkjs groth16 fullprove "$BUILD/$c/input.json" \
         "$BUILD/$c/${c}_js/${c}.wasm" "$BUILD/$c/${c}_final.zkey" \
         "$BUILD/$c/proof.json" "$BUILD/$c/public.json" >>"$LOG" 2>&1 \
       && snarkjs groth16 verify "$BUILD/$c/${c}_vkey.json" \
         "$BUILD/$c/public.json" "$BUILD/$c/proof.json" >>"$LOG" 2>&1; then
      echo "   groth16: PASS (proof verified against vkey)"
      pass=$((pass+1))
    else
      echo "   groth16: FAIL — see $LOG"
      fail=$((fail+1))
    fi
  else
    echo "   groth16: SKIPPED (no final.zkey — one command: bash circuits/ceremony.sh $c)"
  fi
done

# Negative test: the minor witness must FAIL to compute (EIP-0001 §2).
echo "== age_proof negative (minor must fail) =="
rm -f /tmp/neg.wtns
if node build/age_proof/age_proof_js/generate_witness.js \
     build/age_proof/age_proof_js/age_proof.wasm \
     build/age_proof/input_negative.json /tmp/neg.wtns >>"$LOG" 2>&1 \
   && [ -s /tmp/neg.wtns ]; then
  echo "   negative: FAIL — a minor witness COMPUTED (must be impossible!)"
  rm -f /tmp/neg.wtns
  fail=$((fail+1))
else
  echo "   negative: PASS (minor witness rejected — validity forced)"
  pass=$((pass+1))
fi

echo "=================================="
echo "PASS: $pass   FAIL: $fail"
exit $fail
