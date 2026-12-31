#!/usr/bin/env bash
# ===========================================================================
# circuits/build.sh — compile the six reference circuits with circom 2.1.9
# (--prime bls12381) and lay out circuits/build/<name>/.
#
# EIP-0002: the compiled artifacts (r1cs, wasm, sym) are the reference
# build. The Groth16 setup/prove/verify steps live in circuits/ceremony.sh
# (reference dev ceremony — replace with the multi-party transcript §3.2).
#
# Requirements: circom 2.1.9 on PATH; circomlib 2.0.5 reachable via
#   npm install circomlib@2.0.5   (GPL-3.0 — a build-time dependency only;
#   nothing GPL is vendored into this Apache-2.0 repository)
# ===========================================================================
set -euo pipefail

CIRCUITS_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$CIRCUITS_DIR/build"
LIB_DIR="${CIRCOMLIB_DIR:-$CIRCUITS_DIR/node_modules/circomlib/circuits}"

if [ ! -d "$LIB_DIR" ]; then
    echo "circomlib not found at $LIB_DIR — run: (cd circuits && npm install circomlib@2.0.5)" >&2
    exit 1
fi

# The circuits include "circomlib/<file>" — resolve it against a local
# symlink into the npm-installed package (nothing GPL is vendored).
ln -sfn "$(cd "$LIB_DIR/.." && pwd)/circuits" "$CIRCUITS_DIR/circomlib"

CIRCUITS="age_proof uniqueness non_revocation composite_basic ghost_mode non_membership"

for name in $CIRCUITS; do
    out="$BUILD_DIR/$name"
    mkdir -p "$out"
    echo "== circom $name =="
    circom "$CIRCUITS_DIR/$name.circom" \
        -l "$LIB_DIR" -l "$CIRCUITS_DIR" \
        --prime bls12381 \
        --wasm --r1cs --sym \
        --output "$out"
done

echo
echo "== constraint counts =="
for name in $CIRCUITS; do
    n=$(snarkjs r1cs info "$BUILD_DIR/$name/$name.r1cs" 2>/dev/null \
        | grep -E "^# Constraints" | awk '{print $3}' || echo "?")
    printf "%-18s %s constraints\n" "$name" "$n"
done
echo "build complete: $BUILD_DIR"
