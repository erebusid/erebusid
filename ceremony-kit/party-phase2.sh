#!/usr/bin/env bash
# ===========================================================================
# party-phase2.sh — ONE independent party's contribution to a circuit's
# phase-2 zkey chain (ErebusID §3.2 / §10.4, production ceremony).
#
# Same obligations as party-phase1.sh, applied to the per-circuit zkey:
# verify the incoming zkey hash, contribute locally (entropy never leaves
# the machine), publish the output hash + attestation.
#
# Usage:
#   party-phase2.sh --r1cs <circuit.r1cs> --ptau <phase1_final.ptau> \
#                   --in <incoming.zkey> --expected-hash <sha256> \
#                   --name "Party A" --out-dir ./out
#
# (The FIRST party omits --in/--expected-hash; the coordinator's
# `groth16 setup` output IS the incoming zkey for them.)
# ===========================================================================
set -euo pipefail

R1CS=""; PTAU=""; IN=""; EXPECTED=""; NAME="${NAME:-unspecified-party}"; OUTDIR="./out"
while [ $# -gt 0 ]; do
  case "$1" in
    --r1cs) R1CS="$2"; shift 2;;
    --ptau) PTAU="$2"; shift 2;;
    --in) IN="$2"; shift 2;;
    --expected-hash) EXPECTED="$2"; shift 2;;
    --name) NAME="$2"; shift 2;;
    --out-dir) OUTDIR="$2"; shift 2;;
    *) echo "unknown arg $1" >&2; exit 1;;
  esac
done
[ -n "$R1CS" ] && [ -f "$R1CS" ] && [ -n "$PTAU" ] && [ -f "$PTAU" ] || { echo "need --r1cs <file.r1cs> --ptau <phase1-final.ptau>" >&2; exit 1; }
command -v snarkjs >/dev/null || command -v npx >/dev/null || { echo "need snarkjs 0.7.4" >&2; exit 1; }
command -v openssl >/dev/null || { echo "need openssl" >&2; exit 1; }
SNARK="snarkjs"; command -v snarkjs >/dev/null || SNARK="npx snarkjs"
mkdir -p "$OUTDIR"
cir=$(basename "$R1CS" .r1cs)

if [ -z "$IN" ]; then
  echo "[info] first party: running the Groth16 setup locally"
  IN="$OUTDIR/${cir}_0000.zkey"
  $SNARK groth16 setup "$R1CS" "$PTAU" "$IN"
fi
[ -f "$IN" ] || { echo "missing incoming zkey: $IN" >&2; exit 1; }

# 1. VERIFY the incoming zkey against the published hash.
actual=$(sha256sum "$IN" | awk '{print $1}')
if [ -n "$EXPECTED" ]; then
  [ "$actual" = "$EXPECTED" ] || { echo "REFUSED: incoming zkey hash $actual != published $EXPECTED" >&2; exit 1; }
  echo "[OK] incoming zkey hash matches: $actual"
fi

# 2. LOCAL ENTROPY, never logged, never transmitted.
ENTROPY=$(openssl rand -hex 32)
ENTROPY_COMMIT=$(printf 'erebusid-ceremony-entropy:%s' "$ENTROPY" | sha256sum | awk '{print $1}')

# 3. CONTRIBUTE.
tag=$(printf '%s' "$NAME" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9' '-' | sed 's/-\+$//')
out="$OUTDIR/${cir}_${tag}.zkey"
# shellcheck disable=SC2086
$SNARK zkey contribute "$IN" "$out" --name="$NAME (ErebusID production ceremony)" -e="$ENTROPY" -v
unset ENTROPY

outhash=$(sha256sum "$out" | awk '{print $1}')
inhash=$(sha256sum "$IN" | awk '{print $1}')
cat > "$OUTDIR/${cir}-${tag}-phase2-attestation.json" <<EOF
{
  "party": "$NAME",
  "phase": 2,
  "circuit": "$cir",
  "incoming_file": "$(basename "$IN")",
  "incoming_sha256": "$inhash",
  "output_file": "$(basename "$out")",
  "output_sha256": "$outhash",
  "entropy_commitment_sha256": "$ENTROPY_COMMIT",
  "completed_at_unix": $(date +%s)
}
EOF
echo ""
echo "================ PUBLISH (give to the coordinator + the next party) ================"
cat "$OUTDIR/${cir}-${tag}-phase2-attestation.json"
echo "====================================================================================="
echo "# next party contributes on ${cir}_${tag}.zkey with --expected-hash $outhash"
