#!/usr/bin/env bash
# ===========================================================================
# party-phase1.sh — ONE independent party's contribution to the phase-1
# powers-of-tau chain (ErebusID §3.2 / §10.4, production ceremony).
#
# A party runs this on THEIR OWN machine. Their machine sees their
# entropy and nothing else; what leaves the machine is ONE file
# (the .ptau contribution) and its SHA-256, published for the next party.
#
# The party's obligations (PROTOCOL.md §2):
#   1. verify the INCOMING hash before contributing (refuse to contribute
#      to a transcript whose hash does not match the published one);
#   2. draw entropy from a local CSPRNG, never log it, never transmit it;
#   3. publish sha256(my_output) and the signed attestation
#      (attestation-template.md) for the next party;
#   4. (optional, §4) verify the drand beacon cryptographically.
#
# Usage:
#   party-phase1.sh --size 10 --in pot10_0000.ptau --expected-hash <sha256> \
#                   --name "Party A" --out-dir ./out
#
# The script is deliberately SELF-CONTAINED (snarkjs + openssl only): a
# party machine installs Node, snarkjs 0.7.4 and this directory, and can
# contribute without any other component of the repository.
# ===========================================================================
set -euo pipefail

SIZE=""; IN=""; EXPECTED=""; NAME="${NAME:-unspecified-party}"; OUTDIR="./out"
while [ $# -gt 0 ]; do
  case "$1" in
    --size) SIZE="$2"; shift 2;;
    --in) IN="$2"; shift 2;;
    --expected-hash) EXPECTED="$2"; shift 2;;
    --name) NAME="$2"; shift 2;;
    --out-dir) OUTDIR="$2"; shift 2;;
    *) echo "unknown arg $1" >&2; exit 1;;
  esac
done
[ -n "$SIZE" ] && [ -n "$IN" ] && [ -f "$IN" ] || { echo "usage: $0 --size <10|15|16|...> --in <incoming.ptau> --expected-hash <sha256> [--name ...] [--out-dir ...]" >&2; exit 1; }
command -v snarkjs >/dev/null || command -v npx >/dev/null || { echo "need snarkjs (npm i -g snarkjs@0.7.4)" >&2; exit 1; }
command -v openssl >/dev/null || { echo "need openssl" >&2; exit 1; }
command -v sha256sum >/dev/null || { echo "need sha256sum" >&2; exit 1; }

SNARK="snarkjs"; command -v snarkjs >/dev/null || SNARK="npx snarkjs"
mkdir -p "$OUTDIR"

# 1. VERIFY THE INCOMING HASH — refuse to build on an unverified transcript.
actual=$(sha256sum "$IN" | awk '{print $1}')
if [ -n "$EXPECTED" ]; then
  [ "$actual" = "$EXPECTED" ] || { echo "REFUSED: incoming $(basename "$IN") hash $actual != published $EXPECTED — \
do not contribute to an unverified transcript" >&2; exit 1; }
  echo "[OK] incoming transcript hash matches the published value: $actual"
else
  echo "[WARN] no --expected-hash given: recording the incoming hash without comparison" >&2
fi

# 2. LOCAL ENTROPY — generated here, destroyed with the process. Never logged.
ENTROPY=$(openssl rand -hex 32)
# The attestation carries the hash of the entropy hash — a commitment that
# lets a later auditor match THIS contribution to THIS attestation without
# ever learning the entropy itself.
ENTROPY_COMMIT=$(printf 'erebusid-ceremony-entropy:%s' "$ENTROPY" | sha256sum | awk '{print $1}')

# 3. CONTRIBUTE.
tag=$(printf '%s' "$NAME" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9' '-' | sed 's/-\+$//')
out="$OUTDIR/pot${SIZE}_${tag}.ptau"
# shellcheck disable=SC2086  # $ENTROPY is a single hex token
$SNARK powersoftau contribute "$IN" "$out" --name="$NAME (ErebusID production ceremony)" -e="$ENTROPY" -v
unset ENTROPY   # the entropy leaves memory here; nothing logs it

# 4. PUBLISH — the contribution hash, the entropy commitment, the transcript.
outhash=$(sha256sum "$out" | awk '{print $1}')
inhash=$(sha256sum "$IN" | awk '{print $1}')
# snarkjs exits 99 when asked for a version with no subcommand, and its
# output spans several lines: capture ONE clean line, never raw (a raw
# capture put a newline INSIDE the attestation JSON and broke it).
SNARK_VER="$($SNARK --version 2>/dev/null | head -1 || true)"
[ -n "$SNARK_VER" ] || SNARK_VER="unknown"
cat > "$OUTDIR/${tag}-phase1-attestation.json" <<EOF
{
  "party": "$NAME",
  "phase": 1,
  "pot_size": $SIZE,
  "incoming_file": "$(basename "$IN")",
  "incoming_sha256": "$inhash",
  "output_file": "$(basename "$out")",
  "output_sha256": "$outhash",
  "entropy_commitment_sha256": "$ENTROPY_COMMIT",
  "snarkjs": "${SNARK_VER}",
  "host_note": "contribution performed on this party's machine; entropy generated and destroyed locally, never logged, never transmitted",
  "completed_at_unix": $(date +%s)
}
EOF
echo ""
echo "================ PUBLISH (give to the coordinator + the next party) ================"
cat "$OUTDIR/${tag}-phase1-attestation.json"
echo "====================================================================================="
echo "# next party contributes on pot${SIZE}_${tag}.ptau with --expected-hash $outhash"
