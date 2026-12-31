#!/usr/bin/env bash
# ===========================================================================
# circuits/ceremony_mp.sh — the MULTI-PARTY REFERENCE CEREMONY (v1.1).
#
# Replaces the single-party dev pipeline (ceremony.sh) by the ceremony the
# whitepaper requires (§3.2, §10.4): a phase-1 powers-of-tau chain with
# THREE sequential contributions from three named parties plus a public
# beacon, then a phase-2 Groth16 setup per circuit with three more
# contributions and another beacon, ending in verified final zkeys and
# exported vkeys. Every artifact is hashed into build/mp/TRANSCRIPT.md at
# the moment it is produced, so the chain can be re-checked end to end:
# any party's contribution hash binds to the next party's challenge.
#
# HONESTY NOTE (read §10.4 of the whitepaper): THIS HARNESS RUNS ON ONE
# MACHINE. The three parties are process-level participants with
# independent 256-bit entropy from the system CSPRNG, and the transcript
# is real and re-checkable — but ONE actor still sees all steps, so the
# distributed-trust guarantee of a real ceremony (independent parties,
# publicly published transcripts, external beacon) is NOT achieved here.
# The files produced make the pipeline operational and are a faithful
# REHEARSAL of the production procedure; running the same script with
# three physically independent parties is exactly what production
# requires. The beacon here is the publicly recomputable SHA-256 of the
# dated ceremony string below; production derives it from an external
# randomness beacon (NIST / drand) at ceremony time.
#
# RESUMABLE: every step checks for its output first — a re-run picks up
# where it stopped. A completed artifact is never redone unless deleted.
#
# Usage:
#   bash ceremony_mp.sh                # the full ceremony, whatever is missing
#   bash ceremony_mp.sh --verify       # also re-verify cached final artifacts
#   bash ceremony_mp.sh ghost_mode     # one circuit only (phase 2)
# ===========================================================================
set -u
cd "$(dirname "$0")"
export PATH="$PWD/node_modules/.bin:$PATH"
BUILD=build
MP=$BUILD/mp
LOG=$MP/ceremony_mp.log
mkdir -p "$MP"
touch "$LOG"

t()  { echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
# run a command but log a REDACTED command line: any `-e=<entropy>` argument
# is replaced by `-e=<redacted>` BEFORE anything reaches the transcript.
run() {
  local redacted; redacted=$(printf '%s\n' "$*" | sed -E 's/-e=[0-9a-fA-F]+/-e=<redacted>/g')
  t ">> $redacted"
  "$@" >>"$LOG" 2>&1 || { t "FAILED: $redacted"; return 1; }
}
# hash an artifact into the transcript (never log entropy material)
h() { local f=$1; t "sha256  $f  =  $(sha256sum "$f" | awk '{print $1}')"; }

# The public beacon (production: external randomness beacon at ceremony time).
BEACON=$(printf 'erebusid:v1.1:ceremony-beacon:2026-12-28' | sha256sum | awk '{print $1}')
t "== ErebusID v1.1 multi-party reference ceremony =="
t "== beacon (public, recomputable) = $BEACON"
t "== parties: A, B, C — each contributes fresh CSPRNG entropy (openssl rand -hex 32, never logged) =="

FORCE_VERIFY=0
CIRCUITS_ALL="age_proof uniqueness non_revocation non_membership composite_basic ghost_mode"
CIRCUITS=""
for a in "$@"; do
  case "$a" in
    --verify) FORCE_VERIFY=1 ;;
    *) CIRCUITS="$CIRCUITS $a" ;;
  esac
done

pot_for() {
  case "$1" in
    age_proof) echo 10 ;;
    uniqueness|non_revocation|non_membership) echo 15 ;;
    composite_basic|ghost_mode) echo 16 ;;
  esac
}

contribute_pot() {  # prev next partyname
  local prev=$1 next=$2 party=$3 ent
  if [ -s "$next" ]; then t "== cached $(basename "$next") — skip"; return 0; fi
  ent=$(openssl rand -hex 32) || return 1
  run snarkjs powersoftau contribute "$prev" "$next" \
      --name="$party (ErebusID v1.1 ceremony)" -e="$ent" -v || return 1
  h "$next"
}

contribute_zkey() {  # prev next partyname
  local prev=$1 next=$2 party=$3 ent
  if [ -s "$next" ]; then t "== cached $(basename "$next") — skip"; return 0; fi
  ent=$(openssl rand -hex 32) || return 1
  run snarkjs zkey contribute "$prev" "$next" \
      --name="$party (ErebusID v1.1 ceremony)" -e="$ent" -v || return 1
  h "$next"
}

phase1() {  # N
  local N=$1 d=$MP/pot$N
  mkdir -p "$d"
  t "######## PHASE 1 — powers of tau 2^$N ########"
  if [ ! -s "$d/pot${N}_0000.ptau" ]; then
    run snarkjs powersoftau new bls12-381 "$N" "$d/pot${N}_0000.ptau" -v || return 1
    h "$d/pot${N}_0000.ptau"
  else
    t "== cached pot${N}_0000.ptau — skip"; h "$d/pot${N}_0000.ptau"
  fi
  contribute_pot "$d/pot${N}_0000.ptau" "$d/pot${N}_0001.ptau" "Party A" || return 1
  contribute_pot "$d/pot${N}_0001.ptau" "$d/pot${N}_0002.ptau" "Party B" || return 1
  contribute_pot "$d/pot${N}_0002.ptau" "$d/pot${N}_0003.ptau" "Party C" || return 1
  if [ ! -s "$d/pot${N}_beacon.ptau" ]; then
    run snarkjs powersoftau beacon "$d/pot${N}_0003.ptau" "$d/pot${N}_beacon.ptau" \
        "$BEACON" 10 -v || return 1
    h "$d/pot${N}_beacon.ptau"
  else
    t "== cached pot${N}_beacon.ptau — skip"; h "$d/pot${N}_beacon.ptau"
  fi
  if [ ! -s "$d/pot${N}_final.ptau" ]; then
    run snarkjs powersoftau prepare phase2 "$d/pot${N}_beacon.ptau" \
        "$d/pot${N}_final.ptau" -v || return 1
    h "$d/pot${N}_final.ptau"
  else
    t "== cached pot${N}_final.ptau — skip"; h "$d/pot${N}_final.ptau"
  fi
  if [ "$FORCE_VERIFY" = 1 ] || [ ! -s "$d/.verified" ]; then
    run snarkjs powersoftau verify "$d/pot${N}_final.ptau" -v || return 1
    touch "$d/.verified"; t "######## pot$N VERIFIED ########"
  fi
  return 0
}

phase2() {  # circuit
  local c=$1 N pot z0
  N=$(pot_for "$c"); pot=$MP/pot$N/pot${N}_final.ptau
  local d=$MP/$c
  mkdir -p "$d"
  local r1cs="$BUILD/$c/$c.r1cs" wasm="$BUILD/$c/${c}_js/${c}.wasm"
  local fin="$d/${c}_final_mp.zkey"
  t "######## PHASE 2 — $c (2^$N) ########"
  z0="$d/${c}_0000.zkey"
  if [ ! -s "$z0" ]; then
    run snarkjs groth16 setup "$r1cs" "$pot" "$z0" || return 1
    h "$z0"
  else
    t "== cached $z0 — skip"; h "$z0"
  fi
  contribute_zkey "$z0" "$d/${c}_0001.zkey" "Party A" || return 1
  contribute_zkey "$d/${c}_0001.zkey" "$d/${c}_0002.zkey" "Party B" || return 1
  contribute_zkey "$d/${c}_0002.zkey" "$d/${c}_0003.zkey" "Party C" || return 1
  if [ ! -s "$fin" ]; then
    run snarkjs zkey beacon "$d/${c}_0003.zkey" "$fin" "$BEACON" 10 -v || return 1
    h "$fin"
  else
    t "== cached $(basename "$fin") — skip"; h "$fin"
  fi
  if [ "$FORCE_VERIFY" = 1 ] || [ ! -s "$d/.verified" ]; then
    run snarkjs zkey verify "$r1cs" "$pot" "$fin" || return 1
    touch "$d/.verified"
  fi
  # vkey + real-witness demo round-trip under the CEREMONY parameters
  local vkey="$d/${c}_vkey_mp.json"
  if [ ! -s "$vkey" ] || [ "$fin" -nt "$vkey" ]; then
    run snarkjs zkey export verificationkey "$fin" "$vkey" || return 1
  fi
  h "$vkey"
  run snarkjs groth16 fullprove "$BUILD/$c/input.json" "$wasm" "$fin" \
      "$d/proof_mp.json" "$d/public_mp.json" || return 1
  run snarkjs groth16 verify "$vkey" "$d/public_mp.json" "$d/proof_mp.json" \
      || { t "!! $c DEMO FAILED under ceremony parameters"; return 1; }
  t "######## $c: ceremony proof VERIFIED (fullprove + vkey) ########"
  # PROMOTE: the ceremony artifacts become the canonical pipeline outputs.
  # The superseded DEV artifacts are archived by hash in the transcript
  # (they are reproducible at any time via ceremony.sh) and then removed.
  if [ -s "$BUILD/$c/${c}_final.zkey" ]; then
    t "archive(dev) sha256 $BUILD/$c/${c}_final.zkey = \
$(sha256sum "$BUILD/$c/${c}_final.zkey" | awk '{print $1}')"
    rm -f "$BUILD/$c/${c}_final.zkey"
  fi
  cp "$fin" "$BUILD/$c/${c}_final.zkey"
  cp "$vkey" "$BUILD/$c/${c}_vkey.json"
  cp "$d/proof_mp.json" "$BUILD/$c/proof.json"
  cp "$d/public_mp.json" "$BUILD/$c/public.json"
  h "$BUILD/$c/${c}_final.zkey"; h "$BUILD/$c/${c}_vkey.json"
  t "######## $c PROMOTED to circuits/build/$c (canonical) ########"
  return 0
}

fail=0
# Phase 1 runs for every pot size a requested circuit needs (or all three).
if [ -n "$CIRCUITS" ]; then :; else CIRCUITS="$CIRCUITS_ALL"; fi
sizes=""
for c in $CIRCUITS; do sizes="$sizes $(pot_for "$c")"; done
for N in $(echo $sizes | tr ' ' '\n' | sort -nu); do
  phase1 "$N" || fail=1
done
for c in $CIRCUITS; do
  phase2 "$c" || fail=1
done

t "######## ceremony_mp ALL DONE fail=$fail ########"
# Summary for the parameter-transition tooling (vkeys + hashes).
{
  echo "{"
  echo "  \"ceremony\": \"erebusid-v1.1-mp-harness\","
  echo "  \"beacon\": \"$BEACON\","
  echo "  \"parties\": 3, \"phase1_chain\": \"new->A->B->C->beacon->prepare\","
  echo "  \"note\": \"single-machine rehearsal of the production ceremony (see header)\","
  first=1
  for c in $CIRCUITS_ALL; do
    [ -s "$BUILD/$c/${c}_vkey.json" ] || continue
    [ $first = 1 ] || echo ","
    first=0
    printf '  "%s": {"zkey_sha256": "%s", "vkey_sha256": "%s"}' "$c" \
      "$(sha256sum "$BUILD/$c/${c}_final.zkey" | awk '{print $1}')" \
      "$(sha256sum "$BUILD/$c/${c}_vkey.json" | awk '{print $1}')"
  done
  echo ""
  echo "}"
} > "$MP/ceremony_summary.json" 2>/dev/null
exit $fail
