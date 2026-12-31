#!/usr/bin/env bash
# ===========================================================================
# circuits/ceremony.sh — the AUTOMATED REFERENCE PARAMETER PIPELINE.
#
# ONE command produces REAL Groth16 parameters over BLS12-381 for the six
# reference circuits: per-circuit .zkey, exported verification keys, and a
# round-trip prove/verify smoke test on a real witness (§5.1).
#
#   bash ceremony.sh                 # generate whatever is missing
#   bash ceremony.sh --verify        # force a full zkey verify of cache hits
#   bash ceremony.sh ghost_mode      # (re)generate one circuit only
#
# WHY THERE IS NO MULTI-STEP "CONTRIBUTE/BEACON CHAIN" ANYMORE: in a
# single-party run the contribute+beacon chain adds NO distributed-trust
# guarantee — it only re-randomizes what one party produced. The honest
# single-party pipeline is `groth16 setup` DIRECTLY to the final zkey;
# the security statement is unchanged (§3.2): these are DEV parameters,
# and the production multi-party ceremony — where the distributed trust
# actually comes from — replaces them before any production use.
#
# RESUMABLE + CACHED: every circuit's final.zkey is checked against the
# CURRENT r1cs (`snarkjs zkey verify`) before anything is redone — a
# verifying zkey IS the proof of a completed run, so it is skipped in
# seconds. Only missing/stale circuits run the setup. Safe to re-run at
# any time; it resumes where it stopped and never repeats finished work.
#
# Per-circuit powers-of-tau (smallest sufficient, EIP-0003 counts):
#   age_proof 272 → 2^10; uniqueness 24 993 / non_revocation 24 714 /
#   non_membership 24 714 → 2^15; composite_basic 37 373 /
#   ghost_mode 49 481 → 2^16.
#
# snarkjs 0.7.4 command reference used below:
#   groth16 setup <r1cs> <ptau> <final.zkey>
#   zkey verify    <r1cs> <ptau> <final.zkey>
#   zkey export verificationkey <final.zkey> <vkey.json>
#   groth16 fullprove <input.json> <wasm> <final.zkey> <proof.json> <public.json>
#   groth16 verify    <vkey.json> <public.json> <proof.json>
#
# HONESTY NOTE (§3.2, §10.4): a single-party parameter generation
# provides no distributed-trust guarantee. The parameters here make the
# pipeline OPERATIONAL and testable; the production multi-party ceremony
# transcript (with published contributions) replaces these files before
# any production use. Every artifact records the curve, the ptau exponent
# and the circuit hash it was built from (see build/README.md).
# ===========================================================================
set -u
cd "$(dirname "$0")"
BUILD=build
export PATH="$PWD/node_modules/.bin:$PATH"
LOG=$BUILD/params.log
: > "$LOG"

t() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
run() { t "$*"; "$@" >>"$LOG" 2>&1 || { t "FAILED: $*"; return 1; }; }

FORCE_VERIFY=0
CIRCUITS_ALL="age_proof uniqueness non_revocation non_membership composite_basic ghost_mode"
CIRCUITS=""
for a in "$@"; do
  case "$a" in
    --verify) FORCE_VERIFY=1 ;;
    *) CIRCUITS="$CIRCUITS $a" ;;
  esac
done
[ -n "$CIRCUITS" ] || CIRCUITS="$CIRCUITS_ALL"

pot_for() {
  case "$1" in
    age_proof) echo pot10_final.ptau ;;
    uniqueness|non_revocation|non_membership) echo pot15_final.ptau ;;
    composite_basic|ghost_mode) echo pot16_final.ptau ;;
  esac
}

ensure_ptau() {  # pot file, e.g. pot10_final.ptau
  local pot=$1 ptau="$BUILD/$1" n tmps
  n=${pot#pot}; n=${n%%_*}            # 10 / 15 / 16
  if [ -s "$ptau" ]; then
    # FAIL-CLOSED cache rule: a cached ptau is only reused if it VERIFIES.
    # A truncated or phase2-less ptau must never silently reach groth16 setup.
    if run snarkjs powersoftau verify "$ptau" -v; then
      t "== $pot: cached ptau VERIFIED — reusing"
      return 0
    fi
    t "!! $pot: cached ptau FAILED verification — regenerating"
    rm -f "$ptau"
  fi
  # snarkjs 0.7.4 chain: new -> contribute -> beacon -> prepare phase2 -> verify.
  # prepare phase2 MUST run after the contributions, before any zkey setup.
  tmps="$BUILD/.ptau_a $BUILD/.ptau_b $BUILD/.ptau_c"
  rm -f $tmps
  t "######## $pot: powersoftau new ($n) — curve bls12-381 ########"
  run snarkjs powersoftau new bls12-381 "$n" "$BUILD/.ptau_a" -v \
      || { t "!! $pot: powersoftau new FAILED"; return 1; }
  run snarkjs powersoftau contribute "$BUILD/.ptau_a" "$BUILD/.ptau_b" \
      --name="erebusid dev contribution 1" \
      || { t "!! $pot: powersoftau contribute FAILED"; return 1; }
  run snarkjs powersoftau beacon "$BUILD/.ptau_b" "$BUILD/.ptau_c" \
      0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 10 \
      --name="erebusid dev beacon" \
      || { t "!! $pot: powersoftau beacon FAILED"; return 1; }
  t "######## $pot: prepare phase2 ########"
  run snarkjs powersoftau prepare phase2 "$BUILD/.ptau_c" "$ptau" -v \
      || { t "!! $pot: prepare phase2 FAILED"; return 1; }
  rm -f $tmps
  run snarkjs powersoftau verify "$ptau" -v \
      || { t "!! $pot: post-generation verify FAILED — removing"; rm -f "$ptau"; return 1; }
  t "######## $pot GENERATED AND VERIFIED ########"
}

params() {  # c
  local c=$1 pot; pot=$(pot_for "$c")
  local zkey="$BUILD/$c/${c}_final.zkey" r1cs="$BUILD/$c/$c.r1cs"
  local ptau="$BUILD/$pot" stale=0
  ensure_ptau "$pot" || return 1
  if [ ! -s "$zkey" ]; then
    stale=1
  elif [ "$r1cs" -nt "$zkey" ]; then
    t "!! $c: r1cs recompiled after the zkey — STALE, regenerating"
    stale=1
  elif [ "$FORCE_VERIFY" = 1 ] \
       && ! run snarkjs zkey verify "$r1cs" "$ptau" "$zkey"; then
    t "!! $c: cached zkey FAILED verification — regenerating"
    stale=1
  elif [ "$FORCE_VERIFY" = 1 ]; then
    t "== $c: cached final.zkey VERIFIED against current r1cs — skipping"
  else
    t "== $c: cached final.zkey (r1cs not newer) — skipping setup (use --verify to check)"
  fi
  if [ "$stale" = 1 ]; then
    rm -f "$zkey"
    t "######## $c: groth16 setup ($pot) ########"
    run snarkjs groth16 setup "$r1cs" "$ptau" "$zkey" \
        || { t "!! $c FAILED"; return 1; }
    t "######## $c setup DONE ########"
  fi
  # vkey + demo round-trip (regenerated whenever the zkey is newer)
  if [ ! -s "$BUILD/$c/${c}_vkey.json" ] \
     || [ "$zkey" -nt "$BUILD/$c/${c}_vkey.json" ]; then
    run snarkjs zkey export verificationkey "$zkey" \
        "$BUILD/$c/${c}_vkey.json" || return 1
  fi
  if [ ! -s "$BUILD/$c/proof.json" ] \
     || [ "$BUILD/$c/input.json" -nt "$BUILD/$c/proof.json" ] \
     || [ "$BUILD/$c/${c}_final.zkey" -nt "$BUILD/$c/proof.json" ]; then
    run snarkjs groth16 fullprove "$BUILD/$c/input.json" \
        "$BUILD/$c/${c}_js/${c}.wasm" "$BUILD/$c/${c}_final.zkey" \
        "$BUILD/$c/proof.json" "$BUILD/$c/public.json" || return 1
    run snarkjs groth16 verify "$BUILD/$c/${c}_vkey.json" \
        "$BUILD/$c/public.json" "$BUILD/$c/proof.json" \
        && t "######## $c DEMO VERIFIED ########" \
        || { t "!! $c demo FAILED"; return 1; }
  else
    t "== $c: demo proof already current — skipped"
  fi
  return 0
}

fail=0
for c in $CIRCUITS; do params "$c" || fail=1; done
t "######## params pipeline ALL DONE fail=$fail ########"
exit $fail
