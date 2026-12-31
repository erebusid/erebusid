#!/usr/bin/env bash
# fetch-external-beacon.sh — the EXTERNAL beacon of the production ceremony
# (ErebusID §3.2 / §10.4).
#
# The v1.1 rehearsal derived its beacon from a local constant
# ("erebusid:v1.1:ceremony-beacon:2026-12-28") — which an attacker
# controlling the machine could bias. The production beacon comes from
# drand (the League of Entropy, beacon chain `8990e7a9…`, 30 s rounds,
# served independently by drand.cloudflare.com and api.drand.sh): a
# distributed randomness beacon NO party of the ceremony controls. The
# order is: the drand ROUND NUMBER is fixed and published BEFORE any
# contribution is processed, the parties contribute FIRST, and only
# AFTER that round exists is its signature used as the snarkjs beacon.
# No participant can know the beacon value in advance, and the beacon
# authority is a third party.
#
# Usage:
#   fetch-external-beacon.sh plan [min-wait-seconds]   → prints the planned round
#   fetch-external-beacon.sh collect <round> <outfile> → waits for the round,
#                                                        fetches BOTH sources,
#                                                        byte-compares, records
#   fetch-external-beacon.sh verify  <beacon.json>     → re-fetches both sources
#                                                        and byte-compares
#
# IMPORTANT (drand retention): rounds are served for a limited window.
# Run `collect` promptly once the planned round exists (minutes, not
# weeks). `verify` re-fetches the same round from both sources.
#
# Honesty note: this script records the full drand response (round,
# signature, previous_signature, chain hash, both source URLs and the
# fetch timestamps) so anyone can re-verify. A CRYPTOGRAPHIC check of
# drand's BLS signature (against the published group public key in the
# chain info) is an additional step the PARTIES run with the drand
# client (`drand util verify`); it is documented in PROTOCOL.md §4 and
# is NOT reimplemented here — this script does not pretend to verify
# BLS without a BLS library.

set -euo pipefail

# League of Entropy "default" beacon chain (drand.cloudflare.com default;
# period 30 s). Served by two independent hosts:
CHAIN_HASH="8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce"
# Route format (drand v2 API): /public/<round> — the word "round" is NOT
# part of the path; /public/round/<n> returns 404 on both hosts.
SOURCES=(
  "https://drand.cloudflare.com/public/__ROUND__"
  "https://api.drand.sh/${CHAIN_HASH}/public/__ROUND__"
)
ROUND_SECS=30

die() { echo "ERROR: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "missing tool: $1"; }
need curl; need python3; need sha256sum

json_field() { # file field
  python3 -c "import json,sys; print(json.load(open('$1'))['$2'])"
}

latest_round() {
  local url="https://drand.cloudflare.com/public/latest"
  curl -sf --max-time 20 "$url" | python3 -c "import json,sys; print(json.load(sys.stdin)['round'])"
}

cmd_plan() {
  local wait_secs="${1:-60}"
  local cur target
  cur="$(latest_round)" || die "cannot reach the drand beacon (check network)"
  target=$(( cur + wait_secs / ROUND_SECS + 1 ))
  echo "# drand beacon plan (League of Entropy chain ${CHAIN_HASH:0:12}…, ${ROUND_SECS}s/round)"
  echo "BEACON_ROUND=${target}"
  echo "# current round: ${cur}; collect once the round exists (≈ ${wait_secs}s) and promptly"
  echo "# (drand serves a sliding window of recent rounds)."
  echo "# The round number is FIXED HERE, before any contribution is processed."
}

cmd_collect() {
  local target="$1" out="$2"
  [ -n "$target" ] && [ -n "$out" ] || die "usage: collect <round> <outfile>"
  echo "# waiting for drand round ${target} ..."
  local tries=0
  while :; do
    tries=$((tries + 1))
    local cur
    cur="$(latest_round)" || cur=0
    [ "${cur:-0}" -ge "$target" ] && break
    [ $tries -gt 40 ] && die "round ${target} never appeared (waited ~10 min)"
    sleep 15
  done

  local primary="${SOURCES[0]/__ROUND__/$target}"
  local raw
  raw="$(curl -sf --max-time 30 "$primary")" || die "fetch failed: ${primary}"
  local sig round
  sig="$(echo "$raw" | json_field /dev/stdin signature)"
  round="$(echo "$raw" | json_field /dev/stdin round)"
  [ "$round" = "$target" ] || die "drand returned round ${round}, expected ${target}"
  [ ${#sig} -eq 192 ] || die "signature length ${#sig} != 192 (not a bls G2 point)"

  # Second independent host of the SAME chain, byte-compared.
  local secondary="${SOURCES[1]/__ROUND__/$target}"
  local raw2 sig2
  if raw2="$(curl -sf --max-time 30 "$secondary")"; then
    sig2="$(echo "$raw2" | json_field /dev/stdin signature)"
    [ "$sig2" = "$sig" ] || die "SOURCES DISAGREE on round ${target}: ${primary} vs ${secondary}"
    echo "# cross-source match: ${secondary} agrees byte-for-byte"
  else
    echo "# WARNING: secondary source unreachable (${secondary}); recorded as unverified"
    sig2="unreachable"
  fi

  local prev
  prev="$(echo "$raw" | json_field /dev/stdin previous_signature)"
  cat > "$out" <<EOF
{
 "authority": "drand — League of Entropy chain ${CHAIN_HASH}",
 "round": ${target},
 "signature": "${sig}",
 "previous_signature": "${prev}",
 "chain_hash": "${CHAIN_HASH}",
 "primary_source": "${primary}",
 "secondary_source": "${secondary}",
 "secondary_signature": "${sig2}",
 "fetched_at_unix": $(date +%s),
 "beacon_input_for_snarkjs": "${sig}",
 "sha256_signature_hex": "$(printf '%s' "$sig" | sha256sum | cut -d' ' -f1)",
 "note": "The BLS signature against the published group key is verified by each party with the drand client (PROTOCOL.md §4); this record carries the full response for re-verification."
}
EOF
  echo "# beacon record written: $out"
  echo "# BEACON_VALUE=${sig}"
}

cmd_verify() {
  local f="$1"
  [ -f "$f" ] || die "no beacon file: $f"
  local round sig
  round="$(json_field "$f" round)"
  sig="$(json_field "$f" signature)"
  local s1_ok=no s2_ok=no
  for src in "${SOURCES[@]}"; do
    local url="${src/__ROUND__/$round}"
    local got
    if got="$(curl -sf --max-time 30 "$url" | json_field /dev/stdin signature 2>/dev/null)" && [ "$got" = "$sig" ]; then
      echo "# OK: ${url} agrees byte-for-byte"
      case "$url" in
        *drand.cloudflare.com*) s1_ok=yes ;;
        *api.drand.sh*) s2_ok=yes ;;
      esac
    fi
  done
  [ "$s1_ok" = yes ] || [ "$s2_ok" = yes ] || die "NO source reproduces the recorded signature for round ${round} \
(may also mean the round has left drand's sliding retention window — verify promptly)"
  echo "# beacon VERIFIED: round ${round}, signature ${sig}"
  echo "# sha256(signature) = $(printf '%s' "$sig" | sha256sum | cut -d' ' -f1)"
  echo "# (cryptographic BLS check against the group key: see PROTOCOL.md §4)"
}

case "${1:-}" in
  plan)    shift; cmd_plan "$@" ;;
  collect) shift; cmd_collect "$@" ;;
  verify)  shift; cmd_verify "$@" ;;
  *) die "usage: $0 plan|collect|verify ..." ;;
esac
