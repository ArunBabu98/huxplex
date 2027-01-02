#!/usr/bin/env bash
# G7 · S12 — the G7 gate suite: every G7 gate test, by name, with its gate's id.
#
#   docs/18-implementation-plan/09-g7-devnet.md, D13 and D25 (the owner's decisions):
#   "a row for every `fn g7_` the tests define, counts held in both directions as g6-gate.sh;
#    live and process tests twice per runner. The 24-hour soak stays local (S13)."
#   D26 (the owner's decision): the soak itself also runs here, for five minutes.
#
# Usage (from anywhere; paths are relative to the repository root):
#
#   scripts/g7-gate.sh [LIVE_RUNS] [SOAK_SECONDS]
#
#     LIVE_RUNS     how many times each live or process test runs (default 2)
#     SOAK_SECONDS  the soak's length (default 300, the shortest that fits every event; 0 skips it)
#
# The workspace test run already executes every row but the soak. This script exists for the reasons
# g3-, g4- and g6-gate.sh do:
#
# 1. **A red step names the gate.** A failure reads "G7-T2 … (processes)", not "cargo test
#    failed".
# 2. **Nothing is silently skipped.** A filter that matches nothing passes in cargo, so each row
#    declares how many tests it must run, and the script holds that count to the run *and* to the
#    definitions in the source (every `fn g7_…`), in both directions: a G7 test with no row fails
#    the table, as does a row whose tests are gone.
# 3. **What the matrix exists for.** The live tests (tasks over real sockets) and the process
#    tests (the `hux-node` and `hux-signer` binaries, started, killed and restarted) race
#    differently on every runner, so each runs LIVE_RUNS times. The ledger and engine tests are
#    deterministic and run once; the golden vectors are the same bytes on every architecture.
#
# G7-T5, the dependency audit, is `scripts/check-critical-path.sh`, a step of the static gates.
# G7-T1 is the soak for 24 hours, on the reference machine (`scripts/g7-soak.sh`); here the same
# test runs for five minutes, every event squeezed in, so it cannot rot. G7-T4 (the report) is
# local (S14).
set -euo pipefail

cd "$(dirname "$0")/.."

LIVE_RUNS="${1:-2}"
SOAK_SECONDS="${2:-300}"
[[ "$LIVE_RUNS" =~ ^[1-9][0-9]*$ ]] || { echo "LIVE_RUNS must be a positive integer"; exit 2; }
[[ "$SOAK_SECONDS" =~ ^[0-9]+$ ]] || { echo "SOAK_SECONDS must be a whole number"; exit 2; }

# ── The table ────────────────────────────────────────────────────────────────────────────────
# gate | crate | test file (crates/<crate>/tests/<file>.rs) | name filter | tests it must run |
# runs (`soak`: once, #[ignore]d, for SOAK_SECONDS, its summary printed)
GATES=(
  "G7-E1 fees burn, and nothing else changes supply (property test)|hux-state|fee|g7_e1_|1|1"
  "G7-E2 a double-sign is slashed once, in the ledger|hux-state|stake|g7_e2_|1|1"
  "G7-E2 a double vote on a bonded chain burns the bond once, in the engine|hux-node|engine|g7_e2_|1|1"
  "G7-E2 a live two-faced validator loses its bond|hux-node|gate|g7_e2_|1|$LIVE_RUNS"
  "G7-E2 the slash transaction's golden vector|hux-types|consensus_encoding|g7_slash_|1|1"
  "G7-E3 a causal regression is slashed from headers alone, in the ledger|hux-state|stake|g7_e3_|1|1"
  "G7-E3 a causal regression is convicted from headers and slashed, in the engine|hux-node|engine|g7_e3_|1|1"
  "G7-E3 the causal-regression evidence's golden vector|hux-types|evidence|g7_causal_|1|1"
  "G7-E4 a parameter change is in force from the next block, in the ledger|hux-state|parameters|g7_e4_|1|1"
  "G7-E4 a parameter change is committed everywhere and binds the next block, in the engine|hux-node|engine|g7_e4_|1|1"
  "G7-E4 the parameter change's golden vector|hux-types|consensus_encoding|g7_parameter_|1|1"
  "G7-T1 the soak, shortened: crashes, a halt, load and joins (${SOAK_SECONDS}s, processes)|hux-node|devnet_soak|g7_t1_|1|soak"
  "G7-T2 a follower from genesis finds the validators by their records and outlives its bootstrap (processes)|hux-node|devnet|g7_t2_|1|$LIVE_RUNS"
  "G7-T3 a follower restored from a certified snapshot follows and holds the same state (processes)|hux-node|devnet|g7_t3_|1|$LIVE_RUNS"
  "S6 the live cluster pays fees, slashes and changes a parameter|hux-node|gate|g7_s6_|1|$LIVE_RUNS"
  "S7 a signer that stops answering costs votes, not the engine|hux-node|engine|g7_s7_|3|1"
  "S7 a live validator whose signer stops loses votes, not its node|hux-node|gate|g7_s7_|1|$LIVE_RUNS"
  "S7 a killed signer never equivocates; a killed node frees its signer (processes)|hux-signer|process|g7_s7_|2|$LIVE_RUNS"
  "S8 a devnet of processes started from nothing finalizes blocks with transactions|hux-node|devnet|g7_s8_|1|$LIVE_RUNS"
  "S10 validator records are found, and any other key's refused by name (live)|hux-network|validator_records|g7_s10_|1|$LIVE_RUNS"
  "S10 a live validator publishes its record, and only its own|hux-node|cluster|g7_s10_|1|$LIVE_RUNS"
  "S11 the live mempool topic carries only what a pool admits|hux-node|cluster|g7_s11_|1|$LIVE_RUNS"
)

field() { cut -d'|' -f"$2" <<< "$1"; }

fail=0

# ── 1. The table matches the source ──────────────────────────────────────────────────────────
# Every (crate, file, prefix) the tests define has a row, and each row's count is exactly the
# number of tests its file defines under its prefix. A prefix is `g7_` and the name's next word.
defined="$(grep -roE 'fn g7_[a-z0-9]+_[a-z0-9_]+' crates/*/tests \
  | sed -E 's#^crates/([^/]+)/tests/([^/]+)\.rs:fn (g7_[a-z0-9]+_)[a-z0-9_]+$#\1|\2|\3#' \
  | sort)"
while IFS= read -r site; do
  [[ -z "$site" ]] && continue
  printf '%s\n' "${GATES[@]}" | cut -d'|' -f2-4 | grep -qxF "$site" \
    || { echo "FAIL  tests define ${site##*|}… in ${site%|*} but the gate table has no row for it"; fail=1; }
done <<< "$(sort -u <<< "$defined")"
for row in "${GATES[@]}"; do
  site="$(field "$row" 2)|$(field "$row" 3)|$(field "$row" 4)"
  count="$(grep -cxF "$site" <<< "$defined" || true)"
  if [[ "$count" != "$(field "$row" 5)" ]]; then
    echo "FAIL  $(field "$row" 1): the table expects $(field "$row" 5) test(s), the source defines $count"
    fail=1
  fi
done
[[ "$fail" -eq 0 ]] || { echo; echo "G7 gate table is out of date: update ${0#./}."; exit 1; }

# ── 2. Run every gate ────────────────────────────────────────────────────────────────────────
# Built once, binaries included: the process tests start `hux-node` and `hux-signer`.
cargo test -q --locked -p hux-types -p hux-state -p hux-signer -p hux-network -p hux-node --tests --no-run

summary=()
for row in "${GATES[@]}"; do
  gate="$(field "$row" 1)"
  crate="$(field "$row" 2)"
  file="$(field "$row" 3)"
  filter="$(field "$row" 4)"
  want="$(field "$row" 5)"
  runs="$(field "$row" 6)"
  extra=()
  if [[ "$runs" == soak ]]; then
    if [[ "$SOAK_SECONDS" -eq 0 ]]; then
      summary+=("skip  $gate (SOAK_SECONDS=0)")
      continue
    fi
    runs=1
    extra=(--ignored --nocapture)
  fi
  echo
  echo "── $gate  ($crate tests/$file.rs, \"$filter\", ${runs}×)"
  for ((run = 1; run <= runs; run++)); do
    # One test thread: the live and process tests bind sockets and time their faults; side by
    # side on a small runner they would measure each other.
    if ! out="$(HUX_SOAK_SECONDS="$SOAK_SECONDS" cargo test -q --locked -p "$crate" --test "$file" -- \
        "$filter" ${extra[@]+"${extra[@]}"} --test-threads=1 2>&1)"; then
      echo "$out"
      echo "FAIL  $gate, run $run of $runs"
      fail=1
      break
    fi
    ran="$(grep -oE 'test result: ok\. [0-9]+ passed' <<< "$out" | grep -oE '[0-9]+ passed' | cut -d' ' -f1)"
    if [[ "$ran" != "$want" ]]; then
      echo "$out"
      echo "FAIL  $gate: ran ${ran:-0} test(s), the table requires $want"
      fail=1
      break
    fi
    # The soak prints what this runner measured.
    [[ "${#extra[@]}" -eq 0 ]] || grep -E '^(G7-T1 soak|  )' <<< "$out" || true
  done
  [[ "$fail" -eq 0 ]] && summary+=("ok    $gate ($want test(s), ${runs}×)")
  [[ "$fail" -eq 0 ]] || break
done

echo
# `${a[@]+…}`: bash 3.2 (macOS) calls an empty array unbound under `set -u`.
[[ "${#summary[@]}" -eq 0 ]] || printf '%s\n' "${summary[@]}"
[[ "$fail" -eq 0 ]] || { echo "G7 gate suite FAILED."; exit 1; }
echo "G7 gate suite OK on $(uname -m): every G7 gate test ran, the number the table requires."
