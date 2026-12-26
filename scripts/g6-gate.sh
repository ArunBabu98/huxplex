#!/usr/bin/env bash
# G6 · S10 — the G6 gate suite: every gate test, by name, with its gate's id; the replay pins;
# and the adversarial soak.
#
#   docs/18-implementation-plan/08-g6-qbft-consensus.md, task S10:
#   "scripts/g6-gate.sh (rows held to fn g6_tN_ counts, as g4-gate.sh), the soak, … a CI step on
#    the matrix. Green on the three-architecture matrix, with the replay pin identical on all
#    three."
#
# Usage (from anywhere; paths are relative to the repository root):
#
#   scripts/g6-gate.sh [LIVE_RUNS] [SOAK_SECONDS]
#
#     LIVE_RUNS     how many times each live gate test runs (default 2)
#     SOAK_SECONDS  the soak's length (default 300, D18's 5 minutes; 0 skips it)
#
# The workspace test run already executes every row but the soak. This script exists for the
# reasons g3-gate.sh and g4-gate.sh do:
#
# 1. **A red step names the gate.** A failure reads "G6-T2 live", not "cargo test failed".
# 2. **Nothing is silently skipped.** A filter that matches nothing passes in cargo, so each row
#    declares how many tests it must run, and the script holds that count to the run *and* to the
#    definitions in the source (`fn g6_tN_`, `fn g6_soak_`, `fn d20_`), in both directions.
# 3. **What the matrix exists for.** The live tests (D16) race differently on every runner, so
#    each runs LIVE_RUNS times; G6-T5 prints this runner's figures (D31); the replay pins (D20)
#    are the same constants on every runner, so a green matrix is the same chain on all three
#    architectures; and the soak (D18, D32) runs here, on each.
set -euo pipefail

cd "$(dirname "$0")/.."

LIVE_RUNS="${1:-2}"
SOAK_SECONDS="${2:-300}"
[[ "$LIVE_RUNS" =~ ^[1-9][0-9]*$ ]] || { echo "LIVE_RUNS must be a positive integer"; exit 2; }
[[ "$SOAK_SECONDS" =~ ^[0-9]+$ ]] || { echo "SOAK_SECONDS must be a whole number"; exit 2; }

# ── The table ────────────────────────────────────────────────────────────────────────────────
# gate | crate | test file (crates/<crate>/tests/<file>.rs) | name filter | tests it must run |
# runs | how (test: an ordinary test; ignored: an #[ignore]d one) | show (its output is kept)
GATES=(
  "G6-T1 safety under f Byzantine, simulated (n = 4 and 7, every strategy)|hux-consensus|simulation|g6_t1_|3|1|test|no"
  "G6-T1 safety under a live two-faced validator|hux-node|gate|g6_t1_|1|$LIVE_RUNS|test|no"
  "G6-T2 liveness after partitions heal, simulated|hux-consensus|simulation|g6_t2_|1|1|test|no"
  "G6-T2 a live two-against-two partition stalls the chain, healing resumes it|hux-node|gate|g6_t2_|1|$LIVE_RUNS|test|no"
  "G6-T3 the signer guard under SIGKILL|hux-signer|crash|g6_t3_|1|1|test|no"
  "G6-T3 a live leader restarted after signing proposes the same block|hux-node|gate|g6_t3_|1|$LIVE_RUNS|test|no"
  "G6-T4 every consensus message is context-bound: each refusal by name|hux-consensus|pipeline|g6_t4_|5|1|test|no"
  "G6-T4 live forged votes are refused and their senders banned|hux-node|gate|g6_t4_|1|$LIVE_RUNS|test|no"
  "G6-T5 the cost of post-quantum signatures, measured and recounted|hux-node|gate|g6_t5_|1|1|test|yes"
  "D20 the replay pin: 64 simulated heights|hux-consensus|replay|d20_|1|1|test|no"
  "D20 the replay pin: 64 heights over real ledgers|hux-node|engine|d20_|1|1|test|no"
  "Soak: four validators, a rotating adversary, partitions and crashes (${SOAK_SECONDS}s)|hux-node|soak|g6_soak_|1|1|ignored|yes"
)

field() { cut -d'|' -f"$2" <<< "$1"; }

fail=0

# ── 1. The table matches the source ──────────────────────────────────────────────────────────
# Every (crate, file, prefix) the tests define has a row, and each row's count is exactly the
# number of tests its file defines under its prefix.
defined="$(grep -roE 'fn (g6_t[0-9]+|g6_soak|d20)_[a-z0-9_]+' crates/*/tests \
  | sed -E 's#^crates/([^/]+)/tests/([^/]+)\.rs:fn ((g6_t[0-9]+|g6_soak|d20)_)[a-z0-9_]+$#\1|\2|\3#' \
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
[[ "$fail" -eq 0 ]] || { echo; echo "G6 gate table is out of date: update ${0#./}."; exit 1; }

# ── 2. Run every gate ────────────────────────────────────────────────────────────────────────
cargo test -q --locked -p hux-consensus -p hux-signer -p hux-node --tests --no-run

summary=()
for row in "${GATES[@]}"; do
  gate="$(field "$row" 1)"
  crate="$(field "$row" 2)"
  file="$(field "$row" 3)"
  filter="$(field "$row" 4)"
  want="$(field "$row" 5)"
  runs="$(field "$row" 6)"
  how="$(field "$row" 7)"
  show="$(field "$row" 8)"
  extra=()
  if [[ "$how" == ignored ]]; then
    if [[ "$SOAK_SECONDS" -eq 0 ]]; then
      summary+=("skip  $gate (SOAK_SECONDS=0)")
      continue
    fi
    extra=(--ignored)
  fi
  echo
  echo "── $gate  ($crate tests/$file.rs, \"$filter\", ${runs}×)"
  for ((run = 1; run <= runs; run++)); do
    # One test thread: the live tests bind sockets and time their faults; side by side on a
    # small runner they would measure each other.
    if ! out="$(HUX_SOAK_SECONDS="$SOAK_SECONDS" cargo test -q --locked -p "$crate" --test "$file" -- \
        "$filter" ${extra[@]+"${extra[@]}"} --nocapture --test-threads=1 2>&1)"; then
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
    # The simulator reports how close a height came to its liveness bound, per batch of runs:
    # the closest is kept. G6-T5 and the soak print this runner's figures.
    grep -E '^TIGHTEST' <<< "$out" | sort -t'(' -k2 -n | tail -1 || true
    if [[ "$show" == yes ]]; then
      grep -vE '^(running [0-9]+ tests?|test result:|$)' <<< "$out" | sed -E 's/^test [a-z0-9_]+ \.\.\. //' || true
    fi
  done
  [[ "$fail" -eq 0 ]] && summary+=("ok    $gate ($want test(s), ${runs}×)")
  [[ "$fail" -eq 0 ]] || break
done

echo
# `${a[@]+…}`: bash 3.2 (macOS) calls an empty array unbound under `set -u`.
[[ "${#summary[@]}" -eq 0 ]] || printf '%s\n' "${summary[@]}"
[[ "$fail" -eq 0 ]] || { echo "G6 gate suite FAILED."; exit 1; }
echo "G6 gate suite OK on $(uname -m): every gate test ran, the number the table requires; the replay pins hold."
