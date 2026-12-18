#!/usr/bin/env bash
# G3 · S9 — the G3 gate suite: every gate test, by name, with its gate's id.
#
#   docs/18-implementation-plan/06-g3-hrm-state.md, task S9:
#   "All five gate tests green on the three-architecture matrix."
#
# Usage (from anywhere; paths are relative to the repository root):
#
#   scripts/g3-gate.sh [CRASH_RUNS]   run the suite; G3-T5 runs CRASH_RUNS times (default 5)
#
# The workspace test run already executes these tests. This script exists for two reasons:
#
# 1. **A red step names the gate.** CI runs it as its own step on every architecture, one gate
#    at a time, so a failure reads "G3-T4", not "cargo test failed somewhere in 400 tests".
# 2. **Nothing is silently skipped.** A test filter that matches nothing passes in cargo, so a
#    renamed gate test would leave a green suite that tests nothing. Each row below declares how
#    many tests its filter must run. The script checks that count against the run *and* against
#    the `fn g3_tN_` definitions in the source, in both directions, the way `fuzz.sh check`
#    holds its decoder table to the code.
#
# G3-T5 kills processes at timing-dependent points (tests/crash.rs). One green run on a fast
# machine is weak evidence, so it runs several times here, on every runner of the matrix.
set -euo pipefail

cd "$(dirname "$0")/.."

CRASH_RUNS="${1:-5}"
[[ "$CRASH_RUNS" =~ ^[1-9][0-9]*$ ]] || { echo "CRASH_RUNS must be a positive integer"; exit 2; }

# ── The table ────────────────────────────────────────────────────────────────────────────────
# gate | test file (crates/hux-state/tests/<file>.rs) | name filter | tests it must run | runs
#
# G4 · S7 re-runs G3-T1 and G3-T3 with resources a program controls, under the same prefixes, so
# that a program-controlled double spend or mint fails the G3 gate it breaks: G3-T1 runs its four
# shapes under signature logic and under a program, and G3-T3 its run under each.
TESTS=crates/hux-state/tests
GATES=(
  "G3-T1 no double spend, four shapes, under signatures and programs|no_double_spend|g3_t1_|8|1"
  "G3-T2 determinism under permutation|ledger|g3_t2_|1|1"
  "G3-T3 kind balance is conserved, under signatures and programs|conservation|g3_t3_|2|1"
  "G3-T4 pruning preserves the root; restore agrees with replay|snapshot|g3_t4_|4|1"
  "G3-T5 crash consistency|crash|g3_t5_|1|$CRASH_RUNS"
  "exit: replay from genesis to a pinned root|ledger|replay|2|1"
)

field() { cut -d'|' -f"$2" <<< "$1"; }

fail=0

# ── 1. The table matches the source ──────────────────────────────────────────────────────────
# Every gate prefix defined in the tests has a row, and each row's count is exactly the number of
# tests defined under its prefix. (The replay row's filter is not a gate prefix; its count is
# checked against the run alone.)
defined="$(grep -rhoE 'fn g3_t[0-9]+_[a-z0-9_]+' "$TESTS" | awk '{print $2}' | sort)"
for prefix in $(grep -oE '^g3_t[0-9]+_' <<< "$defined" | sort -u); do
  printf '%s\n' "${GATES[@]}" | grep -q "|$prefix|" \
    || { echo "FAIL  tests define $prefix… but the gate table has no row for it"; fail=1; }
done
for row in "${GATES[@]}"; do
  filter="$(field "$row" 3)"
  [[ "$filter" =~ ^g3_t[0-9]+_$ ]] || continue
  count="$(grep -c "^$filter" <<< "$defined" || true)"
  if [[ "$count" != "$(field "$row" 4)" ]]; then
    echo "FAIL  $(field "$row" 1): the table expects $(field "$row" 4) test(s), the source defines $count"
    fail=1
  fi
done
[[ "$fail" -eq 0 ]] || { echo; echo "G3 gate table is out of date: update ${0#./}."; exit 1; }

# ── 2. Run every gate ────────────────────────────────────────────────────────────────────────
cargo test -q --locked -p hux-state --tests --no-run

summary=()
for row in "${GATES[@]}"; do
  gate="$(field "$row" 1)"
  file="$(field "$row" 2)"
  filter="$(field "$row" 3)"
  want="$(field "$row" 4)"
  runs="$(field "$row" 5)"
  echo
  echo "── $gate  (tests/$file.rs, \"$filter\", ${runs}×)"
  for ((run = 1; run <= runs; run++)); do
    if ! out="$(cargo test -q --locked -p hux-state --test "$file" -- "$filter" --nocapture 2>&1)"; then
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
    # The crash test reports where its kills landed; keep that line in the log.
    grep -E '^G3-T5:' <<< "$out" || true
  done
  [[ "$fail" -eq 0 ]] && summary+=("ok    $gate ($want test(s), ${runs}×)")
  [[ "$fail" -eq 0 ]] || break
done

echo
printf '%s\n' "${summary[@]}"
[[ "$fail" -eq 0 ]] || { echo "G3 gate suite FAILED."; exit 1; }
echo "G3 gate suite OK on $(uname -m): every gate test ran, the number the table requires."
