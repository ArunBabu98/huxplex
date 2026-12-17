#!/usr/bin/env bash
# G4 · S10 — the G4 gate suite: every gate test, by name, with its gate's id; and the gas
# schedule's calibration on this machine, held to V1.
#
#   docs/18-implementation-plan/07-g4-huxvm-execution.md, task S10:
#   "G4-T1…T5 by name, with counts checked as in g3-gate.sh. … G4-T5's speedup printed per
#    architecture. No architecture's calibrated price exceeds V1's, or V1 is raised before the
#    gate closes, and then frozen."
#
# Usage (from anywhere; paths are relative to the repository root):
#
#   scripts/g4-gate.sh [PARALLEL_RUNS]   run the suite; G4-T4 runs PARALLEL_RUNS times (default 3)
#
# The workspace test run already executes the gate tests. This script exists for the reasons
# g3-gate.sh does, and one more:
#
# 1. **A red step names the gate.** A failure reads "G4-T4", not "cargo test failed somewhere".
# 2. **Nothing is silently skipped.** A test filter that matches nothing passes in cargo, so each
#    row declares how many tests its filter must run, and the script checks that count against
#    the run *and* against the `fn g4_tN_` definitions in the source, in both directions. The
#    gate tests live in two crates, so a row names its crate and file.
# 3. **Measurements the matrix exists for.** G4-T5 runs again in release, where its speedup is
#    the one a validator sees (the test step runs it in debug, at a sixteenth of the size), and
#    the calibration (G4 · S5) runs in release with every price compared to V1. Each runner
#    reports its own architecture: Linux's first-touch page faults are measured on Linux.
#
# G4-T4 runs threads at every worker count, so the interleavings differ from run to run; it runs
# several times here, on every runner of the matrix.
set -euo pipefail

cd "$(dirname "$0")/.."

PARALLEL_RUNS="${1:-3}"
[[ "$PARALLEL_RUNS" =~ ^[1-9][0-9]*$ ]] || { echo "PARALLEL_RUNS must be a positive integer"; exit 2; }

# ── The table ────────────────────────────────────────────────────────────────────────────────
# gate | crate | test file (crates/<crate>/tests/<file>.rs) | name filter | tests it must run |
# runs | profile
GATES=(
  "G4-T1 bit-identical execution: the golden and random corpora|hux-vm|determinism|g4_t1_|2|1|debug"
  "G4-T1 bit-identical execution: the examples' cases and a replay with programs|hux-state|examples|g4_t1_|2|1|debug"
  "G4-T2 gas is exhaustible: hostile programs end within their budget|hux-vm|engine|g4_t2_|2|1|debug"
  "G4-T2 gas is exhaustible: a block with an out-of-gas transaction changes nothing|hux-state|programs|g4_t2_|1|1|debug"
  "G4-T3 no ambient authority: deploy refuses by name|hux-vm|profile|g4_t3_|1|1|debug"
  "G4-T3 no ambient authority: only host ids 0 to 6 do anything|hux-vm|host|g4_t3_|1|1|debug"
  "G4-T4 parallel validation is sequential validation|hux-state|parallel|g4_t4_|1|$PARALLEL_RUNS|debug"
  "G4-T5 parallel validation is at least as fast, in release|hux-state|parallel|g4_t5_|1|1|release"
)

field() { cut -d'|' -f"$2" <<< "$1"; }

fail=0

# ── 1. The table matches the source ──────────────────────────────────────────────────────────
# Every (gate prefix, file) the tests define has a row, and each row's count is exactly the
# number of tests its file defines under its prefix.
defined="$(grep -roE 'fn g4_t[0-9]+_[a-z0-9_]+' crates/hux-vm/tests crates/hux-state/tests \
  | sed -E 's#^crates/([^/]+)/tests/([^/]+)\.rs:fn (g4_t[0-9]+_)[a-z0-9_]+$#\1|\2|\3#' | sort)"
while IFS= read -r site; do
  [[ -z "$site" ]] && continue
  printf '%s\n' "${GATES[@]}" | cut -d'|' -f2-4 | grep -qx "$site" \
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
[[ "$fail" -eq 0 ]] || { echo; echo "G4 gate table is out of date: update ${0#./}."; exit 1; }

# ── 2. Run every gate ────────────────────────────────────────────────────────────────────────
cargo test -q --locked -p hux-vm -p hux-state --tests --no-run
cargo test -q --locked --release -p hux-vm -p hux-state --tests --no-run

summary=()
for row in "${GATES[@]}"; do
  gate="$(field "$row" 1)"
  crate="$(field "$row" 2)"
  file="$(field "$row" 3)"
  filter="$(field "$row" 4)"
  want="$(field "$row" 5)"
  runs="$(field "$row" 6)"
  profile=()
  [[ "$(field "$row" 7)" == release ]] && profile=(--release)
  echo
  echo "── $gate  ($crate tests/$file.rs, \"$filter\", ${runs}×, $(field "$row" 7))"
  for ((run = 1; run <= runs; run++)); do
    if ! out="$(cargo test -q --locked ${profile[@]+"${profile[@]}"} -p "$crate" --test "$file" -- "$filter" --nocapture 2>&1)"; then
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
    # G4-T4 reports its outcomes and G4-T5 its speedup; keep those lines in the log.
    grep -E '^G4-T[45]:' <<< "$out" || true
  done
  [[ "$fail" -eq 0 ]] && summary+=("ok    $gate ($want test(s), ${runs}×)")
  [[ "$fail" -eq 0 ]] || break
done

# ── 3. The calibration, held to V1 ───────────────────────────────────────────────────────────
# A measurement on this machine (crates/hux-vm/tests/calibrate.rs): every priced operation's
# time, the prices it implies, and each compared to V1. HUX_CALIBRATION_STRICT makes a price
# above V1 fail the run: before G4 closes, V1 is raised; after, it is a finding.
if [[ "$fail" -eq 0 ]]; then
  echo
  echo "── calibration: the gas schedule's prices on $(uname -m), against V1 (release)"
  if out="$(HUX_CALIBRATION_STRICT=1 cargo test -q --locked --release -p hux-vm --test calibrate \
      -- --ignored --nocapture 2>&1)"; then
    sed -n '/^anchor:/,/^test result/p' <<< "$out" | grep -v '^test result'
    summary+=("ok    calibration: no price this machine implies exceeds V1's")
  else
    echo "$out"
    echo "FAIL  calibration: a price this machine implies exceeds V1's (see the table above)"
    fail=1
  fi
fi

echo
# `${a[@]+…}`: bash 3.2 (macOS) calls an empty array unbound under `set -u`.
[[ "${#summary[@]}" -eq 0 ]] || printf '%s\n' "${summary[@]}"
[[ "$fail" -eq 0 ]] || { echo "G4 gate suite FAILED."; exit 1; }
echo "G4 gate suite OK on $(uname -m): every gate test ran, the number the table requires, and V1 holds."
