#!/usr/bin/env bash
# G7 · S13 — G7-T1, the 24-hour soak, on this machine.
#
#   docs/18-implementation-plan/09-g7-devnet.md, D14 and D26: four validators and four signers as
#   processes under load, crashes and planned halts. crates/hux-node/tests/devnet_soak.rs is the
#   soak; CI runs the same test for five minutes (scripts/g7-gate.sh).
#
# Usage:
#
#   scripts/g7-soak.sh DIR [SECONDS]
#
#     DIR      where everything is kept; it must not exist. About 15 GB for a day. Keep the path
#              short: a signer's socket lives under it, and a socket's path holds 104 bytes
#     SECONDS  how long (default 86400, 24 hours; at least 300)
#
# It refuses uncommitted changes to tracked files, so the run names the commit it tested; builds
# in release, as the nodes ship; and on macOS keeps the machine awake while it runs
# (`caffeinate`). Closing a laptop's lid still sleeps it, and the soak then fails, since the hours
# it claims must be real. However it ends, Ctrl-C included, it stops every process it started.
#
# DIR then holds: run.txt (the commit and the machine), soak.log, summary.txt, events.csv,
# metrics.csv, processes.csv, and net/ (the devnet: ledgers, logs, keys).
set -euo pipefail

cd "$(dirname "$0")/.."

[[ $# -eq 1 || $# -eq 2 ]] || { sed -n '9,17p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
DIR="$1"
SECONDS_TO_RUN="${2:-86400}"
[[ "$SECONDS_TO_RUN" =~ ^[0-9]+$ && "$SECONDS_TO_RUN" -ge 300 ]] \
  || { echo "SECONDS must be a whole number, at least 300" >&2; exit 2; }
[[ ! -e "$DIR" ]] || { echo "$DIR exists; a run never replaces another's data" >&2; exit 1; }
[[ -z "$(git status --porcelain --untracked-files=no)" ]] \
  || { echo "tracked files have uncommitted changes: commit first, so the run names what it tested" >&2; exit 1; }
# Absolute: the test runs in its crate's directory, not here.
[[ "$DIR" = /* ]] || DIR="$PWD/$DIR"

cargo build --release --locked -p hux-node -p hux-signer
cargo test --release --locked -p hux-node --test devnet_soak --no-run

# The soak creates DIR; its log and description are written beside it, then moved in.
LOG="$DIR.log"
{
  echo "commit   $(git rev-parse HEAD)"
  echo "started  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "seconds  $SECONDS_TO_RUN"
  echo "system   $(uname -srm)"
  if [[ "$(uname -s)" == Darwin ]]; then
    echo "machine  $(sysctl -n machdep.cpu.brand_string), $(sysctl -n hw.ncpu) cores, $(($(sysctl -n hw.memsize) / 1073741824)) GiB"
  else
    echo "machine  $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | xargs || true), $(nproc) cores, $(($(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1048576)) GiB"
  fi
  echo "rustc    $(rustc --version)"
} > "$DIR.run"

# The test stops its devnet when it ends or fails, but not when it is killed: then its processes
# would run on. The launcher stops what its pid files name, and does nothing if none is left.
stop_devnet() {
  [[ ! -f "$DIR/net/run/count" ]] || scripts/devnet.sh stop "$DIR/net" || true
}
trap stop_devnet EXIT
trap 'exit 130' INT TERM

awake=()
[[ "$(uname -s)" != Darwin ]] || awake=(caffeinate -i -s)
status=0
HUX_SOAK_DIR="$DIR" HUX_SOAK_SECONDS="$SECONDS_TO_RUN" ${awake[@]+"${awake[@]}"} \
  cargo test --release --locked -p hux-node --test devnet_soak -- \
  g7_t1_ --ignored --nocapture --test-threads=1 2>&1 | tee "$LOG" || status=$?
echo "ended    $(date -u +%Y-%m-%dT%H:%M:%SZ), exit $status" >> "$DIR.run"
mkdir -p "$DIR"
mv "$LOG" "$DIR/soak.log"
mv "$DIR.run" "$DIR/run.txt"
if [[ "$status" -ne 0 ]]; then
  echo "G7-T1 FAILED; everything is kept in $DIR"
  exit 1
fi
echo "G7-T1 passed for $SECONDS_TO_RUN s; everything is kept in $DIR"
