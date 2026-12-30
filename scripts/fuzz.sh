#!/usr/bin/env bash
# G2b · E8 — fuzz every canonical decoder, and prove the fuzzing is real.
# G4 · S10 — and the HuxVM and parallel-validation oracle targets, held to the same standard.
# G6 · S10 — and the consensus core under fuzzer-chosen schedules (plan D32).
#
#   docs/18-implementation-plan/05-g2b-consensus-encoding.md, task E8:
#   "cargo-fuzz targets — one per Codec::decode, wire types included — and a CI job running each
#    for a bounded time … a seeded crash input proves the target reaches the decoder."
#   docs/18-implementation-plan/07-g4-huxvm-execution.md, task S10:
#   "fuzz targets for validate_program, the gas path (fast against reference) and parallel.rs
#    (parallel against sequential), scripts/fuzz.sh rows"
#
# Usage (from anywhere; paths are relative to the repository root):
#
#   scripts/fuzz.sh check                    static: the target table, the seeds and the lockfile
#                                            agree with the code. Pure bash — no nightly needed.
#   scripts/fuzz.sh run [SECONDS] [TARGET…]  fuzz each target (default: all) for SECONDS (default
#                                            60), starting from the golden vectors
#   scripts/fuzz.sh canary                   build with the `canary` feature; every target must
#                                            crash on its own canary seeds, with its own marker
#   scripts/fuzz.sh sync-lock                re-derive fuzz/Cargo.lock from the root Cargo.lock
#
# `run` and `canary` need the nightly pinned in fuzz/rust-toolchain.toml and cargo-fuzz
# (`cargo install cargo-fuzz --version 0.13.2 --locked`). See fuzz/README.md.
#
# Why `check` exists: a fuzz job that runs only the targets someone remembered to write passes
# just as green as one that covers every decoder. The rule "one target per Codec::decode" is
# therefore enforced the way this repository enforces its other rules — mechanically, in the
# static-gates job (compare check-primitive-encapsulation.sh).
set -euo pipefail

cd "$(dirname "$0")/.."

# ── The table ────────────────────────────────────────────────────────────────────────────────
# target | the type, exactly as `impl Codec for <Type>` names it | its seeds (hex golden vectors)
#
# The seeds ARE the frozen golden encodings: one copy of each in the repository, and the corpus
# starts at the exact bytes the freeze tests pin. `check` fails if a row and the code disagree.
CONSENSUS=crates/hux-types/tests/consensus
WIRE=crates/hux-network/tests/wire
STATE=crates/hux-state/tests/vectors
TARGETS=(
  "decode_resource|Resource|$CONSENSUS/resource_v1.hex"
  "decode_transaction|Transaction|$CONSENSUS/transaction_v1.hex $CONSENSUS/transaction_slash_v1.hex $CONSENSUS/transaction_parameters_v1.hex"
  "decode_block_header|BlockHeader|$CONSENSUS/header_v1.hex"
  "decode_block|Block|$CONSENSUS/block_v1.hex $CONSENSUS/genesis_v1.hex"
  "decode_vote|Vote|$CONSENSUS/vote_v1.hex"
  "decode_quorum_certificate|QuorumCertificate|$CONSENSUS/qc_v1.hex"
  "decode_gossip_message|GossipMessage|$WIRE/gossip_message_v1.hex"
  "decode_dht_entry|DhtEntry|$WIRE/dht_entry_v1.hex"
  "decode_snapshot|Snapshot|$STATE/snapshot_v1.hex"
  "decode_validator_registration|ValidatorRegistration|$CONSENSUS/registration_v1.hex"
  "decode_chain_spec|ChainSpec|$CONSENSUS/chain_spec_v1.hex"
  "decode_evidence|Evidence|$CONSENSUS/evidence_v1.hex $CONSENSUS/evidence_causal_regression_v1.hex"
  "decode_consensus_message|ConsensusMessage|$CONSENSUS/consensus_proposal_v1.hex"
  "decode_block_request|BlockRequest|$CONSENSUS/block_request_committed_v1.hex"
  "decode_block_response|BlockResponse|$CONSENSUS/block_response_committed_v1.hex"
  "decode_validator_address|ValidatorAddress|$WIRE/validator_address_v1.hex"
  "decode_certified_snapshot|CertifiedSnapshot|crates/hux-node/tests/golden/certified_snapshot_v1.hex"
)

# The oracle targets (G4 · S10): each holds consensus code to an independent implementation of
# the same rule, so there is no type to name, and no `impl` to hold the table to.
#
# target | the harness function its file calls | its seeds | the seeds its canary must crash on |
# the canary's label
#
# The seeds are hex like the decoders' (globs are expanded). A canary seed must reach the target's
# comparison: a program accepted, a program run to its exit, a valid block validated both ways,
# a configuration accepted, a request read whole.
VM_VECTORS="crates/hux-vm/tests/conformance/vectors/rv64ui/*.hex crates/hux-vm/tests/conformance/vectors/rv64um/*.hex crates/hux-vm/tests/vectors/*.hxrv.hex"
VM_CANARY="crates/hux-vm/tests/vectors/hashlock-rust-v1.hxrv.hex crates/hux-vm/tests/conformance/vectors/rv64ui/add.hxrv.hex crates/hux-vm/tests/conformance/vectors/rv64um/mulw.hxrv.hex"
ORACLES=(
  "vm_validate|vm::validate|$VM_VECTORS|$VM_CANARY|vm_validate:accepted"
  "vm_execute|vm::execute|$VM_VECTORS|$VM_CANARY|vm_execute:exited"
  "parallel_block|parallel::block|fuzz/seeds/parallel_block/*.hex|fuzz/seeds/parallel_block/*.hex|parallel_block:valid"
  "economy_block|economy::block|fuzz/seeds/economy_block/*.hex|fuzz/seeds/economy_block/*.hex|economy_block:valid"
  "consensus_sim|consensus::sim|fuzz/seeds/consensus_sim/*.hex|fuzz/seeds/consensus_sim/*.hex|consensus_sim:decided"
  "parse_config|node::config|fuzz/seeds/parse_config/*.hex|fuzz/seeds/parse_config/*.hex|parse_config:accepted"
  "parse_http|node::request|fuzz/seeds/parse_http/*.hex|fuzz/seeds/parse_http/*.hex|parse_http:complete"
)

# Packages fuzz/Cargo.lock may contain that the shipped root Cargo.lock does not: the harness,
# libFuzzer's binding, and the `toml` crate with its own dependencies, the oracle the node's
# configuration subset is held to (G7 · S8, plan D19; no shipped crate parses TOML with it).
# Anything else new is a dependency nobody reviewed — `check` refuses it.
FUZZ_ONLY_PACKAGES=(hux-fuzz libfuzzer-sys arbitrary toml toml_parser toml_datetime winnow serde_spanned)

# Must match `CANARY_MARKER` in fuzz/src/lib.rs.
CANARY_MARKER='HUX-FUZZ-CANARY'

# ── Helpers ──────────────────────────────────────────────────────────────────────────────────
row_target() { echo "${1%%|*}"; }
row_type()   { local r="${1#*|}"; echo "${r%%|*}"; }
row_seeds()  { echo "${1##*|}"; }
# The oracle rows' fields, by position.
oracle_field() { cut -d'|' -f"$2" <<< "$1"; }
# Every target, decoders then oracles.
all_targets() {
  local row
  for row in "${TARGETS[@]}"; do row_target "$row"; done
  for row in "${ORACLES[@]}"; do oracle_field "$row" 1; done
}
# A seed file's corpus name: unique across directories (two conformance suites share names).
seed_name() { local d; d="$(basename "$(dirname "$1")")"; echo "golden-$d-$(basename "$1" .hex)"; }

die() { echo "FAIL  $*" >&2; exit 1; }

# Prints "name version" for every package in a Cargo.lock, one per line, sorted.
lock_packages() {
  awk -F' = ' '
    /^\[\[package\]\]/ { name = "" }
    $1 == "name"                   { gsub(/"/, "", $2); name = $2 }
    $1 == "version" && name != "" { gsub(/"/, "", $2); print name " " $2; name = "" }
  ' "$1" | sort -u
}

# Writes every target's seeds, decoded from hex, into fuzz/corpus/<target>/golden-<name>.
# libFuzzer also writes the inputs it discovers there; those are not committed (fuzz/.gitignore).
write_seeds() {
  command -v xxd > /dev/null || die "xxd is required to decode the hex seeds (it ships with vim)."
  local row target seed
  for row in "${TARGETS[@]}"; do
    target="$(row_target "$row")"
    mkdir -p "fuzz/corpus/$target"
    for seed in $(row_seeds "$row"); do
      tr -d '[:space:]' < "$seed" | xxd -r -p > "fuzz/corpus/$target/golden-$(basename "$seed" .hex)"
    done
  done
  for row in "${ORACLES[@]}"; do
    target="$(oracle_field "$row" 1)"
    mkdir -p "fuzz/corpus/$target"
    for seed in $(oracle_field "$row" 3); do
      tr -d '[:space:]' < "$seed" | xxd -r -p > "fuzz/corpus/$target/$(seed_name "$seed")"
    done
  done
}

# Refuses to build against a lockfile cargo would have to change: what is fuzzed is what is pinned.
require_locked() {
  command -v cargo-fuzz > /dev/null \
    || die "cargo-fuzz is not installed: cargo install cargo-fuzz --version 0.13.2 --locked"
  (cd fuzz && cargo metadata --locked --format-version 1 > /dev/null) \
    || die "fuzz/Cargo.lock is out of date. Run: scripts/fuzz.sh sync-lock"
}

# ── check ────────────────────────────────────────────────────────────────────────────────────
cmd_check() {
  local fail=0 row target type seed

  # 1. One target per decoder, in both directions: every `impl Codec for X` in shipped code has a
  #    row, and every row names a type that still implements Codec.
  local impls rows
  impls="$(grep -rhoE 'impl Codec for [A-Za-z0-9_]+' crates/*/src | awk '{print $4}' | sort -u)"
  rows="$(for row in "${TARGETS[@]}"; do row_type "$row"; done | sort -u)"
  [[ -n "$impls" ]] || { echo "FAIL  found no \`impl Codec for\` in crates/*/src"; fail=1; }
  while IFS= read -r type; do
    [[ -z "$type" ]] && continue
    if grep -qx "$type" <<< "$rows"; then
      echo "ok    $type has a fuzz target"
    else
      echo "FAIL  $type implements Codec but has no fuzz target — add one (fuzz/README.md § Adding a decoder)"
      fail=1
    fi
  done <<< "$impls"
  while IFS= read -r type; do
    grep -qx "$type" <<< "$impls" \
      || { echo "FAIL  the table names $type, which no longer implements Codec"; fail=1; }
  done <<< "$rows"

  # 2. Each row is real: a [[bin]] in the manifest, a target file that checks exactly that type,
  #    and seeds that exist. A target wired to the wrong type is also caught at run time by the
  #    canary; this catches it without a nightly.
  local bins
  bins="$(sed -n '/^\[\[bin\]\]/,/^name/p' fuzz/Cargo.toml | grep -E '^name = ' | cut -d'"' -f2 | sort)"
  for row in "${TARGETS[@]}"; do
    target="$(row_target "$row")"
    type="$(row_type "$row")"
    grep -qx "$target" <<< "$bins" \
      || { echo "FAIL  $target has no [[bin]] in fuzz/Cargo.toml"; fail=1; }
    if ! grep -q "hux_fuzz::check::<$type>(data)" "fuzz/fuzz_targets/$target.rs" 2> /dev/null; then
      echo "FAIL  fuzz/fuzz_targets/$target.rs does not call hux_fuzz::check::<$type>"
      fail=1
    fi
    for seed in $(row_seeds "$row"); do
      [[ -s "$seed" ]] || { echo "FAIL  $target: seed $seed is missing or empty"; fail=1; }
    done
  done
  # The oracle rows: a [[bin]], a file calling its harness, seeds and canary seeds that exist.
  local harness count
  for row in "${ORACLES[@]}"; do
    target="$(oracle_field "$row" 1)"
    harness="$(oracle_field "$row" 2)"
    grep -qx "$target" <<< "$bins" \
      || { echo "FAIL  $target has no [[bin]] in fuzz/Cargo.toml"; fail=1; }
    if grep -q "hux_fuzz::$harness(data)" "fuzz/fuzz_targets/$target.rs" 2> /dev/null; then
      echo "ok    $target calls hux_fuzz::$harness"
    else
      echo "FAIL  fuzz/fuzz_targets/$target.rs does not call hux_fuzz::$harness"
      fail=1
    fi
    count=0
    for seed in $(oracle_field "$row" 3) $(oracle_field "$row" 4); do
      [[ -s "$seed" ]] || { echo "FAIL  $target: seed $seed is missing or empty"; fail=1; }
      count=$((count + 1))
    done
    [[ "$count" -gt 0 ]] || { echo "FAIL  $target has no seeds"; fail=1; }
  done
  # Captured once: `all_targets | grep -q` would end the function with SIGPIPE under pipefail.
  local targets
  targets="$(all_targets)"
  while IFS= read -r target; do
    grep -qx "$target" <<< "$targets" \
      || { echo "FAIL  [[bin]] $target has no row in the tables in $0"; fail=1; }
  done <<< "$bins"

  # 3. The fuzzed decoder is the shipped decoder: every package fuzz/Cargo.lock shares with the
  #    root Cargo.lock is at a version the root pins. A serde or postcard that drifted here would
  #    fuzz a decoder no node runs — green, and meaningless.
  local root fuzz_lock drift name version
  root="$(lock_packages Cargo.lock)"
  fuzz_lock="$(lock_packages fuzz/Cargo.lock)"
  drift=0
  while read -r name version; do
    if grep -qx "$name $version" <<< "$root"; then
      continue
    elif printf '%s\n' "${FUZZ_ONLY_PACKAGES[@]}" | grep -qx "$name" \
      && ! grep -q "^$name " <<< "$root"; then
      continue
    fi
    echo "FAIL  fuzz/Cargo.lock has $name $version, which the root Cargo.lock does not pin"
    drift=1
  done <<< "$fuzz_lock"
  if [[ "$drift" -eq 0 ]]; then
    echo "ok    fuzz/Cargo.lock agrees with Cargo.lock on every shared package"
  else
    echo "      Run: scripts/fuzz.sh sync-lock"
    fail=1
  fi

  echo
  [[ "$fail" -eq 0 ]] || { echo "Fuzz coverage check FAILED."; exit 1; }
  echo "Fuzz coverage OK — ${#TARGETS[@]} decoder targets, one per Codec::decode, and ${#ORACLES[@]} oracle targets, fuzzing the shipped lockfile."
}

# ── run ──────────────────────────────────────────────────────────────────────────────────────
cmd_run() {
  local seconds="${1:-60}"
  shift || true
  [[ "$seconds" =~ ^[0-9]+$ && "$seconds" -gt 0 ]] || die "SECONDS must be a positive integer, got '$seconds'"

  local -a wanted=("$@")
  if [[ "${#wanted[@]}" -eq 0 ]]; then
    while IFS= read -r target; do wanted+=("$target"); done < <(all_targets)
  fi

  # A subshell: cmd_check exits on failure, which must not end this script silently.
  ( cmd_check ) > /dev/null || die "scripts/fuzz.sh check fails; run it for details"
  require_locked
  write_seeds
  (cd fuzz && cargo fuzz build) # once, so the per-target runs below only fuzz

  local -a failed=()
  local target
  for target in "${wanted[@]}"; do
    grep -qx "$target" <<< "$(all_targets)" || die "unknown target '$target'"
    echo
    echo "▸ $target — ${seconds}s"
    # -timeout: one input taking >10 s is a hang worth a reproducer (decoders and validation are
    # linear, and every program run is bounded by its gas).
    # -print_final_stats: executions and coverage, so the log shows the run did real work.
    if (cd fuzz && cargo fuzz run "$target" -- \
          -max_total_time="$seconds" -timeout=10 -print_final_stats=1); then
      echo "ok    $target"
    else
      echo "FAIL  $target — reproducer in fuzz/artifacts/$target/"
      failed+=("$target")
    fi
  done

  echo
  if [[ "${#failed[@]}" -gt 0 ]]; then
    echo "Fuzzing FAILED: ${failed[*]}"
    echo "Reproduce with: (cd fuzz && cargo fuzz run <target> artifacts/<target>/<file>)"
    exit 1
  fi
  echo "Fuzzing OK — ${#wanted[@]} targets, ${seconds}s each, no crash, hang, non-canonical decode or divergence from an oracle."
}

# ── canary ───────────────────────────────────────────────────────────────────────────────────
cmd_canary() {
  ( cmd_check ) > /dev/null || die "scripts/fuzz.sh check fails; run it for details"
  require_locked
  write_seeds
  (cd fuzz && cargo fuzz build --features canary)

  local fail=0 row target type seed output
  for row in "${TARGETS[@]}"; do
    target="$(row_target "$row")"
    type="$(row_type "$row")"
    for seed in $(row_seeds "$row"); do
      local input="corpus/$target/golden-$(basename "$seed" .hex)"
      # A file argument makes libFuzzer execute that one input and stop. With `canary` on, a
      # decoder that accepts it panics, so this command is EXPECTED to fail.
      if output="$(cd fuzz && cargo fuzz run --features canary "$target" "$input" 2>&1)"; then
        echo "FAIL  $target did not crash on $input — the target never accepted its own golden vector"
        fail=1
      elif grep -qE "$CANARY_MARKER\\[[A-Za-z0-9_:]*::$type\\]" <<< "$output"; then
        echo "ok    $target reached ${type}::decode on $(basename "$input")"
      else
        echo "FAIL  $target crashed on $input, but not with the $type canary:"
        grep -E "$CANARY_MARKER|panicked|ERROR" <<< "$output" | head -5 | sed 's/^/        /'
        fail=1
      fi
    done
  done

  # The oracle targets: each canary seed must reach the target's comparison, and say so.
  local label marker
  for row in "${ORACLES[@]}"; do
    target="$(oracle_field "$row" 1)"
    label="$(oracle_field "$row" 5)"
    marker="$CANARY_MARKER[$label]"
    for seed in $(oracle_field "$row" 4); do
      local input="corpus/$target/$(seed_name "$seed")"
      if output="$(cd fuzz && cargo fuzz run --features canary "$target" "$input" 2>&1)"; then
        echo "FAIL  $target did not crash on $input — it never reached its comparison"
        fail=1
      elif grep -qF "$marker" <<< "$output"; then
        echo "ok    $target reached $label on $(basename "$input")"
      else
        echo "FAIL  $target crashed on $input, but not with $marker:"
        grep -E "$CANARY_MARKER|panicked|ERROR" <<< "$output" | head -5 | sed 's/^/        /'
        fail=1
      fi
    done
  done

  # The canary build's corpus inputs are the seeds; nothing it found is worth keeping, and its
  # crash reports would be mistaken for real findings.
  rm -rf fuzz/artifacts

  echo
  [[ "$fail" -eq 0 ]] || { echo "Canary FAILED — at least one target does not reach its decoder."; exit 1; }
  echo "Canary OK — every decoder target reaches its own decoder, every oracle target its comparison, and a crash fails the run."
}

# ── sync-lock ────────────────────────────────────────────────────────────────────────────────
cmd_sync_lock() {
  # Start from the shipped resolution and let cargo add only what the harness needs. Shared
  # packages keep the root's versions; `check` then confirms nothing else moved.
  cp Cargo.lock fuzz/Cargo.lock
  (cd fuzz && cargo metadata --format-version 1 > /dev/null)
  cmd_check
}

case "${1:-}" in
  check)     cmd_check ;;
  run)       shift; cmd_run "$@" ;;
  canary)    cmd_canary ;;
  sync-lock) cmd_sync_lock ;;
  *)
    sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
