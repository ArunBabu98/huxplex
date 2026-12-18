#!/usr/bin/env bash
# Regenerates the riscv-tests conformance vectors for HuxVM (G4 plan D15, D16).
#
# CI never runs this: it needs a riscv-tests checkout and a RISC-V linker, and a cross-toolchain
# in CI would put a moving part on the determinism path (D16). The vectors it writes are
# committed, with their provenance in vectors/PROVENANCE, and tests/conformance.rs runs them.
#
# Usage: build.sh RISCV_TESTS_CHECKOUT
#
# Needs: a C preprocessor (clang or gcc: only `-E` is used), and rustc with the
# riscv64imac-unknown-none-elf target, whose built-in assembler and rust-lld do the rest. Run it
# from the repository, so rust-toolchain.toml selects the pinned rustc.
#
# Each test is built in four steps:
#   1. preprocess the .S with env/riscv_test.h in place of the stock environment;
#   2. assemble it with rustc, as the body of a `global_asm!` in an empty no_std crate;
#   3. link it at the HuxVM address map, env/link.x, with rust-lld;
#   4. convert the ELF to an HXRV container with elf2hxrv.py, written as hex.
# The target's C and A extensions are turned off, so the assembler cannot choose a compressed
# encoding: every instruction in a vector is the one the test's source names.

set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 RISCV_TESTS_CHECKOUT" >&2
  exit 2
fi
src=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
out="$here/vectors"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cpp=${CPP:-clang}
target=riscv64imac-unknown-none-elf

# Every rv64ui and rv64um test, except the two that test `fence` and `fence.i`: the profile
# refuses both instructions at deploy (D6), so those tests cannot be HuxVM programs. That they
# are refused, by name, is tested in tests/profile.rs.
excluded=(rv64ui/fence rv64ui/fence_i)

is_excluded() {
  local name=$1 skip
  for skip in "${excluded[@]}"; do
    [[ $name == "$skip" ]] && return 0
  done
  return 1
}

rm -rf "$out/rv64ui" "$out/rv64um"
mkdir -p "$out/rv64ui" "$out/rv64um"

built=0
for suite in rv64ui rv64um; do
  for source in "$src/isa/$suite"/*.S; do
    test=$(basename "$source" .S)
    is_excluded "$suite/$test" && continue

    # 1. Preprocess. `-P` drops line markers, which the assembler would not understand.
    "$cpp" -E -P -x assembler-with-cpp -D__riscv_xlen=64 \
      -I "$here/env" -I "$src/isa/macros/scalar" \
      "$source" -o "$work/$test.s"

    # 2–3. Assemble and link. `options(raw)` passes the text through without format-string
    # parsing, so the assembly's braces are not read as placeholders.
    cat >"$work/$test.rs" <<EOF
#![no_std]
#![no_main]
core::arch::global_asm!(include_str!("$test.s"), options(raw));
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
EOF
    rustc --edition 2024 --target "$target" \
      -C target-feature=-c,-a -C panic=abort -C relocation-model=static \
      -C link-arg="-T$here/env/link.x" \
      -o "$work/$test.elf" "$work/$test.rs"

    # 4. Convert.
    python3 -I "$here/elf2hxrv.py" "$work/$test.elf" "$out/$suite/$test.hxrv.hex"
    built=$((built + 1))
  done
done

# Provenance: what was built, from what, with what.
{
  echo "riscv-tests $(git -C "$src" rev-parse HEAD) ($(git -C "$src" log -1 --format=%cs))"
  echo "excluded: ${excluded[*]}"
  echo "$(rustc --version) --target $target -C target-feature=-c,-a"
  echo "preprocessor: $("$cpp" --version | head -n 1)"
  echo "vectors: $built"
  echo
  echo "SHA-256 of each vector:"
  (cd "$out" && shasum -a 256 rv64ui/*.hxrv.hex rv64um/*.hxrv.hex)
} >"$out/PROVENANCE"

echo "built $built vectors into $out"
