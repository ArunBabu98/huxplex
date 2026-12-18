#!/usr/bin/env bash
# Rebuilds the Rust example programs' vectors (G4 · S9; G4 plan D16).
#
# CI never runs this: a cross-compiler in CI would put a moving toolchain on the determinism
# path (D16). The vector it writes is committed, and tests/determinism.rs runs it.
#
# Usage: build.sh   (from anywhere in the repository, so rust-toolchain.toml selects the pinned
#                    rustc; needs its riscv64imac-unknown-none-elf target and python3)
#
# Each program is built in two steps:
#   1. compiled for riscv64imac-unknown-none-elf with the C and A extensions turned off, so no
#      compressed or atomic instruction can appear (HuxVM's profile refuses both), fat LTO so
#      that the flags reach `core`, rv-mem for the memory functions, linked at the HuxVM
#      address map (link.x);
#   2. converted from ELF to an HXRV container, written as hex, by the conformance suite's
#      strict converter (../../conformance/elf2hxrv.py).

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
target=riscv64imac-unknown-none-elf
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

RUSTFLAGS="-C target-feature=-c,-a -C link-arg=-T$here/link.x" \
  cargo build --release --locked --manifest-path "$here/Cargo.toml" --target "$target" \
  --target-dir "$work"

python3 "$here/../../conformance/elf2hxrv.py" \
  "$work/$target/release/hashlock" "$here/../hashlock-rust-v1.hxrv.hex"
echo "wrote $here/../hashlock-rust-v1.hxrv.hex"
