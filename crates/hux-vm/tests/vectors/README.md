# `hux-vm` test vectors

Binary programs, stored as hex text (32 bytes per line) so that line-ending normalisation can
never alter them. `tests/common/mod.rs::fixture` reads them back.

| File | What it is | Expected |
|---|---|---|
| `hashlock-rust.hxrv.hex` | The hash lock written in Rust (`spikes/g4-vm/programs/rv/src/hashlock.rs` at tag `spike/g4-s0`), built on stable rustc 1.88 for `riscv64imac-unknown-none-elf` with `-C target-feature=-c,-a`, fat LTO, `panic = "abort"`, the `rv-mem` `#![no_builtins]` memory functions and `link.x`, then converted from ELF to `HXRV` v1 by `spike elf2hxrv`. 464 bytes; SHA-256 `adf0bb7e…27cca575`. | valid: in the corpus |
| `hashlock-rust-with-c.hxrv.hex` | The same program built **without** `-C target-feature=-c,-a`, so the compiler emits compressed instructions. 440 bytes; SHA-256 `e047797d…8f35`. Its first instruction is `c.addi sp, -16`. | refused at code offset 0: `illegal-instruction`, compressed (C extension) |

The build is documented in the [spike report](../../../../docs/18-implementation-plan/07a-g4-vm-spike.md)
§5 and will be specified in the HuxVM spec (G4 · S11). CI does not build these programs (plan
D16): a cross-compiler in CI would add a moving toolchain to the determinism path. The host-call
ids they use are the spike's, not the host interface v1's (S5): validity does not depend on
them, and the corpus runs `hashlock-rust` only to check that both engines agree on it, not as a
hash lock. The interface v1 hash lock is the assembler one in `tests/common/mod.rs`; Rust
programs built against v1 come with S9's example programs.
