# `hux-vm` test vectors

Binary programs, stored as hex text (32 bytes per line) so that line-ending normalisation can
never alter them, and G4-T1's golden corpus as text. `tests/common/mod.rs::fixture` reads the
programs back; `rust/` is the source and build of the Rust example.

| File | What it is | Expected |
|---|---|---|
| `hashlock-rust.hxrv.hex` | The hash lock written in Rust (`spikes/g4-vm/programs/rv/src/hashlock.rs` at tag `spike/g4-s0`), built on stable rustc 1.88 for `riscv64imac-unknown-none-elf` with `-C target-feature=-c,-a`, fat LTO, `panic = "abort"`, the `rv-mem` `#![no_builtins]` memory functions and `link.x`, then converted from ELF to `HXRV` v1 by `spike elf2hxrv`. 464 bytes; SHA-256 `adf0bb7e…27cca575`. | valid: in the corpus |
| `hashlock-rust-v1.hxrv.hex` | The hash lock written in Rust **against the host interface v1** (`rust/src/hashlock.rs`), built by `rust/build.sh` on the pinned stable rustc for `riscv64imac-unknown-none-elf` with `-C target-feature=-c,-a`, fat LTO, `panic = "abort"`, `rust/rv-mem` and `rust/link.x`, then converted by `../conformance/elf2hxrv.py`. The build is reproducible: two builds give the same bytes. 516 bytes; SHA-256 `561fbb08…a21cc58f`. | valid: in the corpus, and a working hash lock on the v1 view (`tests/determinism.rs`) |
| `golden_v1.txt` | G4-T1's golden corpus: every program of the hand-written corpus against the fixture's two views at two budgets, one line each (outcome, gas, verified witnesses). Text, not a program. | pinned by `tests/determinism.rs`; rewritten only with `HUX_BLESS=1`, for a deliberate change to execution or gas |
| `hashlock-rust-with-c.hxrv.hex` | The same program built **without** `-C target-feature=-c,-a`, so the compiler emits compressed instructions. 440 bytes; SHA-256 `e047797d…8f35`. Its first instruction is `c.addi sp, -16`. | refused at code offset 0: `illegal-instruction`, compressed (C extension) |

The build is documented in the [spike report](../../../../docs/18-implementation-plan/07a-g4-vm-spike.md)
§5 and specified in the [HuxVM spec](../../../../docs/15-specifications/08-huxvm.md) §11. CI does not build these programs (plan
D16): a cross-compiler in CI would add a moving toolchain to the determinism path. The host-call
ids they use are the spike's, not the host interface v1's (S5): validity does not depend on
them, and the corpus runs `hashlock-rust` only to check that both engines agree on it, not as a
hash lock. `hashlock-rust-v1` is the same program on the interface v1 (G4 · S9), and does work
as a hash lock; the assembler examples are in `tests/common/examples.rs`.
