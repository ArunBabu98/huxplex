# RISC-V conformance vectors for HuxVM

The official [riscv-tests](https://github.com/riscv-software-src/riscv-tests) **rv64ui** and
**rv64um** suites, built as HuxVM programs. `tests/conformance.rs` runs every one on the
reference interpreter (`src/reference.rs`), and from G4 · S4 on the interpreter too (G4 plan
D15; ADR-0025 §2: the suites run before anything depends on the semantics).

| Path | What it is |
|---|---|
| `vectors/rv64ui/*.hxrv.hex`, `vectors/rv64um/*.hxrv.hex` | 66 `HXRV` v1 containers as hex text, 32 bytes per line: 53 rv64ui and 13 rv64um |
| `vectors/PROVENANCE` | the riscv-tests commit, the toolchain, and the SHA-256 of every vector |
| `vectors/LICENSE.riscv-tests` | riscv-tests' BSD licence, which the vectors, built from its sources, carry |
| `env/riscv_test.h` | the HuxVM test environment that replaces riscv-tests' stock one |
| `env/link.x` | the HuxVM address map, as a linker script |
| `build.sh` | regenerates the vectors from a riscv-tests checkout |
| `elf2hxrv.py` | converts a linked ELF into a container, checking it has the HuxVM shape |

## How a test passes

riscv-tests check themselves. Each case computes a value and compares it with the value the
suite's authors wrote down; the first mismatch jumps to `fail`. `env/riscv_test.h` ends a test
through the host:

- **pass**: `exit(1)`, so the program is **accepted**;
- **fail**: `exit(2 + 2 × TESTNUM)`, so it is **rejected**, and the failing case is
  `(code − 2) / 2`. The code is even, so a failure can never be read as a pass.

The test names the failing case: `rv64ui/sraw: case 3 failed`. The stock environment ends with
`fence`, reports through a `tohost` word and closes the code with `unimp` (a CSR write). HuxVM
refuses all three at deploy, so the replacement has none of them.

## What is excluded, and why

- **`rv64ui/fence` and `rv64ui/fence_i`**: the profile refuses `fence` and `fence.i` at deploy
  (plan D6), so these tests cannot be HuxVM programs. `tests/profile.rs` tests that the
  instructions are refused, by name.
- **riscv-arch-test** (the RISC-V International architectural tests), which ADR-0025 §2 and
  plan D15 also named, is not used ([ADR-0025 amendment of 2026-12-17, the second](../../../../docs/adr/0025-g4-huxvm-foundations.md)).
  At commit `5207ef91` (2026-12-16) its tests compare results against expected signatures
  produced by running the Sail reference model, and those signatures are not in its repository.
  Its harness also sets up machine-mode CSRs and trap handlers, which HuxVM refuses. Without
  Sail, a run would only show that the reference agrees with itself.

## Regenerating

CI never builds the vectors (plan D16): a cross-toolchain in CI would put a moving part on the
determinism path. To rebuild them, from the repository root, so `rust-toolchain.toml` selects the
pinned rustc:

```sh
git clone https://github.com/riscv-software-src/riscv-tests
git -C riscv-tests checkout 61d7d4863db26c864aeeb84c8381b614b762085e
crates/hux-vm/tests/conformance/build.sh riscv-tests
```

It needs a C preprocessor (`clang` or `gcc`; only `-E` is used; set `CPP` to choose) and rustc's
`riscv64imac-unknown-none-elf` target (`rustup target add riscv64imac-unknown-none-elf`). rustc's
built-in LLVM assembler and `rust-lld` do the rest. The target's C and A extensions are turned
off (`-C target-feature=-c,-a`), so no compressed encoding can appear. The build is
reproducible: rebuilding at the same commit and toolchain gives byte-identical vectors.

Rebuild after any change to the environment, to the host `exit` id (provisional until G4 · S5),
or to the container format. Then compare `PROVENANCE` and commit the vectors with it.

## What else the vectors check

`tests/assembler.rs` decodes every word of every vector and re-encodes it with the test
assembler (`tests/common/asm.rs`). It must give back the word LLVM produced, and the words must
cover all 63 RV64IM instructions. That is how the hand-written test programs are tied to a
standard assembler (plan D16).
