# 07a — G4 · Spike S0: the engine, A1 (Wasm on wasmi) versus A2 (owned RV64IM)

> **Task:** S0 of the [G4 plan](07-g4-huxvm-execution.md), deciding
> [ADR-0025](../adr/0025-g4-huxvm-foundations.md) §2. Run 2026-12-17 on branch `g4/spike-vm`.
> The code is in `spikes/g4-vm/`, a Cargo workspace of its own, outside the main workspace and
> CI. It stays on the branch and is kept by the tag below.
>
> **Recommendation: A2, the RV64IM interpreter we own.** Both candidates pass the must-haves.
> Under the weighted criteria A2 scores **4.7 of 5** and A1 **2.8**. A2 wins on security, by
> a trusted base about 110× smaller with no `unsafe`; on future-proofing; and on performance.
> A1 wins only on toolchain. Findings in §6 correct the ADR whichever engine wins.
>
> **Code:** commit `9a0524f` on `g4/spike-vm` · tag `spike/g4-s0` · rustc 1.88.0 (pinned); fuzzing
> on nightly-2026-12-01 with cargo-fuzz 0.13.2. Measured on Apple silicon (`aarch64`, release
> build); `x86_64` under Rosetta 2.

## 1. What was built

The same thing twice, as ADR-0025 §2 asked: a validator, gas per basic block under the boundary
rule, a per-instruction reference oracle, `read`/`len`/`hash` host calls, a fake transaction
view, and the four programs (hash lock, infinite loop, deep recursion, memory abuse) plus a
host-call loop.

| | **A1**: Wasm on `wasmi =2.0.6` | **A2**: RV64IM, ours |
|---|---|---|
| Crate | `spike-a1` (`a1-wasm/`) | `spike-a2` (`a2-rv/`) |
| Validity | `profile.rs` allowlist + `validate.rs` (wasmparser 0.228 underneath) | `isa.rs` decoder + `load.rs`: every word decoded at load; direct targets checked |
| Gas | `meter.rs` rewrites the module (wasm-encoder 0.228): a gas global charged at each block entry, a frame charge around each call | `load.rs` precomputes, for every instruction, the cost to the end of its block; the interpreter charges it at every control transfer |
| Stack | Our frame units (1 + params + locals + peak operand height), bound 32,768; wasmi's own limits set above it | Ordinary memory under `sp`; a fault in the 64 KiB guard below the stack is *stack exhausted* |
| Oracle | The same pass in `PerOperator` mode: a charge before every operator | `reference.rs`: decodes at each step, checks a block's cost on entry, charges per instruction |
| Program format | A Wasm module, exports `memory` and `hux_validate` | `HXRV` v1 container: 28-byte header, code, data; code is not addressable as data |
| Tests | 8 integration (`a1-wasm/tests/`) | 12 integration + 14 unit |

Shared by both (`common/`, 168 lines, 7 unit tests): `Outcome` and `Trap`, the host-call costs,
the fake transaction and `program_hash`. The harness (`harness/`) holds the seeded corpus generators,
the benchmarks and the `spike` binary. Four fuzz targets are in `fuzz/`, and the two Rust-built
guest programs are in `programs/`.

## 2. Must-haves

| Must-have | A1 | A2 |
|---|---|---|
| **No crash under fuzzing**, 1 h per target | ✅ `a1_bytes` 33.4 M runs, `a1_smith` 1.33 M; 0 crashes, 0 timeouts | ✅ `a2_bytes` 27.9 M runs, `a2_words` 1.41 M; 0 crashes, 0 timeouts |
| **Identical results on `aarch64` and `x86_64`** | ✅ 10,000 seeds: digest `fc3145a8…44ac` on both; 0 oracle disagreements | ✅ 10,000 seeds: digest `edfc46b9…9e30` on both; 0 oracle disagreements |
| **Worst time per gas ≤ 10× median** | ✅ 5.11× (worst `loop-br` 9.74 ns, median 1.91 ns) | ✅ 2.09× (worst `call-return` 2.51 ns, median 1.20 ns) |

The 1,000-seed digests also agree across architectures (A1 `cd2fc08a…96e8`, A2
`3c3b647b…8d82`). Each seed is a generated program and a generated transaction. The digest
covers the verdict, the outcome and the gas of the fast path, after asserting that the oracle
returns the same outcome and gas. The corpus exercises every ending. At 1,000 seeds:

| | Accepted | Rejected | Out of gas | Stack exhausted | Trapped | Refused at deploy |
|---|---|---|---|---|---|---|
| A1 (wasm-smith 0.228, in-profile config) | 9 | 186 | 514 | 434 | 811 | 23 (all `segment-out-of-bounds`, §6.4) |
| A2 (seeded RV64IM generator) | 10 | 301 | 513 | 46 | 1,130 | — |

(Each seed runs at two budgets, so the endings sum to 2,000 less the refused.)

## 3. Security (50%)

### 3.1 Trusted base: code in the consensus path

Counted by `tools/loc.py`: Rust code lines, excluding comments, blank lines and tests.

| | Ours | Dependencies | Total | `unsafe` |
|---|---|---|---|---|
| **A1** | 937 (profile, validate, meter, engine) | wasmi, 4 crates: 39,789 · wasmparser 0.228: 26,107 · wasm-encoder 0.228: 12,431 · spin, libm, bitflags, semver, leb128fmt: 16,406 | **95,670** | **504** (wasmi 300, small deps 203, wasmparser 1) |
| **A2** | 867 (isa, container, mem, load, machine, interp) | none | **867** | **0** |

Both share 168 lines of `common/`. The A1 figures overstate a little, because `libm` is compiled
but unreachable with floats off and wasmparser carries the component model. They understate in
another way: `wasmi` is the code that runs hostile programs at native speed, and its memory-safety
advisories (CVE-2024-28123; CVE-2025-66627, a use-after-free in linear memory) are in exactly the
part a program reaches. A2's executor is `#![forbid(unsafe_code)]`, so a bug in it is a wrong
answer or a panic, never memory corruption.

### 3.2 Determinism surface

Every place two honest nodes could compute different results, listed.

**A2:**

1. The decoder: which 32-bit words are instructions. It is ours and total; it refuses C, A, F, D,
   `fence`, CSR access, `ebreak`, and `ecall` ids outside the host table. No CSR means no
   `rdcycle`/`rdtime`: the program cannot see time.
2. Integer semantics, fixed by the ratified unprivileged ISA (20191213): wrapping arithmetic,
   shift amounts masked, and division by zero and `MIN / −1` defined, not trapping.
3. Memory: little-endian; misaligned accesses **allowed** (the ISA lets an implementation choose,
   so we choose and specify it); bounds-checked against a single 1 MiB map.
4. Control: `jalr` clears bit 0, then the target must be 4-aligned and inside the code, else
   `BadJump`; running past the code's end is `FellOffCode`.
5. Gas: the cost table, the block-suffix precomputation and the boundary rule.
6. Host calls: the charge is taken before any argument is checked.
7. The container: header fields, bounds and sizes.

**A1:**

1. Our allowlist and validator, **and** wasmparser's validator under it. wasmparser must accept
   everything ours does; the `a1_smith` and `a1_bytes` fuzzers assert this.
2. Our metering pass: where blocks end (§6.3), what each operator costs, the frame charge.
3. wasmi's translation and execution of the integer subset, including the mapping of its trap
   codes to ours (`engine::classify`, which panics on anything unmapped).
4. wasmi's own resource limits: recursion depth and stack bytes. They must never bind before ours.
   A test holds them apart at today's values. A wasmi release that changes its frame layout
   changes where its limit lies.
5. **Instruction dispatch and the native stack** (§6.2): whether a build reaches wasmi's limit
   or overflows the host's stack first depends on LLVM optimisation.
6. Instantiation: segments, globals, the table, `memory.grow` against the declared maximum.
7. The host linker: import names and signatures.

A2's surface is items 1 to 7 of a document we write, implemented by about 870 lines. A1's is the
same kind of document plus two large engines (wasmparser, wasmi) whose behaviour we pin but do
not define.

### 3.3 Hostile input: time per deployed byte and per gas

Deploy is validate + meter + compile (A1), or decode + precompute (A2), on adversarial shapes:

| A1 deploy | Size | ns per byte | | A2 deploy | Size | ns per byte |
|---|---|---|---|---|---|---|
| many small functions | 9,065 B | **121.8** | | straight-line code | 64,036 B | **2.0** |
| 1,000-deep nesting | — | 34.0 | | all branches | — | 2.0 |
| `br_table`, 30,000 targets | — | 10.5 | | hash lock | 464 B | 2.7 |
| 4,000 locals | — | 21.4 | | | | |
| hash lock | 489 B | 81.5 | | | | |

At the 64 KiB bound, the worst A1 shape costs about **8 ms** of every node's time per deploy,
about 350 ML-DSA-44 verifications. The worst A2 shape costs about **0.13 ms**. Arbitrum Stylus
paused activations in October 2026 over exactly this path. A1's cost is mostly in wasmi's
translation to its register form, which we do not control. A2's loader is one linear pass whose
cost per byte is constant.

Time per gas, every probe in ns per gas (release, `aarch64`):

| A1 probe | ns/gas | | A2 probe | ns/gas |
|---|---|---|---|---|
| loop with `br` | 9.740 | | self-jump | 1.202 |
| ALU | 1.483 | | ALU | 1.531 |
| memory | 1.906 | | memory | 1.699 |
| division | 1.057 | | division | 0.544 |
| branch chain | 4.227 | | branch chain | 1.620 |
| `call` | 6.999 | | call and return | 2.508 |
| `call_indirect` | 3.783 | | computed jump | 1.474 |
| `br_table` (1,000) | 6.001 | | | |
| `memory.grow 0` | 2.690 | | | |
| `memory.fill 0` | 8.751 | | | |
| `memory.fill 64 KiB` | 0.058 | | | |
| host `len` | 1.151 | | host `len` | 0.431 |
| host `hash` (empty) | 0.802 | | host `hash` (empty) | 0.553 |
| host `hash` (64 B) | 0.531 | | host `hash` (64 B) | 0.344 |
| host `read` (empty) | 1.897 | | host `read` (empty) | 0.681 |
| hash lock | 1.249 | | hash lock | 0.355 |
| **median · worst · ratio** | **1.906 · 9.740 · 5.11×** | | | **1.202 · 2.508 · 2.09×** |

Both are within the 10× must-have. A2 has twice the margin, and its cost table is flatter
because every instruction is dispatched the same way.

### 3.4 Fuzzing

Four cargo-fuzz targets (libFuzzer, `-O`, `-timeout=10`), one hour each, run in parallel on
one machine. Every target asserts, not just runs. The fast path and the oracle must agree on
outcome and gas. Any refusal must be one of our named rules, never an engine error. And
`engine::classify` panics if wasmi ever reports a limit or an error we did not map.

| Target | Input | Runs | exec/s | Coverage (edges · features) | Crashes · timeouts |
|---|---|---|---|---|---|
| `a2_bytes` | Raw bytes as a container | 27,905,191 | 7,749 | 713 · 3,268 | 0 · 0 |
| `a2_words` | Words made valid (an invalid word becomes a NOP), so execution goes deep | 1,410,432 | 391 | 509 · 2,390 | 0 · 0 |
| `a1_bytes` | Raw bytes as a Wasm module | 33,370,573 | 9,267 | 19,006 · 51,041 | 0 · 0 |
| `a1_smith` | `wasm-smith` modules inside the profile; only `segment-out-of-bounds` may be refused | 1,327,599 | 368 | 24,728 · 104,072 | 0 · 0 |

Seeds came from `spike seeds`: every spike program behind a budget byte. No target found a
crash, and coverage was still rising slowly at the end of the hour, so an hour is the must-have,
not a proof. The coverage column also measures the attack surface. A hostile A1 module reaches
about 25,000 distinct edges of code; a hostile A2 container reaches about 700.

## 4. Future-proofing (25%)

| | A1 | A2 |
|---|---|---|
| **Provable by a post-quantum prover without translation** | No. A trace must first be translated to RISC-V, or proven by a Wasm zkVM, which are younger than the RISC-V ones | **Yes.** RV64IM is the target of Ethereum's zkVM standard (v0, February 2026); Stwo and Jolt prove RISC-V or RISC-V-like traces. Our host calls become the prover's precompiles |
| **Stability of the specification** | Our subset is MVP-era and stable. The surrounding standard moves (Wasm 3.0, 2025), and wasmi follows it, so each pin bump re-opens the surface | RV64I and M are ratified and frozen. Nothing above them is in the profile |
| **A second, independent implementation** | ADR-0008 plans wasmtime. It must reproduce our metering and stack semantics on a different engine whose limits and translation differ: weeks, and a second large trusted base | About 870 lines from a short spec. Days, and it can be written by someone who has never seen ours |

## 5. Toolchain (15%)

Both build a real Rust program on **stable** Rust 1.88, with no `build-std`. The guests are the
hash lock in `programs/`.

| | A1 | A2 |
|---|---|---|
| Target | `wasm32-unknown-unknown` | `riscv64imac-unknown-none-elf`, with C and A turned off |
| Flags | `-C link-arg=-zstack-size=32768 -C link-arg=--initial-memory=131072 -C link-arg=--max-memory=131072` | Fat LTO; `-C target-feature=-c,-a`; a small `#![no_builtins]` crate (`rv-mem`) for `memset`/`memcpy`/`memmove`/`memcmp`/`bcmp`; `link.x` |
| Post-link | Strip custom sections and the `__data_end`/`__heap_base` exports (`spike guest-a1`) | ELF to `HXRV` container (`spike elf2hxrv`) |
| Result | 489 B, accepted; gas 3,312 accepted, 2,527 rejected | 464 B, accepted; gas 3,477 accepted, 3,194 rejected; 0 compressed, 0 atomic |
| The C extension | — | **Not needed.** The build with C is refused at load, by name (`illegal-instruction … Compressed`) |
| Test programs | WAT, through the `wat` crate | A builder assembler (`asm.rs`) |
| Ecosystem | Large: any language with a `wasm32` target | Rust, C and anything LLVM targets; smaller tooling for debugging |

A1 is the easier target: one well-trodden triple and a WAT text format for tests. A2 needs one
small crate and a flag that removes C. The reason is that `compiler_builtins` ships precompiled
with C and is excluded from LTO. That is fragile only in the safe direction: if a future Rust
leaks a compressed instruction, the loader refuses the program at deploy, with the reason.

## 6. Findings

### 6.1 Toolchain: A2 needs neither C nor `build-std`

Stable Rust has no `riscv64im` target. `riscv64imac-unknown-none-elf` with fat LTO,
`-C target-feature=-c,-a` and our own memory functions gives pure RV64IM: `tools/rvscan.py` counts 0 compressed and 0 atomic
instructions in the executable segment. **ADR-0025 §2's open
"C extension, pending the toolchain finding" closes: C is not in the profile.**

### 6.2 wasmi's dispatch can overflow the host's native stack (A1)

wasmi 2.0.6 dispatches by default through tail calls, which are only constant-stack if LLVM
applies sibling-call optimisation. In an unoptimised build the native stack grows with the
number of instructions *executed*: a loop aborts the process, even with a 64 MiB thread stack.
wasmi's build script turns this mode off for debug builds only on Cargo ≥ 1.93, and we pin 1.88.
The spike uses wasmi's `portable-dispatch` by default; tail dispatch is measured behind a
feature (`--features tail-dispatch`: median 1.73 ns/gas, worst 7.45, ratio 4.31×).

The lesson is broader than a flag. Under A1, whether a node survives a program depends on how
the node was *compiled*. A process abort is the worst kind of divergence: some nodes stop and
some continue. A2's interpreter is a loop over an enum, so its native stack is constant by
construction.

### 6.3 Under A1, calls and dynamic operators must end a basic block (ADR-0025 §3 is wrong)

§3 says that under A1 "a call returns to the next operator, so it needs no boundary". That is
false under the boundary rule. If a block's charge includes the operators after a call, a
callee that runs out of gas, exhausts the stack or traps has been charged for work never done.
The outcome then depends on the order of charges, and the per-operator oracle disagrees with
the fast path. The same holds for `memory.grow`, `memory.copy` and `memory.fill`, whose dynamic
charge comes mid-block. The spike's first differential run found this as a subtraction overflow
in the engine. `profile::ends_block` now ends a block after `call`, `call_indirect`,
`memory.grow`, `memory.copy` and `memory.fill`. **§3 must say so.** A2 is unaffected: `jal`,
`jalr` and `ecall` already end a block.

### 6.4 Under A1, segments must be checked at deploy

wasm-smith produced in-profile modules whose element or data segments lie outside the table or
memory. wasmparser accepts them, and wasmi fails them at **instantiation**, an error our
outcomes did not name. Every offset in the profile is one `i32.const`, so the check is static:
the validator now refuses `segment-out-of-bounds` at deploy, and instantiation cannot fail.
**D6 needs this rule** if A1 is chosen. A2 has no segments: its data is copied to a fixed
address, and the container's lengths are checked at load.

### 6.5 wasmi's limits must be configured, not defaulted (A1)

wasmi defaults to a recursion depth of 1,000 and a 1 MB value stack. Both would bind before the
profile's 32,768 frame units, which would make wasmi's register layout part of consensus. The
spike sets them to `2 × STACK_LIMIT` frames and `64 × STACK_LIMIT` bytes.
`the_stack_bound_always_stops_before_wasmi_does` holds them apart. `engine::classify` panics if
wasmi's limit is ever reached, so the fuzzers would find it.

### 6.6 Under A2, stack exhaustion is a named outcome

§3 says an A2 stack overflow is "an out-of-bounds access, a trap". The prototype separates the
cases: a fault in the 64 KiB guard below the stack is *stack exhausted*, anywhere else
*out of bounds*. That keeps the outcome names of A1 and A2 the same. A frame larger than the
guard skips it and traps as out of bounds; both are failures and both are deterministic. **§3
should say this** if A2 is chosen.

### 6.7 Not done in the spike

- **Official RISC-V conformance suites** (riscv-tests, riscv-arch-test) were not run. A2's
  semantics are checked by the unit tests, by the oracle (which shares `exec` with the fast path
  and so cannot catch a wrong ALU rule), and by a rustc-compiled program giving the right
  answer. This is A2's main open risk. Plan D15 already requires the suites in S3.
- A1's "metered module with unlimited gas returns what the plain module returns" (D15) was not
  run as a separate check; the per-operator oracle covers the same ground.
- CI was not used, as §2 allowed. Rosetta is not a native `x86_64` machine; G4-T1 repeats the
  check on CI's matrix.

## 7. Performance (10%)

| | A1 (portable) | A1 (tail) | A2 |
|---|---|---|---|
| Hash lock end to end (load excluded) | 2.23 µs | 2.28 µs | **0.72 µs** |
| ML-DSA-44 verify, same machine | 23.09 µs | 24.11 µs | 23.09 µs |
| Median ns per gas | 1.906 | 1.729 | **1.202** |

Both are an order of magnitude cheaper than the signature they would sit beside, so performance
does not decide anything. A1 with tail dispatch is faster than A2 on pure ALU loops (0.87 against
1.53 ns/gas), but that mode is exactly the one §6.2 rules out.

## 8. Score

Each criterion scored 1–5 from the evidence above, then weighted as ADR-0025 §2 fixes.

| Weight | Criterion | A1 | A2 | Why |
|---|---|---|---|---|
| 50% | Security | 2 | 5 | 95.7k lines and 504 `unsafe` against 867 and 0; a build-dependent native-stack hazard; worst deploy ~60× costlier per byte; 2.4× worse time-per-gas spread |
| 25% | Future-proofing | 3 | 5 | RV64IM is what post-quantum provers prove; a frozen ISA; a second implementation in days |
| 15% | Toolchain | 5 | 3 | Both on stable without `build-std`; A1 is the standard path with WAT for tests; A2 needs a flag, a small crate and our assembler |
| 10% | Performance | 3 | 5 | A2 3× faster end to end and flatter per gas |
| | **Weighted** | **2.80** | **4.70** | |

## 9. What changes if A2 is accepted

In ADR-0025:

- §2 names **A2** and drops the A1 bullet; "C pending the toolchain finding" becomes "C is
  refused" (§6.1).
- §2's pinning rule becomes "A2 is our own code in `hux-vm`"; the `wasmi` encapsulation check
  is not needed.
- §3 keeps the A2 paragraph and adds §6.6. If A1 were chosen instead, §3 would need §6.3.
- §5's verifier namespace keeps only the A2 `ecall` ids `0x100`–`0x1FF`.

In the plan, the A1 halves of D6, D9 and D14–D16 are struck, and S3's metering pass becomes the
loader's block-suffix costs. The spike's `a2-rv/` is the starting point for `hux-vm`'s
`profile.rs`, `validate.rs`, `meter.rs`, `reference.rs` and `engine/`. It is rewritten to the
main workspace's standards, not copied: the `Program`, `Stop` and container types become the
spec's.

## 10. Reproducing

From `spikes/g4-vm/` on the branch's tag:

```sh
cargo test --release                                  # 42 tests
cargo run --release -p spike-harness -- digest 10000  # corpus digests (add --target x86_64-apple-darwin for Rosetta)
cargo run --release -p spike-harness -- bench         # §3.3 and §7
(cd fuzz && cargo +nightly-2026-12-01 fuzz run -O <target> -- -max_total_time=3600)
```

The guests are rebuilt with the flags in §5 from `programs/rv` and `programs/wasm`, then
converted with `spike elf2hxrv` and `spike guest-a1`.
