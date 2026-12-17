# 07 — G4 · HuxVM execution (gas-metered program logic, validated in parallel)

> **Entry:** G3 (closed 2026-12-16). **Unblocks:** G6 (consensus), whose entry names G4a.
> Implements program logic, the half of the
> [HRM spec §3](../15-specifications/03-hrm-state-transition.md) that G3 stubbed closed: a
> resource may be controlled by a deterministic, gas-metered program instead of a signature.
> Blocks are validated in parallel, with sequential semantics as the only definition. That brings
> G4-T4 and G4-T5, which the [action plan](../16-action-plan.md#g4--huxvm-execution) had deferred
> as G4b, back into this gate in HRM form.
>
> The foundations are **[ADR-0025](../adr/0025-g4-huxvm-foundations.md)**, **accepted 2026-12-17**:
> - parallel validation;
> - an RV64IM engine we own, chosen by spike;
> - gas and stack we own;
> - programs as resources;
> - verify rather than recompute.
>
> Its engine was decided by spike **S0** ([report](07a-g4-vm-spike.md)): the owner chose A2, an
> RV64IM interpreter we own, on 2026-12-17, and accepted the ADR the same day. This file is
> the *how*: which file, in what order, proven by which test.
>
> **Status: 🟡 in progress.** Plan written 2026-12-16, revised 2026-12-17 (spike, parallel
> validation, verify rather than recompute). S0 done 2026-12-17: engine A2, code at tag
> `spike/g4-s0`. ADR-0025 accepted 2026-12-17; S1 started the same day.

## Why this gate is load-bearing

A VM is where a chain most easily stops agreeing with itself. One float, one engine-defined fuel
rule, or one host function that reads the clock makes two honest nodes compute different
verdicts, and the fork surfaces long after the code was written (G4-T1). A VM is also the
cheapest denial of service. A program that does not halt stops every validator that runs it,
unless gas stops it first, at a point every node agrees on (G4-T2). Its deploy path takes hostile
bytes, which is what paused Arbitrum Stylus in October 2026. And a program that can reach the
clock, the disk or the network is no longer a function of the transaction (G4-T3). G6's
validators vote on the `state_root` that execution produces, so every one of these failures
becomes a consensus failure. Parallel validation multiplies the risk: if it ever differs from
sequential application, honest nodes with different core counts fork (G4-T4).

## The shape to build

```
crates/hux-crypto/src/hash/domain.rs        # + huxplex:program-hash:v1                          (S1)
crates/hux-types/src/consensus/…            # LogicProof kind 3 reserved: still refused          (S1)
crates/hux-vm/                              # NEW — layering: hux-vm → hux-types → hux-crypto
├── src/profile.rs                          # the profile: RV64IM, the container, limits (D6)    (S2)
├── src/isa.rs                              # RV64IM decoding; all else refused by name (D6)     (S2)
├── src/container.rs                        # the program format: header, code, data (D6)        (S2)
├── src/validate.rs                         # validate_program: the consensus validity rule      (S2)
├── src/schedule.rs                         # GasSchedule::V1 (D7)                               (S3, S5)
├── src/meter.rs                            # block-suffix costs, computed at load (D3)          (S3)
├── src/reference.rs                        # the per-instruction oracle (D15)                   (S3)
├── src/vm.rs                               # Outcome and Trap (S3); the Vm trait, budgets       (S3, S4)
├── src/engine/…                            # the interpreter: execute, memory, ecall            (S4)
├── src/host.rs                             # exit (S3); the host interface v1 (D9)              (S3, S5)
├── tests/conformance/                      # riscv-tests rv64ui/um as vectors, and their build  (S3)
└── tests/                                  # G4-T1…T3, the corpus, golden vectors               (S2–S9)
crates/hux-state/src/{logic,stf,params,builder}.rs  # code resources, program proofs, gas     (S6, S7)
crates/hux-state/src/parallel.rs            # NEW — resolve · compute · apply (D18)              (S8)
docs/15-specifications/08-huxvm.md          # NEW — the normative VM spec                        (S11)
docs/18-implementation-plan/07a-g4-vm-spike.md  # NEW — the spike's report (S0)                  (S0)
```

Layering becomes `hux-state → hux-vm → hux-types → hux-crypto`. `hux-vm` knows nothing of stores
or blocks. It validates, meters and runs one program against a read-only view of one transaction,
and `hux-state` decides what the outcome means and schedules the work across threads.

## Decisions

**D1–D5 are [ADR-0025](../adr/0025-g4-huxvm-foundations.md)'s**, proposed 2026-12-16, revised and
accepted 2026-12-17:

| # | Decision |
|---|---|
| **D1** | Sequential semantics, **parallel validation**: resolve inputs by commitment, compute signatures and programs in parallel as a memo of pure functions, apply in block order. Exact by content addressing. G4-T4/T5 in G4; Block-STM/TCHAO not needed for HRM v1; the speedup metric needs no RFC |
| **D2** | The engine is **A2, an RV64IM interpreter we own**, chosen by spike S0 ([report](07a-g4-vm-spike.md)); A1, Wasm on `wasmi`, rejected. Validity is **our** allowlist (`validate_program`), floats are absent, and the engine is our own code, with no engine crate |
| **D3** | Gas and stack depth are **ours**: Σ cost of executed instructions, charged per basic block on entry, with the boundary rule as the definition; the stack in bounded memory, with a guard region that names exhaustion; memory capped hard and declared by the program. There is no engine fuel |
| **D4** | A program is a resource: `CodeResource(program)` under `CODE_LOGIC_V1`, named by its commitment; deployed by creating it, never consumable; validated in linear time and charged per byte at deploy; runs on consumption; sees only the transaction, a hash and a witness check |
| **D5** | Verify, don't recompute: no inference in consensus; `LogicProof` kind 3 reserved for proof-verified logic; a verifier host namespace reserved; agent authority as resources and predicates, specified later |

**D6–D18 follow from D1–D5 and the frozen layouts.** They are recorded here so each is made once,
and they are open to the owner's review in the G4 PR. S0 chose A2, so where the engine matters
the rows give A2's case. The A1 halves were struck on 2026-12-17; the spike report (§6) records
what A1 would have needed.

| # | Question | Decision | Why |
|---|---|---|---|
| **D6** | What is a valid program? (the profile) | **RV64IM** as ratified (unprivileged ISA 20191213). Every other encoding is refused at load, by name: C, A, F, D, `fence`, `ebreak`, CSR access. (An `ecall` id outside D9 traps when the call runs: the id is a register value; ADR-0025 amendment of 2026-12-17.) The container (`HXRV` v1): a header giving the entry point and the code, data, bss and stack lengths, then code and data. The code is a whole number of valid instructions; the entry point and every direct jump target are in the code; code is not addressable as data. Data, bss and stack share one memory of ≤ 1 MiB, with a 64 KiB guard below the stack. The size bound is `MAX_RESOURCE_LEN` (64 KiB); validation is one linear pass | An allowlist fails closed when the instruction set grows. Every refused feature is non-deterministic, engine-dependent, or surface v1 does not need. Declared maxima make every limit a property of the program, checked once at deploy, instead of a runtime behaviour. A linear validator bounds what a hostile deployer can cost |
| **D7** | What does each instruction cost? | `GasSchedule::V1`, a table in `schedule.rs` and the HuxVM spec. Starting shape: 1 per instruction; loads and stores 2; multiply 2; divide and remainder 4; every host call a base cost + per byte; instantiation a base cost + per program byte + per KiB of declared memory. **The numbers are fixed by calibration** (S3, S5): each cost in proportion to measured time on the reference machine, ML-DSA-44 verification included. Then they are pinned by golden gas | A schedule that is not measured is a guess, and a mispriced instruction is a DoS vector. Pricing instantiation by program size covers load cost, which no instruction counter sees |
| **D8** | How is `wasm_gas` accounted? (extends G3 D10) | The declared `body.weight.wasm_gas` is the transaction's **budget**, shared by its program inputs in input order. A program running past what remains is `OutOfGas`. After every program has run, the total consumed must **equal** the declared amount (`GasMismatch`). A transaction without program inputs declares 0, as today. Weight check 5 compares the static dimensions and checks that `wasm_gas` is within the limit; the equality comes after execution. The builder finds the value by a dry run. The field keeps its frozen name; the spec defines it as program gas | Exact, for the same reason as G3 D10: the recorded weight is research data, and it is signed. A program that reads its own declared gas may never converge. The builder caps its iterations and reports it, and the program's author owns the problem |
| **D9** | What can a program call? (host interface v1, frozen at S5) | Read-only, typed: `input_index()`; `count(object)`; `len(object, index, field)`; `read(object, index, field, offset, dst, len)`. The objects are the inputs, the outputs, this input's arguments and the transaction id. The fields are a resource's `logic_ref`, `label`, `quantity` (16 bytes LE), `data`, `nonce` and commitment. Also `hash(src, len, dst)` (BLAKE3, `huxplex:program-hash:v1`) and `verify_witness(witness, key, key_len) → i32` (ML-DSA under a `Codec(WirePublicKey)`, over `Codec(TxBody)`, `tx:v1`). `exit(code)` ends the program with its verdict; 1 accepts. **Reserved, undefined in v1 (D5):** `ecall` ids `0x100`–`0x1FF`. Calls are `ecall` with the id in `a7`, arguments in `a0`–`a5` and any result in `a0`. An out-of-bounds pointer, unknown object, unknown field or reserved id **traps** | Typed fields spare every program a Codec parser and keep the interface independent of the encoding. Traps rather than error codes, so a buggy program cannot misread an error as data. Nothing outside the transaction is reachable (G4-T3), which is also what makes D18 exact |
| **D10** | What does G4-T2's "charges the full limit" mean without fees? | v1 has no fee market (economy, v1 scope §2). An out-of-gas program makes its transaction **invalid**: it is never included, and nothing is charged. A block that includes one is invalid. G4-T2 therefore tests that the program halts at the budget deterministically, that the outcome is `OutOfGas` on every node, and that state is untouched. The time it takes is reported, bounded linearly by the per-transaction limit | Charging needs a fee to charge. Without one, the defence is the bound: the most a hostile transaction can cost a validator is the per-transaction gas limit, and the most a block can cost is the block limit |
| **D11** | When does each check run? (the STF order, extending G3's ten) | Checks 1–5 unchanged, except that 5 is split (D8). Check 6 dispatches on proof kind. A **signature** proof runs as today. A **program** proof requires the input's `logic_ref` to name a live code resource (`ProgramNotDeployed`) and a matching kind (`ProofKindMismatch`). Kind 3 is refused by the codec (D5). A code resource as an input is `CodeNotSpendable`. Check 8 accepts outputs under signature logic, canonical valid code resources (`NonCanonicalCode`, `InvalidProgram { reason }`), and resources under a live program (`OutputProgramUnavailable`). 9 balance and 10 signatures are unchanged. **11:** programs, in input order (`ProgramRejected { code }`, `ProgramTrapped { trap }`, `OutOfGas`, `StackExhausted`). **12:** gas equality (`GasMismatch`). **13:** every witness used, moved from 7 | Expensive last: a malformed or unbalanced transaction never runs a program. Witness use becomes dynamic, because a program may verify any witness, so the check moves after execution. G3's refusal of program proofs (`ProgramLogicUnavailable`, D9) is replaced; its test is changed, with the justification in the commit |
| **D12** | Which witnesses count as used? | A witness referenced by a signature proof, or verified **successfully** by a program's `verify_witness`. Witnesses are pruned after finality as before (G3 D12) | A verified witness is accounted for; an unverified one is bloat, as in G3 |
| **D13** | Is the program the ledger stores the program that runs? | The ledger stores the **program as deployed**. Each execution validates, meters, loads and runs it. Nodes MAY cache the validated or compiled form; that is not consensus. Instantiation gas is charged whether or not it was cached | The stored bytes stay the consensus object. A cache can only make a node faster, never different |
| **D14** | How is determinism proven across architectures? (G4-T1) | Three ways, all in CI on the three-architecture matrix. (1) A **golden corpus** of hand-written programs × inputs → (outcome, gas, `state_root`), pinned. (2) A **random corpus**: ~1,000 seeded generated programs inside the D6 profile (a seeded generator of RV64IM containers, as in the spike) with seeded inputs; a digest of every (verdict, outcome, gas) pinned. (3) A **replay** of a chain with deployments and program spends to a pinned root | Golden values catch a change on one platform; the random digest catches the cases nobody thought to write; the replay catches integration. A pinned digest compared on three architectures is G4-T1 itself |
| **D15** | What is the oracle for gas and execution? | `reference.rs`: a per-instruction implementation of D3's boundary rule. At each block entry it checks the block's cost against the remaining gas, then charges instruction by instruction, simply enough to be checked by reading. The fast path must agree with it on outcome and gas for every program in the random corpus, and at ±1 gas of every boundary in the golden corpus. The reference has its own decoder and instruction semantics, written from the ISA manual and shared with nothing in the fast path: the spike's shared them, so a wrong arithmetic rule could not be caught (report §6.7). Also: the official RISC-V test suites for the RV64IM subset, which are riscv-tests' rv64ui and rv64um; riscv-arch-test needs Sail-generated signatures and cannot be run (ADR-0025 second amendment, 2026-12-17) | As G3's sparse Merkle set was checked against `reference_root`: the fast code is trusted only once it agrees with code too simple to be wrong. JAM's PVM implementations disagreed exactly at the gas boundary |
| **D16** | How are test programs written? | In a small assembler in `hux-vm`'s tests (mnemonics to encodings, labels), checked against the conformance suites' encodings. No cross-compiler in CI. One Rust-built example program, with its build flags (spike report §5), is documented in the spec but not built by CI | Exact control of every instruction, which the profile and boundary tests need. A compiler in CI would add a target and a moving toolchain to the determinism path |
| **D17** | Do the stores or snapshots change? | **No.** Code resources are resources, and a program is found by `live_resource(logic_ref)`. The redb format (v1), the snapshot format (v1) and the audit are unchanged; G3-T4 and G3-T5 hold for code resources as they are | D4's design, tested: a snapshot of a state with programs restores, and the restored node runs them |
| **D18** | How exactly is a block validated in parallel? | `parallel.rs`, used by `check_block` and `propose`. **Resolve**, sequential: a map from every created commitment to its output; each consumed commitment resolved from that map or the base state, liveness unchecked. **Compute**, in parallel under `std::thread::scope`, one job per transaction: verify each (witness, key) pair its signature inputs name, run its programs in input order against its budget; results written by position into a vector. **Apply**, sequential: the G3 STF in block order, with signature and program checks reading the vector first and computing inline when a result is absent. The worker count is `available_parallelism`, capped by a node setting, and is not consensus. A worker panic is re-raised, never a verdict. The sequential path stays, as `check_block_sequential`, the oracle G4-T4 compares against | Content addressing makes every resolution return the content the sequential STF would see, so the vector is a memo of pure functions, and Apply is the sequential STF. No conflict detection, no abort, no scheduler. Resolving sequentially keeps the store out of the threads, so the store needs no `Sync` guarantee. Wasted work is bounded by the block limits |

## Tasks

| ID | Task | Acceptance |
|---|---|---|
| **S0** ✅ | **Spike: A1 versus A2** (D2). **Done 2026-12-17.** About 5 days on branch `g4/spike-vm`. Code in `spikes/g4-vm/`, its own Cargo workspace, outside the main workspace and CI; the code stays on the branch, kept by a tag. Both prototypes: a minimal validator, gas per basic block with the boundary rule, read and hash host calls, a fake transaction view, and four programs (hash lock, infinite loop, deep recursion, memory abuse). Measured against ADR-0025 §2's weighted criteria. A2 also answers the toolchain question: a Rust program on stable for RV64IM, or the C extension, or `build-std` | `07a-g4-vm-spike.md` merged: scores per criterion with the measurements behind them; the must-haves (no fuzz crash in 1 h per target; identical results on `aarch64` and `x86_64`; worst-case time per gas ≤ 10× median); a recommendation; the commit and tag. ADR-0025 §2 rewritten to name the engine, and the loser's halves of D6, D9, D14–D16 struck. **The owner accepts ADR-0025**. ✅ [Report](07a-g4-vm-spike.md) merged (A2 4.70, A1 2.80; both passed the must-haves); code `9a0524f`, tag `spike/g4-s0`; the owner chose A2; §2 rewritten and the A1 halves struck. The owner accepted ADR-0025 on 2026-12-17 |
| **S1** ✅ | **Domains and reservations**: `huxplex:program-hash:v1` appended to `HashDomain::ALL`; `CODE_LOGIC_V1`; `LogicProof` kind 3 documented as reserved and still refused; the crypto spec registry | Domain sweep: every pair of domains gives different outputs on the same input. A kind-3 proof is refused by the codec, with a test naming the reservation. ✅ 2026-12-17: `HashDomain::PROGRAM_HASH`, appended, and the registry pinned whole and in order (`the_registry_is_append_only`); `logic::code_logic()`, pinned with `signature_logic()` against their definition (`tests/logic.rs`), and still refused as an output's logic until S6 (D8); `LogicProof::KIND_RESERVED_PROOF_VERIFIED` refused in every shape (`logic_proof_kind_3_is_reserved_and_refused_in_every_shape`). Mutation-checked: a renamed or unregistered domain, a renamed builtin and a kind-3 variant are each caught |
| **S2** ✅ | **`hux-vm` and the profile** (D2, D6): the crate, `profile.rs`, `validate_program` with one named refusal per rule, linear in size | One test per refusal, each on an otherwise valid program. The hand-written corpus is accepted. Properties on generated programs: every one inside the profile is accepted; with forbidden features enabled, a program is refused **iff** it uses one, decided by a plain scan in the test. Every refusal names its rule, and a C, A, F or D word is refused by its extension's name. Worst-case validation time per byte measured on adversarial inputs. **G4-T3**, validation half. ✅ 2026-12-17: `crates/hux-vm` (`profile`, `isa`, `container`, `validate`); 12 rules, each produced by its own fault (`every_refusal_is_produced_by_its_own_fault`, exhaustive); 11 classes of illegal word, each named (`g4_t3_deploy_refuses_clock_reads_floats_atomics_and_privilege_by_name`); the decoder against an independent transcription of the ISA's tables over every (opcode, funct3, funct7), 25,237 accepted words, each re-encoding to itself, and 10⁶ random words; 2,000 generated programs accepted and 2,000 refused iff they hold a forbidden word, at it; the corpus, with a rustc-built hash lock accepted and its C build refused as compressed. Validation ≤ 1.31 ns/byte on adversarial 64 KiB shapes (release, `aarch64`). 12 mutants, all caught. Finding: an `ecall` id cannot be checked at load (ADR-0025 amendment 2026-12-17) |
| **S3** ✅ | **Gas, stack and the oracle** (D3, D7, D15): the loader's block-suffix costs; `reference.rs`, independent of the fast path; the `GasSchedule::V1` shape with provisional numbers. `Outcome` and `Trap` (from S4) and `exit` (from S5) come forward, because the oracle needs them | The loader's block-suffix costs equal the reference's own walk at every entry. Assembler cases at every boundary, ±1 gas: out of gas exactly when the block's charge exceeds what remains; a trap in a paid block is a trap. A store into the stack guard is `StackExhausted`; one byte above it is not. The RV64IM subset of the conformance suites passes on the reference. (The fast path's equality with the reference moved to S4, where the fast path is built.) ✅ 2026-12-17: `schedule` (V1: 1 / memory 2 / multiply 2 / divide 4; host 20 + 1 per byte; instantiation 1,000 + 1 per byte + 4 per KiB, all provisional until S5), `meter` (`block_costs`, one backward pass), `reference` (its own decoder and semantics from the ISA manual, byte-wise memory, the boundary rule literally), `vm` (`Outcome`, `Trap` with stable names), `host::EXIT`. **riscv-tests rv64ui and rv64um: 66 of 66 pass on the reference** (all but `fence` and `fence_i`, refused by the profile), built reproducibly by `tests/conformance/build.sh` from commit `61d7d486` and committed as vectors; riscv-arch-test cannot be run without Sail (ADR-0025 second amendment, 2026-12-17). The test assembler re-encodes every one of the vectors' words as LLVM did, covering all 63 RV64IM instructions. Boundary sweeps at every budget around each threshold: instantiation, a block's charge, a host call's, a loop's every iteration, a mid-block entry, a trap in a paid block. The guard's top and bottom bytes and the bytes either side; wide accesses judged by their lowest byte and fitting one region. Block costs agree at every entry of 1,000 random programs, the corpus and the vectors; 3,000 random runnable programs reach every outcome (each ≥ 50 times) and each completed run's gas is its exact threshold. Mutation-checked: 8 semantic mutants of the reference, each caught by its suite and case; 14 gas, stack and exit mutants, 13 caught and 1 equivalent (the guard's top bound, unreachable because every access is at most 8 bytes and every stack at least 16) |
| **S4** ⬜ | **The `Vm` trait and the engine** (D2): the interpreter, a loop over decoded instructions with no recursion, and `ecall` dispatch to the D9 table. `Outcome { Accepted { gas }, Rejected { code, gas }, Trapped { trap }, OutOfGas, StackExhausted }` (defined in S3) | **The fast path equals the reference on outcome and gas over the random corpus, and passes the conformance vectors** (moved from S3). **G4-T2**: an infinite loop, unbounded recursion, a memory-growth loop and a host-call loop each end deterministically with `OutOfGas`, `StackExhausted` or a trap, identically on repeated runs. The interpreter's native stack does not grow with the program: a deep guest recursion runs to `StackExhausted` on a 64 KiB host thread |
| **S5** ⬜ | **The host interface v1** (D9) and **calibration** (D7): every function, the reserved names, gas per call and per byte; the schedule's numbers fixed from measurements | Every function tested on valid use, out-of-bounds pointers, unknown objects and fields, and reserved ids (deterministic traps). `verify_witness` checks the right key, context and body. The calibration report (ns per gas unit per instruction class; ML-DSA verify; worst case and median) recorded in the plan. **G4-T3**, host half: the program can reach exactly the listed functions |
| **S6** ⬜ | **Code resources** (D4, D11, D17) in `hux-state`: deploy as an output, the canonical form, deploy charged per byte, `CodeNotSpendable`, program lookup | Deploy gives id = commitment; redeploying is `OutputNotFresh`; a non-canonical or invalid program is refused at deploy, with its reason. A snapshot with programs restores and the restored node runs them. The G3 suite is unchanged and green |
| **S7** ⬜ | **The STF** (D8, D10–D12): program proofs executed, gas budget and equality, dynamic witness use, the new check order and errors; `LedgerParams` gas limits; the builder's dry run | Every new `InvalidTx` variant produced by its own fault on an otherwise valid transaction (the exhaustive `match` again). G3-T1 and G3-T3 re-run with program-controlled resources. The G3 replay root `297c5ac0…` is **unchanged** (no programs in that chain) |
| **S8** ⬜ | **Parallel validation** (D1, D18): `parallel.rs`; `check_block` and `propose` on it; `check_block_sequential` kept as the oracle; a throughput benchmark | **G4-T4** and **G4-T5** green locally, G4-T4 repeated ≥ 15 times at every worker count (timing-dependent code is weakly tested by one local pass) and mutation-checked: a memo keyed without the witness index, and one written by completion order, are each caught |
| **S9** ⬜ | **Determinism** (D14): the golden corpus, the random-corpus digest, the replay with programs to a pinned root; the example programs | **G4-T1** green locally. The examples work as intended: a hash lock; 2-of-3 over witnesses; a covenant on outputs; always-reject; a **capped delegate** (D5: a delegate key may move at most N of label L per spend; the owner key is unrestricted) |
| **S10** ⬜ | **Gate suite, fuzz and CI**: `scripts/g4-gate.sh`, a CI step on the matrix, fuzz targets for `validate_program`, the gas path (fast against reference) and `parallel.rs` (parallel against sequential), `scripts/fuzz.sh` rows | G4-T1…T5 by name, with counts checked as in `g3-gate.sh`. Fuzzing finds no crash and no divergence from either oracle. G4-T5's speedup printed per architecture. **Green on the three-architecture matrix** |
| **S11** ⬜ | **Specs**: the new HuxVM spec (`08-huxvm.md`: the profile, host interface and reservations, gas schedule V1 and the boundary rule, limits, build flags); HRM §3.2 to 🟢 and parallel validation; data-model §3.4 (`wasm_gas`); v1 scope (program logic in v1; criterion 3 met by G4-T5); `execution-engine.md` banner (ADR-0008 and ADR-0009 were amended at acceptance); completion docs | Each document says what is built, what is stubbed, and where. **The gas schedule is documented** (the gate's exit) |

### Sequencing

S0 → S1 → S2 → S3 → S4 → S5 → S6 → S7 → S8 → S9 → S10 → S11.

- **S0 first** (done): every later task depends on the engine, and the ADR is not accepted without it.
- **S2 before S3:** the gas path may assume a valid program, and nothing else may run first.
- **S3 before S4:** the engine runs only metered programs, and the oracle must exist before the
  fast path is trusted.
- **S5 after S3 and S4:** calibration needs both to measure.
- **S6 and S7** are the first tasks to touch `hux-state`, and they come after `hux-vm` is complete
  and tested on its own.
- **S8 after S7:** parallel validation memoises exactly the checks S7 defines, and its oracle is
  S7's sequential STF.

## 🎯 Gate tests

| ID | Property | Shape that matters |
|---|---|---|
| **G4-T1** | **Bit-identical execution across platforms**: the same program and inputs give the same verdict, gas and `state_root` on `x86_64`, `aarch64` and `arm64` | The pinned random-corpus digest (D14): one value, compared on three architectures, covering programs nobody wrote by hand |
| **G4-T2** | **Gas is exhaustible, and exhaustion is clean**: an infinite loop halts at the budget, deterministically, and leaves state untouched (D10) | Every way to spin: a loop, recursion, memory growth, host calls. The outcome is identical on every node, and a block holding the transaction is refused |
| **G4-T3** | **No ambient authority**: a program cannot reach the clock, the filesystem, the network, entropy, the state or the block except through the D9 functions, and attempts fail deterministically | An unknown import or `ecall` id, a reserved verifier id, a wrong signature, a float, a start function: each refused at deploy or trapped, with its named reason. Two blocks with different heights and timestamps give the same execution results |
| **G4-T4** | **Parallel ≡ sequential**: for random blocks, parallel validation gives exactly the sequential result: the same `Ok` changes and `state_root`, or the same first error at the same index | Seeded blocks with chained spends inside the block, a deploy and its use in one block, double spends across transactions, and invalid transactions, rejections and out-of-gas at random positions. Each checked at 1, 2, 4 and 8 workers and at `available_parallelism`. No phase but Apply writes state, by construction (D18) |
| **G4-T5** | **Measured speedup is reported, and ≥ 1.0×** on a realistic mix: blocks at the weight limits, mostly ML-DSA-signed transfers, with program spends | Parallel against `check_block_sequential` on the same blocks, on every CI leg (each runner has ≥ 2 vCPUs), with the speedup and worker count printed. This is v1 scope criterion 3's metric |

**Exit** (action plan, as amended by ADR-0025 §1): G4-T1…T5 green; deterministic across
architectures; gas schedule documented. Green in CI on the three-architecture matrix (standing
rule #1).

## Risks

| Risk | Mitigation |
|---|---|
| A bug in the gas path (the block-suffix costs) is a consensus bug | The per-instruction reference (D15), boundary tests at ±1, golden gas, a fuzz target comparing fast and reference |
| An interpreter bug: an instruction that does the wrong thing | The official conformance suites; a reference written independently from the ISA manual (D15); fuzzing; the random-corpus digest and golden corpus catch a change |
| Hostile programs make deploy or execution slow (Stylus, October 2026) | Linear validation, charged per byte; calibration of worst case as well as median (S5); a fuzz target on the deploy path; conservative devnet limits; worst-case time per gas reported in CI |
| Parallel validation differs from sequential in a case nobody wrote | Exact by construction (D18); G4-T4 on random blocks at many worker counts; a fuzz target comparing the two; mutation checks in S8 |
| ~~The spike is inconclusive or overruns~~ | Retired 2026-12-17: S0 reported in its timebox, and both candidates passed the must-haves |
| Real programs fail the profile (a Rust build that leaks C or A instructions) | The flags are known (spike report §5); the spec documents them (S11); the loader refuses with the exact reason |
| The ecosystem is smaller than Wasm's | Rust first, with documented flags; a Wasm front end that compiles to RV64IM can be added later, outside consensus |

## Open for the owner

1. ~~**Start S0**~~: started 2026-12-17 on the owner's word. It is the only G4 code before
   ADR-0025 is accepted, and it stays off `master` except for its report.
2. ~~**Accept ADR-0025**~~: **accepted by the owner 2026-12-17**, with A2 as the engine. S1
   started the same day.
3. ~~**No block context for programs**~~: **decided by the owner 2026-12-17**. There are no time
   locks or delegation expiry in v1, and programs see no block context (D9). If any later finding
   makes time locks necessary for v1, it goes back to the owner as a decision of its own. That
   decision would also decide the effect on G4-T3, G3-T2 and D18. It is not made inside a task.
