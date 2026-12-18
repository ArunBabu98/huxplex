# ADR-0025: HuxVM foundations for G4 — parallel validation, an RV64IM engine we own, gas we own, programs as resources, verify rather than recompute

- Status: **Accepted** by the owner, 2026-12-17 (proposed 2026-12-16, revised 2026-12-17). §2,
  the engine, was decided by spike **S0** of the
  [G4 plan](../18-implementation-plan/07-g4-huxvm-execution.md): its
  [report](../18-implementation-plan/07a-g4-vm-spike.md) recommended A2, and the owner chose A2 on
  2026-12-17. Supersedes [ADR-0008](0008-vm-engine.md); amends [ADR-0009](0009-parallel-execution.md).
  Amended three times on 2026-12-17, without moving a decision: `ecall` ids are checked when the
  call runs; riscv-tests is the conformance suite; and the gas schedule's shape follows its
  calibration. Amended a fourth time on 2026-12-18: V1's prices are raised to cover every
  architecture of the CI matrix. Amended a fifth time on 2026-12-18: the interpreter reuses
  program memory across runs, and memory is priced on that warm path, 8 a KiB rather than 143.
  Amended a sixth time on 2026-12-18: two prices raised for a faster `x86_64` runner. Amended a
  seventh time on 2026-12-18, by the owner's decision: once V1 is frozen, a price above it in
  CI is a finding, not a failure (the amendments below). G4 closed on 2026-12-18, and V1 was
  frozen with it.
- Date: 2026-12-16
- Deciders: Founding architect, execution, protocol

## Context

G4 builds HuxVM, the program-logic half of the HRM spec
([§3.2](../15-specifications/03-hrm-state-transition.md), [action plan § G4](../16-action-plan.md)).
G3 left program logic **stubbed closed**: a `LogicProof::Program` is refused (G3 plan D9), and no
resource may be created under a logic the ledger cannot evaluate (D8). [ADR-0008](0008-vm-engine.md)
chose `wasmi` for the MVP, behind a `Vm` trait, with `wasmtime` later.
[ADR-0009](0009-parallel-execution.md) chose Block-STM for parallelism, with TCHAO as a hint. Both
ADRs predate the HRM ledger G3 built. Five questions are open, and each is consensus-critical or
fixes the chain's direction. They are decided here, before any code depends on them (principle 16).

### 1. Is HuxVM in v1, and how is it parallel?

[v1 scope](../15-specifications/06-v1-scope.md) §2 allows program logic to be stubbed, and its open
questions ask whether HuxVM belongs in v1. The action plan split G4. G4a, sequential gas-metered
execution, goes inside v1. G4b, TCHAO scheduling (G4-T4, G4-T5), goes to v1.x. But v1 scope §4,
exit criterion 3, lists "parallel speedup" among the metrics v1 must report. So the split leaves
v1 unable to meet its own exit.

Block-STM solves a problem HRM does not have. It runs transactions optimistically because their
read and write sets are unknown until they run. An HRM transaction **declares** what it consumes
and creates, by commitment. A program sees only its own transaction (§4 below). The expensive
part of validating a block is ML-DSA verification and program execution. Both are pure
functions of a transaction and the content of the resources it consumes. What remains in order,
liveness and nullifier freshness, is a set lookup per input.

Transactions in one block can still depend on each other. One may spend an output another
created, or use a program another deployed. A design that ignores this either refuses valid
blocks or accepts invalid ones.

### 2. The engine is the largest consensus surface, and the field moved in 2025–26

Which programs are valid, and what each instruction does, is consensus-critical. One node
accepting what another refuses is a fork. Research for this ADR (2026-12-16) found five things
that bear on the choice:

- **Ethereum's zkVM standard** (v0, February 2026) fixes **RV64IM** as the target ISA for
  proving. Proposals to move Ethereum's execution layer to RISC-V are not adopted. Offchain Labs'
  reply (November 2025) argued that Wasm is better as a delivery format and RISC-V as a proving
  format, and that the two can be separated.
- **Post-quantum proving is real.** Stwo (STARK, hash-based) has been live on Starknet since
  November 2025. Jolt has a lattice backend (Akita, September 2026). Both prove RISC-V or
  RISC-V-like traces. A chain whose programs are RISC-V can have them proven, unchanged, by a
  post-quantum prover later.
- **JAM's PVM**, a RISC-V-derived VM, charges gas per basic block. A Lean model of it (jam-lean)
  found disagreements with PolkaVM at the boundaries, including gas exhausted exactly at a block's
  cost. The gas boundary is where implementations disagree. PolkaVM itself yanked 0.32 and 0.33
  and is being redesigned.
- **Arbitrum Stylus**, a production Wasm smart-contract system, paused new contract activations
  on 2026-10-02 over hand-crafted Wasm and the liveness and DoS risk it posed. The reports say the
  malicious modules were AI-assisted. Stylus already meters at activation time, checks depth and
  charges memory, as §3 does. The deploy path takes hostile bytes, and the cost of checking them
  is itself an attack surface.
- **A Wasm engine's validation is not our rule.** wasmi 2.0.6 validates through `wasmparser` with
  a configurable feature set. But "whatever the engine accepts" changes when the engine changes,
  and ADR-0008 already plans a second engine. ADR-0008's consequences call module validation
  "consensus-critical" and require it to be identical across engines. wasmi has had memory-safety
  advisories (CVE-2024-28123; CVE-2025-66627, a use-after-free in linear memory). 2.0.6 has none
  open.

Two candidates survive the research: **A1**, Wasm on wasmi behind our own validator and
metering, and **A2**, an RV64IM interpreter we own. A1 is mature, with a large ecosystem. A2 has
a far smaller trusted base, a determinism surface fixed by the ISA, and a direct path to
post-quantum proofs. Which matters more is measurable, so spike S0 measured it (§2 below).

### 3. Engine fuel is not a gas definition

wasmi 2.0 meters fuel with a configurable cost per Wasm operator (`Config::operator_cost`). It
charges **in advance, per structured region**: at function entry and at each `loop`, `if` and
`else` (`translator/func/visit.rs`). A `br_if` that leaves a `block` early has already paid for
the operators it skipped. That is deterministic for one wasmi version. But "gas" would then mean
however wasmi 2.0.6's translator groups operators. A refactor in a wasmi release, or the planned
move to wasmtime, would change the gas of existing transactions. The declared gas is in the
signed body (`TxWeight.wasm_gas`, G3 D10), so any change of definition invalidates transactions
and forks the chain. Stack depth has the same problem: wasmi limits recursion by frame count, and
its value stack by bytes of its own register layout.

`wasm-instrument` (Parity), the usual Wasm metering crate, depends on `parity-wasm`, which is
deprecated and unmaintained. It cannot pass our `cargo deny` advisories gate.

### 4. Where is a program's code, and what can it see?

`Resource.logic_ref` is "the hash of its controlling program" (data-model §3.1), but nothing says
where the program's bytes live. The frozen `LogicProof::Program { bytes }` sits **inside the
signed body**, so it is inside `TxId` and is never pruned. A resource holds at most 64 KiB
(`MAX_RESOURCE_LEN`) and a transaction at most 1 MiB. D8 requires every live resource to stay
spendable, so the ledger must know, when a program resource is created, that its program exists
and is valid. What a program may read is also open, and it decides G4-T3 (no ambient authority).

### 5. What does "AI-native" ask of a validity layer?

Huxplex is meant to be a chain for AI agents. The tempting reading is that the chain runs AI.
It cannot, today, without losing agreement:

- Inference is not bit-reproducible across hardware without special kernels. Gensyn's RepOps
  achieves it at about 30% overhead, and only on hardware it controls.
- zkML proves only small-to-medium models. opML (optimistic, with a dispute game) has been
  demonstrated on 7B models. TEE attestation is the most mature, but its signatures are not
  post-quantum today.
- No production chain verifies inference at scale by any of these means.

Every validator re-running a model is also the most expensive possible design. The workable
pattern is to run computation off-chain and check **evidence** of it on-chain. Recent work on
agent wallets treats session keys as capability tokens (arXiv 2601.04583). An agent's authority
is then a resource whose controlling logic bounds what the agent may do.

## Options

| Question | A (decided) | B | C |
|---|---|---|---|
| 1 scope, parallelism | **Sequential semantics, parallel validation** in G4, by two phases over content-addressed inputs | G4a only; G4b (TCHAO / Block-STM) in v1.x | Block-STM in v1 |
| 2 engine | **A2: an RV64IM interpreter we own**, chosen by spike S0 | A1: Wasm on `wasmi`, behind our validator and metering (ADR-0008) | A6: a restricted predicate language we define |
| 3 validity | **Our own allowlist**: the loader's decoder is the rule | An engine's validator with features switched off (A1) | — |
| 4 gas, stack | **Ours**: gas = Σ cost of executed instructions, charged per basic block on entry; the stack bounded by a rule we write | An engine's fuel and stack limits (A1: wasmi's) | `wasm-instrument` (A1) |
| 5 code | **Code is a resource**, named by its commitment; deployed by creating it | The program inside every `Program` proof | A third authenticated set for code, in `state_root` |
| 6 AI-native | **Verify, don't recompute**: no inference in consensus; reserve a proof-verified logic kind for later | A model-execution host function | Defer the question |

## Decision

**Option A on all six**, accepted by the owner on 2026-12-17.

### 1. Sequential semantics, parallel validation, in G4

G4 builds gas-metered, deterministic program logic. **Its semantics are sequential.** A block is
valid iff applying its transactions one by one, in block order, through the STF succeeds, as in
G3. The first error, its transaction index, the resulting `state_root` and the state changes are
defined by that sequential application and nothing else.

G4 also builds **parallel validation**, which must produce exactly the same result:

1. **Resolve (sequential, cheap).** Build a map from every output commitment the block creates
   to its resource. For each transaction, resolve each consumed commitment to a resource: from
   that map, or from the state the block builds on. Liveness is not checked here. This only finds
   content. A commitment that resolves nowhere is left unresolved.
2. **Compute (parallel, pure).** For each transaction, verify every (witness, key) pair its
   resolved signature inputs name, and run its programs in input order against its gas budget.
   Each job reads only the transaction and resolved content, and writes only its own slot in a
   results vector indexed by position. No job touches state.
3. **Apply (sequential, cheap).** Run the G3 STF in block order, unchanged except that signature
   and program checks first look in the results. A result that is absent, for instance because an
   input was unresolved in step 1, is computed inline.

**Why this is exact.** A resource's commitment is the hash of its content, and a program's id is
the commitment of its code resource (§4). So a commitment resolves to the same content wherever it
is found: in prior state, or in any transaction's outputs. Step 2 computes pure functions of
(transaction, content). Step 3 consults them only at the point the sequential STF would have
computed them, and only after every earlier check has passed. The results vector is a memo of
pure functions, so step 3 *is* the sequential STF, and conflicts need no detection or abort.
Wasted work is the jobs of transactions the block never reaches because an earlier one fails.
That waste is bounded by the block limits, and a block that wastes it is invalid anyway.

The thread count is not consensus. One thread and sixty-four give the same result. Workers run
under `std::thread::scope`, so there is no new dependency. A panic in a worker is a node bug,
propagated as a panic and never turned into a verdict. `check_block` and `propose` both use
it.

**Consequences for the gate.** G4-T4 and G4-T5 return to G4 in HRM form (plan § Gate tests). v1
scope exit criterion 3 ("parallel speedup") is met by G4-T5's measurement, so no RFC is needed.
TCHAO and Block-STM are not needed for HRM v1, and ADR-0009 carries an amendment saying so. It
stays the plan for a future model in which execution reads shared mutable state, for instance if
programs gain state reads. Nothing in v1 does.

### 2. The engine is A2, an RV64IM interpreter we own

**HuxVM executes RV64IM**: the RISC-V base integer instructions and M (multiply/divide), as
ratified in the unprivileged ISA (20191213), interpreted by code in `hux-vm`. It replaces
ADR-0008's `wasmi` for program logic.

- **The instruction set.** RV64I and M only. The loader refuses every other encoding: C
  (compressed), A (atomics), F and D (floats), `fence`, CSR access (so no `rdcycle` or `rdtime`)
  and `ebreak`. An `ecall` whose id is outside the host interface traps when it runs (see the
  amendment of 2026-12-17). Arithmetic is the ISA's: wrapping, shift
  amounts masked, and division by zero and `MIN / −1` defined results, not traps.
- **The program format** is our own minimal container: a header (entry point; code, data, bss and
  stack lengths), the code, then the data. ELF is not used. Code is not readable or writable as
  data (Harvard). Data, bss and stack share one memory of at most 1 MiB.
- **Execution.** Every memory access is bounds-checked. Misaligned accesses are allowed. The ISA
  lets an implementation choose, so we choose, and the spec says so. A `jalr` target, after
  clearing bit 0, must be 4-aligned and inside the code, else the program traps. Running past the
  end of the code traps. Host calls are `ecall` with the function id in `a7` and arguments in
  `a0`–`a5`.
- **Conformance** is checked three ways: against the official RISC-V suites (riscv-tests,
  riscv-arch-test; only riscv-tests can be run, see the second amendment of 2026-12-17) for the
  RV64IM subset; against a per-instruction reference interpreter (§3); and
  by differential corpora on every CI architecture. The spike did not run the official suites,
  which is A2's main open risk (report §6.7). The suites run in G4 · S3, before anything depends on
  the semantics.

**Why A2.** Spike S0 built both candidates: A1, Wasm on `wasmi =2.0.6` behind our validator and
metering, and A2. It measured them against criteria weighted security 50%, future-proofing 25%,
toolchain 15% and performance 10% ([report](../18-implementation-plan/07a-g4-vm-spike.md)). Both
passed the must-haves:

- no crash in an hour of fuzzing per target;
- identical corpus digests on `aarch64` and `x86_64`;
- worst time per gas within 10× of the median.

A2 scored 4.70 of 5 and A1 2.80:

- **Security.** A2's consensus path is 867 lines with no `unsafe` and no dependency. A1's is about
  95,700 lines with 504 `unsafe`, most of it the engine that runs hostile code. The worst A1 deploy
  costs about 60× more per byte, about 8 ms at 64 KiB, which is the path that paused Arbitrum
  Stylus. A1's time per gas also varies 2.4× more between instructions. The spike also found that wasmi's default
  dispatch can overflow the host's native stack in an unoptimised build. That would make a node's
  survival depend on how the node was compiled. A2's interpreter is a loop over decoded
  instructions, so its native stack is constant by construction.
- **Future-proofing.** RV64IM is what post-quantum provers prove, unchanged. The ISA is frozen. A
  second, independent implementation is days of work from the spec.
- **Toolchain.** This is A1's only win, and A2's cost is small. A Rust program builds for A2 on
  stable Rust, with no `build-std`. It targets `riscv64imac-unknown-none-elf` with
  `-C target-feature=-c,-a`, fat LTO, and a small `#![no_builtins]` crate for the memory
  functions. A build that leaks a compressed instruction is refused at deploy, by name.

A1 is rejected for the trusted base and for the deploy and dispatch hazards. A6 was the fallback
if neither passed, and is not needed.

These rules hold for the engine and outlive this choice:

- **Validity is ours.** `validate_program` in `hux-vm` decides it with an **allowlist**: the
  instructions, container rules and limits the plan gives as D6. It is the loader's single
  linear pass, so no second validator can disagree with it.
- **Floats are absent, not tamed.** F and D are not in the ISA, so NaN-payload non-determinism
  cannot arise.
- **The engine is ours and fixed.** It is code in `hux-vm` with no external engine crate. A change
  to what an instruction does or costs is a protocol change, re-run against the pinned
  determinism corpus. A second implementation, if one is written, implements the HuxVM spec, not
  this code.

### 3. Gas and stack depth are ours

- **Gas.** A program that completes has been charged exactly **Σ cost(executed instruction)**,
  from a versioned table, plus its host calls (each with a fixed and a per-byte cost) and its
  instantiation (a fixed cost and a cost per program byte). The charge is taken **per basic block,
  on entry**: the sum of the costs of the instructions from the entry point to the block's end. If
  that charge exceeds the gas remaining, execution stops there as **out of gas**, before any
  instruction of the block runs. A trap inside a block whose charge was paid is a trap, not out of
  gas. This boundary rule is the definition. The reference implementation (plan D15) implements it
  literally, and differential tests probe it at ±1 gas, where JAM's implementations disagreed.
  A basic block ends at, and includes, every branch, `jal`, `jalr` and `ecall`. The interpreter
  charges at every control transfer. RISC-V can jump to any instruction, so the loader
  precomputes, for every instruction, the cost from it to the end of its block. Entry at any point
  is then charged exactly. (The spike found that a Wasm metering pass would also have to end a
  block at every call and at `memory.grow`, `memory.copy` and `memory.fill`, contrary to this
  ADR's earlier text: report §6.3. That matters only if Wasm is ever executed directly.)
- **Stack.** The stack is ordinary memory addressed by `sp`, with a guard region of 64 KiB below
  it. An access in the guard stops execution as **stack exhausted**. Any other access outside
  memory is an out-of-bounds trap, including a frame larger than the guard that skips it. Both
  are deterministic. There is no hidden engine stack to bound.
- **Memory is capped hard** (plan D6) and declared by the program. The container's data, bss and
  stack lengths fix its memory at load, and instantiation charges per KiB. Nothing grows at run
  time, so no program can make a validator allocate more than the cap.
- **The schedule** is a versioned table (`GasSchedule::V1`) in code and in the HuxVM spec. Its
  numbers are fixed by calibration during G4. Changing it is a protocol version change. The gas
  limits per transaction and per block are governance parameters in `LedgerParams`, like G3's
  weight limits. The frozen field `TxWeight.wasm_gas` keeps its name; the spec defines it as
  program gas.

Option B was rejected for the reason in context §3: its gas would be defined by an engine's
translator. Option C was rejected for its unmaintained dependency.

### 4. Programs are resources; logic runs on consumption

- **Deploying a program means creating its code resource:**

  ```text
  CodeResource(program) = Resource { suite: the transaction's,
                                     logic_ref: CODE_LOGIC_V1 = H("huxplex:builtin-logic:v1", "code"),
                                     label: 0³², quantity: 0, data: program, nonce: 0, ephemeral: false }
  program id            = ResourceCommitment(CodeResource(program))
  ```

  A resource under program logic has `logic_ref = program id`. Finding a program's code is
  `live_resource(logic_ref)`, the same lookup an input already uses. So code needs no new table,
  no new set, no change to `state_root`, the store formats or the snapshot format. Code resources
  are resources: they are in `state_root`, in snapshots and in audits already.
- **Creating** a code resource requires it to be in exactly the canonical form above, with a
  program that passes `validate_program`. Redeploying the same program creates the same
  commitment, which D8's freshness check refuses. A code resource can **never be consumed**, so a
  program, once deployed, stays.
- **The deploy path takes hostile bytes** (context §2, Stylus). Validation is a single pass,
  linear in the program's size, with every loop bounded by a profile limit. Deployment is charged
  per byte. The validator is fuzzed as its own target, and the worst case of time per byte is
  measured and reported.
- **Creating** a resource under a program requires that program to be live (D8, extended). Every
  live resource stays evaluable.
- **Consuming** a resource under a program requires a `LogicProof::Program { bytes }`. The program
  runs once per such input from the container's entry point. It ends by calling the host's
  `exit(code)`, and `code = 1` accepts. Any other code is a rejection. A trap, out of gas or stack exhaustion is invalid with a named
  error. `bytes` are the program's arguments. Like every proof they are inside `TxId`, so they
  cannot carry a signature over the body. Signatures stay in `witnesses`, outside `TxId` and
  prunable, and a program checks one through a host function.
- **What a program can see.** It gets read-only, typed access to the transaction: its id, every
  input resource, every output, and its own arguments. It gets a hash under a new domain,
  `huxplex:program-hash:v1`. It gets a check that `witnesses[i]` verifies under a given key over
  `Codec(TxBody)` in `huxplex-{network}:tx:v1`. There is no state, block, height, time,
  randomness, file, network or other import. A program naming anything else is invalid. A
  transaction's validity therefore depends only on itself and the content and liveness of its
  inputs, as under signature logic. That is what makes §1 exact, and G3-T2 (order independence)
  is unaffected. The host interface is frozen at G4 · S5 in a new HuxVM spec, which fixes each
  function's `ecall` id.

Option B was rejected because it re-sends the program, up to 64 KiB, inside every spend's `TxId`,
and because D8 could no longer know that a program exists when a resource names it. Option C
was rejected because it changes `state_root` (G3 D6) and every golden root, to store something a
resource already holds.

### 5. Verify, don't recompute

- **No AI inference, model execution or other non-reproducible computation runs in consensus.**
  No host function exposes one, in v1 or after, without a decision that supersedes this one.
- **The chain checks evidence about computation done elsewhere.** In v1 the evidence is a
  signature or a program's verdict. **`LogicProof` kind 3 is reserved** for proof-verified logic:
  a resource whose logic accepts a succinct proof that a given program, run off-chain, accepted.
  The codec keeps refusing kind 3 until a later ADR defines it. The reservation only ensures
  nothing else takes the number. **A host namespace is reserved** for verifiers. A post-quantum
  STARK verifier is the first candidate. TEE attestation qualifies only once its signatures are
  post-quantum. `ecall` ids `0x100`–`0x1FF` are reserved for it, frozen with the host interface
  at S5. Defining them is post-v1.
- **Agent authority is a resource controlled by a predicate.** A delegation is a resource whose
  program bounds what a delegate key may do. Spending caps, allowed labels and required
  co-signers are all expressible in v1, because a program reads the outputs and verifies
  witnesses. Expiry by time is not: programs see no block context (§4). The model is specified
  in a later ADR. G4 proves it can be expressed: a **capped-delegate** program is in the example
  corpus.

Option B was rejected for the reasons in context §5. Option C was rejected because the host
interface frozen at S5 is where the reservation must be made, or it is made later by breaking
that interface.

## Consequences

- ➕ Validation is parallel from G4, with sequential semantics as the only definition. That is
  exact by construction, needs no scheduler, and has no new dependency. v1 scope's speedup metric
  becomes measurable without an RFC.
- ➕ Gas and stack limits are protocol definitions, unchanged by an engine release or an engine
  change. Engines become swappable in fact, not only behind a trait.
- ➕ Program validity has one written allowlist and one implementation, fuzzed and differentially
  tested against the engine.
- ➕ No new authenticated structure: `state_root`, the redb format, the snapshot format and every
  G3 golden vector are unchanged.
- ➕ Program logic keeps G3's invariants. Every live resource is spendable, and validity is
  independent of order and of the including block.
- ➕ Programs are RV64IM, the target post-quantum provers already prove, so kind 3 can later carry
  proofs of the same programs validators run today.
- ➕ The engine's consensus path is under a thousand lines of our own safe Rust, with no
  dependency, a constant native stack and a deploy cost linear in the program's size. The node
  loses about 95,000 lines of engine and validator dependencies that ADR-0008 would have brought.
- ➖ We own the interpreter, and a bug in it is a consensus bug. Mitigation: a per-instruction
  reference implementing the boundary rule literally, as the oracle; the official RISC-V
  conformance suites; fuzz targets; golden gas; differential corpora across architectures.
- ➖ The ecosystem is smaller than Wasm's. Programs come from languages LLVM targets to RISC-V,
  Rust first. Debugging tools for our container are ours to write. There is no Wasm delivery
  format. One can be added later as a front end that compiles to RV64IM, outside consensus.
- ➖ Rust's RISC-V targets need flags: no C, no A, fat LTO, and our own memory functions. The HuxVM
  spec gives them, and the loader refuses a build that gets them wrong.
- ➖ ADR-0008's engine choice (wasmi, then wasmtime) is superseded; ADR-0008 is marked so, with an
  amendment saying what replaced it.
- ➖ Programs cannot read height or time, so v1 has no time locks and no delegation expiry. That is
  deliberate (G4-T3), and the owner confirmed it for v1 on 2026-12-17. A block context is a later
  decision.

## Amendment — 2026-12-17: an `ecall` id is checked when the call runs

§2 as accepted said the loader refuses "any `ecall` id outside the host interface". That cannot
be done at load. RISC-V's `ecall` has no operand: the function id is the value of register `a7`
when the call executes, which the loader cannot know in general. The spike already checked ids
at run time; the mismatch with the text was found while implementing G4 · S2.

The rule is therefore: **an `ecall` whose `a7` names no host function traps, deterministically,
before it has any effect**, and the reserved verifier ids `0x100`–`0x1FF` (§5) trap the same way
until they are defined. G4-T3 is unchanged ("refused at deploy or trapped"). No decision moves.
The deploy-time allowlist still refuses every instruction that could reach outside the profile:
CSRs, so no clock or counter; floats; atomics; fences; privileged and custom encodings.

A loader rule that required a constant `li a7, N` before each `ecall` was considered and
rejected. Compilers do not guarantee that shape: the constant may be hoisted or shared between
calls. It would also make validity depend on code layout, for no gain in safety, because the
trap already makes an unknown id harmless.

## Amendment — 2026-12-17: riscv-tests is the conformance suite; riscv-arch-test is not run

§2 said conformance is checked "against the official RISC-V suites (riscv-tests,
riscv-arch-test)". G4 · S3 found that only riscv-tests can be run here:

- **riscv-tests** (rv64ui and rv64um) check themselves: each case compares its result with an
  expected value written in the source. With a HuxVM environment in place of the stock one,
  66 rv64ui and rv64um tests run on the reference interpreter (all but `fence` and `fence_i`,
  whose instructions the profile refuses). All of them pass.
- **riscv-arch-test**, at commit `5207ef91` (2026-12-16), compares each run against expected
  signatures that its framework produces by running the Sail reference model. Those signatures
  are not in the repository, and Sail is not a dependency we take on for a test. Its harness
  also needs machine-mode CSRs and trap handlers, which HuxVM refuses. Run without Sail, it would
  only show that the reference agrees with itself.

The rule is therefore: **riscv-tests' RV64IM suites are the official conformance check**. Three
existing checks cover what riscv-arch-test would have added:

- the reference's own decoder and semantics, written from the ISA manual (plan D15);
- the interpreter's equality with the reference, on random programs that cover every
  instruction on edge-value operands (G4 · S4);
- the test assembler, checked word for word against LLVM's encodings of the suites.

If a Sail build becomes practical, generating riscv-arch-test's RV64IM signatures once and
committing them as vectors would add the suite without a run-time dependency. That is a test
addition and needs no new decision. No decision moves.

## Amendment — 2026-12-17: the gas schedule's shape, as calibrated

§3 says a host call has "a fixed and a per-byte cost", and plan D7 gave the schedule a starting
shape: 1 per instruction, 2 for a load, store or multiply, 4 for a divide. G4 · S5 calibrated the
schedule against measured time (the report is in the plan's S5 row), and the measurements moved
the shape in three places. §3's rule, that a run is charged exactly Σ cost(executed
instruction) plus its host calls and instantiation from a versioned table, is unchanged.

- **Control transfers are a class of their own, priced 3.** Every branch, `jal` and `jalr` ends
  its block, so the instruction after it is a block entry. In the interpreter, a chain of
  one-instruction blocks cost 2.8–3.0 times as much per instruction as straight-line code. At
  the starting price of 1 it was the worst case of every workload measured, by that factor; at 3
  it costs no more per gas than straight-line code. The ledger's gas limits bound a validator's
  time only as tightly as the worst case allows, so this one price sets how tight they can be.
  `ecall` stays a base instruction: the host call's own fixed cost covers the block entry after
  a call that returns.
- **Byte-proportional costs are charged per started 32-byte chunk**, not per byte. Copying a byte
  takes about a hundredth of a base instruction. An integer price per byte would overcharge
  copies about a hundredfold, and could not tell copying (0.27 anchors a chunk) from hashing (15)
  or the signed body's encoding in `verify_witness` (28–29). Rounding up to a chunk costs a call
  at most one chunk's price. A hostile length is charged in full, saturating, before the call
  acts.
- **`hash` has a second fixed cost**, 70, besides the host call's: finalising a digest costs as
  much as hashing about four chunks, whatever the length. Pricing it through the fixed cost
  every host call pays would have charged `len` and `count` fifteen times their time or more.

The instruction classes otherwise keep D7's starting prices, although loads, stores, multiplies
and divides measured no slower than base instructions on the reference machine: there the
interpreter's dispatch dominates. A price is lowered only on evidence from every architecture
the chain runs on; an overcharge costs a program gas, an undercharge costs every validator time.

**V1 is frozen when G4 closes**, not at S5. The calibration was measured on one machine (Apple
M4, `aarch64`). It runs on the CI matrix at S10, and an architecture whose measured prices exceed
V1's raises them before the gate closes. Nothing is deployed until then, so no gas figure
changes for anyone. No decision moves.

The owner accepted this amendment on 2026-12-17, with the host interface's other S5 choices
(the plan's S5 row): `verify_witness` returns 0 rather than trapping on a key or witness it cannot
use; the numbering of function ids, objects and fields; one item and one field for the arguments
and the transaction id; and `ephemeral` and `suite` left out of a resource's readable fields.

## Amendment — 2026-12-18: V1 raised to cover the matrix

The third amendment left V1 open until the calibration had run on the CI matrix (G4 · S10), and
said that an architecture whose measured prices exceed V1's raises them before the gate closes.
It ran twice on each runner (`x86_64` and `aarch64` Linux, `aarch64` macOS) and four times more on
the reference machine (Apple M4). Eight prices were too low somewhere. §3's rule and the
schedule's shape are unchanged; only numbers move.

**The rule V1 now follows:** every price is at least the worst time measured for its operation
on any of those machines, in that machine's anchors, **plus 10 %, rounded up**. Prices already
above that keep their value as floors. The margin keeps a frozen price off the noise of the
measurement. Control was 3.0–3.1 anchors on the reference machine in four runs, and on the
boundary any rounding rule fails half the time.

| price | was | worst measured, in anchors (where) | now |
|---|---:|---|---:|
| branch, `jal`, `jalr` | 3 | 3.09 (M4) | **4** |
| `hash`, fixed | 70 | 68.5 (`aarch64` Linux) | **76** |
| per chunk hashed | 16 | 16.1 (`aarch64` Linux) | **18** |
| `verify_witness`, fixed | 16,000 | 27,796 (`aarch64` Linux) | **30,576** |
| per chunk of signed body | 30 | 36.9 (`x86_64` Linux) | **41** |
| instantiation, fixed | 70 | 95.5 (`aarch64` Linux) | **106** |
| per deployed byte | 1 | 1.19 (`aarch64` Linux) | **2** |
| per KiB of memory | 8 | 129.7 (`x86_64` Linux) | **143** |

Base, memory, multiply, divide, the host call's fixed cost and the per-chunk copy already met
the rule and are unchanged.

Two of these are large, and each comes from one platform:

- **ML-DSA-44 verification costs about twice as much, relative to the interpreter, on
  `aarch64` Linux** as on the other machines: 27,796 anchors (59 µs) against 11,300–15,300.
  The price covers it, because the chain's validators include that platform. A faster
  verification backend there would let a later schedule charge less. V1 cannot: it is frozen.
- **Linux maps fresh memory lazily, and a page fault costs 100–120 anchors a KiB on the
  runners.** macOS hands out memory pre-zeroed, for about one. S5's method already priced
  memory as zeroing plus the worst first-touch cost seen, in a run or on fresh pages, so that
  an allocator handing a program fresh pages cannot make its memory cheaper per gas than
  straight-line code. On Linux that worst case is the page fault. A program's declared memory
  therefore costs 143 a KiB: 9,152 for a 64 KiB stack, 146,432 for the profile's 1 MiB maximum.
  This is within the per-transaction limit of 1,000,000.

Every gas figure changes with V1, so every gas pin was re-blessed: the golden corpus, whose
small budget rises from 5,000 to 20,000 so that the examples still finish within it; the
random corpus's digest; the examples' cases; and the replay's tip. The replay's state root does
not move: gas is signed into transactions, and transactions are not part of the state. Nothing
is deployed, so no gas figure changes for anyone. **V1 is frozen when G4 closes.** A schedule
that charges less, on a faster verification backend or engine memory that is never fresh, is a
new schedule and a protocol version change.

## Amendment — 2026-12-18: program memory is reused, and priced warm

The fourth amendment priced memory at 143 a KiB, of which about 135 is the page faults Linux
takes on fresh pages. The interpreter allocated a program's memory afresh for every run, so
whether a run paid those faults depended on the allocator, and V1 had to assume it always did.
G4 · S10a, accepted by the owner on 2026-12-18, removes the fresh pages instead
([proposal](../18-implementation-plan/07-g4-huxvm-execution.md#proposal-reusing-engine-memory-across-runs)).

- **The interpreter keeps a process-wide pool of memory arenas.** An arena is two buffers with
  capacity for `MAX_MEMORY`, each written in full when the arena is created, so its pages are
  resident. A run takes an arena from the pool, or creates one if every arena is in use. It copies
  the program's data, and zeroes exactly the declared bss and stack. When the run ends, a guard
  returns the arena, whatever the outcome. Arenas are never freed, so the pool holds as many as
  there have ever been concurrent runs: one per validation worker, 2 MiB each.
- **Semantics do not change.** A run's memory is still a function of its program alone: every
  declared byte is written before the first instruction, and every access is checked against the
  declared lengths, not against the arena's capacity. So no outcome, trap or gas figure moves,
  except through the per-KiB price. The reference interpreter keeps its own allocation: it is
  the oracle, and it is never on a node's path. No `unsafe` is added.
- **The calibration method changes (S5's, as the fourth amendment applied it).** The per-KiB
  price covers what a run pays on a warm arena: zeroing and first-touching its declared memory.
  The cost of creating an arena, about 0.25 ms on a CI runner, is **reported, not priced**. It
  is paid at most once per concurrent worker for the life of the process. No transaction can
  cause it again, because an arena is never freed, so it is a bounded start-up cost of the node,
  not a per-run cost an attacker can repeat.
- **The price is 8 a KiB.** It is re-derived by the fourth amendment's rule, the worst measured
  on any machine plus 10 %, rounded up, from the pooled path. The measurements, in anchors a KiB
  (CI run [50256907150](https://github.com/ArunBabu98/huxplex/actions/runs/50256907150), and
  four runs on the reference machine):

  | machine | warm, priced | fresh pages (arena creation), not priced | one arena |
  |---|---:|---:|---:|
  | `x86_64` Linux | 4.23 | 96.5 | 0.83 ms |
  | `aarch64` Linux | 2.45 | 123.2 | 0.66 ms |
  | `aarch64` macOS | 3.54 | 0.6 | 0.004 ms |
  | Apple M4 | 5.07–6.77 | 0.7 | 0.002 ms |

  The worst, 6.77 on the M4, plus 10 % is 7.4, rounded up to **8**. A 64 KiB stack now costs
  512 gas to instantiate, not 9,152; the 1 MiB maximum 8,192, not 146,432. Every gas pin is
  re-blessed with it. No outcome changed except where a run had been out of gas on the larger
  instantiation charge, and the replay's state root did not move.

  The same run met an `x86_64` runner slower than any S10 had seen: 4.17 ns per anchor, against
  at most 3.0 before. Every price held there, because a price is in its machine's own anchors.
  The ledger's gas limits are justified by time per gas, so their rationale now uses 4.2 ns: at
  most about 4 ms per transaction and 42 ms per block, still well inside what a block's
  signatures cost.

What it costs: 2 MiB resident per concurrent worker, held for the life of the process (20 MiB at
ten workers). An arena that the OS swaps out under memory pressure pays the swap-in on its next
use, as every resident structure of a node does. A node under swap pressure is slow at
everything, so this gives an attacker nothing new to buy with gas.

The alternatives rejected were:
- keeping 143, which would price memory at its worst allocator's worst case for as long as V1
  lasts;
- pre-faulting each run's allocation, which is the page fault itself;
- per-thread arenas, which would be cold on every block, because parallel validation starts its
  workers afresh for each block;
- relying on `calloc`, which is lazy, and that laziness is the problem.

**V1 is still frozen when G4 closes.** This amendment changes one price before that, and nothing
has been deployed, so no gas figure changes for anyone.

## Amendment — 2026-12-18: two prices raised for a faster `x86_64` runner

The fourth amendment's rule applies to every machine the CI matrix runs on. The `x86_64` leg is
not one machine: GitHub's runners for it mix CPU generations. S10 saw 2.1–3.0 ns per anchor
there, S10a's first run 4.17, and its second 1.83 (CI run
[50262945837](https://github.com/ArunBabu98/huxplex/actions/runs/50262945837)). On that fastest
CPU the interpreter gains more than BLAKE3 and the body's encoding do. So two operations cost
more there, in its own anchors, than on any machine measured before, and the strict calibration
failed:

| price | V1 | measured there, in anchors | rule (+10 %, up) | now |
|---|---:|---:|---:|---:|
| `hash`, fixed beyond the call | 76 | 109.4 (200 ns) | 121 | **121** |
| `verify_witness`, per chunk of signed body | 41 | 40.1 (73.5 ns) | 45 | **45** |

The second did not exceed V1, but it was inside the rule's 10 % margin, so the rule raises it
too. Every other price met the rule on that runner, memory included (4 a KiB against 8).

`hash`'s fixed cost is about 200 ns on that runner, as on `aarch64` Linux: deriving the domain's
key and finalising a digest. Only the anchor differs, at 1.8 ns rather than 2.6. Nothing about
the measurement is noise, so the price follows it.

Every gas pin is re-blessed. No outcome moves: the random corpus's tally is unchanged, and the
golden and example corpora differ only in gas. The replay's tip moves; its state root does not.
The calibration now prints each runner's CPU model, so the hardware behind each price is on
record.

**What this shows about V1's freeze.** A price is set by the worst machine measured, and the
matrix can hand the next run a machine no run has measured. Before G4 closes, the rule raises
V1. After it closes, V1 cannot change, and a new CPU that exceeds it would fail the strict
calibration with no remedy inside V1. What the gate does then is a decision of its own, raised
with the owner; it is not made here. (The owner made it the same day: the seventh amendment.)

## Amendment — 2026-12-18: after the freeze, an exceeded price is a finding

**Decided by the owner on 2026-12-18** (option (a) of the three put to them).

**Until V1 is frozen**, nothing changes. The G4 gate runs the calibration strictly on every runner
of the matrix, and a price above V1's fails the step. The fourth amendment's rule then raises V1,
as the sixth amendment did.

**From V1's freeze**, which is G4's close, the gate runs the calibration without
`HUX_CALIBRATION_STRICT`. A price above V1's on some runner:

- is printed in the calibration's table, as before;
- becomes a GitHub warning on the run, naming the price, what the runner implies, V1's value, the
  architecture and the CPU model;
- becomes a `finding` line in the gate's summary;
- and **does not fail the step**.

A calibration that fails for any other reason, such as a panic or a build error, still fails the
step. A finding is recorded and addressed by a later schedule (V2), which is a protocol version
change (spec §6.3). It is never addressed by editing V1.

The switch is a constant in `scripts/g4-gate.sh`, `V1_FROZEN`, and not an environment variable,
so a CI configuration cannot change it unseen. It flips to `yes` in the commit that records G4's
close. **It did, on 2026-12-18**, when the owner closed G4 and V1 was frozen.

**Why a finding and not a failure.** After the freeze, a failure has no remedy inside V1, and its
cause is outside the code under test. GitHub's `x86_64` pool has already shown CPUs 2.4× apart.
A red CI that no commit can fix would train everyone to ignore red. It would also block unrelated
work behind a measurement. A warning keeps the evidence on every run, where it can be read.

**Why it is safe.** An exceeded price means some machine runs a workload at more time per gas
than straight-line code. The ledger's gas limits leave room for that. At the slowest runner seen
(4.2 ns per gas), a full block's 10,000,000 gas is about 42 ms of interpretation. A price
exceeded by tens of percent moves that worst case by tens of percent, milliseconds a block, not
orders of magnitude. If a finding ever showed an operation dearer by
several times, the response would be a new schedule at the next protocol version, and the
finding is the record that would start it.

**Options not taken.**

- (b) Keep failing CI after the freeze: a red build with no fix inside V1.
- (c) Stop running the calibration after the freeze: the evidence a V2 needs would be lost.

## Links

- [G4 plan](../18-implementation-plan/07-g4-huxvm-execution.md): spike S0, tasks, decisions D6–D18,
  gate tests
- [Spike S0 report](../18-implementation-plan/07a-g4-vm-spike.md): the measurements behind §2;
  code at tag `spike/g4-s0`
- [ADR-0008](0008-vm-engine.md) (engine; superseded by §2),
  [ADR-0009](0009-parallel-execution.md) (parallelism; amended: Block-STM not needed for HRM v1), [ADR-0024](0024-g3-ledger-foundations.md) (signature logic; D8 and D9 of the G3 plan)
- [HRM spec §3.2](../15-specifications/03-hrm-state-transition.md),
  [execution engine](../02-architecture/execution-engine.md),
  [v1 scope](../15-specifications/06-v1-scope.md) §4
