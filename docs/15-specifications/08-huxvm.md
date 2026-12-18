# 08 — HuxVM Specification

> Normative. Defines HuxVM v1: which programs are valid, what each instruction does, what a run
> costs, and what a program can ask of the node. Justified by
> [ADR-0025](../adr/0025-g4-huxvm-foundations.md) (an RV64IM engine we own, gas we own, programs
> as resources, verify rather than recompute) and the
> [G4 plan](../18-implementation-plan/07-g4-huxvm-execution.md) (decisions D6–D18). How the
> ledger uses a run's outcome is in [03 §3.2](03-hrm-state-transition.md).
>
> Keywords per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).
>
> **Status (2026-12-18).** 🟢 **Built** at G4, in `crates/hux-vm`, with program logic in
> `crates/hux-state`. G4-T1 to G4-T5 are green in CI on the three-architecture matrix (run
> [50278994305](https://github.com/ArunBabu98/huxplex/actions/runs/50278994305), PR
> [#31](https://github.com/ArunBabu98/huxplex/pull/31)). Every section below is built.
> **G4 closed on 2026-12-18, and the gas schedule V1 (§6.3) is frozen.** Its last change before
> the freeze, S10a (engine memory reused across runs, accepted by the owner on 2026-12-18),
> lowered the price per KiB of memory from 143 to 8 ([ADR-0025, fifth amendment](../adr/0025-g4-huxvm-foundations.md)).
> **Reserved, undefined in v1:** the verifier host functions (§7.5) and `LogicProof` kind 3
> ([01 §3.2](01-data-model-and-encoding.md)).

### Where each part is built

| § | What | Code | Proven by |
|---|---|---|---|
| 2 | The instruction set, what is refused | `hux-vm/src/isa.rs`, `profile.rs` | `tests/profile.rs` (the decoder against an independent transcription of the ISA's opcode tables), **G4-T3** |
| 3 | The container | `container.rs` | `tests/profile.rs` (every framing rule, in order) |
| 4 | Validity | `validate.rs` | `tests/profile.rs`; the `vm_validate` fuzz target (an accepted program re-encodes to its input) |
| 5 | The machine | `engine/`, and independently `reference.rs` | `tests/conformance.rs` (66 riscv-tests), `tests/engine.rs` (interpreter ≡ reference), `tests/arena.rs` (reused memory is never visible), the `vm_execute` fuzz target |
| 6 | Gas | `meter.rs`, `schedule.rs` | `tests/gas.rs` (every boundary at ±1 gas), **G4-T2**, `tests/calibrate.rs` (V1 held to measured time on every runner) |
| 7 | The host interface | `host/` | `tests/host.rs` (every function, every trap), **G4-T3** |
| 8 | Outcomes | `vm.rs` | all of the above |
| 9 | Programs on the ledger | `hux-state/src/{logic,stf,builder}.rs` | `hux-state/tests/{code,programs,examples}.rs`, **G4-T2** |
| 10 | Determinism | the above | **G4-T1** (golden corpus, random-corpus digest, the examples, a replay), on three architectures |

`scripts/g4-gate.sh` runs the gate tests by name, then the calibration. Now that V1 is frozen, the
calibration is a report, and any price it finds above V1's is a finding (§6.3). It is a step of the
CI matrix job.

## 1. Model

A resource may be controlled by a **program** instead of a signature. The program decides, for
one input of one transaction, whether that input may be consumed. It sees the transaction and
nothing else: no state, no block, no height, no time (§7). It runs on a gas budget and ends in
exactly one outcome (§8), which is a pure function of the program, its budget and the
transaction.

A program is **RV64IM** machine code, the RISC-V base integer instructions with multiply and
divide, in a small container of our own (§3). It is interpreted by code in `hux-vm` that has no
external engine and no `unsafe`. Nothing about the machine that runs it, its speed, its
architecture or its build, may change an outcome or a gas figure. A second implementation MUST
implement this document, not the code.

`hux-vm` validates, meters and runs one program against a read-only view of one transaction. It
knows nothing of stores or blocks. `hux-state` decides what an outcome means
([03 §3.2](03-hrm-state-transition.md)).

## 2. The instruction set (D6)

### 2.1 Accepted

**RV64IM** as ratified in the RISC-V unprivileged ISA, version 20191213: RV64I's integer
instructions (chapters 2 and 5) and the M extension (chapter 7), in their standard 32-bit
encodings, plus `ecall` (exactly the word `0x00000073`) for host calls. Every instruction is one
32-bit little-endian word.

| Class | Instructions |
|---|---|
| upper immediates | `lui`, `auipc` |
| control | `jal`, `jalr`, `beq`, `bne`, `blt`, `bge`, `bltu`, `bgeu` |
| loads, stores | `lb`, `lh`, `lw`, `ld`, `lbu`, `lhu`, `lwu`; `sb`, `sh`, `sw`, `sd` |
| 64-bit, immediate | `addi`, `slti`, `sltiu`, `xori`, `ori`, `andi`, `slli`, `srli`, `srai` |
| 64-bit, register | `add`, `sub`, `sll`, `slt`, `sltu`, `xor`, `srl`, `sra`, `or`, `and` |
| 32-bit | `addiw`, `slliw`, `srliw`, `sraiw`; `addw`, `subw`, `sllw`, `srlw`, `sraw` |
| M | `mul`, `mulh`, `mulhsu`, `mulhu`, `div`, `divu`, `rem`, `remu`; `mulw`, `divw`, `divuw`, `remw`, `remuw` |
| host call | `ecall` |

The arithmetic is the ISA's. Results wrap modulo 2⁶⁴. Shift amounts are masked to 6 bits (5 for
the `w` forms). The `w` forms compute on the low 32 bits and sign-extend the result. Division
never traps: `x / 0` is all ones and `x % 0` is `x`; signed `MIN / −1` is `MIN` and
`MIN % −1` is 0. Register `x0` reads as zero, and a write to it is discarded.

### 2.2 Refused, by name

Every other word is refused at deploy (§4) with the name of its class. The decoder is an
**allowlist**: a word is accepted only by a rule that names it, so an extension the ISA gains
later is refused without a change here. The classes are tested in this order:

| # | Class | Name in the refusal | Covers |
|---|---|---|---|
| 1 | low two bits ≠ `11` | `compressed (C extension)` | every 16-bit encoding |
| 2 | low five bits = `11111` | `longer than 32 bits` | 48- and 64-bit encodings |
| 3 | opcode `0x2F` | `atomic (A extension)` | `lr`, `sc`, `amo*` |
| 4 | opcodes `0x07`, `0x27`, `0x43`, `0x47`, `0x4B`, `0x4F`, `0x53` | `floating point (F, D, Q, Zfh) or vector memory access` | F, D, Q, Zfh, and V's loads and stores |
| 5 | opcode `0x57` | `vector (V extension)` | V |
| 6 | opcode `0x0F` | `fence` | `fence`, `fence.i`, cache management |
| 7 | opcode `0x73`, `funct3` ∉ {0, 4} | `CSR access (Zicsr), including counters and the clock` | every CSR instruction, so `rdcycle`, `rdtime` and `rdinstret` |
| 8 | the word `0x00100073` | `ebreak` | |
| 9 | opcode `0x73`, any other word | `privileged or reserved system instruction` | `mret`, `wfi`, `sfence.vma`, hypervisor loads and stores |
| 10 | an opcode RV64IM does not use | `custom or reserved opcode` | the custom and reserved opcodes |
| 11 | an RV64IM opcode whose function fields name nothing in RV64IM | `not an RV64IM instruction (another extension, or reserved)` | e.g. B's `andn`, Zicond's `czero` |

Every refused feature is non-deterministic, engine-dependent, or surface v1 does not need.
Floats are **absent**, not tamed, so NaN payloads cannot arise. No CSR is readable, so a program
cannot see a clock or a counter.

## 3. The container, `HXRV` v1 (D6)

ELF is not used on-chain. A program is deployed as one fixed header and two blobs. Integers are
little-endian.

```text
offset  size  field
     0     4  magic       "HXRV"
     4     1  version     1
     5     3  reserved    zero
     8     4  entry       byte offset of the first instruction to run, within the code
    12     4  code_len    bytes of code: a non-zero multiple of 4
    16     4  data_len    bytes of initialised data
    20     4  bss_len     bytes of zeroed memory after the data
    24     4  stack_len   bytes of stack: a non-zero multiple of 16
    28     …  the code, then the data; nothing after
```

The framing checks run in this order, and the first that fails refuses the program with its
rule's name:

| # | Rule | Name |
|---|---|---|
| 1 | the container is at most `MAX_PROGRAM_LEN` (65,536) bytes | `too-large` |
| 2 | it is at least 28 bytes | `truncated-header` |
| 3 | the magic is `"HXRV"` | `bad-magic` |
| 4 | the version is 1 | `bad-version` |
| 5 | the reserved bytes are zero | `reserved-bytes` |
| 6 | `code_len` is a non-zero multiple of 4 | `bad-code-length` |
| 7 | the length is exactly `28 + code_len + data_len` | `length-mismatch` |
| 8 | `entry` is a multiple of 4 and less than `code_len` | `bad-entry` |
| 9 | `stack_len` is a non-zero multiple of 16 | `bad-stack-length` |
| 10 | `data_len + bss_len + stack_len ≤ MAX_MEMORY` (1 MiB) | `too-much-memory` |

A program deployed on the ledger is held in a code resource, whose whole encoding must also fit
`MAX_RESOURCE_LEN` (64 KiB), so in practice the bound bites a little below rule 1's
([03 §3.2](03-hrm-state-transition.md)).

## 4. Validity (D2, D6)

A program is valid **iff** `validate_program` accepts it. That is one pass, linear in the
program's length, and the only validity rule: there is no second validator to disagree with.

1. The container's framing (§3).
2. Every code word, in address order: it MUST decode as RV64IM (§2.1), else `illegal-instruction`,
   with the word's code offset and the class's name (§2.2). If it is a direct jump (`jal` or a
   branch), its target MUST be an instruction in the code: non-negative, a multiple of 4 and
   less than `code_len`, else `bad-jump-target`.

The first failing check refuses the program. The order is fixed, so every node refuses a bad
program for the same reason, and the reason is part of the transaction's error
(`InvalidProgram { reason }`). A rule's name never changes meaning once published.

Two things cannot be checked at deploy, because they are register values: an indirect jump's
target (§5.3) and an `ecall`'s function id (§7.1). Both are checked when they execute, and both
fail deterministically ([ADR-0025, amendment of 2026-12-17](../adr/0025-g4-huxvm-foundations.md)).

## 5. The machine

### 5.1 The address map

A program is position-dependent and needs no relocation: the map is fixed. These constants are
consensus, because a program computes addresses from them.

```text
0x0000_0000 ┬ unmapped (a null pointer faults)
0x0001_0000 ┼ DATA_BASE: data, then bss, data_len + bss_len bytes, read-write
            ┊ unmapped
            ┼ guard: 64 KiB (STACK_GUARD) below the stack, unmapped
            ┼ stack: stack_len bytes, read-write
0x0800_0000 ┼ STACK_TOP: one past the stack's highest byte
            ┊ unmapped
0x1000_0000 ┼ CODE_BASE: the code, executable only, never readable or writable
```

Code is not data (Harvard): no load or store reaches it. The regions are disjoint for every
container §3 admits.

### 5.2 The initial state

At the first instruction every register is zero except `sp` (`x2`), which is `STACK_TOP`. The
data is at `DATA_BASE`, followed by zeroed bss. The stack is zeroed and ends at `STACK_TOP`.
`pc` is `CODE_BASE + entry`. Every run starts from this state: nothing carries over from a run
before.

### 5.3 Execution

- **Memory.** A load or store of 1, 2, 4 or 8 bytes, little-endian, at `rs1 + imm` (wrapping),
  is served **iff all its bytes lie in one region**: data and bss, or the stack. Misaligned
  accesses are served like aligned ones (the ISA leaves it to the implementation; HuxVM allows
  them). Any other access faults, and the fault is classified by the access's **lowest byte**:
  in the guard, the run ends **stack exhausted**; anywhere else, including code and an access
  that straddles a region's end, it traps `out-of-bounds`.
- **Indirect jumps.** `jalr` jumps to `(rs1 + imm) & ~1`. That target MUST be 4-aligned and in
  the code, else the run traps `bad-jump`.
- **The end of the code.** Execution that continues past the last instruction traps
  `fell-off-code`.
- **Host calls.** `ecall` calls the host function whose id is in `a7` (§7).

Nothing grows at run time: memory is fixed at load, so no program can make a validator allocate
more than 1 MiB for it. *(Informative.)* The interpreter reuses its memory buffers across runs
from a process-wide pool of resident arenas (G4 · S10a), and writes every declared byte as §5.2
requires before each run. Reuse is therefore invisible to programs, and a run never pays for
fresh pages: that is what lets memory be priced warm (§6.3). The stack is ordinary memory, so there is no hidden engine stack to
bound, and the interpreter's own native stack is constant.

## 6. Gas (D3, D7)

### 6.1 What a run is charged

A run that completes is charged exactly

```text
instantiation + Σ cost(executed instruction) + Σ cost(host call)
```

from a versioned schedule (§6.3). Instantiation is charged first, before any instruction runs.
It is charged on **every** run, even if a node kept the program loaded from an earlier one
(D13).

### 6.2 The boundary rule

**This rule is the definition of gas**, and a second implementation MUST implement it exactly.
Implementations of a RISC-V VM elsewhere disagreed precisely here (ADR-0025 context §2).

- A **basic block** starts at an entry point and ends at, and includes, the first control
  transfer at or after it: a branch, `jal`, `jalr` or `ecall`. If none comes first, it ends at
  the last instruction of the code.
- A block is **entered** at the program's entry point and after every control transfer: at a
  jump's target, at the instruction after a branch not taken, and after an `ecall` returns.
  RISC-V can jump to any instruction, so any instruction can be an entry.
- **Entering a block charges the cost of every instruction from the entry to the block's end.**
  If that charge exceeds the gas remaining, the run ends **out of gas** before any instruction
  of the block runs.
- A trap inside a block whose charge was paid is a **trap**, not out of gas.
- A host call is charged when its `ecall` executes (§7.3), on top of the `ecall` instruction's
  own cost, which its block already paid. If that charge exceeds the gas remaining, the run ends
  out of gas and the call has no effect.

A block that completes runs every instruction it was charged for, so a run that ends by `exit`
has been charged exactly Σ cost(executed instruction), as §6.1 states. The loader precomputes,
for every instruction, the cost from it to the end of its block, which makes entry at any point
one lookup. The reference interpreter implements the rule literally, instruction by instruction,
and the interpreter must agree with it on every program, at every budget (§10).

### 6.3 The schedule, V1

An instruction's cost depends only on its class, decided from the instruction alone, never its
operands. So a block's cost is known at load.

| Class | Instructions | V1 |
|---|---|---:|
| base | integer arithmetic, logic, shifts, comparisons; `lui`, `auipc`; `ecall` | 1 |
| control | every branch, taken or not; `jal`; `jalr` | 4 |
| memory | every load and store | 2 |
| multiply | `mul`, `mulh`, `mulhsu`, `mulhu`, `mulw` | 2 |
| divide | `div`, `divu`, `rem`, `remu` and their `w` forms | 4 |

Byte-proportional charges are per started **chunk** of 32 bytes: `chunks(n) = ⌈n / 32⌉`. All
arithmetic below saturates at 2⁶⁴ − 1, so a hostile length is charged in full and runs out of
gas; it can never wrap into a small charge.

| Charge | Formula | V1 prices |
|---|---|---|
| instantiation | `base + per_byte · deployed_len + per_kib · ⌈memory_len / 1024⌉` | 106; 2 per container byte; 8 per KiB of `data_len + bss_len + stack_len` |
| `exit`, `input_index`, `count`, `len` | `host_base` | 8 |
| `read(…, len)` | `host_base + copy · chunks(len)` | 8 + 1 per chunk |
| `hash(src, len, dst)` | `host_base + hash_base + hash_chunk · chunks(len)` | 8 + 121 + 18 per chunk |
| `verify_witness(w, key, key_len)` | `host_base + verify_base + copy · chunks(key_len) + verify_chunk · chunks(len(Codec(TxBody)))` | 8 + 30,576 + 1 per key chunk + 45 per body chunk |

**How V1 was set.** One gas is the time of one base instruction in straight-line code in the
interpreter: the **anchor**, 1.6 ns on the reference machine (Apple M4) and 1.8–4.2 ns on the CI
runners. Every other price is its operation's time in anchors. **Every V1 price is at least the
worst time measured for its operation on any of the four machines (`x86_64` and `aarch64` Linux,
`aarch64` macOS, the M4), in that machine's anchors, plus 10 %, rounded up**
([ADR-0025, fourth amendment](../adr/0025-g4-huxvm-foundations.md)). A price already above that
keeps its value as a floor. So no measured workload costs a validator more time per gas than
straight-line code on the machine it ran on. `tests/calibrate.rs` re-measures every price on
every CI runner. Before V1 was frozen, a price above V1's failed CI, and V1 was raised by the
rule. Since the freeze, it is reported as a warning and a finding, for a later schedule to
address, and does not fail CI ([ADR-0025, seventh amendment](../adr/0025-g4-huxvm-foundations.md)).

| Price | V1 | Worst measured, in anchors | Where |
|---|---:|---:|---|
| control | 4 | 3.09 | M4 |
| memory, multiply, divide | 2, 2, 4 | 1.01, 1.31, 1.56 | (floors from D7's starting shape) |
| host call, fixed | 8 | 6.08 | M4 |
| per chunk copied | 1 | 0.27 | |
| `hash`, fixed | 121 | 109.4 | `x86_64` Linux (a faster CPU of the pool) |
| per chunk hashed | 18 | 16.1 | `aarch64` Linux |
| `verify_witness`, fixed | 30,576 | 27,796 | `aarch64` Linux |
| per chunk of signed body | 45 | 40.1 | `x86_64` Linux (the same) |
| instantiation, fixed | 106 | 95.5 | `aarch64` Linux |
| per deployed byte | 2 | 1.19 | `aarch64` Linux |
| per KiB of memory | 8 | 6.77 (zeroing a reused arena) | M4 |

ML-DSA-44 verification costs about twice as much, relative to the interpreter, on `aarch64`
Linux as elsewhere, and its price covers that. A CI architecture is not one machine: GitHub's
`x86_64` runners mix CPU generations, from 1.8 to 4.2 ns per anchor. On the fastest, the
interpreter gains more than BLAKE3 does, so `hash`'s fixed cost there is 109 anchors, and that
runner sets two prices ([ADR-0025, sixth amendment](../adr/0025-g4-huxvm-foundations.md)). The
calibration prints each runner's CPU model.

**Memory is priced warm** (S10a, [ADR-0025, fifth amendment](../adr/0025-g4-huxvm-foundations.md)).
Linux maps fresh memory lazily, and the first touch of a page costs 100–120 anchors a KiB on the
runners, where macOS hands out memory pre-zeroed for about one. Until S10a, the price per KiB
was 143 because a run could pay that. The interpreter now reuses resident arenas, so a run pays
only to zero and copy: 2.5–4.2 anchors a KiB on the runners and 5.1–6.8 on the M4. Creating an
arena pays the faults once, at most once per concurrent worker for the life of the process:
0.7–0.8 ms on the Linux runners. It is reported by the calibration and not priced, because no
transaction can make it happen again. A 64 KiB stack therefore costs 512 gas to instantiate, and
the 1 MiB maximum 8,192. The largest instantiation charge any valid program can incur is under
140,000, most of it the per-byte charge for a 64 KiB container.

**Change control.** A schedule never changes. A different price is a new schedule and a protocol
version change, because a program's gas is signed into its transaction (§9.2). V1 is **frozen**,
with the prices above, since G4 closed on 2026-12-18. A cheaper price later, for instance on a faster
verification backend, is a new schedule.

## 7. The host interface v1 (D9)

A program reads only the transaction it validates, through typed fields, so it needs no decoder
for the ledger's encoding. There is no state, block, height, time, randomness, file, network or
other import (G4-T3). The interface was frozen at G4 · S5.

### 7.1 Calling convention

A host call is `ecall` with the function id in `a7` (`x17`) and its arguments in `a0`–`a5`
(`x10`–`x15`). A function with a result writes it to `a0`; a function without one changes no
register. An id that names no function **traps** `unknown-host-function` before any host-call
charge (the `ecall` instruction itself was paid with its block).

### 7.2 Objects and fields

| Object | Id | Items | Fields |
|---|---:|---|---|
| inputs | 0 | the consumed resources, in the body's order | every resource field |
| outputs | 1 | the created resources, in the body's order | every resource field |
| arguments | 2 | one: this input's `LogicProof::Program` bytes | bytes (0) |
| transaction id | 3 | one: the `TxId`, 32 bytes | bytes (0) |

| Resource field | Id | Bytes |
|---|---:|---|
| `logic_ref` | 0 | 32 |
| `label` | 1 | 32 |
| `quantity` | 2 | 16, little-endian |
| `data` | 3 | its length |
| `nonce` | 4 | 8, little-endian |
| commitment | 5 | 32: the commitment the body names, so reading it hashes nothing |

A resource's `suite` and `ephemeral` flag are not readable (an S5 choice the owner accepted).
Every output of a valid transaction is in the transaction's suite and is not ephemeral, so
neither would tell a program anything it could act on in v1.

### 7.3 The functions

A call is **charged first** (§6.3), then its arguments are checked in a fixed order, and the
first failure ends the run before the call has any effect.

| Id | Function | Result | Checks, in order, then effect |
|---:|---|---|---|
| 0 | `exit(code)` | ends the run | none. Accepted iff `code = 1`; any other value rejects, so a zeroed or forgotten register never accepts |
| 1 | `input_index()` | this input's index among the inputs | none |
| 2 | `count(object)` | the object's number of items | unknown object: `unknown-object` |
| 3 | `len(object, index, field)` | the field's length in bytes | unknown object; `index ≥ count(object)`: `no-such-item`; a field the object does not have: `unknown-field` |
| 4 | `read(object, index, field, offset, dst, len)` | none | `len`'s checks; `offset + len` past the field's end: `read-out-of-range`; then `dst` as a store of `len` bytes. Copies `field[offset .. offset + len]` to `dst` |
| 5 | `hash(src, len, dst)` | none | `src` as a load of `len` bytes; `dst` as a store of 32. Writes `H("huxplex:program-hash:v1", memory[src .. src + len])` to `dst` |
| 6 | `verify_witness(witness, key, key_len)` | 1 or 0 | `key` as a load of `key_len` bytes. Returns 1 iff `witnesses[witness]` is a valid signature by that key over `Codec(TxBody)` in `huxplex-{network}:tx:v1` |

`H` in `hash` is BLAKE3-256 in `derive_key` mode under that domain
([crypto spec](02-cryptography-spec.md), hash-domain registry). The domain is a program's own,
so a program's digest is never equal to a ledger value.

`verify_witness` is the signature logic's own check ([03 §3.1](03-hrm-state-transition.md)). The
key is in the encoding signature-logic resources carry, `Codec(WirePublicKey)`. A key that does
not decode, a key of a scheme other than the transaction suite's, or a witness index past the
end **returns 0 and does not trap**: these are facts about the data, not misuse of the
interface, and 0 never accepts. A witness verified with result 1 is recorded as **used** (D12),
whatever the run's outcome.

**Memory ranges.** A host call's range is checked as one access under §5.3's rule: it must lie
wholly in data and bss or wholly in the stack; otherwise the run ends stack exhausted if its
first byte is in the guard, and traps `out-of-bounds` if not. A range of zero bytes is not
checked: it touches nothing.

### 7.4 What a program cannot do

It cannot read state, other transactions, the block, its height or time, or any randomness. It
cannot write anything but its own memory. A transaction's validity therefore depends only on
itself and on the content and liveness of its inputs, as under signature logic. That is what
keeps validity independent of order and of the including block (G3-T2), and what makes parallel
validation exact ([03 §4.1](03-hrm-state-transition.md)). Because programs see no block
context, v1 has **no time locks and no expiry**, by the owner's decision of 2026-12-17.

### 7.5 Reserved

Ids **`0x100`–`0x1FF`** are reserved for verifiers of proof-verified logic (ADR-0025 §5): a
post-quantum STARK verifier is the first candidate. They are undefined in v1, and a call to one
traps `unknown-host-function` like any unknown id. No host function exposes AI inference, model
execution or other non-reproducible computation, in v1 or after, without a decision that
supersedes ADR-0025 §5.

## 8. Outcomes and traps

Every run ends in exactly one outcome:

| Outcome | When | Gas reported |
|---|---|---|
| **accepted** | `exit(1)` | everything charged |
| **rejected** `{ code }` | `exit(code)`, `code ≠ 1` | everything charged |
| **trapped** `{ trap }` | a fault the profile forbids at run time (below) | — |
| **out of gas** | a charge exceeded the gas remaining: instantiation, a block's on entry, or a host call's; nothing the charge was for ran | — |
| **stack exhausted** | a load, store or host range whose lowest byte is in the guard | — |

| Trap | Name | `pc` is |
|---|---|---|
| a load, store or host range outside the program's memory, not starting in the guard | `out-of-bounds` | the faulting instruction |
| a `jalr` target not 4-aligned or not in the code | `bad-jump` | the `jalr` |
| execution past the last instruction | `fell-off-code` | — |
| an `ecall` id that names no function, reserved ids included | `unknown-host-function` | the `ecall` |
| an unknown object id | `unknown-object` | the `ecall` |
| an item index at or past `count(object)` | `no-such-item` | the `ecall` |
| a field the object does not have | `unknown-field` | the `ecall` |
| a `read` past the field's end | `read-out-of-range` | the `ecall` |

A trap's name never changes meaning once published, because a trap is part of a transaction's
error (`ProgramTrapped { trap }`).

## 9. Programs on the ledger

The ledger's rules are in [03 §2 and §3.2](03-hrm-state-transition.md). In brief:

### 9.1 Programs are resources (D4)

```text
CodeResource(program) = Resource { suite: the transaction's,
                                   logic_ref: CODE_LOGIC_V1 = H("huxplex:builtin-logic:v1", "code"),
                                   label: 0³², quantity: 0, data: program, nonce: 0, ephemeral: false }
program id            = ResourceCommitment(CodeResource(program))
```

Deploying a program is creating its code resource, in exactly that form and with a program §4
accepts. A code resource can never be consumed, so a deployed program stays deployed. A resource
under program logic has `logic_ref = program id`. Code needs no table, no set and no change to
`state_root`, the stores or snapshots (D17).

### 9.2 Gas on the ledger (D8, D10)

The transaction's declared `body.weight.wasm_gas` is its **budget**, shared by its program
inputs in input order: each runs on what the earlier ones left. After every program has
accepted, the gas consumed MUST **equal** the declared amount. The field keeps its frozen name;
it means program gas. A transaction without a program input declares 0.

An out-of-gas program makes its transaction **invalid**: it is never included, and nothing is
charged, because v1 has no fees. A block that includes one is invalid. The defence is the bound:
the most a transaction's programs can cost a validator is the per-transaction gas limit.

The limits are governance parameters, `LedgerParams`, fixed at genesis in v1. The devnet values
are **1,000,000 gas per transaction and 10,000,000 per block**. At the worst measured time per
gas, 4.2 ns on the slowest runner seen, that is at most about 4 ms per transaction and 42 ms per
block, well inside what a block's signature checks already cost (about 200 ms for a block of
maximal signature-logic transactions on the reference machine). At the genesis coefficient of 2
per gas, each gas limit is also the whole scalar limit (2,000,000 and 20,000,000), so neither is
looser than the other ([03 §2.3](03-hrm-state-transition.md)).

## 10. Determinism and conformance (D14, D15)

A change to what an instruction does or costs is a protocol change. These hold it in place, each
in CI on `x86_64`, `aarch64` and `arm64`:

- **The reference.** `reference.rs` is a second interpreter, written from the ISA manual to be
  checked by reading. It has its own decoder, semantics and memory, shared with nothing in the
  fast path, and implements §6.2 literally. The interpreter must produce the same outcome, gas
  and verified witnesses on every program: on 1,000 seeded random programs, the hand-written
  corpus at ±1 gas of each run's exact threshold, the conformance vectors, and a fuzz target
  (`vm_execute`) that also checks that a run which exits is out of gas with one gas less.
- **Conformance.** The official riscv-tests suites rv64ui and rv64um, 66 tests (all but `fence`
  and `fence_i`, whose instructions §2.2 refuses), run on the reference and pass. riscv-arch-test
  is not run: it needs signatures from the Sail model, which is not a dependency we take on
  ([ADR-0025, second amendment](../adr/0025-g4-huxvm-foundations.md)).
- **G4-T1, pinned four ways.** The golden corpus (every hand-written program against two views at
  budgets 20,000 and 1,000,000: outcome, gas and verified witnesses), a digest over 1,000 random
  programs, the example programs' cases through the ledger, and a replay of a chain with
  deployments and program spends to a pinned tip. All four are identical on the three
  architectures.
- **Deploy.** The `vm_validate` fuzz target checks that every accepted program is canonical (it
  re-encodes to its input) and that the block costs the loader computes equal the reference's at
  every instruction.

## 11. Building a program (informative)

Programs are machine code, so any compiler that targets RV64IM can produce one. Rust on the
pinned stable toolchain works without `build-std`. The settings, and why:

| Setting | Why |
|---|---|
| target `riscv64imac-unknown-none-elf` | stable Rust's bare-metal RV64 target |
| `-C target-feature=-c,-a` | turns off compressed and atomic instructions, which §2.2 refuses |
| `lto = "fat"`, `codegen-units = 1` | recompiles `core` with those features; without it, prebuilt `core` keeps compressed code |
| `panic = "abort"`, `opt-level = "s"` | no unwinding; small code, since gas is per instruction and instantiation per byte |
| a `#![no_builtins]` crate defining `memset`, `memcpy`, `memmove`, `memcmp`, `bcmp` | `compiler_builtins` is precompiled with C and excluded from LTO, so its versions would be compressed |
| a linker script placing `.text` at `CODE_BASE` and `.rodata`, `.data`, `.bss` from `DATA_BASE` | the address map (§5.1); the VM places the stack |
| an ELF-to-`HXRV` converter | code segment to code, data segments to data, the zero-filled tail to bss, a chosen `stack_len` |

`crates/hux-vm/tests/vectors/rust/` is a working example: the hash lock on this interface,
built by `build.sh` and converted by `tests/conformance/elf2hxrv.py`. It is 516 bytes, the build
is reproducible, and it works as a hash lock in `tests/determinism.rs`. A build that leaks a
compressed instruction is refused at deploy, by name: `hashlock-rust-with-c.hxrv.hex`, built
without the feature flags, is refused at code offset 0 as `compressed (C extension)`. CI does not
build programs (D16): a cross-compiler would put a moving toolchain on the determinism path.

## 12. The example programs (informative)

Five programs show what HuxVM v1 is for. They are written in the tests' assembler
(`hux-vm/tests/common/examples.rs`), deployed and spent through the ledger in
`hux-state/tests/examples.rs`.

| Program | A resource under it is spent when… |
|---|---|
| hash lock | the arguments hash, under `huxplex:program-hash:v1`, to the hash in its `data` |
| two of three | two distinct keys of three each sign; `data` holds the three keys' hashes, and the spender supplies the keys |
| covenant | the output at the same index carries it on, whole |
| always reject | never: a burn |
| capped delegate | the owner signs; or the delegate signs and at most N of label L leaves. ADR-0025 §5's agent authority, without expiry (§7.4) |

A program that names keys stores only their hashes, and the spender supplies the key in the
arguments. The stored data stays small whatever the signature scheme, and a key is disclosed
only when it is used.

---

### Open Questions
- When should a verifier host function (§7.5) be defined, and which proof system first? Post-v1,
  in a later ADR, with `LogicProof` kind 3.
- Does a program ever need block context (height, time)? Not in v1, by decision; reopening it
  also reopens G4-T3, G3-T2's order independence, and the exactness of parallel validation.
- Should a second, independent implementation of this spec be written before mainnet, as
  ADR-0025 §2 suggests is days of work, and run against the same pinned corpora?
