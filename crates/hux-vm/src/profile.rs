//! The HuxVM v1 profile: what a valid program is, in numbers (G4 plan, decision D6).
//!
//! # The instruction set
//!
//! **RV64IM** as ratified in the RISC-V unprivileged ISA (20191213): RV64I's integer
//! instructions and the M extension, in their standard 32-bit encodings, plus `ecall` for host
//! calls. Everything else is refused at deploy, by name ([`crate::isa::Illegal`]):
//!
//! - compressed instructions (C), atomics (A), floating point (F, D, Q, Zfh), vectors (V);
//! - `fence` and `fence.i`, which order memory between harts and have no meaning here;
//! - every CSR instruction (Zicsr), so no counter, including `rdcycle` and `rdtime`, is readable:
//!   a program cannot see the clock;
//! - `ebreak`, privileged instructions, custom and reserved encodings, and any encoding of an
//!   accepted opcode that RV64IM does not define (another extension's, such as B's).
//!
//! Which host function an `ecall` invokes is a register value (`a7`), known only when the call
//! runs, so an unknown id is a deterministic trap at run time, not a deploy refusal (ADR-0025
//! amendment of 2026-12-17).
//!
//! # The address map
//!
//! A program is position-dependent and needs no relocation, because the map is fixed:
//!
//! ```text
//! 0x0000_0000 ┬ unmapped (a null pointer faults)
//! DATA_BASE   ┼ data, then bss: read-write, data_len + bss_len bytes
//!             ┊ unmapped
//!             ┼ guard: STACK_GUARD bytes, unmapped; a fault here is "stack exhausted"
//!             ┼ stack: read-write, stack_len bytes, ending at STACK_TOP
//! STACK_TOP   ┼ unmapped
//! CODE_BASE   ┼ code: executable only, never readable or writable (Harvard)
//! ```
//!
//! Data, bss and stack together are at most [`MAX_MEMORY`]. The constants below are consensus:
//! a change moves every address a deployed program computes.

use hux_types::consensus::MAX_RESOURCE_LEN;

/// The largest deployable program, in bytes: a code resource's size bound (ADR-0025 §4). The
/// resource's other fields take some of it, so in practice the bound bites earlier, at
/// `MAX_RESOURCE_LEN` for the whole encoded resource.
pub const MAX_PROGRAM_LEN: usize = MAX_RESOURCE_LEN;

/// The most memory a program may declare: data, bss and stack together, 1 MiB (D6). It is
/// declared in the container, fixed at load and charged at instantiation; nothing grows at run
/// time, so no program can make a validator allocate more than this.
pub const MAX_MEMORY: u64 = 1 << 20;

/// Bytes per instruction. With C refused, every instruction is one 32-bit little-endian word.
pub const INSTRUCTION_LEN: u64 = 4;

/// Stack sizes are a multiple of this, the RISC-V psABI's stack alignment.
pub const STACK_ALIGN: u64 = 16;

/// The address of the first data byte.
pub const DATA_BASE: u64 = 0x0001_0000;

/// One past the stack's highest byte. `sp` starts here.
pub const STACK_TOP: u64 = 0x0800_0000;

/// The unmapped guard below the stack. An access in it stops execution as *stack exhausted*;
/// any other access outside memory is an out-of-bounds trap (ADR-0025 §3).
pub const STACK_GUARD: u64 = 0x0001_0000;

/// The address of the first instruction. Code is executable only.
pub const CODE_BASE: u64 = 0x1000_0000;

// The map's regions are disjoint for every container the profile admits. Checked at compile
// time, so no edit to a constant can make data, guard, stack and code overlap.
const _: () = {
    // Data and bss end at most here.
    let data_end = DATA_BASE + MAX_MEMORY;
    // The lowest guard byte, with the largest stack.
    let guard_low = STACK_TOP - MAX_MEMORY - STACK_GUARD;
    assert!(DATA_BASE > 0, "address 0 must stay unmapped");
    assert!(data_end <= guard_low, "data could reach the stack guard");
    assert!(STACK_TOP <= CODE_BASE, "the stack could reach the code");
    assert!(
        CODE_BASE + MAX_PROGRAM_LEN as u64 <= u32::MAX as u64,
        "code addresses must stay below 4 GiB"
    );
    assert!(STACK_TOP % STACK_ALIGN == 0, "sp must start aligned");
    assert!(CODE_BASE % INSTRUCTION_LEN == 0, "code must start aligned");
};
