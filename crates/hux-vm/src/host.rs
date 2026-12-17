//! The host interface: what a program can ask of the node, through `ecall` (plan D9).
//!
//! A host call is `ecall` with the function id in `a7` (x17) and its arguments in `a0`–`a5`
//! (x10–x15); a result comes back in `a0`. An id that names no function traps when the call
//! runs ([`crate::vm::Trap::UnknownHostFunction`]): the id is a register value, so it cannot be
//! checked at deploy (ADR-0025 amendment of 2026-12-17).
//!
//! # Built so far
//!
//! G4 · S3 defines only [`EXIT`], which every program needs to end. The rest of the interface,
//! reading the transaction and hashing, and the reserved id ranges, come in S5, which also
//! freezes the ids. **Until then every id here is provisional.**
//!
//! # Charging
//!
//! A call is charged before it does anything, and checked after: the `ecall` instruction is part
//! of its block's charge like any instruction, and the function's own cost
//! ([`crate::schedule::GasSchedule::host_call`]) is charged when it runs. If that charge exceeds
//! the gas remaining, the run ends [`crate::vm::Outcome::OutOfGas`] and the function does
//! nothing. An unknown id has no cost to charge, so it traps without one.

use crate::isa::Reg;

/// The register that holds a host call's function id: `a7`.
pub const ID_REGISTER: Reg = 17;

/// The register that holds a host call's first argument, and receives its result: `a0`.
pub const ARG0_REGISTER: Reg = 10;

/// `exit(code)`: ends the program. Its outcome is [`crate::vm::Outcome::Accepted`] if `code` is
/// [`EXIT_ACCEPT`], and [`crate::vm::Outcome::Rejected`] with `code` otherwise. Touches no
/// memory, so it is charged the base host-call cost only.
pub const EXIT: u64 = 0;

/// The `exit` code that accepts. Any other code rejects, so a program that exits with a zeroed
/// or forgotten register rejects: accepting is never the default.
pub const EXIT_ACCEPT: u64 = 1;
