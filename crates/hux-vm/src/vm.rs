//! What runs a program, [`Vm`], and what a run can end in: [`Outcome`] and [`Trap`] (ADR-0025
//! §2–§3, plan D11).
//!
//! Every run ends in exactly one outcome, and the outcome is a pure function of the program, its
//! budget and the transaction it reads. Nothing about the machine that ran it, its speed, its
//! architecture or its build, can change it. `hux-state` decides what each outcome means for the
//! transaction (D11 check 11): only [`Outcome::Accepted`] lets an input be consumed.
//!
//! The interpreter and the reference ([`crate::reference`]) must agree on the outcome of every
//! program, gas included; that equality is how the interpreter is trusted (D15).

use std::fmt;

use crate::validate::Refusal;

/// A HuxVM implementation: something that runs a deployed program with a gas budget.
///
/// Two implement it: the interpreter ([`crate::engine::Interpreter`]), which nodes run, and the
/// reference ([`crate::reference::Reference`]), the oracle the interpreter is held to. Generic
/// code (the differential tests, and from S10 the fuzz targets) runs both through this trait.
///
/// G4 · S5 adds the transaction the program reads, when the host interface that reads it exists.
pub trait Vm {
    /// Validates the deployed program `program`, then runs it with `gas` to spend.
    ///
    /// An invalid program is refused before anything runs, with the rule it broke. A valid one
    /// always produces an [`Outcome`]: nothing a program does can make this panic, loop forever
    /// or allocate more than [`crate::profile::MAX_MEMORY`] for its memory.
    fn run(&self, program: &[u8], gas: u64) -> Result<Outcome, Refusal>;
}

/// How a program run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The program called `exit` with the accepting code ([`crate::host::EXIT_ACCEPT`]).
    Accepted {
        /// The gas charged in all: instantiation, instructions and host calls.
        gas: u64,
    },
    /// The program called `exit` with any other code.
    Rejected {
        /// The code the program exited with. The program's author defines its meaning.
        code: u64,
        /// The gas charged in all.
        gas: u64,
    },
    /// The program did something HuxVM forbids at run time. Deterministic, like every outcome.
    Trapped {
        /// What it did.
        trap: Trap,
    },
    /// A charge exceeded the gas remaining: instantiation, a block's on entry, or a host call's.
    /// Nothing the charge was for ran.
    OutOfGas,
    /// A load or store touched the guard region below the stack ([`crate::profile::STACK_GUARD`]):
    /// the program recursed, or allocated on the stack, past its declared stack.
    StackExhausted,
}

/// A run-time fault. `pc` is always the address of the instruction that faulted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Trap {
    /// A load or store touched memory that is not the program's, and its lowest byte is not in
    /// the stack guard: unmapped space, code (which is never data), or an access that straddles
    /// the end of a region.
    OutOfBounds {
        /// The faulting instruction's address.
        pc: u64,
        /// The access's first byte: base register plus offset, wrapping.
        addr: u64,
    },
    /// A `jalr` whose target, after clearing bit 0 as the ISA does, is not an instruction in the
    /// code: outside it, or not 4-aligned.
    BadJump {
        /// The `jalr`'s address.
        pc: u64,
        /// The target, after clearing bit 0.
        target: u64,
    },
    /// Execution continued past the last instruction of the code.
    FellOffCode,
    /// An `ecall` whose function id (in `a7`) is not a host function.
    UnknownHostFunction {
        /// The `ecall`'s address.
        pc: u64,
        /// The id in `a7`.
        id: u64,
    },
}

impl Trap {
    /// The trap's stable name, as the HuxVM spec lists it. A name never changes meaning once
    /// published, because a trap is part of a transaction's error.
    pub const fn name(&self) -> &'static str {
        match self {
            Trap::OutOfBounds { .. } => "out-of-bounds",
            Trap::BadJump { .. } => "bad-jump",
            Trap::FellOffCode => "fell-off-code",
            Trap::UnknownHostFunction { .. } => "unknown-host-function",
        }
    }
}

impl fmt::Display for Trap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Trap::OutOfBounds { pc, addr } => {
                write!(f, "{pc:#x}: memory access at {addr:#x} is out of bounds")
            }
            Trap::BadJump { pc, target } => {
                write!(
                    f,
                    "{pc:#x}: jump to {target:#x}, which is not an instruction"
                )
            }
            Trap::FellOffCode => f.write_str("execution ran past the end of the code"),
            Trap::UnknownHostFunction { pc, id } => {
                write!(f, "{pc:#x}: host function {id} does not exist")
            }
        }
    }
}
