//! The interpreter: HuxVM's fast path (ADR-0025 §2, plan D2).
//!
//! Running a deployed program is three steps, each a pure function:
//!
//! 1. **validate** it: [`crate::validate_program`], the consensus validity rule, which decodes it;
//! 2. **load** it: [`Loaded::new`] computes the block-suffix costs ([`crate::meter`]) and the
//!    instantiation charge once;
//! 3. **run** it: [`Loaded::run`], any number of times, each with its own budget and its own
//!    memory, initialised from the program alone. The memory's buffers are reused across runs
//!    from a process-wide pool, so a run never pays for fresh pages (G4 · S10a; see
//!    [`arenas_created`]).
//!
//! The ledger stores the program as deployed, and every execution starts from those bytes
//! ([`Interpreter`]'s [`Vm::run`]). A node MAY keep a [`Loaded`] program and run it again: that
//! saves time and changes nothing, because instantiation is charged on every run whether or not
//! the program was cached (D13).
//!
//! The interpreter must produce the same [`Execution`] as [`crate::reference`] on every program
//! and view: the same outcome, gas included, and the same verified witnesses (D15).
//! `tests/engine.rs` checks that over a random corpus, the hand-written corpus and the
//! conformance vectors, and `tests/host.rs` on every host call. Host calls go to
//! [`crate::host`], one implementation that both engines share.

mod exec;
mod memory;

pub use memory::arenas_created;

use crate::host::TxView;
use crate::meter;
use crate::schedule::GasSchedule;
use crate::validate::{Program, Refusal, validate_program};
use crate::vm::{Execution, Vm};

/// A valid program, ready to run: decoded, with every block-suffix cost and its instantiation
/// charge computed once, under one gas schedule.
#[derive(Clone, Debug)]
pub struct Loaded {
    program: Program,
    /// `block_costs[i]`: the charge for entering a block at instruction `i`.
    block_costs: Vec<u64>,
    /// The charge for starting a run.
    instantiation: u64,
    /// The schedule the costs were computed under, which also prices host calls.
    schedule: GasSchedule,
}

impl Loaded {
    /// Loads `program` under `schedule`. Linear in its length.
    pub fn new(program: Program, schedule: &GasSchedule) -> Loaded {
        let block_costs = meter::block_costs(program.instructions(), schedule);
        let instantiation =
            schedule.instantiate(program.deployed_len() as u64, program.memory_len());
        Loaded {
            program,
            block_costs,
            instantiation,
            schedule: *schedule,
        }
    }

    /// The program.
    pub fn program(&self) -> &Program {
        &self.program
    }

    /// The charge for starting a run, taken before the first instruction.
    pub fn instantiation(&self) -> u64 {
        self.instantiation
    }

    /// Runs the program against `view` with `gas` to spend, in memory initialised from the
    /// program alone (in a pooled arena, G4 · S10a), and returns how it ended and which
    /// witnesses it verified.
    ///
    /// It never panics and never recurses: the work is bounded by `gas`, and the native stack
    /// by a constant (see the loop's documentation in `engine/exec.rs`).
    pub fn run(&self, view: &TxView<'_>, gas: u64) -> Execution {
        exec::run(self, view, gas)
    }
}

/// The interpreter, under one gas schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interpreter {
    schedule: GasSchedule,
}

impl Interpreter {
    /// An interpreter that charges by `schedule`.
    pub const fn new(schedule: GasSchedule) -> Interpreter {
        Interpreter { schedule }
    }

    /// The schedule it charges by.
    pub const fn schedule(&self) -> &GasSchedule {
        &self.schedule
    }

    /// Validates and loads the deployed program `bytes`, for running any number of times.
    pub fn load(&self, bytes: &[u8]) -> Result<Loaded, Refusal> {
        Ok(Loaded::new(validate_program(bytes)?, &self.schedule))
    }
}

impl Vm for Interpreter {
    fn run(&self, program: &[u8], view: &TxView<'_>, gas: u64) -> Result<Execution, Refusal> {
        Ok(self.load(program)?.run(view, gas))
    }
}
