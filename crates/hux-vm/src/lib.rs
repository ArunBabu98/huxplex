//! Huxplex — HuxVM, gate **G4**
//! ([plan](../../../docs/18-implementation-plan/07-g4-huxvm-execution.md),
//! [ADR-0025](../../../docs/adr/0025-g4-huxvm-foundations.md),
//! [spike report](../../../docs/18-implementation-plan/07a-g4-vm-spike.md);
//! the normative [HuxVM spec](../../../docs/15-specifications/08-huxvm.md)).
//!
//! HuxVM runs **program logic**: a resource may be controlled by a deterministic, gas-metered
//! program instead of a signature. A program is **RV64IM**, the RISC-V base integer
//! instructions with multiply and divide, carried in a small container of our own and
//! interpreted by this crate (ADR-0025 §2). Nothing here depends on an external engine.
//!
//! # Built so far
//!
//! | Task | Module |
//! |---|---|
//! | S2 · the profile: the address map and limits | [`profile`] |
//! | S2 · RV64IM decoding, and what is refused by name | [`isa`] |
//! | S2 · the program container | [`container`] |
//! | S2 · `validate_program`, the consensus validity rule | [`validate`] |
//! | S3 · the gas schedule's shape; S5 · its calibrated V1 prices | [`schedule`] |
//! | S3 · the boundary rule's block-suffix costs | [`meter`] |
//! | S3 · the per-instruction oracle, checked against riscv-tests | [`mod@reference`] |
//! | S3 · how a run ends: [`Outcome`] and [`Trap`] | [`vm`] |
//! | S3 · `exit`, the first host function | [`host`] |
//! | S4 · the [`Vm`] trait | [`vm`] |
//! | S4 · the interpreter, the fast path | [`engine`] |
//! | S5 · the host interface v1: the transaction view, seven functions, their traps | [`host`] |
//! | S5 · what a run produced: its [`Outcome`] and the witnesses it verified | [`Execution`] |
//! | S9 · the example programs, and G4-T1's golden corpus and random-corpus digest (tests only) | `tests/common/examples.rs`, `tests/determinism.rs`, `tests/vectors/` |
//! | S10 · the calibration held to V1 on every runner; the deploy path and the interpreter fuzzed against the reference (tests and tooling only) | `tests/calibrate.rs`, `scripts/g4-gate.sh`, `fuzz/src/vm.rs` |
//! | S10a · program memory reused across runs from a pool of resident arenas, and priced warm | `engine/memory.rs` ([`engine::arenas_created`]), `tests/arena.rs` |
//!
//! # Validity is ours
//!
//! A program is valid **iff** [`validate_program`] accepts it. That is one linear pass over the
//! deployed bytes, an allowlist that fails closed: anything not named as accepted is refused,
//! with a [`Refusal`] that names its rule. No other component decides validity, and there is no
//! second validator to disagree with.
//!
//! # Layering
//!
//! `hux-vm → hux-types → hux-crypto`, and `hux-vm → hux-crypto` directly for the two host
//! functions that are cryptography: `hash` and `verify_witness`. This crate knows nothing of
//! stores or blocks: it validates, meters and runs one program against a read-only view of one
//! transaction. `hux-state` decides what an outcome means.

pub mod container;
pub mod engine;
pub mod host;
pub mod isa;
pub mod meter;
pub mod profile;
pub mod reference;
pub mod schedule;
pub mod validate;
pub mod vm;

pub use engine::{Interpreter, Loaded};
pub use reference::Reference;
pub use schedule::GasSchedule;
pub use validate::{Program, Refusal, validate_program};
pub use vm::{Execution, Outcome, Trap, Vm};
