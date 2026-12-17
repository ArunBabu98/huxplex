//! Huxplex — HuxVM, gate **G4**
//! ([plan](../../../docs/18-implementation-plan/07-g4-huxvm-execution.md),
//! [ADR-0025](../../../docs/adr/0025-g4-huxvm-foundations.md),
//! [spike report](../../../docs/18-implementation-plan/07a-g4-vm-spike.md)).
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
//! `hux-vm → hux-types → hux-crypto`. This crate knows nothing of stores or blocks: it validates,
//! and (from S3 and S4) meters and runs one program against a read-only view of one transaction.
//! `hux-state` decides what an outcome means.

pub mod container;
pub mod isa;
pub mod profile;
pub mod validate;

pub use validate::{Program, Refusal, validate_program};
