//! Fuzz target: the interpreter against the reference — G4 · S10 (see `fuzz/README.md`).
//!
//! Seeded as `vm_validate` is. Inputs that are not valid programs are skipped; mutations of the
//! seeds' code words mostly stay valid, and run.
//!
//! The property is [`hux_fuzz::vm::execute`]'s: on both inputs of the fixture transaction, the
//! two engines agree on outcome, gas and verified witnesses, at the budget and one unit short of
//! the gas a run spent.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::vm::execute(data));
