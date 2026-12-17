//! The HuxVM targets (G4 · S10): the deploy path, and the interpreter against the reference.
//!
//! A program reaches a node as bytes in a transaction output: deployment validates them
//! ([`validate_program`]), and every later spend runs them. Both are consensus code that any
//! sender reaches with bytes of their choosing, and the plan's risk table names each:
//!
//! - **the deploy path** must be linear and must never panic on hostile bytes (the Stylus
//!   incident of October 2026 was a slow deploy path);
//! - **the gas path** (the loader's block-suffix costs, [`meter::block_costs`]) is a consensus
//!   rule: a node that charges one unit differently forks;
//! - **the interpreter** must do what the reference, written separately from the ISA manual
//!   (plan D15), does, on programs nobody wrote.
//!
//! The unit and differential tests check these on hand-written and seeded-random programs. A
//! coverage-guided fuzzer differs in keeping the inputs that reach new code: it starts from the
//! riscv-tests conformance programs and the Rust-built hash locks (`scripts/fuzz.sh` seeds), and
//! mutates them, so it explores valid programs, not only the container's first check.

use hux_vm::{
    GasSchedule, Interpreter, Outcome, Reference, Vm, container, meter, reference, validate_program,
};

use crate::{canary, vm_tx};

/// The schedule both engines charge by: the one consensus uses.
const V1: GasSchedule = GasSchedule::V1;

/// The gas each run of [`execute`] may spend. Enough for every seed to reach its `exit` (the
/// largest riscv-tests program uses about 20,000), and small enough that the reference, the
/// slower engine, keeps a run within milliseconds.
pub const BUDGET: u64 = 200_000;

/// **`vm_validate`**: arbitrary bytes into [`validate_program`].
///
/// # Panics
///
/// (A panic is the finding.) If validation panics; if it accepts bytes that are not the
/// canonical encoding of what they declare (`container::encode` of the parsed fields must give
/// the same bytes back, the deploy-side half of plan D17); or if the loader's charge for entering
/// a block at any instruction differs from the reference's own walk
/// ([`reference::block_charge`]), which also decodes every accepted word with the reference's
/// separate decoder. With the `canary` feature, whenever a program is accepted.
pub fn validate(data: &[u8]) {
    let Ok(program) = validate_program(data) else {
        return;
    };
    let parts = container::parse(data).expect("an accepted program has valid framing");
    let canonical = container::encode(
        parts.entry,
        parts.code,
        parts.data,
        parts.bss_len,
        parts.stack_len,
    );
    assert!(
        canonical == data,
        "validate_program accepted a non-canonical container: {} bytes, canonical {}",
        data.len(),
        canonical.len()
    );
    let costs = meter::block_costs(program.instructions(), &V1);
    for (index, &cost) in costs.iter().enumerate() {
        let walked = reference::block_charge(data, index, &V1);
        assert_eq!(
            cost, walked,
            "the charge for entering a block at instruction {index}: loader {cost}, reference {walked}"
        );
    }
    canary("vm_validate:accepted");
}

/// **`vm_execute`**: a valid program, run by the interpreter and by the reference, against both
/// inputs of `hux-vm`'s fixture transaction.
///
/// Each run has [`BUDGET`] gas, and a run that exits is run again with one unit less than it
/// spent: the exact threshold, where an off-by-one in the gas path shows.
///
/// # Panics
///
/// (A panic is the finding.) If either engine panics; if they differ in outcome, gas or the
/// witnesses verified, at the budget or one unit short of the gas spent; or if one unit short
/// is anything but out of gas. With the `canary` feature, when a program exits on the first
/// input.
pub fn execute(data: &[u8]) {
    if validate_program(data).is_err() {
        return;
    }
    let (fast, slow) = (Interpreter::new(V1), Reference::new(V1));
    for input in 0..2 {
        let view = vm_tx::view(input);
        let run = |gas: u64| {
            let interpreted = fast.run(data, view, gas).expect("validated above");
            let referenced = slow.run(data, view, gas).expect("validated above");
            assert_eq!(
                interpreted, referenced,
                "input {input}, {gas} gas: the interpreter and the reference differ"
            );
            interpreted
        };
        let ran = run(BUDGET);
        if let Outcome::Accepted { gas } | Outcome::Rejected { gas, .. } = ran.outcome {
            let short = run(gas - 1);
            assert_eq!(
                short.outcome,
                Outcome::OutOfGas,
                "input {input}: {gas} gas exits, so {} must run out",
                gas - 1
            );
            if input == 0 {
                canary("vm_execute:exited");
            }
        }
    }
}
