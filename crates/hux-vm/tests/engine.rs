//! The interpreter against the reference, and G4-T2 (G4 · S4; plan D2, D10, D15).
//!
//! - **Equality with the oracle.** On a random corpus of runnable programs, at budgets that
//!   include each run's exact threshold and the gas just below it, the interpreter's outcome,
//!   gas included, equals the reference's. (`tests/gas.rs` runs every one of its boundary cases
//!   on both too, and `tests/conformance.rs` runs riscv-tests on both.)
//! - **G4-T2.** An infinite loop, unbounded recursion, a memory-growth loop and a host-call loop
//!   each end deterministically, identically on repeated runs; and the interpreter's native
//!   stack does not grow with the program.

mod common;

use common::asm::{Asm, reg::*};
use common::{Rng, host, random_program};
use hux_vm::host::TxView;
use hux_vm::{GasSchedule, Interpreter, Outcome, Reference, Trap, Vm, reference};

const V1: GasSchedule = GasSchedule::V1;
const INTERPRETER: Interpreter = Interpreter::new(V1);
const REFERENCE: Reference = Reference::new(V1);

/// The budget random programs run with: enough for long runs, small enough that loops end.
const RANDOM_BUDGET: u64 = 20_000;

/// The fixture's view of input 0, which every run here reads.
fn view() -> &'static TxView<'static> {
    common::tx::view(0)
}

/// Runs `bytes` with `gas` on both, asserts they agree (outcome, gas and verified witnesses),
/// and returns the outcome.
fn both(bytes: &[u8], gas: u64, label: &str) -> Outcome {
    let fast = INTERPRETER
        .run(bytes, view(), gas)
        .expect("a valid program");
    let oracle = REFERENCE.run(bytes, view(), gas).expect("a valid program");
    assert_eq!(
        fast, oracle,
        "{label}: the interpreter disagrees at budget {gas}"
    );
    fast.outcome
}

/// The smallest budget at which `bytes` is not out of gas, if it is at most `max`. Outcomes are
/// monotone in the budget, so a binary search finds it. Searched on the interpreter, whose
/// answer [`both`] then checks against the reference on either side.
fn threshold(bytes: &[u8], max: u64) -> Option<u64> {
    let loaded = INTERPRETER.load(bytes).expect("a valid program");
    if loaded.run(view(), max).outcome == Outcome::OutOfGas {
        return None;
    }
    let (mut low, mut high) = (0, max); // out of gas at low − 1 … not at high
    while low < high {
        let mid = low + (high - low) / 2;
        if loaded.run(view(), mid).outcome == Outcome::OutOfGas {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    Some(low)
}

#[test]
fn the_interpreter_equals_the_reference_on_the_random_corpus() {
    let mut rng = Rng::new(0x5EED_0006);
    let mut thresholds = 0;
    for seed in 0..2_000 {
        let bytes = random_program(&mut rng);
        let label = format!("seed {seed}");
        let instantiation = INTERPRETER.load(&bytes).expect("valid").instantiation();
        let mut budgets = vec![
            0,
            instantiation - 1,
            instantiation,
            instantiation + 1,
            RANDOM_BUDGET,
            rng.below(RANDOM_BUDGET),
            instantiation + rng.below(64),
        ];
        // The run's own boundary: out of gas just below it, its real outcome at it.
        if let Some(t) = threshold(&bytes, RANDOM_BUDGET) {
            budgets.extend([t - 1, t]);
            thresholds += 1;
            assert_eq!(both(&bytes, t - 1, &label), Outcome::OutOfGas, "{label}");
        }
        for gas in budgets {
            both(&bytes, gas, &label);
        }
    }
    // Most runs end within the budget; the rest loop until it is spent.
    assert!(
        thresholds > 1_000,
        "only {thresholds} runs ended within the budget"
    );
}

#[test]
fn the_interpreter_equals_the_reference_on_the_corpus() {
    for (name, bytes) in common::corpus() {
        for gas in [0, 1_000, 5_000, 100_000, 1_000_000] {
            both(&bytes, gas, name);
        }
    }
}

#[test]
fn a_loaded_program_runs_in_fresh_memory_every_time() {
    // Increments a data byte and exits with it: a run that saw the last run's memory would
    // exit with a different code.
    let mut a = Asm::new();
    let counter = a.data(&[41]);
    a.li(T0, counter as i64)
        .load(4, A0, T0, 0)
        .addi(A0, A0, 1)
        .store(0, A0, T0, 0)
        .li(A7, host::EXIT)
        .ecall();
    let loaded = INTERPRETER.load(&a.build()).expect("valid");
    let first = loaded.run(view(), 1_000_000).outcome;
    assert!(
        matches!(first, Outcome::Rejected { code: 42, .. }),
        "{first:?}"
    );
    assert_eq!(loaded.run(view(), 1_000_000).outcome, first);
}

#[test]
fn instantiation_is_charged_on_every_run_of_a_loaded_program() {
    let mut a = Asm::new();
    a.li(A0, 1).li(A7, host::EXIT).ecall();
    let loaded = INTERPRETER.load(&a.build()).expect("valid");
    let gas = loaded.instantiation() + 3 + V1.host_base;
    for _ in 0..3 {
        assert_eq!(loaded.run(view(), gas).outcome, Outcome::Accepted { gas });
        assert_eq!(loaded.run(view(), gas - 1).outcome, Outcome::OutOfGas);
    }
}

#[test]
fn an_invalid_program_is_refused_by_both_with_the_same_rule() {
    let mut a = Asm::new();
    a.word(0x0000_100F); // fence.i
    let bytes = a.build();
    let fast = INTERPRETER.run(&bytes, view(), 1_000).expect_err("refused");
    let oracle = REFERENCE.run(&bytes, view(), 1_000).expect_err("refused");
    assert_eq!(fast, oracle);
    assert_eq!(fast.rule(), "illegal-instruction");
}

// ── G4-T2 ───────────────────────────────────────────────────────────────────────────────────

/// Runs `bytes` three times with `gas` on both, asserts every run agrees, returns the outcome.
fn deterministic(bytes: &[u8], gas: u64, label: &str) -> Outcome {
    let first = both(bytes, gas, label);
    for _ in 0..2 {
        assert_eq!(both(bytes, gas, label), first, "{label}: not deterministic");
    }
    first
}

#[test]
fn g4_t2_hostile_programs_end_deterministically_within_their_budget() {
    let budget = 1_000_000;
    // An infinite loop is stopped at the budget.
    assert_eq!(
        deterministic(&common::infinite_loop(), budget, "infinite loop"),
        Outcome::OutOfGas
    );
    // Unbounded recursion meets the stack guard long before the budget.
    assert_eq!(
        deterministic(&common::deep_recursion(), budget, "deep recursion"),
        Outcome::StackExhausted
    );
    // A loop writing ever further through memory: out of bounds at the end of its 512 KiB of
    // bss if the budget lasts (about 393,000 gas), out of gas if not. Memory never grows.
    assert!(matches!(
        deterministic(&common::memory_abuse(), budget, "memory abuse"),
        Outcome::Trapped {
            trap: Trap::OutOfBounds { .. }
        }
    ));
    assert_eq!(
        deterministic(&common::memory_abuse(), 200_000, "memory abuse"),
        Outcome::OutOfGas
    );
    // A host-call loop: `len` of the input's argument bytes, forever. Each call is charged
    // before it runs, so the budget stops it, at the same point every time.
    assert_eq!(
        deterministic(&common::host_loop(), budget, "host loop"),
        Outcome::OutOfGas
    );
}

#[test]
fn g4_t2_the_native_stack_does_not_grow_with_the_guest() {
    // A guest stack of 960 KiB, 16 bytes a frame: about 61,000 nested calls before the guard.
    let mut program = Asm::new();
    program.stack(960 * 1024);
    program
        .call("f")
        .li(A0, 1)
        .li(A7, host::EXIT)
        .ecall()
        .label("f")
        .addi(SP, SP, -16)
        .sd(RA, SP, 8)
        .call("f")
        .ld(RA, SP, 8)
        .addi(SP, SP, 16)
        .ret();
    let bytes = program.build();
    let loaded = INTERPRETER.load(&bytes).expect("valid");
    // Run on a host thread with a 64 KiB native stack. Were the interpreter to recurse with the
    // guest, this thread would overflow its stack and abort the test process. The view is built
    // here, before it: the first call signs the fixture's transaction, which needs a larger stack
    // than that thread has, and no other test need have made that call yet.
    let view = view();
    let outcome = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || {
            (
                loaded.run(view, u64::MAX).outcome,
                loaded.run(view, 10_000).outcome,
            )
        })
        .expect("a thread")
        .join()
        .expect("no panic");
    assert_eq!(outcome, (Outcome::StackExhausted, Outcome::OutOfGas));
    assert_eq!(
        reference::run(&bytes, view, u64::MAX, &V1).outcome,
        Outcome::StackExhausted
    );
}

/// Time per unit of gas for the G4-T2 programs and the random corpus, in a release build: the
/// report D10 asks for, of what the most expensive programs cost a validator per unit of budget.
///
/// Each program runs with a budget it exhausts, so the gas it used is exactly the budget (a run
/// that ends any other way reports no gas). Instantiation, zeroing the declared memory, is
/// included, as it is in the charge. Ignored by default; run with
/// `cargo test --release -p hux-vm --test engine -- --ignored --nocapture time_per_gas`.
#[test]
#[ignore = "a measurement, not a check: run in release"]
fn time_per_gas() {
    use std::time::Instant;
    let measure = |name: &str, bytes: &[u8], budget: u64| {
        let loaded = INTERPRETER.load(bytes).expect("valid");
        assert_eq!(
            loaded.run(view(), budget).outcome,
            Outcome::OutOfGas,
            "{name}: pick a smaller budget"
        );
        let start = Instant::now();
        let mut runs = 0u64;
        while start.elapsed().as_millis() < 300 {
            assert_eq!(loaded.run(view(), budget).outcome, Outcome::OutOfGas);
            runs += 1;
        }
        let ns = start.elapsed().as_nanos() as f64;
        println!(
            "{name:>16}: {:6.2} ns/gas over {runs} runs of {budget} gas",
            ns / (runs * budget) as f64
        );
    };
    measure("infinite loop", &common::infinite_loop(), 10_000_000);
    // Stopped before its bss runs out (about 393,000 gas).
    measure("memory abuse", &common::memory_abuse(), 200_000);
    // Stopped before the guard (about 24,600 gas of frames).
    measure("deep recursion", &common::deep_recursion(), 10_000);
    let mut rng = Rng::new(7);
    let looping: Vec<Vec<u8>> = (0..2_000)
        .map(|_| random_program(&mut rng))
        .filter(|b| {
            INTERPRETER
                .run(b, view(), 10_000_000)
                .expect("valid")
                .outcome
                == Outcome::OutOfGas
        })
        .take(20)
        .collect();
    for (k, bytes) in looping.iter().enumerate() {
        measure(&format!("random loop {k}"), bytes, 10_000_000);
    }
}
