//! Gas, stack and the oracle (G4 · S3; plan D3, D7, D15; ADR-0025 §3).
//!
//! - The boundary rule, swept at every budget around each boundary: a run is out of gas
//!   exactly when a block's charge (or instantiation's, or a host call's) exceeds what remains,
//!   and a trap inside a block whose charge was paid is a trap.
//! - The stack guard: an access whose lowest byte is in it is `StackExhausted`; one byte above
//!   it is not, and one byte below it is out of bounds.
//! - Every other run-time rule: traps, exits, the initial machine.
//! - The loader's block-suffix costs ([`meter::block_costs`]) equal the reference's own walk at
//!   every entry of every program in a random corpus, the hand-written corpus and the
//!   conformance vectors.
//! - A random corpus of runnable programs reaches every outcome, and each completed run's gas
//!   is its exact threshold.
//!
//! Every run goes through both the reference and the interpreter, which must agree, gas
//! included ([`run`]): the S3 cases, written for the oracle, are S4's boundary tests too.

mod common;

use common::asm::{Asm, reg::*};
use common::{Rng, host, random_program};
use hux_vm::profile::{CODE_BASE, DATA_BASE, STACK_GUARD, STACK_TOP};
use hux_vm::{
    GasSchedule, Interpreter, Outcome, Trap, container, meter, reference, validate_program,
};

const V1: GasSchedule = GasSchedule::V1;

/// Runs `bytes` with `gas` on the reference and on the interpreter, against the fixture's view
/// of input 0, asserts that they agree, gas and verified witnesses included, and returns the
/// outcome. So every case in this file is also a differential
/// test of the interpreter (G4 · S4).
fn run(bytes: &[u8], gas: u64) -> Outcome {
    let view = common::tx::view(0);
    let oracle = reference::run(bytes, view, gas, &V1);
    let fast = Interpreter::new(V1)
        .load(bytes)
        .expect("a valid program")
        .run(view, gas);
    assert_eq!(fast, oracle, "the interpreter disagrees at budget {gas}");
    oracle.outcome
}

/// What instantiating `bytes` costs under V1.
fn instantiation(bytes: &[u8]) -> u64 {
    let parsed = container::parse(bytes).expect("a valid container");
    V1.instantiate(bytes.len() as u64, parsed.memory_len())
}

/// A budget no test program here needs: finite, so that a program that loops by mistake ends
/// out of gas and fails its test instead of hanging it.
const PLENTY: u64 = 10_000_000;

/// The cost of a host call that touches no memory, such as `exit`.
const EXIT_COST: u64 = GasSchedule::V1.host_base;

/// Asserts that `bytes` is out of gas for every budget below `threshold` (checked exhaustively
/// over `threshold - window ..= threshold - 1`, and at 0) and ends in `outcome` at `threshold`
/// and above.
fn assert_threshold(bytes: &[u8], threshold: u64, outcome: Outcome) {
    let window = threshold.min(64);
    for gas in (threshold - window..threshold).chain([0]) {
        assert_eq!(
            run(bytes, gas),
            Outcome::OutOfGas,
            "budget {gas}, threshold {threshold}"
        );
    }
    for gas in [threshold, threshold + 1, threshold + 1_000, u64::MAX] {
        assert_eq!(
            run(bytes, gas),
            outcome,
            "budget {gas}, threshold {threshold}"
        );
    }
}

// ── the boundary rule ───────────────────────────────────────────────────────────────────────

#[test]
fn a_completed_run_is_charged_exactly_what_it_ran() {
    // One block: addi (1), addi (1), ecall (1); then exit's own cost.
    let mut a = Asm::new();
    a.li(A0, 1).li(A7, host::EXIT).ecall();
    let bytes = a.build();
    let gas = instantiation(&bytes) + 3 + EXIT_COST;
    assert_threshold(&bytes, gas, Outcome::Accepted { gas });
}

#[test]
fn a_block_is_charged_whole_on_entry() {
    // A budget that covers the block's first instructions but not the block is out of gas, and
    // none of it runs: if it ran, the store would have been reached and trapped.
    let mut a = Asm::new();
    a.li(T0, 8) // 1
        .addi(T0, T0, 0) // 1
        .sd(ZERO, T0, 0) // 2: address 8 is unmapped, so this would trap
        .li(A7, host::EXIT) // 1
        .ecall(); // 1
    let bytes = a.build();
    let block = 1 + 1 + 2 + 1 + 1;
    let paid = instantiation(&bytes) + block;
    // Enough for the first three instructions, but not the block: out of gas, not a trap.
    assert_eq!(run(&bytes, paid - 2), Outcome::OutOfGas);
    assert_eq!(run(&bytes, paid - 1), Outcome::OutOfGas);
    // With the block paid, the store runs and traps.
    let trap = Trap::OutOfBounds {
        pc: CODE_BASE + 8,
        addr: 8,
    };
    assert_threshold(&bytes, paid, Outcome::Trapped { trap });
}

#[test]
fn every_block_entry_is_a_boundary_in_a_loop() {
    // li t0, N | loop: addi t0, t0, -1; bne t0, zero, loop | li a0, 1; li a7, 0; ecall
    // Blocks: [li, addi, bne] = 2 + control once; [addi, bne] = 1 + control, N − 1 times;
    // [li, li, ecall] = 3.
    const N: u64 = 40;
    let (first, again) = (2 + V1.control, 1 + V1.control);
    let mut a = Asm::new();
    a.li(T0, N as i64)
        .label("loop")
        .addi(T0, T0, -1)
        .bne(T0, ZERO, "loop")
        .li(A0, 1)
        .li(A7, host::EXIT)
        .ecall();
    let bytes = a.build();
    let gas = instantiation(&bytes) + first + again * (N - 1) + 3 + EXIT_COST;
    // Every budget below the total is out of gas, wherever in the loop it runs out.
    let window = first + again * (N - 1) + 3 + EXIT_COST;
    for budget in gas - window..gas {
        assert_eq!(run(&bytes, budget), Outcome::OutOfGas, "budget {budget}");
    }
    assert_threshold(&bytes, gas, Outcome::Accepted { gas });
}

#[test]
fn entering_mid_block_is_charged_from_the_entry() {
    // The same straight-line code, entered at its third instruction: only the suffix is charged.
    let mut a = Asm::new();
    a.li(T0, 1).li(T1, 2).li(A0, 1).li(A7, host::EXIT).ecall();
    let from_start = a.build();
    let from_third = a.build_entered_at(2);
    let gas = instantiation(&from_third) + 3 + EXIT_COST;
    assert_threshold(&from_third, gas, Outcome::Accepted { gas });
    let gas = instantiation(&from_start) + 5 + EXIT_COST;
    assert_threshold(&from_start, gas, Outcome::Accepted { gas });
}

#[test]
fn a_host_call_is_charged_after_its_block_and_before_it_acts() {
    // The block is paid, but not exit's own cost: out of gas, not accepted.
    let mut a = Asm::new();
    a.li(A0, 1).li(A7, host::EXIT).ecall();
    let bytes = a.build();
    let block_paid = instantiation(&bytes) + 3;
    for gas in block_paid..block_paid + EXIT_COST {
        assert_eq!(run(&bytes, gas), Outcome::OutOfGas, "budget {gas}");
    }
    let gas = block_paid + EXIT_COST;
    assert_eq!(run(&bytes, gas), Outcome::Accepted { gas });
}

#[test]
fn instantiation_is_charged_first_and_grows_with_size_and_memory() {
    let mut small = Asm::new();
    small.li(A0, 1).li(A7, host::EXIT).ecall();
    small.stack(16);
    let small = small.build();
    // Below the instantiation charge, not one instruction runs.
    assert_eq!(run(&small, instantiation(&small) - 1), Outcome::OutOfGas);
    // Instantiation is the larger part of a short run's cost, and it grows with memory.
    let big = common::maximal_memory();
    assert!(instantiation(&big) > instantiation(&small) + 4 * 1000);
    // It is entered at its last instruction, the `ecall`, with a0 still zero: one instruction,
    // then exit(0).
    let gas = instantiation(&big) + 1 + EXIT_COST;
    assert_threshold(&big, gas, Outcome::Rejected { code: 0, gas });
}

#[test]
fn prices_follow_the_classes() {
    // One block per program: a fixed frame around one instruction of each class.
    let frame = |body: &dyn Fn(&mut Asm)| {
        let mut a = Asm::new();
        a.li(S0, DATA_BASE as i64);
        body(&mut a);
        a.li(A0, 1).li(A7, host::EXIT).ecall();
        a.data(&[0; 8]);
        a.build()
    };
    let cost = |bytes: &[u8]| match run(bytes, PLENTY) {
        Outcome::Accepted { gas } => gas - instantiation(bytes) - EXIT_COST - 4,
        other => panic!("{other:?}"),
    };
    use hux_vm::isa::{Alu, Alu32};
    let one = |emit: fn(&mut Asm)| cost(&frame(&|a| emit(a)));
    assert_eq!(one(|a| _ = a.add(T0, T0, T0)), V1.base);
    assert_eq!(one(|a| _ = a.ld(T0, S0, 0)), V1.memory);
    assert_eq!(one(|a| _ = a.sd(T0, S0, 0)), V1.memory);
    assert_eq!(one(|a| _ = a.op(Alu::Mulhu, T0, T0, T0)), V1.multiply);
    assert_eq!(one(|a| _ = a.op32(Alu32::Mul, T0, T0, T0)), V1.multiply);
    assert_eq!(one(|a| _ = a.op(Alu::Rem, T0, T0, T0)), V1.divide);
    assert_eq!(one(|a| _ = a.op32(Alu32::Divu, T0, T0, T0)), V1.divide);
}

// ── the stack guard ─────────────────────────────────────────────────────────────────────────

/// A program with `stack` bytes of stack that stores one byte at `addr`, then exits accepted.
fn store_byte_at(addr: u64, stack: u32) -> Vec<u8> {
    let mut a = Asm::new();
    a.stack(stack);
    a.li(T0, addr as i64)
        .store(0, ZERO, T0, 0)
        .li(A0, 1)
        .li(A7, host::EXIT)
        .ecall();
    a.build()
}

/// The outcome, with gas to spare, of `bytes`, gas erased so outcomes can be compared by kind.
fn ending(bytes: &[u8]) -> Outcome {
    match run(bytes, PLENTY) {
        Outcome::Accepted { .. } => Outcome::Accepted { gas: 0 },
        other => other,
    }
}

#[test]
fn a_store_into_the_stack_guard_is_stack_exhausted_and_one_byte_above_is_not() {
    const STACK: u32 = 1024;
    let stack_base = STACK_TOP - u64::from(STACK);
    let accepted = Outcome::Accepted { gas: 0 };
    // The guard's top byte, and the stack's lowest byte just above it.
    assert_eq!(
        ending(&store_byte_at(stack_base - 1, STACK)),
        Outcome::StackExhausted
    );
    assert_eq!(ending(&store_byte_at(stack_base, STACK)), accepted);
    // The guard's lowest byte, and the byte just below the guard.
    let guard_low = stack_base - STACK_GUARD;
    assert_eq!(
        ending(&store_byte_at(guard_low, STACK)),
        Outcome::StackExhausted
    );
    let below = Outcome::Trapped {
        trap: Trap::OutOfBounds {
            pc: CODE_BASE + 8,
            addr: guard_low - 1,
        },
    };
    // `li` of this address is two instructions, so the store is the third.
    assert_eq!(ending(&store_byte_at(guard_low - 1, STACK)), below);
    // The stack's top byte, and the byte above it.
    assert_eq!(ending(&store_byte_at(STACK_TOP - 1, STACK)), accepted);
    assert!(matches!(
        ending(&store_byte_at(STACK_TOP, STACK)),
        Outcome::Trapped {
            trap: Trap::OutOfBounds {
                addr: STACK_TOP,
                ..
            }
        }
    ));
}

#[test]
fn a_wide_access_is_judged_by_its_lowest_byte_and_must_fit_one_region() {
    const STACK: u32 = 1024;
    let stack_base = STACK_TOP - u64::from(STACK);
    let sd_at = |addr: u64| {
        let mut a = Asm::new();
        a.stack(STACK).data(&[0; 16]);
        a.li(T0, addr as i64)
            .sd(ZERO, T0, 0)
            .li(A0, 1)
            .li(A7, host::EXIT)
            .ecall();
        ending(&a.build())
    };
    let accepted = Outcome::Accepted { gas: 0 };
    let oob = |o: Outcome| {
        matches!(
            o,
            Outcome::Trapped {
                trap: Trap::OutOfBounds { .. }
            }
        )
    };
    // Straddling the guard and the stack: its lowest byte is in the guard.
    assert_eq!(sd_at(stack_base - 4), Outcome::StackExhausted);
    // Straddling the stack's top, the data's end, or the data's start: out of bounds.
    assert!(oob(sd_at(STACK_TOP - 4)));
    assert!(oob(sd_at(DATA_BASE + 12)));
    assert!(oob(sd_at(DATA_BASE - 4)));
    // Wholly inside, misaligned: fine.
    assert_eq!(sd_at(DATA_BASE + 3), accepted);
    assert_eq!(sd_at(stack_base + 1), accepted);
    // Null, the code (never data), and an access that wraps past 2^64.
    assert!(oob(sd_at(0)));
    assert!(oob(sd_at(CODE_BASE)));
    assert!(oob(sd_at(u64::MAX - 3)));
}

#[test]
fn unbounded_recursion_is_stack_exhausted_with_gas_to_spare() {
    assert_eq!(
        run(&common::deep_recursion(), PLENTY),
        Outcome::StackExhausted
    );
}

#[test]
fn a_frame_larger_than_the_guard_that_skips_it_is_out_of_bounds() {
    // sp moved past the whole guard in one step, then used: no guard byte is touched.
    let mut a = Asm::new();
    a.stack(1024);
    a.li(T0, (1024 + STACK_GUARD + 64) as i64)
        .op(hux_vm::isa::Alu::Sub, SP, SP, T0)
        .sd(ZERO, SP, 0)
        .li(A0, 1)
        .li(A7, host::EXIT)
        .ecall();
    assert!(matches!(
        run(&a.build(), PLENTY),
        Outcome::Trapped {
            trap: Trap::OutOfBounds { .. }
        }
    ));
}

// ── traps, exits and the initial machine ────────────────────────────────────────────────────

/// The instruction index of the `jalr` in [`jump_to`]'s programs: after a padded `li`.
const JALR_INDEX: u64 = 4;

/// The outcome of `li t0, target; jalr zero, t0, 0; exit(1)`, with the `li` padded to
/// [`JALR_INDEX`] instructions so that every address in the program is the same whatever the
/// target.
fn jump_to(target: u64) -> Outcome {
    let mut a = Asm::new();
    a.li(T0, target as i64);
    assert!(a.len() as u64 <= JALR_INDEX, "li {target:#x} is too long");
    while (a.len() as u64) < JALR_INDEX {
        a.addi(ZERO, ZERO, 0);
    }
    a.jalr(ZERO, T0, 0).li(A0, 1).li(A7, host::EXIT).ecall();
    ending(&a.build())
}

#[test]
fn jalr_targets_must_be_instructions() {
    let bad = |target: u64| Outcome::Trapped {
        trap: Trap::BadJump {
            pc: CODE_BASE + 4 * JALR_INDEX,
            target,
        },
    };
    // To the next instruction, and with bit 0 set, which the ISA clears.
    let next = CODE_BASE + 4 * (JALR_INDEX + 1);
    assert_eq!(jump_to(next), Outcome::Accepted { gas: 0 });
    assert_eq!(jump_to(next + 1), Outcome::Accepted { gas: 0 });
    // Half-way into an instruction, before the code, past its end, and far away. The trap
    // reports the target as the ISA computes it, bit 0 cleared.
    for target in [
        next + 2,
        next + 3,
        CODE_BASE - 4,
        CODE_BASE + 4096,
        DATA_BASE,
        1,
    ] {
        assert_eq!(jump_to(target), bad(target & !1), "{target:#x}");
    }
}

#[test]
fn running_past_the_code_traps() {
    let mut a = Asm::new();
    a.li(T0, 1).addi(T0, T0, 1);
    assert_eq!(
        run(&a.build(), PLENTY),
        Outcome::Trapped {
            trap: Trap::FellOffCode
        }
    );
    // A branch not taken at the last instruction falls off too.
    let mut a = Asm::new();
    a.label("top").li(T0, 1).beq(T0, ZERO, "top");
    assert_eq!(
        run(&a.build(), PLENTY),
        Outcome::Trapped {
            trap: Trap::FellOffCode
        }
    );
}

#[test]
fn an_unknown_host_function_traps_in_a_paid_block() {
    let mut a = Asm::new();
    a.li(A7, 7).ecall();
    let bytes = a.build();
    let trap = Trap::UnknownHostFunction {
        pc: CODE_BASE + 4,
        id: 7,
    };
    assert_threshold(&bytes, instantiation(&bytes) + 2, Outcome::Trapped { trap });
}

#[test]
fn exit_accepts_on_one_and_rejects_with_any_other_code() {
    for code in [0u64, 2, 3, u64::MAX] {
        let mut a = Asm::new();
        a.li(A0, code as i64).li(A7, host::EXIT).ecall();
        let bytes = a.build();
        let gas = instantiation(&bytes) + a.len() as u64 + EXIT_COST;
        assert_eq!(run(&bytes, PLENTY), Outcome::Rejected { code, gas });
    }
}

#[test]
fn the_machine_starts_zeroed_with_sp_at_the_top_and_data_in_place() {
    let mut a = Asm::new();
    let data = a.data(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    a.bss(64).stack(128);
    // Every register but sp is zero.
    for r in (1..32).filter(|&r| r != SP) {
        a.bne(r, ZERO, "fail");
    }
    a.li(T0, STACK_TOP as i64).bne(SP, T0, "fail");
    // The data is in place, little-endian; the bss and the stack read as zero.
    a.li(T0, data as i64)
        .ld(T1, T0, 0)
        .li(T2, 0x8877_6655_4433_2211_u64 as i64)
        .bne(T1, T2, "fail")
        .ld(T1, T0, 8)
        .bne(T1, ZERO, "fail")
        .ld(T1, T0, 64)
        .bne(T1, ZERO, "fail")
        .ld(T1, SP, -8)
        .bne(T1, ZERO, "fail")
        .ld(T1, SP, -128)
        .bne(T1, ZERO, "fail");
    a.li(A0, 1).li(A7, host::EXIT).ecall();
    a.label("fail").li(A0, 0).li(A7, host::EXIT).ecall();
    assert!(matches!(run(&a.build(), PLENTY), Outcome::Accepted { .. }));
}

#[test]
fn the_corpus_ends_as_designed() {
    let budget = 1_000_000;
    assert_eq!(run(&common::infinite_loop(), budget), Outcome::OutOfGas);
    assert_eq!(
        run(&common::deep_recursion(), budget),
        Outcome::StackExhausted
    );
    // The memory-abuse loop fills its 512 KiB of bss, 6 gas per double-word (sd 2, addi 1,
    // j 3), so about 393,000 gas, then writes past it: out of bounds if the gas lasts.
    assert!(matches!(
        run(&common::memory_abuse(), budget),
        Outcome::Trapped {
            trap: Trap::OutOfBounds { .. }
        }
    ));
    assert_eq!(run(&common::memory_abuse(), 200_000), Outcome::OutOfGas);
    // The hash lock, run as input 0 of the fixture transaction, whose arguments are the
    // preimage of the hash input 0 carries: it accepts. (Its reject path is in tests/host.rs.)
    assert!(matches!(
        run(&common::hash_lock(), budget),
        Outcome::Accepted { .. }
    ));
    // The host loop calls `len` forever; each call is charged before it runs, so the budget
    // stops it.
    assert_eq!(run(&common::host_loop(), budget), Outcome::OutOfGas);
}

// ── the loader's costs against the reference's walk ─────────────────────────────────────────

/// Asserts that the loader's block-suffix cost equals the reference's walk at every entry.
fn assert_block_costs_agree(label: &str, bytes: &[u8]) {
    let program = validate_program(bytes).unwrap_or_else(|r| panic!("{label}: {r}"));
    let costs = meter::block_costs(program.instructions(), &V1);
    for (index, &cost) in costs.iter().enumerate() {
        assert_eq!(
            cost,
            reference::block_charge(bytes, index, &V1),
            "{label}: instruction {index}"
        );
    }
}

#[test]
fn block_costs_equal_the_references_walk_at_every_entry() {
    let mut rng = Rng::new(0x5EED_0003);
    for seed in 0..1_000 {
        assert_block_costs_agree(&format!("random {seed}"), &random_program(&mut rng));
    }
    for (name, bytes) in common::corpus() {
        assert_block_costs_agree(name, &bytes);
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/conformance/vectors");
    for suite in ["rv64ui", "rv64um"] {
        for entry in std::fs::read_dir(root.join(suite)).expect("the vectors") {
            let path = entry
                .expect("an entry")
                .path()
                .to_string_lossy()
                .into_owned();
            if path.ends_with(".hxrv.hex") {
                assert_block_costs_agree(&path, &common::hex_file(&path));
            }
        }
    }
}

// ── the random corpus ───────────────────────────────────────────────────────────────────────

/// The budget random programs run with: enough for long runs, small enough that loops end.
const RANDOM_BUDGET: u64 = 20_000;

#[test]
fn random_programs_reach_every_outcome_and_complete_at_their_exact_gas() {
    let mut rng = Rng::new(0x5EED_0005);
    let mut seen = std::collections::BTreeMap::<&str, u32>::new();
    for seed in 0..3_000 {
        let bytes = random_program(&mut rng);
        let outcome = run(&bytes, RANDOM_BUDGET);
        assert_eq!(
            outcome,
            run(&bytes, RANDOM_BUDGET),
            "seed {seed}: not deterministic"
        );
        let kind = match outcome {
            Outcome::Accepted { gas } | Outcome::Rejected { gas, .. } => {
                // A completed run's gas is its threshold: one less is out of gas.
                assert_eq!(run(&bytes, gas), outcome, "seed {seed}");
                assert_eq!(run(&bytes, gas - 1), Outcome::OutOfGas, "seed {seed}");
                if matches!(outcome, Outcome::Accepted { .. }) {
                    "accepted"
                } else {
                    "rejected"
                }
            }
            Outcome::Trapped { trap } => trap.name(),
            Outcome::OutOfGas => "out-of-gas",
            Outcome::StackExhausted => "stack-exhausted",
        };
        *seen.entry(kind).or_default() += 1;
    }
    for kind in [
        "accepted",
        "rejected",
        "out-of-gas",
        "stack-exhausted",
        "out-of-bounds",
        "bad-jump",
        "unknown-host-function",
    ] {
        assert!(
            seen.get(kind).copied().unwrap_or(0) >= 50,
            "{kind} too rare: {seen:?}"
        );
    }
}
