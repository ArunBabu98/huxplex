//! **Memory hygiene under arena reuse** (G4 · S10a; ADR-0025, fifth amendment).
//!
//! The interpreter reuses its memory buffers across runs, from a process-wide pool
//! (`engine/memory.rs`). That is invisible to programs only if every run sees exactly the memory
//! its program declares, whatever an earlier run left in the arena: its data, then zeroes through
//! its bss and its stack. This test dirties every byte an arena can hold, then checks, on the
//! arenas that run left behind, that a program reads back only its own data and zeroes. It does
//! so on one thread and on several at once, because the pool is shared by every validation
//! worker.
//!
//! It is the only test in this binary, so the pool's arena count is this test's alone: that is
//! how it proves the arenas are actually reused, and that the pool holds no more arenas than
//! there were runs in progress at once.

mod common;

use std::thread;

use common::asm::{Asm, reg::*};
use common::{host, tx};
use hux_vm::engine::arenas_created;
use hux_vm::profile::{DATA_BASE, MAX_MEMORY, STACK_TOP};
use hux_vm::{GasSchedule, Interpreter, Loaded, Outcome};

/// The value every dirtying program stores: all ones, so any byte of it read back is non-zero.
const DIRT: i64 = -1;

/// The data the checking program declares, which it must read back exactly.
const DATA: u64 = 0x0123_4567_89AB_CDEF;

/// A program that stores [`DIRT`] to every double-word of its data and bss, then of its stack,
/// then exits 1. With `bss` and `stack` summing to `MAX_MEMORY`, one of the two fills a whole
/// buffer's capacity.
fn dirty(bss: u32, stack: u32) -> Vec<u8> {
    let mut a = Asm::new();
    a.bss(bss).stack(stack);
    a.li(T2, DIRT);
    // Each loop stores before it compares, so it is emitted only for a region that has bytes.
    for (name, start, len) in [
        ("data", DATA_BASE, bss),
        ("stack", STACK_TOP - u64::from(stack), stack),
    ] {
        if len == 0 {
            continue;
        }
        a.li(T0, start as i64)
            .li(T1, (start + u64::from(len)) as i64)
            .label(name)
            .sd(T2, T0, 0)
            .addi(T0, T0, 8)
            .bltu(T0, T1, name);
    }
    a.li(A0, 1).host(host::EXIT);
    a.build()
}

/// A program that declares 8 bytes of data ([`DATA`]), `bss` bytes of bss and `stack` of stack,
/// and exits 1 iff its data reads back as declared and every byte of its bss and its stack reads
/// as zero; else it exits 2 (data wrong) or 3 (a non-zero byte).
fn check(bss: u32, stack: u32) -> Vec<u8> {
    let mut a = Asm::new();
    a.data(&DATA.to_le_bytes());
    a.bss(bss).stack(stack);
    a.li(T2, DATA as i64)
        .li(T0, DATA_BASE as i64)
        .ld(T3, T0, 0)
        .bne(T3, T2, "bad_data")
        // OR every double-word of bss, then of the stack, into T4.
        .li(T4, 0)
        .li(T0, (DATA_BASE + 8) as i64)
        .li(T1, (DATA_BASE + 8 + u64::from(bss)) as i64)
        .label("bss")
        .ld(T3, T0, 0)
        .op(hux_vm::isa::Alu::Or, T4, T4, T3)
        .addi(T0, T0, 8)
        .bltu(T0, T1, "bss")
        .li(T0, (STACK_TOP - u64::from(stack)) as i64)
        .li(T1, STACK_TOP as i64)
        .label("stack")
        .ld(T3, T0, 0)
        .op(hux_vm::isa::Alu::Or, T4, T4, T3)
        .addi(T0, T0, 8)
        .bltu(T0, T1, "stack")
        .bne(T4, ZERO, "dirty")
        .li(A0, 1)
        .host(host::EXIT)
        .label("bad_data")
        .li(A0, 2)
        .host(host::EXIT)
        .label("dirty")
        .li(A0, 3)
        .host(host::EXIT);
    a.build()
}

/// The programs one round runs, in order: each dirtying program fills one buffer's whole
/// capacity, and each check after it must see none of that. Every check declares exactly
/// `MAX_MEMORY` (8 bytes of data, then bss and stack), with a stack that is a multiple of 16.
fn round() -> Vec<(&'static str, Loaded)> {
    let interpreter = Interpreter::new(GasSchedule::V1);
    let load = |bytes: Vec<u8>| interpreter.load(&bytes).expect("a valid program");
    let max = MAX_MEMORY as u32;
    vec![
        // The data buffer, full: bss of all but the smallest stack.
        ("dirty data", load(dirty(max - 16, 16))),
        ("check, large bss", load(check(max - 8 - 4096, 4096))),
        // The stack buffer, full.
        ("dirty stack", load(dirty(0, max))),
        ("check, large stack", load(check(4096 + 8, max - 4096 - 16))),
        // Both buffers half dirtied, then checked at sizes that straddle the old boundary.
        ("dirty both", load(dirty(max / 2, max / 2))),
        (
            "check, straddling",
            load(check(max / 2 + 4096 - 8, max / 2 - 4096 - 16)),
        ),
    ]
}

/// Runs every program of a round, `rounds` times, asserting each exits 1.
fn run_rounds(programs: &[(&'static str, Loaded)], rounds: usize) {
    let view = tx::view(0);
    for _ in 0..rounds {
        for (name, loaded) in programs {
            let outcome = loaded.run(view, u64::MAX).outcome;
            assert!(
                matches!(outcome, Outcome::Accepted { .. }),
                "{name}: {outcome:?} (exit 2: its data was wrong; exit 3: it read a byte an \
                 earlier run wrote)"
            );
        }
    }
}

#[test]
fn s10a_a_run_never_sees_an_earlier_runs_memory() {
    let programs = round();
    assert_eq!(
        arenas_created(),
        0,
        "no run has happened yet in this binary"
    );

    // One thread: every run takes the arena the previous one returned, so exactly one arena is
    // ever created, and every check runs on an arena an earlier program dirtied.
    run_rounds(&programs, 2);
    assert_eq!(
        arenas_created(),
        1,
        "sequential runs must reuse one arena, not create one each"
    );

    // Several threads at once: arenas move between threads, and each check may land on an arena
    // another thread dirtied. The pool never holds more arenas than runs were in progress at once.
    for workers in [2, 4, 8] {
        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| run_rounds(&programs, 2));
            }
        });
        let created = arenas_created();
        assert!(
            created <= workers,
            "{created} arenas created, but at most {workers} runs were ever in progress at once"
        );
    }
}
