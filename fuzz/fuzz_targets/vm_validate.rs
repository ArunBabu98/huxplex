//! Fuzz target: `hux_vm::validate_program`, the deploy path — G4 · S10 (see `fuzz/README.md`).
//!
//! Seeded from the riscv-tests conformance programs and the Rust-built hash locks
//! (`crates/hux-vm/tests/{conformance/vectors,vectors}`), so mutation starts from valid programs.
//!
//! The property is [`hux_fuzz::vm::validate`]'s: no panic on any input; an accepted program is
//! canonical, and the loader's block charges equal the reference's walk at every instruction.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::vm::validate(data));
