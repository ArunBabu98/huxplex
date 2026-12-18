//! Fuzz target: parallel validation against sequential — G4 · S10 (see `fuzz/README.md`).
//!
//! Each input assembles a block from G4-T4's signed transactions (the format is in
//! `hux_fuzz::parallel`). Seeded from `fuzz/seeds/parallel_block/`: whole even cases, valid blocks.
//!
//! The property is [`hux_fuzz::parallel::block`]'s: the same result, changes or first error,
//! from `check_block_on` at the input's worker count and from `check_block_sequential`, with
//! every check answered by the memo; and a proposal equal to sequential application.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::parallel::block(data));
