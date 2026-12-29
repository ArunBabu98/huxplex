//! Fuzz target: the economy's transactions, parallel against sequential — G7 · S6 (see
//! `fuzz/README.md`).
//!
//! Each input assembles a block from a pool of signed fees, slashes and parameter changes, on one
//! of two states of a governed chain (the format is in `hux_fuzz::economy`). Seeded from
//! `fuzz/seeds/economy_block/`: valid blocks, each holding a slash and a change.
//!
//! The property is [`hux_fuzz::economy::block`]'s: the same result, changes or first error, from
//! `check_block_on` at the input's worker count and from `check_block_sequential`, with every
//! check answered by the memo; and a proposal equal to sequential application under the chain's
//! authority and the parameters in force.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::economy::block(data));
