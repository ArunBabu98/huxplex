//! Fuzz target: `Block::decode` — G2b · E8 (see `fuzz/README.md`).
//!
//! The largest decoder: a header, a sequence of transactions and an optional quorum
//! certificate, so every nested decoder is reached through it as well.
//!
//! Seeded from `crates/hux-types/tests/consensus/{block,genesis}_v1.hex` — with and without a QC.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::Block;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<Block>(data));
