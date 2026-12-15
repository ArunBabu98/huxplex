//! Fuzz target: `Vote::decode` — G2b · E8 (see `fuzz/README.md`).
//!
//! A consensus vote. Its phase is an explicit tag, never zero, and also selects the signing
//! context.
//!
//! Seeded from `crates/hux-types/tests/consensus/vote_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::Vote;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<Vote>(data));
