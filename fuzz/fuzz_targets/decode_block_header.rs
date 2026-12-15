//! Fuzz target: `BlockHeader::decode` — G2b · E8 (see `fuzz/README.md`).
//!
//! What votes certify, through `BlockId`. Carries the vector clock, whose map keys must arrive
//! sorted and unique.
//!
//! Seeded from `crates/hux-types/tests/consensus/header_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::BlockHeader;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<BlockHeader>(data));
