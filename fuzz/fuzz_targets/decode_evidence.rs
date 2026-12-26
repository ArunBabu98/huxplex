//! Fuzz target: `Evidence::decode` — G6 · S1 (see `fuzz/README.md`).
//!
//! A double-sign (ADR-0026 §5): an explicit kind, never zero, and two votes of one voter and
//! slot for two blocks, lower `block_id` first.
//!
//! Seeded from `crates/hux-types/tests/consensus/evidence_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::Evidence;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<Evidence>(data));
