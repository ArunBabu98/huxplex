//! Fuzz target: `BlockRequest::decode` — G6 · S5 (see `fuzz/README.md`).
//!
//! A block-protocol request (D11, D24): an explicit kind, then a block id, or a height and a
//! batch of 1 to 64.
//!
//! Seeded from `crates/hux-types/tests/consensus/block_request_committed_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::BlockRequest;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<BlockRequest>(data));
