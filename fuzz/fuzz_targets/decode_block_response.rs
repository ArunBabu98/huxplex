//! Fuzz target: `BlockResponse::decode` — G6 · S5 (see `fuzz/README.md`).
//!
//! A block-protocol response (D11, D24): an explicit kind, then an optional block, or at most
//! 64 committed blocks, each with its `Commit` certificate.
//!
//! Seeded from `crates/hux-types/tests/consensus/block_response_committed_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::BlockResponse;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<BlockResponse>(data));
