//! Fuzz target: `Resource::decode` — G2b · E8 (see `fuzz/README.md`).
//!
//! The unit of HRM state. Its encoding is hashed into the `ResourceCommitment` and the
//! `Nullifier`, so a second spelling of one resource would be a second commitment to it.
//!
//! Seeded from the frozen golden encoding `crates/hux-types/tests/consensus/resource_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::Resource;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<Resource>(data));
