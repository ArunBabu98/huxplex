//! Fuzz target: `ChainSpec::decode` — G6 · S1 (see `fuzz/README.md`).
//!
//! The static validator set (ADR-0026 §6): registrations strictly ascending by `ValidatorId`,
//! one chain and one epoch length, no transport id or vote key shared.
//!
//! Seeded from `crates/hux-types/tests/consensus/chain_spec_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::ChainSpec;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<ChainSpec>(data));
