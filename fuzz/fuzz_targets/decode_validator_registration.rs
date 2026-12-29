//! Fuzz target: `ValidatorRegistration::decode` — G6 · S1 (see `fuzz/README.md`).
//!
//! A validator's identity key and its vote keys per epoch, signed once (ADR-0026 §3). Every
//! structural rule is checked at decode: the roles, each key's scheme and length, no key twice,
//! a valid chain name, a non-zero epoch length.
//!
//! Seeded from `crates/hux-types/tests/consensus/registration_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::ValidatorRegistration;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<ValidatorRegistration>(data));
