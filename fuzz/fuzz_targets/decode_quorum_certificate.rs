//! Fuzz target: `QuorumCertificate::decode` — G2b · E8 (see `fuzz/README.md`).
//!
//! A quorum certificate. Decode refuses signers that are not strictly ascending, or whose count
//! differs from the signatures'.
//!
//! Seeded from `crates/hux-types/tests/consensus/qc_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::QuorumCertificate;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<QuorumCertificate>(data));
