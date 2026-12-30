//! Fuzz target: `CertifiedSnapshot::decode` — G7 · S10 (see `fuzz/README.md`).
//!
//! A certified snapshot (plan D21): G3's snapshot and a `Commit` certificate, served by a
//! validator's `GET /snapshot` and read by `hux-node restore`, so untrusted input. Its own
//! framing is new; the two parts are decoded by decoders fuzzed on their own.
//!
//! Seeded from `crates/hux-node/tests/golden/certified_snapshot_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_node::snapshot::CertifiedSnapshot;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<CertifiedSnapshot>(data));
