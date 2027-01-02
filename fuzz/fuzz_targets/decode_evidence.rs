//! Fuzz target: `Evidence::decode` — G6 · S1, kind 2 at G7 · S2 (see `fuzz/README.md`).
//!
//! An explicit kind, never zero, then that kind's payload:
//!
//! - kind 1, a double-sign (ADR-0026 §5): two votes of one voter and slot for two blocks,
//!   lower `block_id` first;
//! - kind 2, a causal regression (ADR-0027 §3): a PrePrepare, the header it signs, and the
//!   header's parent, whose stamps do not follow by the one rule `CausalStamp::check_successor`.
//!
//! Seeded from `crates/hux-types/tests/consensus/evidence_v1.hex` (kind 1) and
//! `evidence_causal_regression_v1.hex` (kind 2), so the corpus starts inside both payloads.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::Evidence;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<Evidence>(data));
