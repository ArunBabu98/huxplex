//! Fuzz target: `Transaction::decode` — G2b · E8 (see `fuzz/README.md`).
//!
//! The mempool's untrusted input. `TxId` hashes the body's encoding, so a second spelling of
//! one transaction would give an attacker two ids for it (G2-T2).
//!
//! Seeded from `crates/hux-types/tests/consensus/transaction_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::Transaction;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<Transaction>(data));
