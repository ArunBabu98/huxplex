//! Fuzz target: `Snapshot::decode` — G3 · S8 (see `fuzz/README.md`).
//!
//! The ledger's one decoder, and its largest input: a header, then every live resource and every
//! spent nullifier, in a canonical order the decoder checks (strictly ascending, no repeats).
//! Snapshots come from peers when a node joins by state sync, so this is untrusted input.
//!
//! Seeded from `crates/hux-state/tests/vectors/snapshot_v1.hex`: the fixture chain's state.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_state::snapshot::Snapshot;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<Snapshot>(data));
