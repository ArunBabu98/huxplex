//! Fuzz target: `ConsensusMessage::decode` — G6 · S5 (see `fuzz/README.md`).
//!
//! What travels on the `huxplex/consensus` topic (D24): an explicit kind, never zero, then a
//! proposal envelope (a `PrePrepare`, a valid round exactly with its proof-of-lock, and the header
//! the vote names), a vote, or evidence.
//!
//! Seeded from `crates/hux-types/tests/consensus/consensus_proposal_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_types::consensus::ConsensusMessage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<ConsensusMessage>(data));
