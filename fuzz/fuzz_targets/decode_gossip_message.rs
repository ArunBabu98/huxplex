//! Fuzz target: `GossipMessage::decode` — G2b · E8 (see `fuzz/README.md`).
//!
//! The G2a gossip envelope: the first bytes any peer can send a node after the handshake.
//!
//! Seeded from `crates/hux-network/tests/wire/gossip_message_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_network::message::GossipMessage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<GossipMessage>(data));
