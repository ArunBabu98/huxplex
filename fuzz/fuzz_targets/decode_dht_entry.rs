//! Fuzz target: `DhtEntry::decode` — G2b · E8 (see `fuzz/README.md`).
//!
//! The G2a DHT record envelope, accepted from any peer that answers a Kademlia query.
//!
//! Seeded from `crates/hux-network/tests/wire/dht_entry_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_network::message::DhtEntry;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<DhtEntry>(data));
