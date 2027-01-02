//! Fuzz target: `ValidatorAddress::decode` — G7 · S10 (see `fuzz/README.md`).
//!
//! The value of a validator's DHT record (plan D21): a `PeerId` and an address as text, read
//! from any peer that answers a Kademlia query, after the record's envelope decodes.
//!
//! Seeded from `crates/hux-network/tests/wire/validator_address_v1.hex`.
//!
//! The property is [`hux_fuzz::check`]'s: no panic on any input, and every accepted input
//! is exactly the canonical encoding of what it decodes to.

#![no_main]

use hux_network::record::ValidatorAddress;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::check::<ValidatorAddress>(data));
