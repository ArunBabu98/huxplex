//! Fuzz target: the node's configuration subset against the `toml` crate —
//! G7 · S8 (see `fuzz/README.md`).
//!
//! The property is [`hux_fuzz::node::config`]'s. Seeded from `fuzz/seeds/parse_config/`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::node::config(data));
