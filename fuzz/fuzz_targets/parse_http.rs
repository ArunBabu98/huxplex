//! Fuzz target: the node's HTTP request parser: verdicts final, bodies exact —
//! G7 · S8 (see `fuzz/README.md`).
//!
//! The property is [`hux_fuzz::node::request`]'s. Seeded from `fuzz/seeds/parse_http/`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hux_fuzz::node::request(data));
