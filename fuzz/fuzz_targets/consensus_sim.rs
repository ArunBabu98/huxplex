//! Fuzz target: the consensus core under fuzzer-chosen schedules — G6 · S10, plan D32 (see
//! `fuzz/README.md`).
//!
//! Each input picks a Byzantine strategy, its node, the network's parameters and a partition,
//! then every choice the simulated run makes (the format is in `hux_fuzz::consensus`). Seeded
//! from `fuzz/seeds/consensus_sim/`: one honest run and one per strategy, each deciding its
//! heights.
//!
//! The property is the simulator's: agreement, validity, no honest double sign, no honest vote
//! for a refused block, liveness after GST, after every event.

#![no_main]

use libfuzzer_sys::fuzz_target;

// `init` builds the validator set before libFuzzer starts timing inputs (see `consensus::init`).
fuzz_target!(
    init: hux_fuzz::consensus::init(),
    |data: &[u8]| hux_fuzz::consensus::sim(data)
);
