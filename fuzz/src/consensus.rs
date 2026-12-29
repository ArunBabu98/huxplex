//! The consensus target (G6 · S10, plan D32): the core under schedules the fuzzer chooses.
//!
//! G6's simulator (`crates/hux-consensus/tests/sim`, shared here by path) runs four real
//! [`hux_consensus::Core`]s with real ML-DSA keys over a network in virtual time, and after every
//! event checks agreement, validity, that no honest core signs two votes at one slot and that
//! none votes for a block the ledger refuses, and liveness after GST. Its seeded tests sample
//! schedules at random. This target hands the run's every choice (each delay, drop, duplicate,
//! verdict's timing and Byzantine move) to the fuzzer, so coverage guides it towards schedules
//! that reach new code in the core, where a transcription error would hide. The simulator's
//! invariants are the oracle: a violation is the finding.
//!
//! # The input
//!
//! `[strategy] [position] [network] [split] [choices…]`:
//!
//! - `strategy`: one of the simulator's nine Byzantine strategies, or (`9` modulo `10`) none;
//! - `position`: the Byzantine node, modulo four;
//! - `network`: bits 0–1 set GST at 1 to 4 s, bits 2–4 the drop rate before it (0 to 35 %), bits
//!   5–7 the duplicate rate (0 to 35 %);
//! - `split`: a partition until GST ([`split`]), what sends honest nodes into different rounds
//!   and different locks, where the round-skip and locking rules are exercised;
//! - the rest: the run's choices, two bytes each, before the seeded generator takes over.
//!
//! Each run decides [`HEIGHTS`] heights: short, because every message is signed and verified.

use std::sync::Arc;

use crate::{
    canary,
    sim::{Config, Split, Strategy, run},
};

/// Heights each run decides.
pub const HEIGHTS: u64 = 2;

/// The fixed seed behind the fuzzer's choices: what decides once the input runs out.
const SEED: u64 = 0x6_5357_0000_0010;

/// The partition byte: bits 0–2 choose none (`0`, `1`), one node cut off from the other three
/// (`2` to `5`: node `0` to `3`), or two against two (`6`: `{0, 1} | {2, 3}`, `7`:
/// `{0, 2} | {1, 3}`); bits 3–4 when it starts, at 0, ¼, ½ or ¾ of the way to `gst`. It always
/// ends at GST, so the simulator's liveness bound, which counts from GST, still holds.
pub fn split(byte: u8, gst: u64) -> Option<Split> {
    let groups = match byte & 0b111 {
        0 | 1 => return None,
        cut @ 2..=5 => {
            let cut = usize::from(cut - 2);
            vec![vec![cut], (0..4).filter(|&i| i != cut).collect()]
        }
        6 => vec![vec![0, 1], vec![2, 3]],
        _ => vec![vec![0, 2], vec![1, 3]],
    };
    Some(Split {
        from: gst * u64::from(byte >> 3 & 0b11) / 4,
        to: gst,
        groups,
    })
}

/// Builds the simulator's four validators (keys and signed registrations) once, before fuzzing.
///
/// The registrations are signed with SLH-DSA, slow by design and slower under the address
/// sanitizer, so built lazily they would land on the first input and trip libFuzzer's per-input
/// timeout. The target calls this from its `init` block, which runs before the timer starts.
pub fn init() {
    crate::sim::validators(4);
}

/// **`consensus_sim`**: the simulated run `data` describes (see the [module docs](self)).
///
/// # Panics
///
/// (A panic is the finding.) If the run violates any of the simulator's invariants, with the
/// violation's description. With the `canary` feature, when the run has decided every height.
pub fn sim(data: &[u8]) {
    let [strategy, position, network, partition, choices @ ..] = data else {
        return;
    };
    let mut cfg = Config::new(4, HEIGHTS, SEED);
    if let Some(&strategy) = Strategy::ALL.get(usize::from(*strategy % 10)) {
        cfg.byzantine = vec![(usize::from(*position % 4), strategy)];
    }
    cfg.gst = 1_000 * (1 + u64::from(network & 0b11));
    cfg.drop = 50 * u64::from(network >> 2 & 0b111);
    cfg.duplicate = 50 * u64::from(network >> 5);
    cfg.splits = split(*partition, cfg.gst).into_iter().collect();
    cfg.choices = Some(Arc::from(choices));
    match run(&cfg) {
        Ok(report) => {
            if report.decided.len() as u64 == HEIGHTS {
                canary("consensus_sim:decided");
            }
        }
        Err(violation) => panic!("{violation}"),
    }
}
