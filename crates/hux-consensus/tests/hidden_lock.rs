//! **G7 · S14** — a height still decides after its locked validators restart
//! ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D29, found by the self-review).
//!
//! A validator locks a block on seeing a quorum prevote it, and a round can end with only some
//! having seen that quorum. The locked ones refuse every other block, so the height decides only
//! once one of them leads and re-proposes the block **with** the prevotes that prove it. Until
//! D29 a restart kept the lock and lost the proof: the locked refused the others' blocks, had
//! nothing acceptable of their own, and the height never ended.
//!
//! Each case runs real cores over a perfect network: every message reaches everyone, and a
//! timeout fires only once nothing is left to deliver. Each is run with the locked validators
//! never stopped, then restarted, from the same point. Without the kept proof, the restarted runs
//! reach [`ROUNDS`] with no decision.

mod common;

use common::*;
use hux_consensus::{Core, Input, Output, Step, Timeout, verify_proposal};
use hux_types::consensus::BlockId;

const H: u64 = 1;
/// Rounds to try: every validator leads several times.
const ROUNDS: u32 = 20;
/// Round 0's leader at height 1.
const PROPOSER: usize = 1;

/// A fresh block: a different one for each proposer and round.
fn fresh(proposer: usize, round: u32) -> BlockId {
    let mut id = [0x0F; 32];
    id[0] = proposer as u8;
    id[1..5].copy_from_slice(&round.to_be_bytes());
    BlockId(id)
}

struct Net {
    /// The validators taking part, by position; the others are silent.
    cores: Vec<(usize, Core)>,
    /// Messages to deliver to everyone.
    messages: Vec<Input>,
    timers: Vec<(usize, Timeout)>,
    decided: Option<(u32, BlockId)>,
}

impl Net {
    fn new(cores: Vec<(usize, Core)>, messages: Vec<Input>) -> Net {
        // Whatever each had scheduled at its round is due.
        let timers = cores
            .iter()
            .flat_map(|(i, core)| {
                [Step::Propose, Step::Prevote, Step::Precommit].map(|step| {
                    let (height, round) = (H, core.round());
                    (
                        *i,
                        Timeout {
                            height,
                            round,
                            step,
                        },
                    )
                })
            })
            .collect();
        Net {
            cores,
            messages,
            timers,
            decided: None,
        }
    }

    /// Hands validator `at` (an index into `cores`) an input, and does its node's part.
    fn input(&mut self, at: usize, input: Input) {
        let (me, core) = &mut self.cores[at];
        let me = *me;
        // An input the core has no use for changes nothing.
        let mut work = core.handle(input).unwrap_or_default();
        while !work.is_empty() {
            let output = work.remove(0);
            let answer = match output {
                Output::GetValue { round, .. } => Some(Input::Value {
                    round,
                    block_id: fresh(me, round),
                }),
                Output::Validate(block) => Some(verdict(block, true)),
                Output::Vote(v) => {
                    self.messages
                        .push(vote(me, H, v.round, v.phase, v.block_id));
                    None
                }
                Output::Propose {
                    vote,
                    valid_round,
                    proof,
                } => {
                    let signed = signed(me, H, vote.round, vote.phase, vote.block_id);
                    let proposal = verify_proposal(&set(), signed, valid_round, proof).unwrap();
                    self.messages.push(Input::Proposal(proposal));
                    None
                }
                Output::Schedule(timeout) => {
                    self.timers.push((at, timeout));
                    None
                }
                Output::Decide(decision) => {
                    self.decided = Some((decision.round, decision.block_id));
                    None
                }
                Output::KeepValid(_) | Output::Evidence(_) | Output::Dropped(_) => None,
            };
            if let Some(answer) = answer {
                work.extend(self.cores[at].1.handle(answer).unwrap_or_default());
            }
        }
    }

    /// The round and block decided, or `None` if [`ROUNDS`] pass without a decision.
    fn run(mut self) -> Option<(u32, BlockId)> {
        while self.decided.is_none() {
            if !self.messages.is_empty() {
                for message in std::mem::take(&mut self.messages) {
                    for at in 0..self.cores.len() {
                        self.input(at, message.clone());
                    }
                }
                continue;
            }
            let (round, step) = self.timers.iter().map(|(_, t)| (t.round, t.step)).min()?;
            if round > ROUNDS {
                return None;
            }
            let (due, later) = std::mem::take(&mut self.timers)
                .into_iter()
                .partition(|(_, t)| (t.round, t.step) == (round, step));
            self.timers = later;
            let due: Vec<(usize, Timeout)> = due;
            for (at, timeout) in due {
                self.input(at, Input::Timeout(timeout));
            }
        }
        self.decided
    }
}

/// Position `i` at round 1, locked on A, which it saw `polka` prevote at round 0. If `restart`,
/// rebuilt from what its signer and its store held.
fn locked(i: usize, polka: [usize; 3], restart: bool) -> (usize, Core) {
    let mut core = core(i, H).0;
    feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    let out = feed(&mut core, polka.map(|p| vote(p, H, 0, PREVOTE, A)));
    let kept = out.into_iter().find_map(|output| match output {
        Output::KeepValid(proof) => Some(proof),
        _ => None,
    });
    feed(
        &mut core,
        [timeout(H, 0, Step::Precommit), timeout(H, 1, Step::Propose)],
    );
    if restart {
        let votes = [(0, PREVOTE, A), (0, PRECOMMIT, A), (1, PREVOTE, NIL)];
        core = resumed_with(i, H, &votes, kept).0;
    }
    assert_eq!((core.round(), core.lock()), (1, Some((0, A))));
    (i, core)
}

/// Position `i` at round 1, unlocked: it prevoted `prevote` at round 0 and saw no polka there.
fn unlocked(i: usize, prevote: BlockId) -> (usize, Core) {
    let votes = [
        (0, PREVOTE, prevote),
        (0, PRECOMMIT, NIL),
        (1, PREVOTE, NIL),
    ];
    (i, resumed(i, H, &votes).0)
}

/// Every honest validator's `nil` prevote at round 1, where each case begins.
fn nil_prevotes(honest: usize) -> impl Iterator<Item = Input> {
    (0..honest).map(|i| vote(i, H, 1, PREVOTE, NIL))
}

/// One faulty validator, position 3: it sent its round-0 prevote for A to position 0 alone, and
/// nothing since. Position 0 alone saw a polka; with position 3 silent, its vote is needed.
fn one_faulty(restart: bool) -> Option<(u32, BlockId)> {
    let cores = vec![
        locked(0, [0, 1, 3], restart),
        unlocked(1, A),
        unlocked(2, NIL),
    ];
    Net::new(cores, nil_prevotes(3).collect()).run()
}

/// Nobody faulty: two of four saw the polka before round 0 ended. Every round-0 message is
/// delivered again, which is more than a node re-sends.
fn none_faulty(restart: bool) -> Option<(u32, BlockId)> {
    let cores = vec![
        locked(0, [0, 1, 2], restart),
        locked(1, [0, 1, 2], restart),
        unlocked(2, A),
        unlocked(3, A),
    ];
    let mut messages = vec![propose(H, 0, A, None)];
    messages.extend((0..4).map(|i| vote(i, H, 0, PREVOTE, A)));
    messages.extend((0..2).map(|i| vote(i, H, 0, PRECOMMIT, A)));
    messages.extend(nil_prevotes(4));
    Net::new(cores, messages).run()
}

#[test]
fn a_height_decides_after_its_locked_validators_restart() {
    assert_eq!(leader(H, 0), PROPOSER);
    for (name, case) in [
        (
            "one faulty",
            one_faulty as fn(bool) -> Option<(u32, BlockId)>,
        ),
        ("none faulty", none_faulty),
    ] {
        let (round, block) = case(false).unwrap_or_else(|| panic!("{name}: no decision"));
        assert_eq!(block, A, "{name}: only the locked block can be decided");
        // The same decision, in the same round: a restart costs these runs nothing.
        assert_eq!(case(true), Some((round, block)), "{name}, restarted");
    }
}
