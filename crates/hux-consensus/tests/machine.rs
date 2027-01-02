//! **G6 · S3** — the Tendermint core, one test per rule of Algorithm 1
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) S3, D1, D9, D22;
//! [ADR-0026](../../../docs/adr/0026-g6-consensus-foundations.md) §1, §4).
//!
//! Each test is named after the line of Buchman, Kwon and Milosevic's Algorithm 1 it checks.
//! The fixture has `n = 4` (`f = 1`, quorum 3) at height 1, where round `r`'s leader is position
//! `(1 + r) mod 4`: rounds 0, 1, 2 and 3 are led by positions 1, 2, 3 and 0. Most tests take
//! position 0's view, which leads none of rounds 0 to 2.
//!
//! Beyond the rules: the round skip on `f + 1` from a higher round (line 55, D22's form), `nil`
//! handling, the zero-id refusal, the lock restored from the signer's votes, the retention bound
//! and double-sign evidence.

mod common;

use common::*;
use hux_consensus::{
    Core, CoreError, EVIDENCE_CAP, Ignored, Input, Output, QcRefusal, Step, VoteRequest,
    verify_proposal, verify_qc,
};
use hux_types::consensus::{Evidence, ValidatorId, VotePhase};

const H: u64 = 1;

/// Position 0's core at height 1, locked on `block` at `round` (it prevoted and precommitted it
/// there), and moved on to round `at` by precommit timeouts.
fn locked(block: hux_types::consensus::BlockId, round: u32, at: u32) -> Core {
    let (mut core, _) = resumed(0, H, &[(round, PREVOTE, block), (round, PRECOMMIT, block)]);
    for r in round..at {
        core.handle(timeout(H, r, Step::Precommit)).unwrap();
    }
    assert_eq!((core.round(), core.lock()), (at, Some((round, block))));
    core
}

// ── Lines 11–21: StartRound ────────────────────────────────────────────────────────────────────

#[test]
fn line_18_a_validator_that_does_not_lead_schedules_timeout_propose() {
    let (core, out) = core(0, H);
    assert_eq!(out, vec![schedule(H, 0, Step::Propose)]);
    assert_eq!((core.round(), core.step()), (0, Step::Propose));
}

#[test]
fn line_15_the_leader_asks_for_a_value_and_line_16_proposes_it() {
    let (mut core, out) = core(1, H);
    // D22: the proposer schedules timeoutPropose too.
    assert_eq!(
        out,
        vec![
            Output::GetValue {
                height: H,
                round: 0
            },
            schedule(H, 0, Step::Propose)
        ]
    );
    let out = core
        .handle(Input::Value {
            round: 0,
            block_id: A,
        })
        .unwrap();
    assert_eq!(
        out,
        vec![Output::Propose {
            vote: VoteRequest {
                height: H,
                round: 0,
                phase: VotePhase::PrePrepare,
                block_id: A
            },
            valid_round: None,
            proof: None,
        }]
    );
    assert_eq!(
        core.handle(Input::Value {
            round: 0,
            block_id: B
        }),
        Err(Ignored::UnrequestedValue),
        "one value per round"
    );
}

#[test]
fn line_16_a_value_after_timeout_propose_is_too_late() {
    let (mut core, _) = core(1, H);
    feed(&mut core, [timeout(H, 0, Step::Propose)]);
    assert_eq!(core.own_vote(0, PREVOTE), Some(NIL));
    assert_eq!(
        core.handle(Input::Value {
            round: 0,
            block_id: A
        }),
        Err(Ignored::UnrequestedValue)
    );
    assert_eq!(core.own_vote(0, VotePhase::PrePrepare), None);
}

#[test]
fn line_16_a_value_is_for_the_round_it_was_asked_for() {
    let (mut core, _) = core(1, H);
    assert_eq!(
        core.handle(Input::Value {
            round: 1,
            block_id: A
        }),
        Err(Ignored::UnrequestedValue)
    );
}

#[test]
fn line_13_the_leader_re_proposes_its_valid_value_with_the_proof_of_lock() {
    // Position 2 leads round 1. At round 0 it sees a polka for B, so B is its valid value.
    let (mut core, _) = core(2, H);
    feed(&mut core, [propose(H, 0, B, None), verdict(B, true)]);
    let out = feed(&mut core, [0, 1, 2].map(|i| vote(i, H, 0, PREVOTE, B)));
    assert!(out.contains(&ask(H, 0, PRECOMMIT, B)));
    assert_eq!(core.valid(), Some((0, B)));

    let out = core.handle(timeout(H, 0, Step::Precommit)).unwrap();
    let Some(Output::Propose {
        vote,
        valid_round,
        proof: Some(proof),
    }) = out.first().cloned()
    else {
        panic!("no re-proposal: {out:?}");
    };
    assert_eq!(
        (vote.round, vote.phase, vote.block_id, valid_round),
        (1, VotePhase::PrePrepare, B, Some(0))
    );
    // The proof is a real proof-of-lock: a quorum of round-0 prevotes for B.
    let proof = verify_qc(&set(), proof, PREVOTE).unwrap();
    assert_eq!((proof.qc().round, proof.block_id()), (0, B));
}

// ── Lines 22–33: the proposal, in the propose step ──────────────────────────────────────────────

#[test]
fn line_22_a_proposal_is_checked_by_the_ledger_before_any_prevote() {
    let (mut core, _) = core(0, H);
    assert_eq!(
        core.handle(propose(H, 0, A, None)).unwrap(),
        vec![Output::Validate(A)]
    );
    assert_eq!(core.step(), Step::Propose, "no prevote before the verdict");
}

#[test]
fn line_24_a_valid_fresh_proposal_is_prevoted() {
    let (mut core, _) = core(0, H);
    let out = feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    assert_eq!(out, vec![Output::Validate(A), ask(H, 0, PREVOTE, A)]);
    assert_eq!(core.step(), Step::Prevote);
}

#[test]
fn line_26_an_invalid_proposal_is_prevoted_nil() {
    let (mut core, _) = core(0, H);
    let out = feed(&mut core, [propose(H, 0, A, None), verdict(A, false)]);
    assert_eq!(out.last(), Some(&ask(H, 0, PREVOTE, NIL)));
}

#[test]
fn line_26_a_locked_validator_prevotes_nil_for_another_fresh_value() {
    let mut core = locked(A, 0, 1);
    let out = feed(&mut core, [propose(H, 1, B, None), verdict(B, true)]);
    assert_eq!(out.last(), Some(&ask(H, 1, PREVOTE, NIL)));
}

#[test]
fn line_24_a_locked_validator_prevotes_its_locked_value() {
    let mut core = locked(A, 0, 1);
    let out = feed(&mut core, [propose(H, 1, A, None), verdict(A, true)]);
    assert_eq!(out.last(), Some(&ask(H, 1, PREVOTE, A)));
}

#[test]
fn line_30_a_re_proposal_locked_at_or_after_our_lock_is_prevoted() {
    // Locked on A at round 0; B is re-proposed at round 2 with a polka from round 1.
    let mut core = locked(A, 0, 2);
    let out = feed(&mut core, [propose(H, 2, B, Some(1)), verdict(B, true)]);
    assert_eq!(out.last(), Some(&ask(H, 2, PREVOTE, B)));
}

#[test]
fn line_30_a_re_proposal_locked_in_our_lock_round_is_prevoted() {
    // Line 29's bound is `lockedRound ≤ vr`, inclusive. Locked on A at round 1 while a quorum
    // of others prevoted B at round 1 takes more than f faults, but the rule is transcribed as
    // written: B, re-proposed at round 2 with that round-1 polka, is prevoted.
    let mut core = locked(A, 1, 2);
    let proof = certificate(&[1, 2, 3], H, 1, PREVOTE, B);
    let leader_vote = signed(leader(H, 2), H, 2, VotePhase::PrePrepare, B);
    let proposal = verify_proposal(&set(), leader_vote, Some(1), Some(proof)).unwrap();
    let out = feed(&mut core, [Input::Proposal(proposal), verdict(B, true)]);
    assert_eq!(out.last(), Some(&ask(H, 2, PREVOTE, B)));
}

#[test]
fn line_32_a_re_proposal_from_before_our_lock_is_prevoted_nil() {
    // Locked on A at round 1; B is re-proposed with a polka from round 0, before the lock.
    let mut core = locked(A, 1, 2);
    let out = feed(&mut core, [propose(H, 2, B, Some(0)), verdict(B, true)]);
    assert_eq!(out.last(), Some(&ask(H, 2, PREVOTE, NIL)));
}

#[test]
fn line_30_a_re_proposal_of_our_locked_value_is_prevoted_whatever_its_round() {
    let mut core = locked(A, 1, 2);
    let out = feed(&mut core, [propose(H, 2, A, Some(0)), verdict(A, true)]);
    assert_eq!(out.last(), Some(&ask(H, 2, PREVOTE, A)));
}

#[test]
fn line_32_an_invalid_re_proposal_is_prevoted_nil() {
    let mut core = locked(A, 0, 2);
    let out = feed(&mut core, [propose(H, 2, B, Some(1)), verdict(B, false)]);
    assert_eq!(out.last(), Some(&ask(H, 2, PREVOTE, NIL)));
}

#[test]
fn line_28_a_stripped_proof_of_lock_is_restored_by_a_later_copy() {
    // `vr` is outside the signed bytes: a relayer can strip it, turning the re-proposal into a
    // fresh one that our lock refuses. The real copy, arriving later, replaces it.
    let mut core = locked(A, 0, 2);
    let leader_vote = signed(leader(H, 2), H, 2, VotePhase::PrePrepare, B);
    let stripped = verify_proposal(&set(), leader_vote, None, None).unwrap();
    assert_eq!(
        core.handle(Input::Proposal(stripped)).unwrap(),
        vec![Output::Validate(B)]
    );
    assert_eq!(core.handle(propose(H, 2, B, Some(1))).unwrap(), vec![]);
    let out = core.handle(verdict(B, true)).unwrap();
    assert_eq!(out, vec![ask(H, 2, PREVOTE, B)]);
}

// ── Lines 34–48: the prevote and precommit steps ───────────────────────────────────────────────

#[test]
fn line_34_a_quorum_of_any_prevotes_schedules_timeout_prevote_once() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [timeout(H, 0, Step::Propose)]);
    let out = feed(
        &mut core,
        [
            vote(0, H, 0, PREVOTE, NIL),
            vote(1, H, 0, PREVOTE, A),
            vote(2, H, 0, PREVOTE, B),
        ],
    );
    assert_eq!(out, vec![schedule(H, 0, Step::Prevote)]);
    assert_eq!(feed(&mut core, [vote(3, H, 0, PREVOTE, A)]), vec![]);
}

#[test]
fn line_36_a_polka_for_the_valid_proposal_locks_and_precommits_it() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    let out = feed(&mut core, [0, 1].map(|i| vote(i, H, 0, PREVOTE, A)));
    assert!(
        !out.contains(&ask(H, 0, PRECOMMIT, A)),
        "2f prevotes are not a polka"
    );
    assert_eq!(core.lock(), None);
    let out = feed(&mut core, [vote(2, H, 0, PREVOTE, A)]);
    assert!(out.contains(&ask(H, 0, PRECOMMIT, A)), "{out:?}");
    assert_eq!(core.step(), Step::Precommit);
    assert_eq!(core.lock(), Some((0, A)));
    assert_eq!(core.valid(), Some((0, A)));
}

#[test]
fn line_36_needs_the_block_valid() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [propose(H, 0, A, None)]);
    // Others prevote A; position 0, waiting for the verdict, has not prevoted.
    let out = feed(&mut core, [1, 2, 3].map(|i| vote(i, H, 0, PREVOTE, A)));
    assert!(!out.contains(&ask(H, 0, PRECOMMIT, A)), "no verdict yet");
    feed(&mut core, [timeout(H, 0, Step::Propose)]);
    let out = core.handle(verdict(A, false)).unwrap();
    assert!(!out.contains(&ask(H, 0, PRECOMMIT, A)), "an invalid block");
    assert_eq!(core.lock(), None);
}

#[test]
fn line_42_a_polka_known_only_after_precommitting_sets_only_the_valid_value() {
    let (mut core, _) = core(0, H);
    // A polka for A, while A is not yet judged: position 0 prevotes nil on timeout and then
    // precommits nil on timeout.
    feed(
        &mut core,
        [propose(H, 0, A, None), timeout(H, 0, Step::Propose)],
    );
    feed(&mut core, [1, 2, 3].map(|i| vote(i, H, 0, PREVOTE, A)));
    feed(&mut core, [timeout(H, 0, Step::Prevote)]);
    assert_eq!(core.step(), Step::Precommit);
    // The verdict completes line 36's condition in the precommit step: A becomes the valid
    // value, to be kept, but there is no second precommit and no lock.
    let out = core.handle(verdict(A, true)).unwrap();
    assert!(
        matches!(&out[..], [Output::KeepValid(proof)] if (proof.round, proof.block_id) == (0, A)),
        "{out:?}"
    );
    assert_eq!(core.valid(), Some((0, A)));
    assert_eq!(core.lock(), None);
    assert_eq!(core.own_vote(0, PRECOMMIT), Some(NIL));
}

#[test]
fn line_44_a_quorum_of_nil_prevotes_precommits_nil() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [timeout(H, 0, Step::Propose)]);
    let out = feed(&mut core, [0, 1, 2].map(|i| vote(i, H, 0, PREVOTE, NIL)));
    assert!(out.contains(&ask(H, 0, PRECOMMIT, NIL)), "{out:?}");
    assert_eq!((core.step(), core.lock()), (Step::Precommit, None));
}

#[test]
fn line_47_a_quorum_of_any_precommits_schedules_timeout_precommit_once() {
    let (mut core, _) = core(0, H);
    let out = feed(
        &mut core,
        [
            vote(1, H, 0, PRECOMMIT, A),
            vote(2, H, 0, PRECOMMIT, NIL),
            vote(3, H, 0, PRECOMMIT, B),
        ],
    );
    assert_eq!(out, vec![schedule(H, 0, Step::Precommit)]);
    assert_eq!(feed(&mut core, [vote(0, H, 0, PRECOMMIT, NIL)]), vec![]);
}

// ── Lines 49–54: the decision ──────────────────────────────────────────────────────────────────

#[test]
fn line_49_a_valid_proposal_and_a_quorum_of_precommits_decide() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    let out = feed(&mut core, [1, 2, 3].map(|i| vote(i, H, 0, PRECOMMIT, A)));
    let Some(Output::Decide(decision)) = out.last().cloned() else {
        panic!("no decision: {out:?}");
    };
    assert_eq!(
        (decision.height, decision.round, decision.block_id),
        (H, 0, A)
    );
    // The certificate the next block carries verifies on its own.
    let commit = verify_qc(&set(), decision.commit, PRECOMMIT).unwrap();
    assert_eq!(commit.qc().signers(), &[v(1), v(2), v(3)]);
    assert_eq!(core.decision().map(|d| d.block_id), Some(A));
    // Line 51: the height is over; this core takes no more input.
    assert_eq!(
        core.handle(vote(0, H, 0, PRECOMMIT, A)),
        Err(Ignored::Decided)
    );
}

#[test]
fn line_49_decides_on_an_earlier_round_too() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [timeout(H, 0, Step::Precommit)]);
    assert_eq!(core.round(), 1);
    feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    let out = feed(&mut core, [1, 2, 3].map(|i| vote(i, H, 0, PRECOMMIT, A)));
    assert!(
        matches!(out.last(), Some(Output::Decide(d)) if d.round == 0 && d.block_id == A),
        "{out:?}"
    );
}

#[test]
fn line_49_needs_the_proposal_and_a_valid_block() {
    let (mut core, _) = core(0, H);
    let out = feed(&mut core, [1, 2, 3].map(|i| vote(i, H, 0, PRECOMMIT, A)));
    assert!(
        !out.iter().any(|o| matches!(o, Output::Decide(_))),
        "no proposal"
    );
    feed(&mut core, [propose(H, 0, A, None)]);
    assert!(core.decision().is_none(), "no verdict");
    feed(&mut core, [verdict(A, false)]);
    assert!(
        core.decision().is_none(),
        "an invalid block is never decided"
    );
}

#[test]
fn line_49_needs_a_quorum_of_precommits_for_that_block() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    feed(
        &mut core,
        [
            vote(1, H, 0, PRECOMMIT, A),
            vote(2, H, 0, PRECOMMIT, A),
            vote(3, H, 0, PRECOMMIT, NIL),
        ],
    );
    assert!(core.decision().is_none());
}

// ── Line 55: the round skip ────────────────────────────────────────────────────────────────────

#[test]
fn line_55_f_plus_one_messages_from_a_higher_round_skip_to_it() {
    let (mut core, _) = core(0, H);
    assert_eq!(feed(&mut core, [vote(1, H, 3, PREVOTE, NIL)]), vec![]);
    assert_eq!(core.round(), 0, "f messages could all be Byzantine");
    let out = feed(&mut core, [vote(2, H, 3, PRECOMMIT, NIL)]);
    assert_eq!(core.round(), 3);
    // Position 0 leads round 3.
    assert_eq!(
        out,
        vec![
            Output::GetValue {
                height: H,
                round: 3
            },
            schedule(H, 3, Step::Propose)
        ]
    );
}

#[test]
fn line_55_a_proposal_counts_as_a_message_of_its_round() {
    let (mut core, _) = core(0, H);
    feed(
        &mut core,
        [propose(H, 2, A, None), vote(1, H, 2, PREVOTE, NIL)],
    );
    assert_eq!(core.round(), 2);
}

#[test]
fn line_55_skips_to_the_f_plus_first_highest_round_seen() {
    let (mut core, _) = core(0, H);
    feed(
        &mut core,
        [vote(1, H, 9, PREVOTE, NIL), vote(2, H, 5, PREVOTE, NIL)],
    );
    assert_eq!(
        core.round(),
        5,
        "one honest validator is surely at 5, none surely at 9"
    );
}

#[test]
fn a_voter_keeps_only_its_highest_future_round() {
    let (mut core, _) = core(0, H);
    feed(
        &mut core,
        [vote(1, H, 5, PREVOTE, NIL), vote(1, H, 7, PREVOTE, NIL)],
    );
    assert_eq!(
        core.handle(vote(1, H, 6, PREVOTE, NIL)),
        Err(Ignored::Stale)
    );
    assert_eq!(
        core.handle(vote(1, H, 5, PRECOMMIT, NIL)),
        Err(Ignored::Stale)
    );
    // Its round-5 prevote was dropped when it moved to 7: a second voter at 5 skips there, and
    // round 5 then holds only that voter's prevote.
    feed(&mut core, [vote(2, H, 5, PREVOTE, NIL)]);
    assert_eq!(core.round(), 5);
    feed(&mut core, [timeout(H, 5, Step::Propose)]);
    let out = feed(&mut core, [vote(0, H, 5, PREVOTE, NIL)]);
    assert_eq!(out, vec![], "two nil prevotes at round 5, not three");
}

// ── Lines 57–65: timeouts ──────────────────────────────────────────────────────────────────────

#[test]
fn line_57_timeout_propose_prevotes_nil() {
    let (mut core, _) = core(0, H);
    let out = core.handle(timeout(H, 0, Step::Propose)).unwrap();
    assert_eq!(out, vec![ask(H, 0, PREVOTE, NIL)]);
    assert_eq!(core.step(), Step::Prevote);
    assert_eq!(
        core.handle(timeout(H, 0, Step::Propose)),
        Err(Ignored::StaleTimeout),
        "only in the propose step"
    );
}

#[test]
fn line_61_timeout_prevote_precommits_nil() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [timeout(H, 0, Step::Propose)]);
    let out = core.handle(timeout(H, 0, Step::Prevote)).unwrap();
    assert_eq!(out, vec![ask(H, 0, PRECOMMIT, NIL)]);
    assert_eq!(core.step(), Step::Precommit);
}

#[test]
fn line_61_timeout_prevote_acts_only_in_the_prevote_step() {
    let (mut core, _) = core(0, H);
    assert_eq!(
        core.handle(timeout(H, 0, Step::Prevote)),
        Err(Ignored::StaleTimeout)
    );
}

#[test]
fn line_65_timeout_precommit_starts_the_next_round_from_any_step() {
    let (mut core, _) = core(0, H);
    let out = core.handle(timeout(H, 0, Step::Precommit)).unwrap();
    assert_eq!(out, vec![schedule(H, 1, Step::Propose)]);
    assert_eq!((core.round(), core.step()), (1, Step::Propose));
    assert_eq!(
        core.handle(timeout(H, 0, Step::Precommit)),
        Err(Ignored::StaleTimeout),
        "a left round's timeout"
    );
}

// ── nil, the zero id, and what is ignored ──────────────────────────────────────────────────────

#[test]
fn a_value_is_never_nil() {
    let (mut core, _) = core(1, H);
    assert_eq!(
        core.handle(Input::Value {
            round: 0,
            block_id: NIL
        }),
        Err(Ignored::NilValue)
    );
}

#[test]
fn a_nil_prevote_is_never_a_polka_and_a_nil_precommit_never_decides() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    feed(&mut core, [1, 2, 3].map(|i| vote(i, H, 0, PRECOMMIT, NIL)));
    assert!(core.decision().is_none());
    assert_eq!(core.lock(), None);
}

#[test]
fn inputs_that_change_nothing_say_why() {
    let (mut core, _) = core(0, H);
    assert_eq!(
        core.handle(vote(1, H + 1, 0, PREVOTE, A)),
        Err(Ignored::OtherHeight {
            height: H + 1,
            current: H
        })
    );
    assert_eq!(
        core.handle(Input::Vote(verified(1, H, 0, VotePhase::PrePrepare, A))),
        Err(Ignored::ProposalAsVote)
    );
    feed(&mut core, [vote(1, H, 0, PREVOTE, A)]);
    assert_eq!(
        core.handle(vote(1, H, 0, PREVOTE, A)),
        Err(Ignored::Duplicate)
    );
    assert_eq!(
        core.handle(verdict(B, true)),
        Err(Ignored::UnrequestedVerdict)
    );
    feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    assert_eq!(core.handle(verdict(A, false)), Err(Ignored::AlreadyJudged));
    assert_eq!(core.handle(propose(H, 0, A, None)), Err(Ignored::Duplicate));
    assert_eq!(
        core.handle(Input::Value {
            round: 0,
            block_id: A
        }),
        Err(Ignored::UnrequestedValue),
        "position 0 does not lead round 0"
    );
}

// ── Evidence ───────────────────────────────────────────────────────────────────────────────────

/// D30 changed this test: a voter's first conflicting vote was dropped ("never counted"); it is
/// now counted for the block it names, and only a later one is dropped.
#[test]
fn a_double_vote_is_reported_once_and_its_first_conflict_counted() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [timeout(H, 0, Step::Propose)]);
    feed(&mut core, [vote(1, H, 0, PREVOTE, A)]);
    let out = feed(&mut core, [vote(1, H, 0, PREVOTE, NIL)]);
    let [Output::Evidence(Evidence::DoubleSign(double))] = out.as_slice() else {
        panic!("no evidence: {out:?}");
    };
    assert_eq!((double.voter(), double.round()), (v(1), 0));
    assert_eq!(
        core.handle(vote(1, H, 0, PREVOTE, B)),
        Err(Ignored::ReportedConflict),
        "reported once per slot, and a third message is dropped"
    );
    assert_eq!(
        core.handle(vote(1, H, 0, PREVOTE, NIL)),
        Err(Ignored::Duplicate),
        "the kept conflict, seen again"
    );
    // Position 1 voted twice but is one voter: with position 2, two voters prevoted something,
    // short of the quorum that schedules timeoutPrevote (line 34).
    assert_eq!(feed(&mut core, [vote(2, H, 0, PREVOTE, NIL)]), vec![]);
    // Position 1's nil is counted: with position 3, three nil prevotes are a quorum for nil.
    let out = feed(&mut core, [vote(3, H, 0, PREVOTE, NIL)]);
    assert!(out.contains(&ask(H, 0, PRECOMMIT, NIL)), "{out:?}");
    assert_eq!(core.step(), Step::Precommit);
}

/// D32: a voter that signs two ways at ever more rounds is reported [`EVIDENCE_CAP`] times in a
/// height, not once for each, and its votes are still counted as D30 says.
#[test]
fn d32_one_voter_is_reported_a_bounded_number_of_times() {
    let (mut core, _) = core(0, H);
    let rounds = u32::try_from(EVIDENCE_CAP).unwrap() + 4;
    let reported: Vec<bool> = (1..=rounds)
        .map(|r| {
            feed(
                &mut core,
                [vote(1, H, r, PREVOTE, A), vote(1, H, r, PREVOTE, B)],
            )
            .iter()
            .any(|o| matches!(o, Output::Evidence(_)))
        })
        .collect();
    let (within, past) = reported.split_at(EVIDENCE_CAP);
    assert!(within.iter().all(|r| *r), "{reported:?}");
    assert!(past.iter().all(|r| !r), "{reported:?}");
    assert_eq!(
        core.voters(rounds, PREVOTE),
        vec![(v(1), A), (v(1), B)],
        "both votes are kept past the cap"
    );
    // Another voter's count is its own.
    let out = feed(
        &mut core,
        [vote(2, H, 0, PREVOTE, A), vote(2, H, 0, PREVOTE, B)],
    );
    assert!(matches!(out.as_slice(), [Output::Evidence(_)]), "{out:?}");
}

// ── A round is validated once it is reached (G7 D32) ───────────────────────────────────────────

/// The blocks the core asked the ledger about among `outputs`.
fn validated(outputs: &[Output]) -> Vec<hux_types::consensus::BlockId> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::Validate(block) => Some(*block),
            _ => None,
        })
        .collect()
}

/// D32: one validator can propose at every round it leads, all at once. None of its blocks is
/// fetched or executed while the core is below their rounds.
#[test]
fn d32_proposals_for_rounds_not_reached_are_not_validated() {
    let (mut core, _) = core(0, H);
    // Every fourth round has the same leader.
    for (k, block) in [A, B, C, A, B].into_iter().enumerate() {
        let round = 1 + 4 * u32::try_from(k).unwrap();
        let out = feed(&mut core, [propose(H, round, block, None)]);
        assert_eq!(validated(&out), vec![], "round {round}");
        assert!(core.holds_proposal(block), "the newest is kept");
        assert_eq!(core.round(), 0);
    }
    assert!(!core.holds_proposal(C), "round 9's was replaced");
}

/// D32: once the core gets to a round, by a timeout or by a skip, it asks about the proposals
/// that were waiting there, each block once.
#[test]
fn d32_a_waiting_proposal_is_validated_when_its_round_is_reached() {
    // By timeoutPrecommit, from round 0 to round 1.
    let (mut first, _) = core(0, H);
    assert_eq!(
        validated(&feed(&mut first, [propose(H, 1, A, None)])),
        vec![]
    );
    let out = feed(&mut first, [timeout(H, 0, Step::Precommit)]);
    assert_eq!((first.round(), validated(&out)), (1, vec![A]));
    let out = feed(&mut first, [verdict(A, true)]);
    assert!(out.contains(&ask(H, 1, PREVOTE, A)), "{out:?}");

    // By a skip to round 1, then to round 2, whose leader proposes two blocks: both are kept, as
    // line 49 may decide either (D30), so both are asked about.
    let (mut second, _) = core(0, H);
    let out = feed(
        &mut second,
        [propose(H, 1, A, None), propose(H, 2, B, None)],
    );
    // f + 1 validators are ahead, the (f + 1)-th highest at round 1.
    assert_eq!((second.round(), validated(&out)), (1, vec![A]));
    let out = feed(
        &mut second,
        [
            propose(H, 2, C, None),
            propose(H, 2, B, Some(0)),
            vote(leader(H, 1), H, 3, PREVOTE, NIL),
        ],
    );
    assert_eq!(
        (second.round(), validated(&out)),
        (2, vec![B, C]),
        "each once, the leader's first first"
    );
}

/// D32 costs no decision: a whole round's messages that arrive while the core is below it move
/// it there, and the block is then validated and decided.
#[test]
fn d32_a_round_decided_ahead_is_still_decided() {
    let (mut core, _) = core(0, H);
    let out = feed(&mut core, [propose(H, 1, A, None)]);
    assert_eq!(validated(&out), vec![]);
    let out = feed(&mut core, [1, 2, 3].map(|i| vote(i, H, 1, PRECOMMIT, A)));
    assert_eq!((core.round(), validated(&out)), (1, vec![A]));
    let out = feed(&mut core, [verdict(A, true)]);
    assert!(
        matches!(out.last(), Some(Output::Decide(d)) if (d.round, d.block_id) == (1, A)),
        "{out:?}"
    );
}

/// G6-T1's stall (D30): this node holds a two-faced voter's `nil` precommit first; another node
/// decided with that voter's precommit for the block. Counted, the conflict completes the same
/// quorum here.
#[test]
fn a_quorum_completed_by_an_equivocators_conflicting_precommit_decides() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    feed(&mut core, [vote(1, H, 0, PRECOMMIT, NIL)]);
    let out = feed(&mut core, [vote(1, H, 0, PRECOMMIT, A)]);
    assert!(
        matches!(out.first(), Some(Output::Evidence(_))),
        "the conflict is still evidence: {out:?}"
    );
    let out = feed(&mut core, [2, 3].map(|i| vote(i, H, 0, PRECOMMIT, A)));
    let Some(Output::Decide(decision)) = out.last().cloned() else {
        panic!("no decision: {out:?}");
    };
    assert_eq!(decision.block_id, A);
    let commit = verify_qc(&set(), decision.commit, PRECOMMIT).unwrap();
    assert_eq!(commit.qc().signers(), &[v(1), v(2), v(3)]);
}

/// D30 changed this test: a leader's second proposal was evidence only and never validated; it
/// is now kept for line 49, so the ledger is asked about it, while the prevote still follows the
/// first proposal.
#[test]
fn a_second_proposal_from_the_leader_is_evidence_and_can_be_decided() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [propose(H, 0, A, None)]);
    let out = feed(&mut core, [propose(H, 0, B, None)]);
    assert!(
        matches!(out.as_slice(), [Output::Validate(b), Output::Evidence(Evidence::DoubleSign(d))] if *b == B && d.phase() == VotePhase::PrePrepare),
        "{out:?}"
    );
    feed(&mut core, [verdict(A, true), verdict(B, true)]);
    assert_eq!(
        core.own_vote(0, PREVOTE),
        Some(A),
        "the first proposal is prevoted"
    );
    let out = feed(&mut core, [1, 2, 3].map(|i| vote(i, H, 0, PRECOMMIT, B)));
    assert!(
        matches!(out.last(), Some(Output::Decide(d)) if d.block_id == B),
        "{out:?}"
    );
}

// ── The lock and the signer's log (ADR-0026 §4) ────────────────────────────────────────────────

#[test]
fn the_lock_and_the_round_are_restored_from_the_signers_votes() {
    let (core, out) = resumed(
        0,
        H,
        &[
            (0, PREVOTE, NIL),
            (0, PRECOMMIT, NIL),
            (2, PREVOTE, A),
            (2, PRECOMMIT, A),
        ],
    );
    assert_eq!(out, vec![]);
    assert_eq!((core.round(), core.step()), (2, Step::Precommit));
    assert_eq!(core.lock(), Some((2, A)));
}

#[test]
fn the_lock_is_the_highest_non_nil_precommit() {
    // Locked on A at round 0, then on B at round 2 after a newer polka (line 36 relocks), with a
    // nil precommit between and a prevote after: the lock is B at round 2, not A, nor nil.
    let (core, _) = resumed(
        0,
        H,
        &[
            (0, PRECOMMIT, A),
            (1, PRECOMMIT, NIL),
            (2, PRECOMMIT, B),
            (3, PRECOMMIT, NIL),
            (4, PREVOTE, C),
        ],
    );
    assert_eq!((core.round(), core.step()), (4, Step::Prevote));
    assert_eq!(core.lock(), Some((2, B)));
}

#[test]
fn a_restarted_leader_does_not_propose_twice() {
    let (mut core, out) = resumed(1, H, &[(0, VotePhase::PrePrepare, A)]);
    assert_eq!(out, vec![schedule(H, 0, Step::Propose)]);
    assert_eq!(
        core.handle(Input::Value {
            round: 0,
            block_id: B
        }),
        Err(Ignored::UnrequestedValue)
    );
    // Its own proposal, re-delivered by the node, is prevoted as any other.
    let out = feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    assert_eq!(out.last(), Some(&ask(H, 0, PREVOTE, A)));
}

#[test]
fn a_restored_vote_counts_toward_a_quorum() {
    // Its nil prevote from before the crash counts with two more: a nil quorum, so it
    // precommits nil, and the same vote re-delivered by the node is a duplicate.
    let (mut core, _) = resumed(0, H, &[(0, PREVOTE, NIL)]);
    assert_eq!(
        core.handle(vote(0, H, 0, PREVOTE, NIL)),
        Err(Ignored::Duplicate)
    );
    let out = feed(
        &mut core,
        [vote(1, H, 0, PREVOTE, NIL), vote(2, H, 0, PREVOTE, NIL)],
    );
    assert!(out.contains(&ask(H, 0, PRECOMMIT, NIL)), "{out:?}");
}

#[test]
fn a_restored_vote_is_never_asked_for_again() {
    let (mut core, _) = resumed(0, H, &[(0, PREVOTE, NIL)]);
    assert_eq!(core.step(), Step::Prevote);
    // A proposal arriving now cannot re-run line 22: the core is past the propose step.
    let out = feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    assert_eq!(out, vec![Output::Validate(A)]);
}

#[test]
fn a_core_starts_only_for_a_member_with_its_own_consistent_votes() {
    let stranger = ValidatorId([0x11; 32]);
    assert_eq!(
        Core::new(set(), stranger, H, vec![], None).err(),
        Some(CoreError::NotMember(stranger))
    );
    assert_eq!(
        Core::new(set(), v(0), H, vec![signed(1, H, 0, PREVOTE, A)], None).err(),
        Some(CoreError::ForeignVote),
        "another validator's vote"
    );
    assert_eq!(
        Core::new(set(), v(0), H, vec![signed(0, H + 1, 0, PREVOTE, A)], None).err(),
        Some(CoreError::ForeignVote),
        "another height's vote"
    );
    assert_eq!(
        Core::new(
            set(),
            v(0),
            H,
            vec![signed(0, H, 0, PREVOTE, A), signed(0, H, 0, PREVOTE, B)],
            None
        )
        .err(),
        Some(CoreError::ConflictingVotes)
    );
}

// ── The valid value across a restart (G7 D29) ─────────────────────────────────────────────────

#[test]
fn the_valid_value_is_kept_before_the_precommit_that_locks_it() {
    let (mut core, _) = core(0, H);
    feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    let out = feed(&mut core, [0, 1, 2].map(|i| vote(i, H, 0, PREVOTE, A)));
    let keep = out
        .iter()
        .position(|o| {
            // A signature differs each time it is made, so the proof is checked, not compared.
            matches!(o, Output::KeepValid(proof)
                if (proof.height, proof.round, proof.block_id) == (H, 0, A)
                    && verify_qc(&set(), proof.clone(), PREVOTE).is_ok())
        })
        .expect("the proof is kept");
    let lock = out
        .iter()
        .position(|o| *o == ask(H, 0, PRECOMMIT, A))
        .expect("the block is locked");
    assert!(keep < lock, "{out:?}");
}

#[test]
fn a_restarted_leader_re_proposes_the_valid_value_it_kept() {
    // Position 2 leads round 1. It was locked on A at round 0 when it crashed.
    let proof = certificate(&[0, 1, 2], H, 0, PREVOTE, A);
    let votes = [(0, PREVOTE, A), (0, PRECOMMIT, A)];
    let (mut core, _) = resumed_with(2, H, &votes, Some(proof.clone()));
    assert_eq!((core.lock(), core.valid()), (Some((0, A)), Some((0, A))));
    let out = core.handle(timeout(H, 0, Step::Precommit)).unwrap();
    assert_eq!(
        out.first(),
        Some(&Output::Propose {
            vote: VoteRequest {
                height: H,
                round: 1,
                phase: VotePhase::PrePrepare,
                block_id: A
            },
            valid_round: Some(0),
            proof: Some(proof),
        })
    );
}

#[test]
fn a_valid_value_from_this_round_or_later_is_not_re_proposed() {
    // A crash between keeping the proof and signing anything at its round restarts the core
    // below it. Position 1 leads round 0: `vr = 2` there would be refused by everyone, so it
    // asks for a value. Position 2 leads round 1, and the proof is of round 1 itself.
    let proof = |round| Some(certificate(&[0, 1, 2], H, round, PREVOTE, A));
    let (_, out) = resumed_with(1, H, &[], proof(2));
    assert!(
        out.contains(&Output::GetValue {
            height: H,
            round: 0
        }),
        "{out:?}"
    );
    let (mut core, _) = resumed_with(2, H, &[(0, PREVOTE, NIL)], proof(1));
    let out = core.handle(timeout(H, 0, Step::Precommit)).unwrap();
    assert!(
        out.contains(&Output::GetValue {
            height: H,
            round: 1
        }),
        "{out:?}"
    );
}

#[test]
fn an_older_polka_does_not_replace_a_newer_valid_value() {
    let newer = certificate(&[0, 1, 2], H, 2, PREVOTE, B);
    let (mut core, _) = resumed_with(0, H, &[], Some(newer));
    feed(&mut core, [propose(H, 0, A, None), verdict(A, true)]);
    let out = feed(&mut core, [0, 1, 2].map(|i| vote(i, H, 0, PREVOTE, A)));
    // It still locks A, as line 36 says, and its newer proof stays.
    assert!(out.contains(&ask(H, 0, PRECOMMIT, A)), "{out:?}");
    assert!(
        !out.iter().any(|o| matches!(o, Output::KeepValid(_))),
        "{out:?}"
    );
    assert_eq!(core.valid(), Some((2, B)));
}

#[test]
fn a_kept_valid_value_is_verified_again() {
    let start = |proof| Core::new(set(), v(0), H, vec![], Some(proof)).err();
    assert_eq!(
        start(certificate(&[0, 1, 2], H + 1, 0, PREVOTE, A)),
        Some(CoreError::ForeignValidValue {
            height: H + 1,
            current: H
        })
    );
    assert_eq!(
        start(certificate(&[0, 1, 2], H, 0, PRECOMMIT, A)),
        Some(CoreError::RestoreValidValue(QcRefusal::WrongPhase {
            expected: PREVOTE,
            actual: PRECOMMIT
        }))
    );
    assert_eq!(
        start(certificate(&[0, 1], H, 0, PREVOTE, A)),
        Some(CoreError::RestoreValidValue(QcRefusal::ShortQuorum {
            signers: 2,
            quorum: 3
        }))
    );
}
