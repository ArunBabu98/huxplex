//! **G6-T4 in the message pipeline** — every consensus message is context-bound, and each of
//! D10's steps refuses by name ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! S5, D10, D24).
//!
//! > A `Prepare` replayed as a `Commit`, or into another height, round, network or epoch, is
//! > refused.
//!
//! | Replay or fault | Refusal | Test |
//! |---|---|---|
//! | a `Prepare` relabelled `Commit` | `BadSignature` | `g6_t4_a_prepare_replayed_as_a_commit_is_refused` |
//! | into another height, inside the window | `BadSignature` | `g6_t4_a_vote_replayed_into_another_height_is_refused` |
//! | into a height below the window | `OutsideWindow`, unverified | the same |
//! | above the window: a message its validator signed | `Ahead`, naming it, each time it comes | `above_the_window_only_a_signed_message_says_its_signer_is_ahead` |
//! | above the window: a forged or misaddressed one (G7 D30) | as inside it, never `Ahead` | the same |
//! | a height at the end of `u64` | by name, no overflow | `a_height_at_the_end_of_the_range_is_refused_by_name` |
//! | into another round | `BadSignature` | `g6_t4_a_vote_replayed_into_another_round_is_refused` |
//! | from another network | `BadSignature` | `g6_t4_a_vote_from_another_network_is_refused` |
//! | into another epoch | `BadSignature`, or `NoKeyForEpoch` past the last | `g6_t4_a_vote_replayed_into_another_epoch_is_refused` |
//! | a relabelled role, garbage, oversize | `Undecodable` | `undecodable_bytes_are_refused_first` |
//! | a non-member | `NotMember` | `a_non_member_is_refused` |
//! | a copy of what passed | `Duplicate`, before any signature work | `a_duplicate_is_dropped_before_signature_work` |
//! | a copy once the window has moved on | `OutsideWindow` | `the_duplicate_memory_moves_with_the_window` |
//! | a `PrePrepare` outside an envelope | `LoneProposal` | `a_pre_prepare_travels_only_in_an_envelope` |
//! | a proposal by another than the leader | `NotLeader` | `envelopes_are_checked_by_name` |
//! | a fresh block built by another | `WrongProposer` | the same |
//! | a bad proof-of-lock | `Proposal(…)` | the same |
//! | forged or future evidence | `Evidence(…)`, `OutsideWindow`, `NotMember` | `evidence_is_checked_by_its_signatures` |
//! | evidence for a slot held, or against a validator at the cap (G7 D32) | `Duplicate`, `EnoughEvidence` | `d32_evidence_is_taken_once_for_a_slot`, `d32_evidence_against_one_validator_is_capped` |
//! | causal-regression evidence: passes once, on its proposer's signature (G7 · S2) | `Duplicate`, `Evidence(PrePrepare(…))` | `a_causal_regression_passes_once_on_its_proposers_signature` |
//!
//! `WrongSuite` cannot be reached with today's registry: v1 has one `QuorumCert` suite, and a vote
//! under any other does not decode.

mod common;

use common::*;
use hux_consensus::{
    Checked, Core, EVIDENCE_CAP, EvidenceRefusal, Input, Memory, Output, Pipeline, ProposalRefusal,
    QcRefusal, Refusal,
};
use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_types::{
    codec::Codec,
    consensus::{
        BlockHeader, BlockId, CausalRegression, CausalStamp, ConsensusMessage, DoubleSign,
        Evidence, ProposalEnvelope, QuorumCertificate, ValidatorId, Vote, VotePhase,
    },
};

/// The node's height in most tests: inside epoch 0, with room for a window on both sides.
const H: u64 = 10;

fn pipeline() -> Pipeline {
    Pipeline::new(set())
}

fn bytes(vote: Vote) -> Vec<u8> {
    ConsensusMessage::Vote(vote).encode()
}

fn refused(pipeline: &mut Pipeline, current: u64, message: Vec<u8>) -> Refusal {
    match pipeline.check(current, &message) {
        Err(refusal) => refusal,
        Ok(checked) => panic!("accepted: {checked:?}"),
    }
}

/// A header for a block at height `h` proposed by position `proposer`.
fn header(h: u64, proposer: usize) -> BlockHeader {
    BlockHeader {
        suite: vote_suite(),
        height: h,
        shard_id: 0,
        parent: BlockId([0x44; 32]),
        state_root: [0x55; 32],
        tx_root: [0x66; 32],
        causal_stamp: CausalStamp::default(),
        proposer: v(proposer),
        timestamp: 1_791_331_200,
    }
}

/// The round leader's envelope for `header`, fresh or re-proposed with a proof by `signers`.
fn envelope(signer: usize, r: u32, header: BlockHeader, proof: Option<(u32, &[usize])>) -> Vec<u8> {
    let id = header.id();
    let h = header.height;
    let proof = proof.map(|(vr, signers)| (vr, certificate(signers, h, vr, PREVOTE, id)));
    ConsensusMessage::Proposal(
        ProposalEnvelope::new(
            signed(signer, h, r, VotePhase::PrePrepare, id),
            proof.as_ref().map(|(vr, _)| *vr),
            proof.map(|(_, qc)| qc),
            header,
        )
        .unwrap(),
    )
    .encode()
}

#[test]
fn every_kind_of_message_passes_when_it_is_right() {
    let mut p = pipeline();
    assert!(matches!(
        p.check(H, &bytes(signed(1, H, 0, PREVOTE, A))),
        Ok(Checked::Vote(_))
    ));
    let fresh = envelope(leader(H, 0), 0, header(H, leader(H, 0)), None);
    let Ok(Checked::Proposal {
        proposal,
        header: h,
    }) = p.check(H, &fresh)
    else {
        panic!("a fresh proposal was refused");
    };
    assert_eq!((proposal.block_id(), h.id()), (h.id(), proposal.block_id()));
    // A re-proposal keeps the header an earlier leader built.
    let again = envelope(
        leader(H, 2),
        2,
        header(H, leader(H, 0)),
        Some((1, &[0, 1, 2])),
    );
    assert!(matches!(p.check(H, &again), Ok(Checked::Proposal { .. })));
    let evidence = ConsensusMessage::Evidence(Evidence::DoubleSign(
        DoubleSign::new(signed(3, H, 0, PREVOTE, A), signed(3, H, 0, PREVOTE, B)).unwrap(),
    ));
    assert!(matches!(
        p.check(H, &evidence.encode()),
        Ok(Checked::Evidence(_))
    ));
}

#[test]
fn g6_t4_a_prepare_replayed_as_a_commit_is_refused() {
    let mut relabelled = signed(1, H, 0, PREVOTE, A);
    relabelled.phase = VotePhase::Commit;
    assert_eq!(
        refused(&mut pipeline(), H, bytes(relabelled)),
        Refusal::BadSignature { voter: v(1) }
    );
}

#[test]
fn g6_t4_a_vote_replayed_into_another_height_is_refused() {
    let mut p = pipeline();
    for height in [H - 1, H + 1] {
        let mut moved = signed(1, H, 0, PREVOTE, A);
        moved.height = height;
        assert_eq!(
            refused(&mut p, H, bytes(moved)),
            Refusal::BadSignature { voter: v(1) },
            "inside the window, at {height}"
        );
    }
    // The window is current − 1 ..= current + 1; below it nothing is verified at all. Above it,
    // see `above_the_window_only_a_signed_message_says_its_signer_is_ahead`.
    let mut below = signed(1, H, 0, PREVOTE, A);
    below.height = H - 2;
    for vote in [below, signed(1, H - 2, 0, PREVOTE, A)] {
        assert_eq!(
            refused(&mut p, H, bytes(vote)),
            Refusal::OutsideWindow {
                height: H - 2,
                current: H
            }
        );
    }
    for height in [H - 1, H + 1] {
        assert!(p.check(H, &bytes(signed(2, height, 0, PREVOTE, A))).is_ok());
    }
}

/// A node that takes a message for proof that it is behind stops to sync, so `Ahead` must mean
/// that a validator signed it (G7 · S14, D30).
#[test]
fn above_the_window_only_a_signed_message_says_its_signer_is_ahead() {
    let mut p = pipeline();
    let ahead = |voter, height| Refusal::Ahead {
        voter: v(voter),
        height,
        current: H,
    };
    for height in [H + 2, H + 3, EPOCH + 5] {
        // Anyone can write a member's name and a height; only the member can sign them.
        let mut forged = signed(1, H, 0, PREVOTE, A);
        forged.height = height;
        assert_eq!(
            refused(&mut p, H, bytes(forged)),
            Refusal::BadSignature { voter: v(1) }
        );
        let genuine = bytes(signed(1, height, 0, PREVOTE, A));
        assert_eq!(refused(&mut p, H, genuine.clone()), ahead(1, height));
        // Not remembered as let through: it says the same each time it comes...
        assert_eq!(refused(&mut p, H, genuine.clone()), ahead(1, height));
        // ...and is a vote like any other once the node is there.
        assert!(pipeline().check(height, &genuine).is_ok());
        assert!(p.check(height - 1, &genuine).is_ok());
    }
    // A proposal is held to the same: its leader's signature, its leader, its builder.
    let (height, l) = (H + 2, leader(H + 2, 0));
    let genuine = envelope(l, 0, header(height, l), None);
    assert_eq!(refused(&mut p, H, genuine), ahead(l, height));
    let other = (l + 1) % 4;
    assert!(matches!(
        refused(&mut p, H, envelope(other, 0, header(height, other), None)),
        Refusal::NotLeader { .. }
    ));
    assert_eq!(
        refused(&mut p, H, envelope(l, 0, header(height, other), None)),
        Refusal::WrongProposer { proposer: v(other) }
    );
    let id = header(height, l).id();
    let mut pre_prepare = signed(l, height, 0, VotePhase::PrePrepare, id);
    pre_prepare.sig = signed(other, height, 0, VotePhase::PrePrepare, id).sig;
    let forged = ProposalEnvelope::new(pre_prepare, None, None, header(height, l)).unwrap();
    assert_eq!(
        refused(&mut p, H, ConsensusMessage::Proposal(forged).encode()),
        Refusal::BadSignature { voter: v(l) }
    );
}

/// The height is the sender's word until its signature verifies, so no arithmetic on it may
/// overflow: `height + 1` would stop a debug build on one unsigned message.
#[test]
fn a_height_at_the_end_of_the_range_is_refused_by_name() {
    let mut p = pipeline();
    for current in [1, H] {
        let mut last = signed(1, H, 0, PREVOTE, A);
        last.height = u64::MAX;
        assert_eq!(
            refused(&mut p, current, bytes(last)),
            Refusal::NoKeyForEpoch {
                voter: v(1),
                epoch: u64::MAX / EPOCH
            }
        );
    }
    // At height 1 the window reaches down to genesis and no further.
    assert!(p.check(1, &bytes(signed(1, 0, 0, PREVOTE, A))).is_ok());
}

#[test]
fn g6_t4_a_vote_replayed_into_another_round_is_refused() {
    let mut moved = signed(1, H, 0, PREVOTE, A);
    moved.round = 1;
    assert_eq!(
        refused(&mut pipeline(), H, bytes(moved)),
        Refusal::BadSignature { voter: v(1) }
    );
}

#[test]
fn g6_t4_a_vote_from_another_network_is_refused() {
    let mainnet = signed_on(Network::Mainnet, 1, H, 0, PREVOTE, A);
    assert_eq!(
        refused(&mut pipeline(), H, bytes(mainnet)),
        Refusal::BadSignature { voter: v(1) }
    );
}

#[test]
fn g6_t4_a_vote_replayed_into_another_epoch_is_refused() {
    let mut p = pipeline();
    // Signed with the epoch-0 key, at a height of epoch 1: that epoch has its own key.
    let next = EPOCH + 5;
    let stale_key = signed_with(NET, 0, 1, next, 0, PREVOTE, A);
    assert_eq!(
        refused(&mut p, next, bytes(stale_key)),
        Refusal::BadSignature { voter: v(1) }
    );
    assert!(
        p.check(next, &bytes(signed(1, next, 0, PREVOTE, A)))
            .is_ok()
    );
    // Past the last registered epoch there is no key to check against.
    let beyond = EPOCHS * EPOCH;
    assert_eq!(
        refused(
            &mut p,
            beyond,
            bytes(signed_with(NET, 1, 1, beyond, 0, PREVOTE, A))
        ),
        Refusal::NoKeyForEpoch {
            voter: v(1),
            epoch: EPOCHS
        }
    );
}

#[test]
fn undecodable_bytes_are_refused_first() {
    let mut p = pipeline();
    // A vote whose descriptor names another role: the canonical decoder refuses it, so a role
    // relabel never reaches a signature check.
    let mut relabelled = signed(1, H, 0, PREVOTE, A);
    relabelled.suite = AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1);
    assert!(matches!(
        refused(&mut p, H, bytes(relabelled)),
        Refusal::Undecodable(_)
    ));
    for garbage in [vec![], vec![0], vec![2, 0xFF, 0xFF], vec![9; 64]] {
        assert!(matches!(
            refused(&mut p, H, garbage),
            Refusal::Undecodable(_)
        ));
    }
    let mut trailing = bytes(signed(1, H, 0, PREVOTE, A));
    trailing.push(0);
    assert!(matches!(
        refused(&mut p, H, trailing),
        Refusal::Undecodable(_)
    ));
}

#[test]
fn a_non_member_is_refused() {
    let outsider = Keypair::generate(SignatureSchemeId::Dilithium2, [0xEE; 32]).unwrap();
    let vote = Vote::sign(
        &outsider,
        vote_suite(),
        NET,
        H,
        0,
        PREVOTE,
        A,
        ValidatorId([0xEE; 32]),
    )
    .unwrap();
    assert_eq!(
        refused(&mut pipeline(), H, bytes(vote)),
        Refusal::NotMember(ValidatorId([0xEE; 32]))
    );
    // D10's order: membership before the window, so a stranger is named as one wherever it
    // claims to be.
    let far = Vote::sign(
        &outsider,
        vote_suite(),
        NET,
        H + 50,
        0,
        PREVOTE,
        A,
        ValidatorId([0xEE; 32]),
    )
    .unwrap();
    assert_eq!(
        refused(&mut pipeline(), H, bytes(far)),
        Refusal::NotMember(ValidatorId([0xEE; 32]))
    );
}

#[test]
fn the_duplicate_memory_moves_with_the_window() {
    let mut p = pipeline();
    let vote = signed(1, H, 0, PREVOTE, A);
    assert!(p.check(H, &bytes(vote.clone())).is_ok());
    // Once the node is past the window, the old vote is out of it, not a remembered duplicate:
    // the memory forgot it.
    assert_eq!(
        refused(&mut p, H + 5, bytes(vote)),
        Refusal::OutsideWindow {
            height: H,
            current: H + 5
        }
    );
}

#[test]
fn a_duplicate_is_dropped_before_signature_work() {
    let mut p = pipeline();
    let vote = signed(1, H, 0, PREVOTE, A);
    assert!(p.check(H, &bytes(vote.clone())).is_ok());
    assert_eq!(refused(&mut p, H, bytes(vote.clone())), Refusal::Duplicate);
    // A copy with a broken signature is dropped as a duplicate: no verification is spent on it.
    let mut broken = vote;
    broken.sig = signed(1, H, 0, PREVOTE, B).sig;
    assert_eq!(refused(&mut p, H, bytes(broken)), Refusal::Duplicate);
    // A conflicting vote is not a duplicate: it is verified and passed on, for the core to
    // report as evidence.
    assert!(matches!(
        p.check(H, &bytes(signed(1, H, 0, PREVOTE, B))),
        Ok(Checked::Vote(_))
    ));
    // A message that was refused is not remembered: a valid copy still passes.
    let mut forged = signed(2, H, 0, PREVOTE, A);
    forged.sig = signed(2, H, 0, PREVOTE, B).sig;
    assert!(refused(&mut p, H, bytes(forged)) == Refusal::BadSignature { voter: v(2) });
    assert!(p.check(H, &bytes(signed(2, H, 0, PREVOTE, A))).is_ok());
}

/// A message the node did not keep is forgotten, so a later copy is checked again instead of
/// refused as a duplicate (D38): what [`Pipeline::memory`] names is what [`Pipeline::check`]
/// remembered, for a vote, a fresh proposal, a re-proposal with its proof-of-lock, and evidence.
#[test]
fn d38_a_forgotten_message_is_checked_again() {
    let mut p = pipeline();
    let messages = [
        bytes(signed(1, H, 0, PREVOTE, A)),
        envelope(leader(H, 0), 0, header(H, leader(H, 0)), None),
        envelope(
            leader(H, 2),
            2,
            header(H, leader(H, 0)),
            Some((1, &[0, 1, 2])),
        ),
        ConsensusMessage::Evidence(Evidence::DoubleSign(
            DoubleSign::new(signed(3, H, 0, PREVOTE, A), signed(3, H, 0, PREVOTE, B)).unwrap(),
        ))
        .encode(),
    ];
    for message in messages {
        let checked = p.check(H, &message).expect("passes the first time");
        assert_eq!(refused(&mut p, H, message.clone()), Refusal::Duplicate);
        p.forget(Pipeline::memory(&checked));
        assert_eq!(
            p.check(H, &message).expect("checked again once forgotten"),
            checked
        );
        assert_eq!(
            refused(&mut p, H, message),
            Refusal::Duplicate,
            "remembered again"
        );
    }
}

/// A message through the pipeline and into the core, as the node gives it: what the pipeline
/// let through, and what the core's outputs were.
fn take(p: &mut Pipeline, core: &mut Core, message: &[u8]) -> (Checked, Vec<Output>) {
    let checked = p.check(H, message).expect("passes the first time");
    let input = match checked.clone() {
        Checked::Vote(vote) => Input::Vote(vote),
        Checked::Proposal { proposal, .. } => Input::Proposal(proposal),
        Checked::Evidence(_) => unreachable!("no evidence here"),
    };
    (checked, core.handle(input).expect("kept"))
}

/// What the core reported as let go among `outputs` (D41).
fn dropped(outputs: Vec<Output>) -> Vec<Memory> {
    outputs
        .into_iter()
        .filter_map(|o| match o {
            Output::Dropped(memories) => Some(memories),
            _ => None,
        })
        .flatten()
        .collect()
}

/// D41: what the core lets go is what the pipeline remembered. A leader's proposal and prevote
/// at a future round are kept; its prevote at a higher round replaces them, and the core reports
/// both as [`Output::Dropped`], each exactly as [`Pipeline::memory`] names the checked message.
/// Forgotten, copies of both are checked again; without D41 they were refused as duplicates for
/// good, though their round may need them. A proposal replacing its leader's lower future round
/// reports it too. The node is round 3's leader, so it is none of the others.
#[test]
fn d41_what_the_core_lets_go_is_checked_again() {
    let me = leader(H, 3);
    let core = || Core::new(set(), v(me), H, Vec::new(), None).unwrap().0;
    let (mut node, mut p) = (core(), pipeline());
    // X, round 1's leader: its round-1 proposal and prevote, above round 0, kept as X's one
    // future round.
    let x = leader(H, 1);
    let proposal = envelope(x, 1, header(H, x), None);
    let prevote = bytes(signed(x, H, 1, PREVOTE, header(H, x).id()));
    let (checked_proposal, out) = take(&mut p, &mut node, &proposal);
    assert!(dropped(out).is_empty());
    let (checked_prevote, out) = take(&mut p, &mut node, &prevote);
    assert!(dropped(out).is_empty());
    // X's round-2 prevote replaces its round 1: both let go, and reported as remembered.
    let (_, out) = take(&mut p, &mut node, &bytes(signed(x, H, 2, PREVOTE, NIL)));
    let gone = dropped(out);
    assert_eq!(
        gone,
        vec![
            Pipeline::memory(&checked_prevote),
            Pipeline::memory(&checked_proposal)
        ]
    );
    // Still remembered, they are refused; forgotten, they are checked again.
    for message in [&proposal, &prevote] {
        assert_eq!(refused(&mut p, H, message.clone()), Refusal::Duplicate);
    }
    for memory in gone {
        p.forget(memory);
    }
    assert_eq!(p.check(H, &proposal).unwrap(), checked_proposal);
    assert_eq!(p.check(H, &prevote).unwrap(), checked_prevote);

    // Y, round 2's leader: its round-1 prevote, then its round-2 proposal, which replaces it.
    let (mut node, mut p) = (core(), pipeline());
    let y = leader(H, 2);
    let (checked_prevote, _) = take(&mut p, &mut node, &bytes(signed(y, H, 1, PREVOTE, NIL)));
    let (_, out) = take(&mut p, &mut node, &envelope(y, 2, header(H, y), None));
    assert_eq!(dropped(out), vec![Pipeline::memory(&checked_prevote)]);
}

#[test]
fn a_pre_prepare_travels_only_in_an_envelope() {
    let lone = signed(leader(H, 0), H, 0, VotePhase::PrePrepare, A);
    assert_eq!(
        refused(&mut pipeline(), H, bytes(lone)),
        Refusal::LoneProposal
    );
}

#[test]
fn envelopes_are_checked_by_name() {
    let mut p = pipeline();
    let not_leader = (leader(H, 0) + 1) % N;
    assert_eq!(
        refused(
            &mut p,
            H,
            envelope(not_leader, 0, header(H, not_leader), None)
        ),
        Refusal::NotLeader {
            round: 0,
            signer: v(not_leader),
            leader: v(leader(H, 0)),
        }
    );
    // D1: a fresh block is built by its proposer.
    let other = (leader(H, 0) + 2) % N;
    assert_eq!(
        refused(&mut p, H, envelope(leader(H, 0), 0, header(H, other), None)),
        Refusal::WrongProposer { proposer: v(other) }
    );
    // The proof-of-lock: below the round, for the same block and height, a quorum of prevotes.
    assert_eq!(
        refused(
            &mut p,
            H,
            envelope(leader(H, 2), 2, header(H, 0), Some((2, &[0, 1, 2])))
        ),
        Refusal::Proposal(ProposalRefusal::ProofNotBelow {
            valid_round: 2,
            round: 2
        })
    );
    assert_eq!(
        refused(
            &mut p,
            H,
            envelope(leader(H, 2), 2, header(H, 0), Some((1, &[0, 1])))
        ),
        Refusal::Proposal(ProposalRefusal::Proof(QcRefusal::ShortQuorum {
            signers: 2,
            quorum: 3
        }))
    );
    let h = header(H, 0);
    let wrong_block =
        QuorumCertificate::from_votes(&[0, 1, 2].map(|i| signed(i, H, 1, PREVOTE, B))).unwrap();
    let mismatched = ConsensusMessage::Proposal(
        ProposalEnvelope::new(
            signed(leader(H, 2), H, 2, VotePhase::PrePrepare, h.id()),
            Some(1),
            Some(wrong_block),
            h,
        )
        .unwrap(),
    );
    assert_eq!(
        refused(&mut p, H, mismatched.encode()),
        Refusal::Proposal(ProposalRefusal::ProofMismatch)
    );
    // An envelope below the window is refused before the leader is even looked at.
    let other = (leader(H - 2, 0) + 1) % 4;
    assert_eq!(
        refused(&mut p, H, envelope(other, 0, header(H - 2, other), None)),
        Refusal::OutsideWindow {
            height: H - 2,
            current: H
        }
    );
}

#[test]
fn evidence_is_checked_by_its_signatures() {
    let mut p = pipeline();
    let double = |height| {
        ConsensusMessage::Evidence(Evidence::DoubleSign(
            DoubleSign::new(
                signed(3, height, 0, PREVOTE, A),
                signed(3, height, 0, PREVOTE, B),
            )
            .unwrap(),
        ))
        .encode()
    };
    // Any past height, up to current + 1.
    assert!(p.check(H, &double(0)).is_ok());
    assert!(p.check(H, &double(H + 1)).is_ok());
    assert_eq!(
        refused(&mut p, H, double(H + 2)),
        Refusal::OutsideWindow {
            height: H + 2,
            current: H
        }
    );
    // A forged vote in it.
    let mut forged = signed(3, H, 1, PREVOTE, A);
    forged.sig = signed(3, H, 1, PREVOTE, NIL).sig;
    let evidence = ConsensusMessage::Evidence(Evidence::DoubleSign(
        DoubleSign::new(forged, signed(3, H, 1, PREVOTE, B)).unwrap(),
    ));
    assert!(matches!(
        refused(&mut p, H, evidence.encode()),
        Refusal::Evidence(_)
    ));
    // Evidence against a stranger is refused by name, before any signature work.
    let outsider = Keypair::generate(SignatureSchemeId::Dilithium2, [0xEE; 32]).unwrap();
    let stranger = |block| {
        Vote::sign(
            &outsider,
            vote_suite(),
            NET,
            H,
            0,
            PREVOTE,
            block,
            ValidatorId([0xEE; 32]),
        )
        .unwrap()
    };
    let against_stranger = ConsensusMessage::Evidence(Evidence::DoubleSign(
        DoubleSign::new(stranger(A), stranger(B)).unwrap(),
    ));
    assert_eq!(
        refused(&mut p, H, against_stranger.encode()),
        Refusal::NotMember(ValidatorId([0xEE; 32]))
    );
}

/// Validator `i`'s double prevote at `(h, r)`, as evidence.
fn double_prevote(i: usize, h: u64, r: u32, blocks: [BlockId; 2]) -> Evidence {
    let [a, b] = blocks.map(|block| signed(i, h, r, PREVOTE, block));
    Evidence::DoubleSign(DoubleSign::new(a, b).unwrap())
}

/// D32: one piece of evidence for a slot is enough, whichever two blocks it names, and it stays
/// enough however far the height moves. Before, each new pair of blocks at one slot was verified
/// and passed on, and every slot was verified again once the window had moved past it.
#[test]
fn d32_evidence_is_taken_once_for_a_slot() {
    let mut p = pipeline();
    let message = |blocks| ConsensusMessage::Evidence(double_prevote(3, H, 0, blocks)).encode();
    assert!(p.check(H, &message([A, B])).is_ok());
    for current in [H, H + 50] {
        for blocks in [[A, B], [A, C], [B, NIL]] {
            assert_eq!(
                refused(&mut p, current, message(blocks)),
                Refusal::Duplicate
            );
        }
    }
    // The same round's other phase is another slot.
    let [a, b] = [A, B].map(|block| signed(3, H, 0, PRECOMMIT, block));
    let other = Evidence::DoubleSign(DoubleSign::new(a, b).unwrap());
    assert!(
        p.check(H, &ConsensusMessage::Evidence(other).encode())
            .is_ok()
    );
}

/// D32: a validator can sign against itself at every slot there is, so evidence against one is
/// taken [`EVIDENCE_CAP`] times and no more, however it came: from the network, found by the
/// node, or held by its store. The refusal comes before any signature work, and another
/// validator's count is its own.
#[test]
fn d32_evidence_against_one_validator_is_capped() {
    let mut p = pipeline();
    let message = |i, r| ConsensusMessage::Evidence(double_prevote(i, H, r, [A, B])).encode();
    let cap = u32::try_from(EVIDENCE_CAP).unwrap();
    // Half of them found by the node, half received.
    for r in 0..cap / 2 {
        assert!(p.hold_evidence(&double_prevote(3, H, r, [A, B])));
        assert!(
            !p.hold_evidence(&double_prevote(3, H, r, [A, C])),
            "held already"
        );
        assert_eq!(refused(&mut p, H, message(3, r)), Refusal::Duplicate);
    }
    for r in cap / 2..cap {
        assert!(p.check(H, &message(3, r)).is_ok(), "piece {r}");
    }
    let enough = Refusal::EnoughEvidence { offender: v(3) };
    assert_eq!(refused(&mut p, H, message(3, cap)), enough);
    assert!(!p.hold_evidence(&double_prevote(3, H, cap, [A, B])));
    // A forged piece is refused the same way: its signatures were not looked at.
    let mut forged = signed(3, H, cap, PREVOTE, A);
    forged.sig = signed(3, H, cap, PREVOTE, NIL).sig;
    let forged =
        Evidence::DoubleSign(DoubleSign::new(forged, signed(3, H, cap, PREVOTE, B)).unwrap());
    assert_eq!(
        refused(&mut p, H, ConsensusMessage::Evidence(forged).encode()),
        enough
    );
    // One held is still a duplicate, and validator 2's first piece is taken.
    assert_eq!(refused(&mut p, H, message(3, 0)), Refusal::Duplicate);
    assert!(p.check(H, &message(2, 0)).is_ok());
}

#[test]
fn a_causal_regression_passes_once_on_its_proposers_signature() {
    let mut p = pipeline();
    // The parent's stamp is empty (counter 0), and so is its child's: the counter did not advance.
    let parent = header(H - 1, 0);
    let proposer = leader(H, 0);
    let child = BlockHeader {
        parent: parent.id(),
        ..header(H, proposer)
    };
    let regression = |pre_prepare: Vote| {
        ConsensusMessage::Evidence(Evidence::CausalRegression(Box::new(
            CausalRegression::new(pre_prepare, child.clone(), parent.clone()).unwrap(),
        )))
        .encode()
    };
    let honest = signed(proposer, H, 0, VotePhase::PrePrepare, child.id());
    assert!(matches!(
        p.check(H, &regression(honest.clone())),
        Ok(Checked::Evidence(_))
    ));
    assert_eq!(refused(&mut p, H, regression(honest)), Refusal::Duplicate);
    // Another validator's signature under the proposer's name convicts no one.
    let mut forged = signed(proposer, H, 1, VotePhase::PrePrepare, child.id());
    forged.sig = signed((proposer + 1) % 4, H, 1, VotePhase::PrePrepare, child.id()).sig;
    assert!(matches!(
        refused(&mut p, H, regression(forged)),
        Refusal::Evidence(EvidenceRefusal::PrePrepare(_))
    ));
}
