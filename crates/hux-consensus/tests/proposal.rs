//! **G6 · S3** — a proposal verified against the set, each refusal by name
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D10, D22;
//! [ADR-0026](../../../docs/adr/0026-g6-consensus-foundations.md) §1).
//!
//! A proposal is round `r`'s leader's `PrePrepare`, with the proof-of-lock (a `Prepare`
//! certificate for the same block at `vr < r`) exactly when it re-proposes. At height 1, round
//! `r` is led by position `(1 + r) mod 4`.

mod common;

use common::*;
use hux_consensus::{ProposalRefusal, QcRefusal, VoteRefusal, verify_proposal};
use hux_crypto::context::Network;
use hux_types::consensus::{Vote, VotePhase};

const H: u64 = 1;

fn pre_prepare(i: usize, r: u32, block: hux_types::consensus::BlockId) -> Vote {
    signed(i, H, r, VotePhase::PrePrepare, block)
}

#[test]
fn a_fresh_proposal_and_a_re_proposal_verify() {
    let fresh = verify_proposal(&set(), pre_prepare(leader(H, 0), 0, A), None, None).unwrap();
    assert_eq!(
        (
            fresh.height(),
            fresh.round(),
            fresh.block_id(),
            fresh.valid_round()
        ),
        (H, 0, A, None)
    );
    assert_eq!(fresh.proposer(), v(leader(H, 0)));
    assert!(fresh.proof().is_none());

    let again = proposal(H, 2, A, Some(1));
    assert_eq!(again.valid_round(), Some(1));
    assert_eq!(again.proof().map(|qc| qc.qc().round), Some(1));
}

#[test]
fn only_a_pre_prepare_is_a_proposal() {
    let prevote = signed(leader(H, 0), H, 0, PREVOTE, A);
    assert_eq!(
        verify_proposal(&set(), prevote, None, None),
        Err(ProposalRefusal::NotPrePrepare(PREVOTE))
    );
}

#[test]
fn the_zero_id_is_never_proposed() {
    assert_eq!(
        verify_proposal(&set(), pre_prepare(leader(H, 0), 0, NIL), None, None),
        Err(ProposalRefusal::Nil)
    );
}

#[test]
fn only_the_rounds_leader_proposes() {
    let not_leader = (leader(H, 0) + 1) % N;
    assert_eq!(
        verify_proposal(&set(), pre_prepare(not_leader, 0, A), None, None),
        Err(ProposalRefusal::NotLeader {
            round: 0,
            signer: v(not_leader),
            leader: v(leader(H, 0)),
        })
    );
}

#[test]
fn a_valid_round_and_a_proof_come_together() {
    assert_eq!(
        verify_proposal(&set(), pre_prepare(leader(H, 2), 2, A), Some(1), None),
        Err(ProposalRefusal::MissingProof { valid_round: 1 })
    );
    let proof = certificate(&[0, 1, 2], H, 1, PREVOTE, A);
    assert_eq!(
        verify_proposal(&set(), pre_prepare(leader(H, 2), 2, A), None, Some(proof)),
        Err(ProposalRefusal::UnclaimedProof)
    );
}

#[test]
fn the_valid_round_is_below_the_proposals_round() {
    for vr in [2, 3] {
        let proof = certificate(&[0, 1, 2], H, vr, PREVOTE, A);
        assert_eq!(
            verify_proposal(
                &set(),
                pre_prepare(leader(H, 2), 2, A),
                Some(vr),
                Some(proof)
            ),
            Err(ProposalRefusal::ProofNotBelow {
                valid_round: vr,
                round: 2
            })
        );
    }
}

#[test]
fn the_proof_is_for_this_height_valid_round_and_block() {
    let cases = [
        ("another block", certificate(&[0, 1, 2], H, 1, PREVOTE, B)),
        ("another round", certificate(&[0, 1, 2], H, 0, PREVOTE, A)),
        (
            "another height",
            certificate(&[0, 1, 2], H + 1, 1, PREVOTE, A),
        ),
    ];
    for (what, proof) in cases {
        assert_eq!(
            verify_proposal(
                &set(),
                pre_prepare(leader(H, 2), 2, A),
                Some(1),
                Some(proof)
            ),
            Err(ProposalRefusal::ProofMismatch),
            "{what}"
        );
    }
}

#[test]
fn the_leaders_signature_verifies() {
    let mut vote = pre_prepare(leader(H, 0), 0, A);
    vote.sig = signed(leader(H, 0), H, 0, VotePhase::PrePrepare, B).sig;
    assert_eq!(
        verify_proposal(&set(), vote, None, None),
        Err(ProposalRefusal::Signature(VoteRefusal::BadSignature {
            voter: v(leader(H, 0))
        }))
    );
    // Signed on another network: the same refusal, as the network is in the signed context.
    let mainnet = signed_on(
        Network::Mainnet,
        leader(H, 0),
        H,
        0,
        VotePhase::PrePrepare,
        A,
    );
    assert_eq!(
        verify_proposal(&set(), mainnet, None, None),
        Err(ProposalRefusal::Signature(VoteRefusal::BadSignature {
            voter: v(leader(H, 0))
        }))
    );
}

#[test]
fn the_proof_is_a_quorum_of_prevotes() {
    let short = certificate(&[0, 1], H, 1, PREVOTE, A);
    assert_eq!(
        verify_proposal(
            &set(),
            pre_prepare(leader(H, 2), 2, A),
            Some(1),
            Some(short)
        ),
        Err(ProposalRefusal::Proof(QcRefusal::ShortQuorum {
            signers: 2,
            quorum: 3
        }))
    );
    let precommits = certificate(&[0, 1, 2], H, 1, PRECOMMIT, A);
    assert_eq!(
        verify_proposal(
            &set(),
            pre_prepare(leader(H, 2), 2, A),
            Some(1),
            Some(precommits)
        ),
        Err(ProposalRefusal::Proof(QcRefusal::WrongPhase {
            expected: PREVOTE,
            actual: PRECOMMIT
        }))
    );
}
