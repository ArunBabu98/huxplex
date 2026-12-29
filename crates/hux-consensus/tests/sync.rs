//! **G6 · S5** — catch-up's checks on a batch of committed blocks, each refusal by name
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D11, D24).
//!
//! Blocks here are headers with a parent link and the parent's certificate, enough for
//! `check_batch`, which does not look at contents (the ledger does, when the node applies them).
//! `tests/catch_up.rs` in `hux-network` runs the same checks over the network against a real
//! ledger chain.

mod common;

use common::*;
use hux_consensus::{QcRefusal, SyncRefusal, Tip, check_batch};
use hux_types::consensus::{
    Block, BlockHeader, BlockId, CausalStamp, CommittedBlock, QuorumCertificate, VotePhase,
};

/// The genesis the chain starts from: height 0.
fn genesis() -> BlockHeader {
    header(0, BlockId([0x10; 32]))
}

fn header(height: u64, parent: BlockId) -> BlockHeader {
    BlockHeader {
        suite: vote_suite(),
        height,
        shard_id: 0,
        parent,
        state_root: [height as u8; 32],
        tx_root: [0; 32],
        causal_stamp: CausalStamp::default(),
        proposer: v(leader(height, 0)),
        timestamp: 1_800_000_000 + height,
    }
}

/// A `Commit` certificate by positions 0, 1 and 2 for `block` at `height`.
fn commit(height: u64, block: BlockId) -> QuorumCertificate {
    certificate(&[0, 1, 2], height, 0, PRECOMMIT, block)
}

/// `count` committed blocks after genesis, each with its parent's certificate and its own.
fn chain(count: u64) -> Vec<CommittedBlock> {
    let mut parent = genesis();
    (1..=count)
        .map(|height| {
            let block = Block {
                header: header(height, parent.id()),
                body: Vec::new(),
                qc: Some(commit(height - 1, parent.id())),
            };
            parent = block.header.clone();
            let id = block.id();
            CommittedBlock {
                block,
                commit: commit(height, id),
            }
        })
        .collect()
}

fn tip() -> Tip {
    Tip {
        height: 0,
        id: genesis().id(),
    }
}

/// Checks `batch`, which `damage` has altered, expecting a refusal.
fn refused(
    mut batch: Vec<CommittedBlock>,
    damage: impl FnOnce(&mut Vec<CommittedBlock>),
) -> SyncRefusal {
    damage(&mut batch);
    check_batch(&set(), tip(), 64, &batch).expect_err("a damaged batch passed")
}

#[test]
fn a_chain_of_committed_blocks_checks() {
    let batch = chain(5);
    let commits = check_batch(&set(), tip(), 64, &batch).unwrap();
    assert_eq!(commits.len(), 5);
    assert_eq!(commits[4].block_id(), batch[4].block.id());
    // An empty batch is the peer having nothing newer.
    assert!(check_batch(&set(), tip(), 64, &[]).unwrap().is_empty());
    // A batch can start anywhere the tip is.
    let from_two = Tip {
        height: 2,
        id: batch[1].block.id(),
    };
    assert_eq!(
        check_batch(&set(), from_two, 64, &batch[2..])
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn no_more_than_asked() {
    assert_eq!(
        check_batch(&set(), tip(), 3, &chain(4)).unwrap_err(),
        SyncRefusal::TooMany { got: 4, asked: 3 }
    );
}

#[test]
fn each_block_follows_the_last() {
    assert_eq!(
        refused(chain(3), |b| {
            b.remove(1);
        }),
        SyncRefusal::WrongHeight {
            expected: 2,
            got: 3
        }
    );
    // The right height, built on another parent.
    let other = chain(3);
    let fork = {
        let mut header = header(2, BlockId([0x77; 32]));
        header.timestamp += 1;
        let block = Block {
            header,
            body: Vec::new(),
            qc: other[1].block.qc.clone(),
        };
        let id = block.id();
        CommittedBlock {
            block,
            commit: commit(2, id),
        }
    };
    assert_eq!(
        refused(chain(3), |b| b[1] = fork),
        SyncRefusal::WrongParent { height: 2 }
    );
}

#[test]
fn each_block_has_a_valid_commit_certificate_for_itself() {
    assert_eq!(
        refused(chain(2), |b| {
            let id = b[1].block.id();
            b[1].commit = certificate(&[0, 1], 2, 0, PRECOMMIT, id);
        }),
        SyncRefusal::Certificate {
            height: 2,
            refusal: QcRefusal::ShortQuorum {
                signers: 2,
                quorum: 3
            }
        }
    );
    assert_eq!(
        refused(chain(2), |b| {
            let id = b[1].block.id();
            b[1].commit = certificate(&[0, 1, 2], 2, 0, PREVOTE, id);
        }),
        SyncRefusal::Certificate {
            height: 2,
            refusal: QcRefusal::WrongPhase {
                expected: VotePhase::Commit,
                actual: VotePhase::Prepare
            }
        }
    );
    // A real certificate, for the block before.
    assert_eq!(
        refused(chain(2), |b| b[1].commit = b[0].commit.clone()),
        SyncRefusal::CertificateForAnotherBlock { height: 2 }
    );
    // A real certificate at this very height, for another block: only the block id tells.
    assert_eq!(
        refused(chain(2), |b| b[1].commit = commit(2, BlockId([0x99; 32]))),
        SyncRefusal::CertificateForAnotherBlock { height: 2 }
    );
    // For this block, at another height.
    assert_eq!(
        refused(chain(2), |b| {
            let id = b[1].block.id();
            b[1].commit = commit(3, id);
        }),
        SyncRefusal::CertificateForAnotherBlock { height: 2 }
    );
    // A forged signature.
    assert!(matches!(
        refused(chain(2), |b| {
            let id = b[1].block.id();
            let votes: Vec<_> = [0, 1, 2]
                .map(|i| {
                    let mut vote = signed(i, 2, 0, PRECOMMIT, id);
                    if i == 2 {
                        vote.sig = signed(i, 2, 0, PRECOMMIT, B).sig;
                    }
                    vote
                })
                .into();
            b[1].commit = QuorumCertificate::from_votes(&votes).unwrap();
        }),
        SyncRefusal::Certificate {
            height: 2,
            refusal: QcRefusal::Signer { .. }
        }
    ));
}

#[test]
fn each_block_carries_a_valid_certificate_for_its_parent() {
    // A block without its parent's certificate, re-certified so only that is wrong.
    let recertified = |b: &mut Vec<CommittedBlock>, qc: Option<QuorumCertificate>| {
        b[1].block.qc = qc;
        let id = b[1].block.id();
        b[1].commit = commit(2, id);
    };
    assert_eq!(
        refused(chain(2), |b| recertified(b, None)),
        SyncRefusal::MissingParentCertificate { height: 2 }
    );
    assert_eq!(
        refused(chain(2), |b| {
            let parent = b[0].block.id();
            recertified(b, Some(certificate(&[0, 1], 1, 0, PRECOMMIT, parent)));
        }),
        SyncRefusal::ParentCertificate {
            height: 2,
            refusal: QcRefusal::ShortQuorum {
                signers: 2,
                quorum: 3
            }
        }
    );
    assert_eq!(
        refused(chain(2), |b| recertified(
            b,
            Some(commit(1, BlockId([0x99; 32])))
        )),
        SyncRefusal::ParentCertificateForAnotherBlock { height: 2 }
    );
}
