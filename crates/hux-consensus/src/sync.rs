//! Catch-up's checks — **G6 · S5**
//! ([plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D11, D24).
//!
//! A node behind the chain asks a peer for committed blocks (`GetCommitted`) and receives a batch
//! of `(Block, Commit QC)`. Nothing in it is trusted. [`check_batch`] checks each entry against
//! the one before it, starting from the node's own tip, each check a named [`SyncRefusal`]:
//!
//! 1. the batch is no longer than asked ([`SyncRefusal::TooMany`]);
//! 2. the block is the next height ([`SyncRefusal::WrongHeight`]) and names the previous block as
//!    its parent ([`SyncRefusal::WrongParent`]);
//! 3. its certificate is a valid `Commit` QC (a quorum of the set's signatures, by
//!    `verify_qc`) for **exactly** this block at this height
//!    ([`SyncRefusal::Certificate`], [`SyncRefusal::CertificateForAnotherBlock`]);
//! 4. the block's own `qc`, its parent's certificate, is a valid `Commit` QC for the parent
//!    ([`SyncRefusal::MissingParentCertificate`], [`SyncRefusal::ParentCertificate`],
//!    [`SyncRefusal::ParentCertificateForAnotherBlock`]). The ledger checks only that it names the
//!    parent; its signatures are consensus's.
//!
//! What a block *contains* (transactions, state root, weights) the ledger checks when the node
//! applies it, in order; a batch is applied only as far as both agree. The checks here are pure,
//! so they are tested without a network; the loop that requests batches is the network's.

use hux_types::consensus::{BlockId, CommittedBlock, VotePhase};

use crate::{
    qc::{QcRefusal, VerifiedQc, verify_qc},
    set::ValidatorSet,
};

/// The block a node has applied last: where the next batch must start from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tip {
    pub height: u64,
    pub id: BlockId,
}

/// Why a batch, or the entry at `height` in it, is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SyncRefusal {
    #[error("{got} blocks where at most {asked} were asked for")]
    TooMany { got: usize, asked: usize },
    #[error("a block at height {got} where {expected} comes next")]
    WrongHeight { expected: u64, got: u64 },
    #[error("the block at height {height} does not follow the one before it")]
    WrongParent { height: u64 },
    #[error("the certificate for height {height}: {refusal}")]
    Certificate { height: u64, refusal: QcRefusal },
    #[error("the certificate for height {height} is for another block or height")]
    CertificateForAnotherBlock { height: u64 },
    #[error("the block at height {height} carries no certificate for its parent")]
    MissingParentCertificate { height: u64 },
    #[error("the parent certificate in the block at height {height}: {refusal}")]
    ParentCertificate { height: u64, refusal: QcRefusal },
    #[error("the parent certificate in the block at height {height} is for another block")]
    ParentCertificateForAnotherBlock { height: u64 },
}

/// Checks a batch of committed blocks that should follow `tip`, at most `asked` of them. Returns
/// each block's verified certificate, in order. An empty batch is valid: the peer has nothing
/// newer.
pub fn check_batch(
    set: &ValidatorSet,
    tip: Tip,
    asked: usize,
    batch: &[CommittedBlock],
) -> Result<Vec<VerifiedQc>, SyncRefusal> {
    if batch.len() > asked {
        return Err(SyncRefusal::TooMany {
            got: batch.len(),
            asked,
        });
    }
    let mut previous = tip;
    let mut verified = Vec::with_capacity(batch.len());
    for entry in batch {
        let header = &entry.block.header;
        let height = previous.height + 1;
        if header.height != height {
            return Err(SyncRefusal::WrongHeight {
                expected: height,
                got: header.height,
            });
        }
        if header.parent != previous.id {
            return Err(SyncRefusal::WrongParent { height });
        }
        let id = entry.block.id();
        let commit = verify_qc(set, entry.commit.clone(), VotePhase::Commit)
            .map_err(|refusal| SyncRefusal::Certificate { height, refusal })?;
        if commit.block_id() != id || commit.qc().height != height {
            return Err(SyncRefusal::CertificateForAnotherBlock { height });
        }
        let parent_qc = entry
            .block
            .qc
            .clone()
            .ok_or(SyncRefusal::MissingParentCertificate { height })?;
        let parent = verify_qc(set, parent_qc, VotePhase::Commit)
            .map_err(|refusal| SyncRefusal::ParentCertificate { height, refusal })?;
        if parent.block_id() != previous.id || parent.qc().height != previous.height {
            return Err(SyncRefusal::ParentCertificateForAnotherBlock { height });
        }
        verified.push(commit);
        previous = Tip { height, id };
    }
    Ok(verified)
}
