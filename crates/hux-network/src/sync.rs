//! Catch-up over the block protocol — **G6 · S5**
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D11, D24).
//!
//! A node more than a height behind stops voting and syncs (D11): [`catch_up`] asks one peer for
//! committed blocks, 64 at a time, from the height after its tip, until the peer has nothing
//! newer. Each batch passes `hux_consensus::check_batch` (heights, parents, both certificates
//! against the validator set) before any block of it is applied, and each block then passes the
//! node's ledger as it is applied. A peer whose answer fails either is penalised
//! ([`Offence::BadBlockResponse`]) and the catch-up stops with the reason.
//!
//! Each request waits at most the caller's `request_timeout`, not the block protocol's 30 s
//! [`crate::block::REQUEST_TIMEOUT`] (plan D36). A node behind stops voting while it syncs (D11),
//! so a peer that never answers holds it for as long as a request may wait: a Byzantine relay,
//! asked first because it delivered the message that showed the node was behind, would cost it
//! 30 s a turn. Silence is not proof of anything, so a timeout costs the peer nothing; the
//! caller asks the next peer.
//!
//! The responder's side is [`committed_response`]: as many committed blocks as fit the response
//! bound, from the height asked, at most as many as asked.
//!
//! # A proposed block's body (plan D39)
//!
//! [`fetch_block`] asks every source at once for one body (`GetBlock`), each for at most the
//! caller's `request_timeout`, and returns the first that matches the id asked for. Asking one
//! source after another let a peer that never answers, being cut off or restarted on a new port,
//! hold the body back for the whole 30 s request timeout while the next source held it; a node
//! that judges the body late prevotes `nil`, and when every honest validator's vote is needed,
//! the round is lost (the G6 soak's stall). A body whose id or `tx_root` is not the one asked for
//! costs its sender [`Offence::BadBlockResponse`] and the fetch waits for the others; silence and
//! "none" cost nothing.

use std::{fmt::Display, time::Duration};

use hux_consensus::{SyncRefusal, Tip, ValidatorSet, VerifiedQc, check_batch};
use hux_types::{
    codec::to_canonical,
    consensus::{
        Block, BlockId, BlockRequest, BlockResponse, CommittedBlock, MAX_BLOCK_RESPONSE_LEN,
        MAX_COMMITTED_BATCH,
    },
};

use crate::{
    node::{NodeError, NodeHandle},
    peer::PeerId,
    peers::Offence,
};

/// Why a catch-up stopped short.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("the block protocol: {0}")]
    Network(#[from] NodeError),
    #[error("the peer answered a batch request with a single block")]
    WrongKind,
    #[error("the batch: {0}")]
    Refused(#[from] SyncRefusal),
    #[error("the ledger refused the block at height {height}: {why}")]
    Ledger { height: u64, why: String },
    /// The peer did not answer a request within the catch-up's request timeout.
    #[error("the peer did not answer within {0:?}")]
    Timeout(Duration),
}

/// Where a catch-up ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Synced {
    /// The last block applied.
    pub tip: Tip,
    /// Blocks applied.
    pub applied: u64,
    /// Batch requests made, the last one answered with nothing newer.
    pub requests: usize,
}

/// Catches up from `tip` with `peer`'s committed blocks, applying each with `apply` (the node's
/// ledger) after its batch has checked. Stops when the peer has nothing newer, or at the first
/// failure, after penalising the peer if the failure was its answer. Each request waits at most
/// `request_timeout` ([`SyncError::Timeout`], which penalises no one).
pub async fn catch_up<E: Display>(
    node: &NodeHandle,
    peer: PeerId,
    set: &ValidatorSet,
    mut tip: Tip,
    request_timeout: Duration,
    mut apply: impl FnMut(&CommittedBlock, &VerifiedQc) -> Result<(), E>,
) -> Result<Synced, SyncError> {
    let (mut applied, mut requests) = (0, 0);
    loop {
        let request = BlockRequest::GetCommitted {
            from: tip.height + 1,
            max: MAX_COMMITTED_BATCH,
        };
        requests += 1;
        let answer = tokio::time::timeout(request_timeout, node.request_blocks(peer, request))
            .await
            .map_err(|_| SyncError::Timeout(request_timeout))??;
        let batch = match answer {
            BlockResponse::Committed(batch) => batch,
            BlockResponse::Block(_) => {
                node.penalize(peer, Offence::BadBlockResponse)?;
                return Err(SyncError::WrongKind);
            }
        };
        if batch.is_empty() {
            return Ok(Synced {
                tip,
                applied,
                requests,
            });
        }
        let commits = match check_batch(set, tip, MAX_COMMITTED_BATCH as usize, &batch) {
            Ok(commits) => commits,
            Err(refusal) => {
                node.penalize(peer, Offence::BadBlockResponse)?;
                return Err(refusal.into());
            }
        };
        for (entry, commit) in batch.iter().zip(&commits) {
            let height = entry.block.header.height;
            if let Err(why) = apply(entry, commit) {
                node.penalize(peer, Offence::BadBlockResponse)?;
                return Err(SyncError::Ledger {
                    height,
                    why: why.to_string(),
                });
            }
            tip = Tip {
                height,
                id: entry.block.id(),
            };
            applied += 1;
        }
    }
}

/// Fetches `block`'s body from every peer in `from` at once, each request waiting at most
/// `request_timeout`, and returns the first body whose id and `tx_root` are `block`'s, with the
/// peer that sent it; `None` once every peer has answered without one or timed out. A peer whose
/// answer is a wrong body or a batch is penalised ([`Offence::BadBlockResponse`]) and the others
/// are still awaited. The requests still running when a body is found are dropped (plan D39).
pub async fn fetch_block(
    node: &NodeHandle,
    block: BlockId,
    from: &[PeerId],
    request_timeout: Duration,
) -> Option<(PeerId, Block)> {
    let mut asks = tokio::task::JoinSet::new();
    for &peer in from {
        let node = node.clone();
        asks.spawn(async move {
            let request = node.request_blocks(peer, BlockRequest::GetBlock(block));
            (peer, tokio::time::timeout(request_timeout, request).await)
        });
    }
    while let Some(joined) = asks.join_next().await {
        // A request task only ends by returning: none is aborted while the set is held.
        let Ok((peer, answer)) = joined else {
            continue;
        };
        match answer {
            Ok(Ok(BlockResponse::Block(Some(body)))) => {
                if body.id() == block && body.compute_tx_root() == body.header.tx_root {
                    // Dropping the set aborts the requests still running.
                    return Some((peer, *body));
                }
                // Fails only if the node has stopped, which ends the fetch's purpose anyway.
                let _ = node.penalize(peer, Offence::BadBlockResponse);
            }
            Ok(Ok(BlockResponse::Committed(_))) => {
                let _ = node.penalize(peer, Offence::BadBlockResponse);
            }
            // "None", a failed request or silence: nothing proven, nothing penalised.
            Ok(Ok(BlockResponse::Block(None)) | Err(_)) | Err(_) => {}
        }
    }
    None
}

/// The answer to `GetCommitted { from, max }`: the committed blocks `get` yields from `from` on,
/// in order, stopping at the first height it does not have, at `max`, or before the response
/// would pass its bound. The first block always fits: one block and one certificate are what
/// the bound allows for.
pub fn committed_response(
    from: u64,
    max: u8,
    mut get: impl FnMut(u64) -> Option<CommittedBlock>,
) -> BlockResponse {
    // The kind byte and the entry count's prefix, generously.
    let mut size = 16;
    let mut batch = Vec::new();
    for height in from..from.saturating_add(u64::from(max.min(MAX_COMMITTED_BATCH))) {
        let Some(entry) = get(height) else {
            break;
        };
        let entry_size = to_canonical(&entry).len();
        if !batch.is_empty() && size + entry_size > MAX_BLOCK_RESPONSE_LEN {
            break;
        }
        size += entry_size;
        batch.push(entry);
    }
    BlockResponse::Committed(batch)
}

#[cfg(test)]
mod tests {
    //! The responder's packing. (The catch-up loop runs over the network in `tests/catch_up.rs`.)

    use hux_crypto::{
        context::Network,
        signature::Keypair,
        signaturescheme::SignatureSchemeId,
        suite::{AlgoSuite, SigRole, SuiteVersion},
    };
    use hux_types::consensus::{
        Block, BlockHeader, BlockId, CausalStamp, QuorumCertificate, ValidatorId, Vote, VotePhase,
    };

    use super::*;

    fn entry(height: u64) -> CommittedBlock {
        let suite = AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1);
        let header = BlockHeader {
            suite,
            height,
            shard_id: 0,
            parent: BlockId([1; 32]),
            state_root: [2; 32],
            tx_root: [3; 32],
            causal_stamp: CausalStamp::default(),
            proposer: ValidatorId([4; 32]),
            timestamp: height,
        };
        let key = Keypair::generate(SignatureSchemeId::Dilithium2, [5; 32]).unwrap();
        let vote = Vote::sign(
            &key,
            suite,
            Network::Testnet,
            height,
            0,
            VotePhase::Commit,
            header.id(),
            ValidatorId([5; 32]),
        )
        .unwrap();
        CommittedBlock {
            block: Block {
                header,
                body: Vec::new(),
                qc: None,
            },
            commit: QuorumCertificate::from_votes(&[vote]).unwrap(),
        }
    }

    fn heights(response: BlockResponse) -> Vec<u64> {
        let BlockResponse::Committed(batch) = response else {
            panic!("not a batch");
        };
        batch.iter().map(|e| e.block.header.height).collect()
    }

    #[test]
    fn a_response_holds_at_most_what_was_asked() {
        let held = |h: u64| (h <= 100).then(|| entry(h));
        assert_eq!(heights(committed_response(10, 3, held)), vec![10, 11, 12]);
        assert_eq!(heights(committed_response(1, 64, held)).len(), 64);
        assert_eq!(heights(committed_response(99, 64, held)), vec![99, 100]);
    }

    #[test]
    fn a_response_stops_at_the_first_missing_height() {
        let gap = |h: u64| (h != 5).then(|| entry(h));
        assert_eq!(heights(committed_response(3, 10, gap)), vec![3, 4]);
        assert!(heights(committed_response(5, 10, gap)).is_empty());
    }
}
