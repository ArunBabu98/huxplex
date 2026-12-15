//! Blocks and genesis: the single-node ledger, **G3 · S6**
//! ([plan](../../../../docs/18-implementation-plan/06-g3-hrm-state.md), decisions D5, D6, D11).
//!
//! A [`Ledger`] owns a [`StateStore`] and the network's [`LedgerParams`], and moves the chain
//! forward one block at a time. A block is checked and applied into a [`PendingState`]; the
//! overlay is committed with the block, atomically, only if everything holds. A refused block
//! leaves the store exactly as it was.
//!
//! # What the ledger checks (D11)
//!
//! | # | Check | Error |
//! |---|---|---|
//! | 1 | the header's suite resolves | [`InvalidBlock::UnsupportedSuite`] |
//! | 2 | `height` = tip + 1, `parent` = tip's `BlockId`, `shard_id` = 0 (single shard, ADR-0006) | `WrongHeight`, `WrongParent`, `WrongShard` |
//! | 3 | a QC is present, and certifies the parent: its `block_id` and `height` are the tip's | `MissingQc`, `QcNotForParent` |
//! | 4 | the causal stamp does not regress below the parent's: every shard counter and the HLC | `CausalRegression` |
//! | 5 | `tx_root` is the body's (D5) | `TxRootMismatch` |
//! | 6 | the body's summed weight is within the block limits | `OverLimit` |
//! | 7 | every transaction is valid, applied in order (HRM §2) | `Transaction { index, error }` |
//! | 8 | `state_root` is the resulting state's (D6) | `StateRootMismatch` |
//!
//! Not checked here: the QC's signatures, its phase and quorum, the proposer's eligibility, and
//! whether an HLC is ahead of the frontier it claims. Those need a validator set and a view of
//! the network, which is G6's. The ledger is the pure function `(state, block) → state'` that G6
//! calls.
//!
//! # Genesis
//!
//! Genesis has no transactions: supply is **allocated** (ADR-0024 §4), each allocation obeying
//! D8 like a transaction output. The genesis block has height 0, an all-zero `parent`, an empty
//! body (so `tx_root` = 0³²), no QC, and the `state_root` of the allocated state. Its `BlockId`
//! names the chain. A node reaches the same genesis from the same [`GenesisConfig`].

use hux_crypto::suite::AlgoSuite;
use hux_types::consensus::{
    Block, BlockHeader, BlockId, CausalStamp, Hash32, QuorumCertificate, Resource, ShardId,
    Transaction, ValidatorId,
};

use crate::{
    error::StoreError,
    params::{LedgerParams, WeightTotals},
    snapshot::Snapshot,
    state::PendingState,
    stf::{Dimension, InvalidTx, StfError, check_limits, computed_weight},
    store::{Pruned, StateChanges, StateStore},
};

/// The only shard v1 runs (ADR-0006; HRM spec §7).
pub const SHARD: ShardId = 0;

/// Why a block is invalid.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidBlock {
    #[error("the header's suite resolves to no signature scheme")]
    UnsupportedSuite,
    #[error("height {actual}, expected {expected}")]
    WrongHeight { expected: u64, actual: u64 },
    #[error("the parent is not the tip")]
    WrongParent,
    #[error("shard {0}; v1 runs only shard {SHARD}")]
    WrongShard(ShardId),
    #[error("a block after genesis must carry its parent's QC")]
    MissingQc,
    #[error("the QC does not certify the parent")]
    QcNotForParent,
    #[error("the causal stamp regresses below the parent's")]
    CausalRegression,
    #[error("tx_root is not the body's")]
    TxRootMismatch,
    #[error("the body is over the block's {0:?} limit")]
    OverLimit(Dimension),
    #[error("transaction {index} is invalid: {error}")]
    Transaction { index: usize, error: InvalidTx },
    #[error("state_root is not the resulting state's")]
    StateRootMismatch { declared: Hash32, computed: Hash32 },
    #[error("genesis is already committed")]
    AlreadyInitialized,
    #[error("no genesis: a block cannot be applied to an empty chain")]
    NoGenesis,
    /// A genesis allocation breaks D8. The error names the allocation's position, as an
    /// `Output*` variant or `DuplicateOutput`.
    #[error("a genesis allocation is invalid: {0}")]
    Allocation(InvalidTx),
}

/// A block could not be applied: it is invalid, or the store failed. Kept apart for the same
/// reason as [`StfError`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BlockError {
    #[error("invalid block: {0}")]
    Invalid(#[from] InvalidBlock),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Everything that determines a chain's genesis block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisConfig {
    /// The header's descriptor: `(QuorumCert, version)`.
    pub suite: AlgoSuite,
    /// The initial supply, each an output-shaped resource (D8).
    pub allocations: Vec<Resource>,
    /// The genesis causal stamp: where every later stamp starts from.
    pub causal_stamp: CausalStamp,
    /// Advisory, as every header timestamp.
    pub timestamp: u64,
}

/// What a proposer chooses for a new block, beyond its transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// The tip's QC (G6 produces it; the ledger checks only that it is for the tip).
    pub qc: QuorumCertificate,
    pub proposer: ValidatorId,
    pub causal_stamp: CausalStamp,
    pub timestamp: u64,
}

/// The single-node ledger over a store.
pub struct Ledger<S: StateStore> {
    store: S,
    params: LedgerParams,
}

impl<S: StateStore> Ledger<S> {
    /// A ledger over `store`, which may be empty (call [`Self::init_genesis`]) or hold a chain.
    pub fn open(store: S, params: LedgerParams) -> Self {
        Ledger { store, params }
    }

    /// The parameters blocks are checked against.
    pub fn params(&self) -> &LedgerParams {
        &self.params
    }

    /// The committed state, read-only.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Gives the store back, e.g. to reopen it as a node restarting would.
    pub fn into_store(self) -> S {
        self.store
    }

    /// The tip's header, `None` before genesis.
    pub fn tip(&self) -> Result<Option<BlockHeader>, StoreError> {
        self.store.tip()
    }

    /// Drops the witnesses of every block at or below `finalized` (G3 · S8, decision D12): the
    /// post-finality signature pruning of HRM §6, atomic in the store.
    ///
    /// **`finalized` must be final.** A block's witnesses are what prove its spends were
    /// authorized; once pruned, the block can no longer be re-validated, so a fork that
    /// replaced it could not be checked against it. The ledger cannot know finality before G6
    /// and does not guess: the caller (consensus, or an operator's policy with its own safety
    /// window) answers for it. State, block ids, `TxId`s and `tx_root`s are unchanged.
    pub fn prune_witnesses(&mut self, finalized: u64) -> Result<Pruned, StoreError> {
        self.store.prune_witnesses(finalized)
    }

    /// The snapshot of the state at the tip (decision D13): what a new node restores from
    /// instead of replaying pruned history. See [`Snapshot::export`].
    pub fn snapshot(&self) -> Result<Snapshot, StoreError> {
        Snapshot::export(&self.store)
    }

    /// The genesis block `config` defines, and the state changes that commit it. Pure: the store
    /// must be empty, and is only read.
    pub fn genesis(&self, config: &GenesisConfig) -> Result<(Block, StateChanges), BlockError> {
        if self.store.tip()?.is_some() {
            return Err(InvalidBlock::AlreadyInitialized.into());
        }
        config
            .suite
            .signature_scheme()
            .map_err(|_| InvalidBlock::UnsupportedSuite)?;
        let mut pending = PendingState::open(&self.store)?;
        pending
            .allocate(&self.params, &config.allocations)
            .map_err(|error| match error {
                StfError::Invalid(error) => BlockError::Invalid(InvalidBlock::Allocation(error)),
                StfError::Store(error) => BlockError::Store(error),
            })?;
        let block = Block {
            header: BlockHeader {
                suite: config.suite,
                height: 0,
                shard_id: SHARD,
                parent: BlockId([0; 32]),
                state_root: pending.state_root(),
                tx_root: [0; 32],
                causal_stamp: config.causal_stamp.clone(),
                proposer: ValidatorId([0; 32]),
                timestamp: config.timestamp,
            },
            body: Vec::new(),
            qc: None,
        };
        let mut changes = pending.into_changes()?;
        changes.block = Some(block.clone());
        Ok((block, changes))
    }

    /// Commits the genesis `config` defines. Returns its header; its `id()` names the chain.
    pub fn init_genesis(&mut self, config: &GenesisConfig) -> Result<BlockHeader, BlockError> {
        let (block, changes) = self.genesis(config)?;
        self.store.commit(changes)?;
        Ok(block.header)
    }

    /// Checks `block` against the tip and computes the state it leads to, **without
    /// committing**: how a validator evaluates a proposal (D11).
    pub fn check_block(&self, block: &Block) -> Result<StateChanges, BlockError> {
        let tip = self.store.tip()?.ok_or(InvalidBlock::NoGenesis)?;
        check_header(&self.params, &tip, block)?;
        let mut pending = PendingState::open(&self.store)?;
        for (index, tx) in block.body.iter().enumerate() {
            pending
                .apply(&self.params, tx)
                .map_err(|error| in_block(index, error))?;
        }
        let computed = pending.state_root();
        if block.header.state_root != computed {
            return Err(InvalidBlock::StateRootMismatch {
                declared: block.header.state_root,
                computed,
            }
            .into());
        }
        let mut changes = pending.into_changes()?;
        changes.block = Some(block.clone());
        Ok(changes)
    }

    /// Checks `block` and, if valid, commits it as the new tip, atomically.
    pub fn apply_block(&mut self, block: &Block) -> Result<(), BlockError> {
        let changes = self.check_block(block)?;
        self.store.commit(changes)?;
        Ok(())
    }

    /// The block a proposer would build on the tip from `txs`, with `tx_root` and `state_root`
    /// filled in. Every transaction must be valid in order: a proposer filters its mempool before
    /// proposing, and an invalid transaction here is reported, not skipped.
    pub fn propose(&self, txs: Vec<Transaction>, proposal: Proposal) -> Result<Block, BlockError> {
        let tip = self.store.tip()?.ok_or(InvalidBlock::NoGenesis)?;
        let mut pending = PendingState::open(&self.store)?;
        for (index, tx) in txs.iter().enumerate() {
            pending
                .apply(&self.params, tx)
                .map_err(|error| in_block(index, error))?;
        }
        let mut block = Block {
            header: BlockHeader {
                suite: tip.suite,
                height: tip.height + 1,
                shard_id: SHARD,
                parent: tip.id(),
                state_root: pending.state_root(),
                tx_root: [0; 32],
                causal_stamp: proposal.causal_stamp,
                proposer: proposal.proposer,
                timestamp: proposal.timestamp,
            },
            body: txs,
            qc: Some(proposal.qc),
        };
        block.header.tx_root = block.compute_tx_root();
        Ok(block)
    }
}

/// Checks 1–6 of the module table: everything about `block` that needs no state but the tip.
fn check_header(
    params: &LedgerParams,
    tip: &BlockHeader,
    block: &Block,
) -> Result<(), InvalidBlock> {
    let header = &block.header;
    header
        .suite
        .signature_scheme()
        .map_err(|_| InvalidBlock::UnsupportedSuite)?;
    let expected = tip.height + 1;
    if header.height != expected {
        return Err(InvalidBlock::WrongHeight {
            expected,
            actual: header.height,
        });
    }
    let parent = tip.id();
    if header.parent != parent {
        return Err(InvalidBlock::WrongParent);
    }
    if header.shard_id != SHARD {
        return Err(InvalidBlock::WrongShard(header.shard_id));
    }
    let qc = block.qc.as_ref().ok_or(InvalidBlock::MissingQc)?;
    if qc.block_id != parent || qc.height != tip.height {
        return Err(InvalidBlock::QcNotForParent);
    }
    if regresses(&tip.causal_stamp, &header.causal_stamp) {
        return Err(InvalidBlock::CausalRegression);
    }
    if header.tx_root != block.compute_tx_root() {
        return Err(InvalidBlock::TxRootMismatch);
    }
    // Computed, not declared, weights: a body whose transactions lie about their weight is
    // refused when they are applied, but must not slip past the block limit first.
    let mut totals = WeightTotals::default();
    for tx in &block.body {
        let weight = computed_weight(tx).map_err(over_block_limit)?;
        totals = totals
            .checked_add(&weight)
            .ok_or(InvalidBlock::OverLimit(Dimension::Bytes))?;
    }
    check_limits(params, &params.block_limits, &totals).map_err(over_block_limit)
}

/// A limit error from the per-transaction weight code, as the block's.
fn over_block_limit(error: InvalidTx) -> InvalidBlock {
    match error {
        InvalidTx::OverLimit(dimension) => InvalidBlock::OverLimit(dimension),
        other => unreachable!("the weight code returns only OverLimit, got {other}"),
    }
}

/// Whether `next` falls below `parent` anywhere: a shard counter that decreased or disappeared,
/// or an HLC that went backwards (HRM spec §4). Equal is not a regression: an empty block need
/// not observe anything new.
fn regresses(parent: &CausalStamp, next: &CausalStamp) -> bool {
    next.hlc < parent.hlc
        || parent
            .vclock
            .iter()
            .any(|(shard, counter)| next.vclock.get(shard).is_none_or(|c| c < counter))
}

/// An STF error at body position `index`, as a block error.
fn in_block(index: usize, error: StfError) -> BlockError {
    match error {
        StfError::Invalid(error) => InvalidBlock::Transaction { index, error }.into(),
        StfError::Store(error) => BlockError::Store(error),
    }
}
