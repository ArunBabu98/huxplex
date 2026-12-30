//! The ledger's storage boundary: the [`StateStore`] trait (ADR-0024 §2).
//!
//! A store holds the **committed** state: live resources by commitment, spent nullifiers, the
//! nodes of both sparse Merkle sets, their roots, and the chain those roots belong to: every
//! committed block by height, and the tip. Everything uncommitted lives in a
//! [`crate::state::PendingState`] overlay, and reaches the store only through
//! [`StateStore::commit`], which MUST apply a [`StateChanges`] atomically: all of it, or none.
//!
//! # Optimistic concurrency
//!
//! A `StateChanges` names the roots and the tip it was computed against (`base`, `base_tip`). A
//! store refuses it with [`StoreError::Stale`] unless those are still the committed ones. Two
//! overlays opened on one state, each spending the same resource, both validate. Only the first
//! commits; the second is stale and has to be recomputed, at which point the spend is a double
//! spend. That is the
//! "two concurrent submissions" shape of G3-T1, enforced where the write happens and not by
//! caller discipline.
//!
//! Implementations: [`memory::MemoryStore`] (tests, property checks) and [`redb::RedbStore`] (a
//! node's disk). [`audit()`] checks either one against itself.

pub mod audit;
pub mod memory;
pub mod redb;

pub use audit::{Audit, audit};

use std::collections::{BTreeMap, BTreeSet};

use hux_crypto::{hash::domain::HashDomain, traits::state_hasher};
use hux_types::consensus::{
    Block, BlockHeader, BlockId, Hash32, Nullifier, Resource, ResourceCommitment,
};

use crate::{
    error::StoreError,
    smt::{Child, Digest, Node, NodeChanges, NodeKey, NodeSource},
};

/// The roots of the two sets, as [`Child`]ren, so a store can reopen each tree from them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SetRoots {
    /// Root of the CommitmentSet: every live resource's commitment.
    pub commitments: Child,
    /// Root of the NullifierSet: every nullifier ever spent.
    pub nullifiers: Child,
}

impl SetRoots {
    /// The roots of an empty ledger.
    pub const EMPTY: SetRoots = SetRoots {
        commitments: Child::Empty,
        nullifiers: Child::Empty,
    };

    /// `state_root = H(state-root, commitment_root ‖ nullifier_root)` (G3 decision D6).
    pub fn state_root(&self) -> Hash32 {
        state_root_of(&self.commitments.digest(), &self.nullifiers.digest())
    }
}

/// `state_root` from the two set roots as digests (decision D6): what [`SetRoots::state_root`]
/// computes, for callers that hold digests, such as a snapshot's reference roots.
pub fn state_root_of(commitment_root: &Digest, nullifier_root: &Digest) -> Hash32 {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(commitment_root);
    input[32..].copy_from_slice(nullifier_root);
    state_hasher().hash(HashDomain::STATE_ROOT, &input)
}

/// What one [`StateStore::prune_witnesses`] removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Stored blocks rewritten without their witnesses.
    pub blocks: u64,
    /// Witnesses dropped, over all their transactions.
    pub witnesses: u64,
    /// Bytes the stored blocks' canonical encodings shrank by.
    pub bytes: u64,
}

/// Everything one commit changes, computed by a [`crate::state::PendingState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateChanges {
    /// The committed roots these changes were computed against. A store whose roots differ
    /// refuses them as [`StoreError::Stale`].
    pub base: SetRoots,
    /// The committed tip these changes were computed on, `None` before genesis. Checked with
    /// `base`.
    pub base_tip: Option<BlockId>,
    /// The roots after the changes.
    pub roots: SetRoots,
    /// `Some` creates a live resource, `None` consumes one.
    pub resources: BTreeMap<ResourceCommitment, Option<Resource>>,
    /// Nullifiers spent by these changes. A nullifier is never un-spent (storage.md: nullifiers
    /// cannot be pruned).
    pub spent: BTreeSet<Nullifier>,
    /// Node writes and deletions in the CommitmentSet's tree.
    pub commitment_nodes: NodeChanges,
    /// Node writes and deletions in the NullifierSet's tree.
    pub nullifier_nodes: NodeChanges,
    /// The block these changes are, which becomes the new tip. `None` only for state changes
    /// outside a chain (the S5 transaction tests); the [`crate::ledger::Ledger`] always sets it.
    pub block: Option<Block>,
    /// The HUX these changes burn: the sum of their transactions' [`crate::stf::CheckedTx`]
    /// burns (G7 · S3; [`crate::fee`]). A meter, not state: nothing is stored for it, and it
    /// changes no root. It saturates at `u128::MAX`, which no chain whose HUX supply fits a
    /// `u128` can reach.
    pub burned: u128,
}

/// How big a store's committed state is: what [`StateStore::sizes`] answers. A meter, read by
/// the node's metrics after each commit (G7 · S9, plan D20); nothing on the block path reads it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreSizes {
    /// Live resources: the CommitmentSet's members.
    pub resources: u64,
    /// Spent nullifiers: the NullifierSet's members. Never falls (storage.md: nullifiers cannot
    /// be pruned).
    pub spent: u64,
    /// The store's size on disk, as the filesystem reports it, free pages included: what an
    /// operator pays for. `None` for a store that keeps nothing on disk, or when the filesystem
    /// does not answer.
    pub disk_bytes: Option<u64>,
}

/// One of the two sets, where a method serves either.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SetKind {
    /// The CommitmentSet: live resources.
    Commitments,
    /// The NullifierSet: spent nullifiers.
    Nullifiers,
}

/// A visitor over a scan, given each item by value. Returning an error stops the scan and
/// returns that error.
pub type Visit<'v, T> = &'v mut dyn FnMut(T) -> Result<(), StoreError>;

/// Committed ledger state.
pub trait StateStore {
    /// The live resource committed to by `commitment`, if any.
    fn resource(&self, commitment: &ResourceCommitment) -> Result<Option<Resource>, StoreError>;

    /// Whether `nullifier` has been spent.
    fn is_spent(&self, nullifier: &Nullifier) -> Result<bool, StoreError>;

    /// A node of the CommitmentSet's tree.
    fn commitment_node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError>;

    /// A node of the NullifierSet's tree.
    fn nullifier_node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError>;

    /// The committed roots.
    fn roots(&self) -> Result<SetRoots, StoreError>;

    /// The header of the last committed block, `None` before genesis.
    fn tip(&self) -> Result<Option<BlockHeader>, StoreError>;

    /// The committed block at `height`, as stored: after S8, possibly with its witnesses pruned.
    fn block(&self, height: u64) -> Result<Option<Block>, StoreError>;

    /// Visits every live resource with its commitment, in ascending commitment order.
    ///
    /// The three `scan_` methods read the whole store: they are for [`audit()`] and snapshots
    /// (S8), never for the block path.
    fn scan_resources(
        &self,
        visit: Visit<'_, (ResourceCommitment, Resource)>,
    ) -> Result<(), StoreError>;

    /// Visits every spent nullifier, in ascending order.
    fn scan_spent(&self, visit: Visit<'_, Nullifier>) -> Result<(), StoreError>;

    /// Visits every stored node of `set`'s tree with its position, in ascending position order.
    fn scan_nodes(&self, set: SetKind, visit: Visit<'_, (NodeKey, Node)>)
    -> Result<(), StoreError>;

    /// The height at or below which every stored block has had its witnesses pruned, `None` if
    /// none has.
    fn pruned_through(&self) -> Result<Option<u64>, StoreError>;

    /// How big the committed state is ([`StoreSizes`]). Cheap: both counts are kept by the
    /// backend (a redb table's length is in its B-tree header; a map's is its length), so a node
    /// may ask after every block. A meter, never part of validation (G7 · S9, plan D20).
    fn sizes(&self) -> Result<StoreSizes, StoreError>;

    /// Drops the witnesses of every stored block at or below `through`, **atomically**, and
    /// records `through` as [`Self::pruned_through`]. Headers, transaction bodies, outputs and
    /// QCs are kept, so block ids, `TxId`s and `tx_root`s are unchanged, and no state is touched
    /// (G3-T4, decision D12).
    ///
    /// Incremental and monotone: only blocks above the previous mark are rewritten, and a
    /// `through` at or below it prunes nothing. Refused as [`StoreError::Inconsistent`] before
    /// genesis or above the tip. Whether `through` is final is the caller's to know: see
    /// [`crate::ledger::Ledger::prune_witnesses`].
    fn prune_witnesses(&mut self, through: u64) -> Result<Pruned, StoreError>;

    /// Fills an **empty** store with a restored state, atomically: `changes` (sets and trees,
    /// with no block) and `tip` as the tip, with no block stored at or below it. The commit a
    /// snapshot restore ends in ([`crate::snapshot`], decision D13).
    ///
    /// Refused as [`StoreError::Inconsistent`], writing nothing, unless the store is empty,
    /// `changes` is based on the empty state and carries no block, and `tip`'s `state_root` is
    /// `changes.roots`'.
    fn restore(&mut self, changes: StateChanges, tip: BlockHeader) -> Result<(), StoreError>;

    /// Applies `changes` atomically.
    ///
    /// Refuses them as [`StoreError::Stale`] if `changes.base` or `changes.base_tip` is not what
    /// is committed, and as [`StoreError::Inconsistent`] if `changes.block` does not extend the
    /// tip (the next height, the tip as parent) or does not carry the new roots' `state_root`.
    /// The second check is the ledger's job, repeated here so that no caller can make the stored
    /// tip disagree with the stored state, which is the property G3-T5 checks after a crash.
    fn commit(&mut self, changes: StateChanges) -> Result<(), StoreError>;
}

/// Whether `block` may become the tip after `tip`, carrying `roots`: [`StateStore::commit`]'s
/// consistency check, shared by every store.
pub fn check_extends(
    tip: Option<&BlockHeader>,
    block: &Block,
    roots: &SetRoots,
) -> Result<(), StoreError> {
    let header = &block.header;
    let (height, parent) = match tip {
        Some(tip) => (tip.height.checked_add(1), tip.id()),
        None => (Some(0), BlockId([0; 32])),
    };
    if Some(header.height) != height || header.parent != parent {
        return Err(StoreError::Inconsistent(format!(
            "block at height {} does not extend the tip",
            header.height
        )));
    }
    if header.state_root != roots.state_root() {
        return Err(StoreError::Inconsistent(
            "block's state_root is not the committed state's".into(),
        ));
    }
    Ok(())
}

/// Whether a store with `roots` and `tip` may [`StateStore::restore`] `changes` with `tip`
/// `restored`: every store's check, shared.
pub fn check_restore(
    roots: &SetRoots,
    tip: Option<&BlockHeader>,
    changes: &StateChanges,
    restored: &BlockHeader,
) -> Result<(), StoreError> {
    if *roots != SetRoots::EMPTY || tip.is_some() {
        return Err(StoreError::Inconsistent(
            "a snapshot is restored only into an empty store".into(),
        ));
    }
    if changes.base != SetRoots::EMPTY || changes.base_tip.is_some() || changes.block.is_some() {
        return Err(StoreError::Inconsistent(
            "restored changes must start from the empty state and carry no block".into(),
        ));
    }
    if restored.state_root != changes.roots.state_root() {
        return Err(StoreError::Inconsistent(
            "the restored tip does not carry the restored state's root".into(),
        ));
    }
    Ok(())
}

/// Whether a store with `tip` may prune witnesses through `through`: every store's check, shared.
pub fn check_prune(tip: Option<&BlockHeader>, through: u64) -> Result<(), StoreError> {
    match tip {
        Some(tip) if through <= tip.height => Ok(()),
        Some(tip) => Err(StoreError::Inconsistent(format!(
            "cannot prune through height {through}, above the tip at {}",
            tip.height
        ))),
        None => Err(StoreError::Inconsistent(
            "nothing to prune before genesis".into(),
        )),
    }
}

/// `block` without its witnesses: every transaction's `witnesses` emptied, everything else as
/// it was. Returns the witnesses dropped. Shared by every store's
/// [`StateStore::prune_witnesses`].
pub fn strip_witnesses(block: &mut Block) -> u64 {
    block
        .body
        .iter_mut()
        .map(|tx| {
            let dropped = tx.witnesses.len() as u64;
            tx.witnesses.clear();
            dropped
        })
        .sum()
}

/// A store's CommitmentSet tree as a [`NodeSource`].
pub struct CommitmentNodes<'a, S: ?Sized>(pub &'a S);

impl<S: StateStore + ?Sized> NodeSource for CommitmentNodes<'_, S> {
    fn node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError> {
        self.0.commitment_node(at)
    }
}

/// A store's NullifierSet tree as a [`NodeSource`].
pub struct NullifierNodes<'a, S: ?Sized>(pub &'a S);

impl<S: StateStore + ?Sized> NodeSource for NullifierNodes<'_, S> {
    fn node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError> {
        self.0.nullifier_node(at)
    }
}
