//! An in-memory [`StateStore`]: the reference store for tests and property checks.
//!
//! Atomic by construction: [`MemoryStore::commit`] checks the base roots before touching
//! anything, and nothing after that check can fail.

use std::collections::{BTreeMap, BTreeSet};

use hux_types::consensus::{Block, BlockHeader, Nullifier, Resource, ResourceCommitment};

use super::{SetKind, SetRoots, StateChanges, StateStore, Visit, check_extends};
use crate::{
    error::StoreError,
    smt::{MemoryNodes, Node, NodeKey, NodeSource},
};

/// Committed ledger state, held in memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryStore {
    resources: BTreeMap<ResourceCommitment, Resource>,
    spent: BTreeSet<Nullifier>,
    commitment_nodes: MemoryNodes,
    nullifier_nodes: MemoryNodes,
    roots: SetRoots,
    /// Kept apart from `blocks`: a store restored from a snapshot (S8) has a tip but not the
    /// blocks below it.
    tip: Option<BlockHeader>,
    blocks: BTreeMap<u64, Block>,
}

impl MemoryStore {
    /// An empty ledger.
    pub fn new() -> Self {
        MemoryStore {
            resources: BTreeMap::new(),
            spent: BTreeSet::new(),
            commitment_nodes: MemoryNodes::default(),
            nullifier_nodes: MemoryNodes::default(),
            roots: SetRoots::EMPTY,
            tip: None,
            blocks: BTreeMap::new(),
        }
    }

    /// Every live resource, by commitment.
    pub fn live_resources(&self) -> &BTreeMap<ResourceCommitment, Resource> {
        &self.resources
    }

    /// Every spent nullifier.
    pub fn spent_nullifiers(&self) -> &BTreeSet<Nullifier> {
        &self.spent
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl StateStore for MemoryStore {
    fn resource(&self, commitment: &ResourceCommitment) -> Result<Option<Resource>, StoreError> {
        Ok(self.resources.get(commitment).cloned())
    }

    fn is_spent(&self, nullifier: &Nullifier) -> Result<bool, StoreError> {
        Ok(self.spent.contains(nullifier))
    }

    fn commitment_node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError> {
        self.commitment_nodes.node(at)
    }

    fn nullifier_node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError> {
        self.nullifier_nodes.node(at)
    }

    fn roots(&self) -> Result<SetRoots, StoreError> {
        Ok(self.roots)
    }

    fn tip(&self) -> Result<Option<BlockHeader>, StoreError> {
        Ok(self.tip.clone())
    }

    fn block(&self, height: u64) -> Result<Option<Block>, StoreError> {
        Ok(self.blocks.get(&height).cloned())
    }

    fn scan_resources(
        &self,
        visit: Visit<'_, (ResourceCommitment, Resource)>,
    ) -> Result<(), StoreError> {
        self.resources
            .iter()
            .try_for_each(|(commitment, resource)| visit((*commitment, resource.clone())))
    }

    fn scan_spent(&self, visit: Visit<'_, Nullifier>) -> Result<(), StoreError> {
        self.spent
            .iter()
            .try_for_each(|nullifier| visit(*nullifier))
    }

    fn scan_nodes(
        &self,
        set: SetKind,
        visit: Visit<'_, (NodeKey, Node)>,
    ) -> Result<(), StoreError> {
        let nodes = match set {
            SetKind::Commitments => &self.commitment_nodes,
            SetKind::Nullifiers => &self.nullifier_nodes,
        };
        nodes
            .nodes()
            .iter()
            .try_for_each(|(at, node)| visit((*at, *node)))
    }

    fn commit(&mut self, changes: StateChanges) -> Result<(), StoreError> {
        let tip = self.tip()?;
        if changes.base != self.roots || changes.base_tip != tip.as_ref().map(BlockHeader::id) {
            return Err(StoreError::Stale);
        }
        if let Some(block) = &changes.block {
            check_extends(tip.as_ref(), block, &changes.roots)?;
        }
        // Nothing below can fail: the commit is all or nothing.
        for (commitment, resource) in changes.resources {
            match resource {
                Some(resource) => self.resources.insert(commitment, resource),
                None => self.resources.remove(&commitment),
            };
        }
        self.spent.extend(changes.spent);
        self.commitment_nodes.apply(changes.commitment_nodes);
        self.nullifier_nodes.apply(changes.nullifier_nodes);
        self.roots = changes.roots;
        if let Some(block) = changes.block {
            self.tip = Some(block.header.clone());
            self.blocks.insert(block.header.height, block);
        }
        Ok(())
    }
}
