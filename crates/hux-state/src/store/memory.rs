//! An in-memory [`StateStore`]: the reference store for tests and property checks.
//!
//! Atomic by construction: [`MemoryStore::commit`] checks the base roots before touching
//! anything, and nothing after that check can fail.

use std::collections::{BTreeMap, BTreeSet};

use hux_types::consensus::{Block, BlockHeader, Nullifier, Resource, ResourceCommitment};

use hux_types::codec::Codec;

use super::{
    Pruned, SetKind, SetRoots, StateChanges, StateStore, StoreSizes, Visit, check_extends,
    check_prune, check_restore, strip_witnesses,
};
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
    pruned_through: Option<u64>,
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
            pruned_through: None,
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

    fn pruned_through(&self) -> Result<Option<u64>, StoreError> {
        Ok(self.pruned_through)
    }

    /// The two sets' lengths; nothing is on disk.
    fn sizes(&self) -> Result<StoreSizes, StoreError> {
        Ok(StoreSizes {
            resources: self.resources.len() as u64,
            spent: self.spent.len() as u64,
            disk_bytes: None,
        })
    }

    fn prune_witnesses(&mut self, through: u64) -> Result<Pruned, StoreError> {
        check_prune(self.tip.as_ref(), through)?;
        let mut pruned = Pruned::default();
        if self.pruned_through.is_some_and(|mark| mark >= through) {
            return Ok(pruned);
        }
        let from = self.pruned_through.map_or(0, |mark| mark + 1);
        for block in self
            .blocks
            .range_mut(from..=through)
            .map(|(_, block)| block)
        {
            let before = block.encode().len();
            let witnesses = strip_witnesses(block);
            if witnesses > 0 {
                pruned.blocks += 1;
                pruned.witnesses += witnesses;
                pruned.bytes += (before - block.encode().len()) as u64;
            }
        }
        self.pruned_through = Some(through);
        Ok(pruned)
    }

    fn restore(&mut self, changes: StateChanges, tip: BlockHeader) -> Result<(), StoreError> {
        check_restore(&self.roots, self.tip.as_ref(), &changes, &tip)?;
        // Nothing below can fail.
        for (commitment, resource) in changes.resources {
            if let Some(resource) = resource {
                self.resources.insert(commitment, resource);
            }
        }
        self.spent.extend(changes.spent);
        self.commitment_nodes.apply(changes.commitment_nodes);
        self.nullifier_nodes.apply(changes.nullifier_nodes);
        self.roots = changes.roots;
        self.tip = Some(tip);
        Ok(())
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
