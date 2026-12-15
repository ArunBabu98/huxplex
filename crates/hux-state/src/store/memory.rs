//! An in-memory [`StateStore`]: the reference store for tests and property checks.
//!
//! Atomic by construction: [`MemoryStore::commit`] checks the base roots before touching
//! anything, and nothing after that check can fail.

use std::collections::{BTreeMap, BTreeSet};

use hux_types::consensus::{Nullifier, Resource, ResourceCommitment};

use super::{SetRoots, StateChanges, StateStore};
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

    fn commit(&mut self, changes: StateChanges) -> Result<(), StoreError> {
        if changes.base != self.roots {
            return Err(StoreError::Stale);
        }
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
        Ok(())
    }
}
