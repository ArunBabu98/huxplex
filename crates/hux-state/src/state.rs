//! Uncommitted state: a [`PendingState`] overlay on a [`StateStore`] (G3 · S5).
//!
//! A block is applied transaction by transaction into one overlay, and each transaction is
//! validated against the overlay **as the previous ones left it**. That is what catches a double
//! spend between two transactions of one block, each valid alone (G3-T1's intra-block case, the
//! one implementations miss). The overlay is then committed atomically, or dropped if anything in
//! the block was invalid (decision D11). The store never sees half a block.
//!
//! # Application (HRM §2)
//!
//! ```text
//! NullifierSet  ∪= tx.nullifiers
//! CommitmentSet −= tx.consumed, += tx.created
//! ```
//!
//! with the live-resource table kept in step with the CommitmentSet: a commitment is in the tree
//! exactly when its resource is in the table.
//!
//! # After a store error
//!
//! Validation reads; application writes the overlay. If a store read fails *during*
//! application, the overlay may be half-updated, and [`PendingState::apply`] returns the error.
//! The overlay must then be dropped, never committed. Its trees and tables could disagree, and
//! `commit` would write that disagreement.

use std::collections::{BTreeMap, BTreeSet};

use hux_types::consensus::{BlockId, Hash32, Nullifier, Resource, ResourceCommitment, Transaction};

use crate::{
    error::StoreError,
    logic::spender_binding,
    parallel::TxMemo,
    params::LedgerParams,
    smt::SparseMerkleSet,
    stf::{CheckedTx, InvalidTx, StateView, StfError, check_new_resource, validate_with},
    store::{CommitmentNodes, NullifierNodes, SetRoots, StateChanges, StateStore},
};

/// Uncommitted changes over a committed store.
pub struct PendingState<'s, S: StateStore + ?Sized> {
    store: &'s S,
    base: SetRoots,
    base_tip: Option<BlockId>,
    resources: BTreeMap<ResourceCommitment, Option<Resource>>,
    spent: BTreeSet<Nullifier>,
    commitments: SparseMerkleSet,
    nullifiers: SparseMerkleSet,
}

impl<'s, S: StateStore + ?Sized> PendingState<'s, S> {
    /// An empty overlay on `store`'s committed state.
    pub fn open(store: &'s S) -> Result<Self, StoreError> {
        let base = store.roots()?;
        let base_tip = store.tip()?.map(|header| header.id());
        Ok(PendingState {
            store,
            base,
            base_tip,
            resources: BTreeMap::new(),
            spent: BTreeSet::new(),
            commitments: SparseMerkleSet::at(base.commitments),
            nullifiers: SparseMerkleSet::at(base.nullifiers),
        })
    }

    /// The roots including uncommitted changes.
    pub fn roots(&self) -> SetRoots {
        SetRoots {
            commitments: self.commitments.root_child(),
            nullifiers: self.nullifiers.root_child(),
        }
    }

    /// The `state_root` including uncommitted changes (decision D6).
    pub fn state_root(&self) -> Hash32 {
        self.roots().state_root()
    }

    /// Validates `tx` against this overlay and, if valid, applies it. An invalid transaction
    /// changes nothing.
    pub fn apply(
        &mut self,
        params: &LedgerParams,
        tx: &Transaction,
    ) -> Result<CheckedTx, StfError> {
        self.apply_with(params, tx, None)
    }

    /// [`Self::apply`], with the signature and program results parallel validation computed
    /// ahead for `tx` (G4 D18; see [`validate_with`]). The outcome is exactly [`Self::apply`]'s.
    pub fn apply_with(
        &mut self,
        params: &LedgerParams,
        tx: &Transaction,
        memo: Option<&TxMemo>,
    ) -> Result<CheckedTx, StfError> {
        let checked = validate_with(params, self, tx, memo)?;
        for (commitment, nullifier) in tx.body.consumed.iter().zip(&tx.body.nullifiers) {
            self.consume(commitment, nullifier)?;
        }
        for (commitment, resource) in tx.body.created.iter().zip(&tx.outputs) {
            self.create(*commitment, resource.clone())?;
        }
        Ok(checked)
    }

    /// Creates `resources` with no inputs: **genesis only**, the one place supply is created
    /// (ADR-0024 §4). Each must be well formed and fresh under D8, exactly as a transaction
    /// output; a fault is reported at the resource's position, as [`InvalidTx`]'s `Output*`
    /// variants. Validates all of them before creating any.
    pub fn allocate(
        &mut self,
        params: &LedgerParams,
        resources: &[Resource],
    ) -> Result<(), StfError> {
        let mut seen = BTreeSet::new();
        for (output, resource) in resources.iter().enumerate() {
            let scheme = resource
                .suite
                .signature_scheme()
                .map_err(|_| InvalidTx::UnsupportedSuite)?;
            check_new_resource(params, self, resource.suite, scheme, resource)
                .map_err(|error| error.at(output))?;
            if !seen.insert(resource.commitment()) {
                return Err(InvalidTx::DuplicateOutput { output }.into());
            }
        }
        for resource in resources {
            self.create(resource.commitment(), resource.clone())?;
        }
        Ok(())
    }

    /// The changes to commit, with no block (the ledger attaches one). Their base is the roots
    /// and tip this overlay was opened on, so a store that has moved since refuses them.
    ///
    /// Every part is the exact difference from the store: tree nodes through
    /// [`SparseMerkleSet::take_diff`], and resources without the ones created and consumed within
    /// this overlay, which the store never held. So the changes depend only on the base and the
    /// resulting state, never on the order transactions were applied in (G3-T2).
    pub fn into_changes(mut self) -> Result<StateChanges, StoreError> {
        let store = self.store;
        let roots = self.roots();
        let commitment_nodes = self.commitments.take_diff(&CommitmentNodes(store))?;
        let nullifier_nodes = self.nullifiers.take_diff(&NullifierNodes(store))?;
        let mut resources = BTreeMap::new();
        for (commitment, resource) in self.resources {
            // A `None` for a resource the store does not hold was created and consumed here.
            if resource.is_some() || store.resource(&commitment)?.is_some() {
                resources.insert(commitment, resource);
            }
        }
        Ok(StateChanges {
            base: self.base,
            base_tip: self.base_tip,
            block: None,
            roots,
            commitment_nodes,
            nullifier_nodes,
            resources,
            spent: self.spent,
        })
    }

    /// Removes a live resource and spends its nullifier. Validation has established both facts;
    /// a tree that disagrees is corrupt.
    fn consume(
        &mut self,
        commitment: &ResourceCommitment,
        nullifier: &Nullifier,
    ) -> Result<(), StoreError> {
        let store = self.store;
        if !self
            .commitments
            .remove(&CommitmentNodes(store), &commitment.0)?
        {
            return Err(StoreError::Corrupt(
                "a live resource's commitment is not in the CommitmentSet".into(),
            ));
        }
        if !self
            .nullifiers
            .insert(&NullifierNodes(store), &nullifier.0)?
        {
            return Err(StoreError::Corrupt(
                "an unspent nullifier is already in the NullifierSet".into(),
            ));
        }
        self.resources.insert(*commitment, None);
        self.spent.insert(*nullifier);
        Ok(())
    }

    /// Adds a fresh resource. Validation has established freshness; a tree that already holds the
    /// commitment is corrupt.
    fn create(
        &mut self,
        commitment: ResourceCommitment,
        resource: Resource,
    ) -> Result<(), StoreError> {
        let store = self.store;
        if !self
            .commitments
            .insert(&CommitmentNodes(store), &commitment.0)?
        {
            return Err(StoreError::Corrupt(
                "a fresh resource's commitment is already in the CommitmentSet".into(),
            ));
        }
        self.resources.insert(commitment, Some(resource));
        Ok(())
    }
}

impl<S: StateStore + ?Sized> StateView for PendingState<'_, S> {
    fn live_resource(
        &self,
        commitment: &ResourceCommitment,
    ) -> Result<Option<Resource>, StoreError> {
        match self.resources.get(commitment) {
            Some(pending) => Ok(pending.clone()),
            None => self.store.resource(commitment),
        }
    }

    fn is_spent(&self, nullifier: &Nullifier) -> Result<bool, StoreError> {
        Ok(self.spent.contains(nullifier) || self.store.is_spent(nullifier)?)
    }
}

/// The nullifier `resource` will have when spent on `params`' network: what a transaction
/// consuming it must carry.
pub fn nullifier_of(params: &LedgerParams, resource: &Resource) -> Nullifier {
    resource.nullifier(&spender_binding(params.network))
}
