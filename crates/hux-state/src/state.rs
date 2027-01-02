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
//! # The trees are updated per block (G4 · S9a)
//!
//! Validation reads only the tables: the live resources and spent nullifiers, through
//! [`StateView`]. So applying a transaction updates the tables at once and **records** its tree
//! changes, and the trees catch up in one [`SparseMerkleSet::apply_batch`] per set when a root
//! is asked for ([`PendingState::roots`], [`PendingState::state_root`],
//! [`PendingState::into_changes`]). Each tree node a block touches is then loaded and rehashed
//! once, not once per key beneath it. The trees reached are those of the same changes applied
//! one at a time, because a sparse Merkle set's tree is a function of the set alone; the roots,
//! and so every `state_root`, are unchanged.
//!
//! What the recorded changes state is what the tables know: a consumed commitment was in the
//! CommitmentSet, a created one was not, a spent nullifier was not in the NullifierSet. The batch
//! checks each against the tree, as one-at-a-time updates checked each insert and remove, so a
//! tree out of step with its tables is still [`StoreError::Corrupt`]. It is found when the trees
//! catch up, not inside the transaction that exposed it. Either way the block is not committed.
//!
//! # After a store error
//!
//! Validation reads; application writes the overlay. If a store read fails *during* application
//! or while the trees catch up, the overlay may be half-updated, and the call returns the error.
//! The overlay must then be dropped, never committed. Its trees and tables could disagree, and
//! `commit` would write that disagreement.

use std::collections::{BTreeMap, BTreeSet};

use hux_types::consensus::{BlockId, Hash32, Nullifier, Resource, ResourceCommitment, Transaction};

use crate::{
    authority::{Authority, NoAuthority},
    error::StoreError,
    logic::spender_binding,
    parallel::TxMemo,
    params::LedgerParams,
    smt::{Batch, Change, Key, SparseMerkleSet},
    stf::{CheckedTx, Creation, InvalidTx, StateView, StfError, check_new_resource, validate_with},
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
    /// CommitmentSet changes recorded since the tree last caught up ([`Self::flush`]).
    commitment_batch: Batch,
    /// NullifierSet changes recorded since the tree last caught up.
    nullifier_batch: Batch,
    /// The HUX the applied transactions burned (G7 · S3), for [`StateChanges::burned`].
    burned: u128,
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
            commitment_batch: Batch::new(),
            nullifier_batch: Batch::new(),
            burned: 0,
        })
    }

    /// The roots including uncommitted changes. Brings the trees up to date first
    /// ([module docs](self)), which reads the store and can find it corrupt.
    pub fn roots(&mut self) -> Result<SetRoots, StoreError> {
        self.flush()?;
        Ok(SetRoots {
            commitments: self.commitments.root_child(),
            nullifiers: self.nullifiers.root_child(),
        })
    }

    /// The `state_root` including uncommitted changes (decision D6). Brings the trees up to date
    /// first, as [`Self::roots`] does.
    pub fn state_root(&mut self) -> Result<Hash32, StoreError> {
        Ok(self.roots()?.state_root())
    }

    /// Validates `tx` against this overlay and, if valid, applies it. An invalid transaction
    /// changes nothing. Under [`NoAuthority`]: see [`Self::apply_under`].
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
        self.apply_under(params, &NoAuthority, tx, memo)
    }

    /// [`Self::apply_with`] under the chain's `authority`, which checks a slash's evidence
    /// (G7 · S4, D8): how the ledger applies a block.
    pub fn apply_under(
        &mut self,
        params: &LedgerParams,
        authority: &dyn Authority,
        tx: &Transaction,
        memo: Option<&TxMemo>,
    ) -> Result<CheckedTx, StfError> {
        let checked = validate_with(params, authority, self, tx, memo)?;
        self.burned = self.burned.saturating_add(checked.burned);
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
            check_new_resource(
                params,
                self,
                resource.suite,
                scheme,
                resource,
                Creation::Genesis,
            )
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

    /// Creates genesis's chain-spec marker ([`crate::logic::chain_spec_marker`]). Only
    /// [`crate::ledger::Ledger::genesis`] calls this, after the allocations: the marker skips
    /// D8, which would refuse it, as it refuses one in any allocation or transaction output.
    pub(crate) fn mark_chain_spec(&mut self, marker: Resource) -> Result<(), StoreError> {
        self.create(marker.commitment(), marker)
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
        let roots = self.roots()?;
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
            burned: self.burned,
        })
    }

    /// Brings both trees up to date with the changes recorded since they last were: one
    /// [`SparseMerkleSet::apply_batch`] per set. A tree that disagrees with what the tables
    /// recorded is corrupt, and the overlay must then be dropped ([module docs](self)).
    fn flush(&mut self) -> Result<(), StoreError> {
        let store = self.store;
        let commitments = std::mem::take(&mut self.commitment_batch);
        self.commitments
            .apply_batch(&CommitmentNodes(store), &commitments)
            .map_err(|error| in_set("CommitmentSet", error))?;
        let nullifiers = std::mem::take(&mut self.nullifier_batch);
        self.nullifiers
            .apply_batch(&NullifierNodes(store), &nullifiers)
            .map_err(|error| in_set("NullifierSet", error))
    }

    /// Removes a live resource and spends its nullifier. Validation has established both facts,
    /// and the batches record them for the trees to check ([`Self::flush`]).
    fn consume(
        &mut self,
        commitment: &ResourceCommitment,
        nullifier: &Nullifier,
    ) -> Result<(), StoreError> {
        record(
            &mut self.commitment_batch,
            commitment.0,
            Change::REMOVE,
            "a live resource's commitment is not in the CommitmentSet",
        )?;
        record(
            &mut self.nullifier_batch,
            nullifier.0,
            Change::INSERT,
            "an unspent nullifier is already in the NullifierSet",
        )?;
        self.resources.insert(*commitment, None);
        self.spent.insert(*nullifier);
        Ok(())
    }

    /// Adds a fresh resource. Validation has established freshness, and the batch records it for
    /// the tree to check.
    fn create(
        &mut self,
        commitment: ResourceCommitment,
        resource: Resource,
    ) -> Result<(), StoreError> {
        record(
            &mut self.commitment_batch,
            commitment.0,
            Change::INSERT,
            "a fresh resource's commitment is already in the CommitmentSet",
        )?;
        self.resources.insert(commitment, Some(resource));
        Ok(())
    }
}

/// Records `change` to `key` in `batch`, after any change already recorded there: the key must
/// be, before this change, where the last one left it. If it is not, the tables the caller
/// validated against disagree with the changes recorded from them, and the state is
/// [`StoreError::Corrupt`] with `conflict` as the reason.
///
/// A key created and consumed within one batch is left as a check that it was absent before:
/// the tree still confirms what the tables said.
fn record(batch: &mut Batch, key: Key, change: Change, conflict: &str) -> Result<(), StoreError> {
    match batch.get_mut(&key) {
        Some(recorded) if recorded.after != change.before => {
            Err(StoreError::Corrupt(conflict.into()))
        }
        Some(recorded) => {
            recorded.after = change.after;
            Ok(())
        }
        None => {
            batch.insert(key, change);
            Ok(())
        }
    }
}

/// Names the set a corruption was found in; other errors pass unchanged.
fn in_set(set: &str, error: StoreError) -> StoreError {
    match error {
        StoreError::Corrupt(reason) => StoreError::Corrupt(format!("{set}: {reason}")),
        other => other,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Validation guarantees what `record` checks, so no valid run reaches its conflict: these
    /// cases are the only place it is exercised.
    #[test]
    fn recorded_changes_chain_and_a_conflict_is_corrupt() {
        let key = [7; 32];
        let mut batch = Batch::new();
        record(&mut batch, key, Change::INSERT, "x").unwrap();
        assert_eq!(batch[&key], Change::INSERT);
        // Created then consumed in one block: left as a check that the key was absent before.
        record(&mut batch, key, Change::REMOVE, "x").unwrap();
        assert_eq!(
            batch[&key],
            Change {
                before: false,
                after: false
            }
        );
        // And created again.
        record(&mut batch, key, Change::INSERT, "x").unwrap();
        assert_eq!(batch[&key], Change::INSERT);

        // Inserted twice, or removed twice: the second disagrees with where the first left it.
        let conflict = record(&mut batch, key, Change::INSERT, "twice");
        assert_eq!(conflict, Err(StoreError::Corrupt("twice".into())));
        let mut batch = Batch::from([(key, Change::REMOVE)]);
        assert!(matches!(
            record(&mut batch, key, Change::REMOVE, "twice"),
            Err(StoreError::Corrupt(_))
        ));
        assert_eq!(
            batch[&key],
            Change::REMOVE,
            "a refused change is not recorded"
        );
    }

    #[test]
    fn a_corruption_names_its_set_and_other_errors_pass_unchanged() {
        assert_eq!(
            in_set("NullifierSet", StoreError::Corrupt("gone".into())),
            StoreError::Corrupt("NullifierSet: gone".into())
        );
        assert_eq!(in_set("NullifierSet", StoreError::Stale), StoreError::Stale);
    }
}
