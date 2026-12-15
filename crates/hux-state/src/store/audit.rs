//! A full consistency check of a committed store: [`audit()`] (G3 · S7).
//!
//! The block path trusts the store: it loads only the nodes on the paths it touches, and checks
//! each against its parent's digest. That catches a corrupt node *when it is read*, but not:
//!
//! - an **orphan**: a stored node no root reaches, left by a half-applied commit;
//! - a **missing row**: a resource in the tree with no row in the resource table, or the other
//!   way round, which `contains` and `live_resource` would then disagree about;
//! - a **tip out of step with the state**: a header whose `state_root` is not the stored roots'.
//!   This is the precise failure G3-T5 looks for after a crash, and the one a node must never
//!   start from.
//!
//! [`audit()`] reads the whole store and checks all of it against itself, so it is O(state): for
//! startup after an unclean shutdown, for tests, and for snapshots (S8). It is never on the block
//! path. A store it passes is one the block path can trust: every key reachable, every node
//! canonical and digest-checked, and the tip's `state_root` the roots'.

use std::collections::BTreeSet;

use hux_types::consensus::{BlockHeader, BlockId};

use super::{CommitmentNodes, NullifierNodes, SetKind, StateStore};
use crate::{
    error::StoreError,
    smt::{Key, NodeKey, SparseMerkleSet, Walk},
};

/// What a passing [`audit()`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audit {
    /// The tip's height and id, `None` before genesis.
    pub tip: Option<(u64, BlockId)>,
    /// Live resources.
    pub live: usize,
    /// Spent nullifiers.
    pub spent: usize,
    /// Stored tree nodes, both sets together.
    pub nodes: usize,
}

/// Checks that `store` agrees with itself:
///
/// 1. **Each set is exactly its tree.** Walking each tree from its stored root, with every node
///    digest-checked and canonical (see [`SparseMerkleSet::walk`]), reaches exactly the stored
///    keys (live resources or spent nullifiers), and exactly the stored nodes: none missing, no
///    orphans.
/// 2. **Each resource is stored under its own commitment.**
/// 3. **The tip is the state's.** The tip's `state_root` is the stored roots'. The stored block at
///    the tip's height, where kept, has the tip's header, and no block is stored above the tip.
///    With no tip, no block is stored at all. The state may still be non-empty: state changes
///    can be committed without a block (the S5 tests), though the ledger never does.
///
/// Returns [`StoreError::Corrupt`] naming the first disagreement, or the store's own error.
pub fn audit(store: &(impl StateStore + ?Sized)) -> Result<Audit, StoreError> {
    let roots = store.roots()?;

    // 1 and 2, for the CommitmentSet.
    let commitments = SparseMerkleSet::at(roots.commitments).walk(&CommitmentNodes(store))?;
    let mut live = BTreeSet::new();
    store.scan_resources(&mut |(commitment, resource)| {
        if resource.commitment() != commitment {
            return Err(StoreError::Corrupt(
                "a resource is stored under a commitment that is not its own".into(),
            ));
        }
        live.insert(commitment.0);
        Ok(())
    })?;
    check_set("CommitmentSet", "live resources", &commitments, &live)?;
    let commitment_nodes = stored_nodes(store, SetKind::Commitments)?;
    check_nodes("CommitmentSet", &commitments, &commitment_nodes)?;

    // 1, for the NullifierSet.
    let nullifiers = SparseMerkleSet::at(roots.nullifiers).walk(&NullifierNodes(store))?;
    let mut spent = BTreeSet::new();
    store.scan_spent(&mut |nullifier| {
        spent.insert(nullifier.0);
        Ok(())
    })?;
    check_set("NullifierSet", "spent nullifiers", &nullifiers, &spent)?;
    let nullifier_nodes = stored_nodes(store, SetKind::Nullifiers)?;
    check_nodes("NullifierSet", &nullifiers, &nullifier_nodes)?;

    // 3.
    let tip = store.tip()?;
    check_tip(store, tip.as_ref(), roots.state_root())?;

    Ok(Audit {
        tip: tip.map(|header| (header.height, header.id())),
        live: live.len(),
        spent: spent.len(),
        nodes: commitment_nodes.len() + nullifier_nodes.len(),
    })
}

/// The walked keys are exactly the stored ones.
fn check_set(set: &str, rows: &str, walk: &Walk, stored: &BTreeSet<Key>) -> Result<(), StoreError> {
    let reached: BTreeSet<Key> = walk.keys.iter().copied().collect();
    if reached == *stored {
        return Ok(());
    }
    Err(StoreError::Corrupt(format!(
        "the {set} tree holds {} key(s) the store has no row for, and the store has {} {rows} \
         the tree does not hold",
        reached.difference(stored).count(),
        stored.difference(&reached).count(),
    )))
}

/// The positions of every stored node of `set`.
fn stored_nodes(
    store: &(impl StateStore + ?Sized),
    set: SetKind,
) -> Result<BTreeSet<NodeKey>, StoreError> {
    let mut nodes = BTreeSet::new();
    store.scan_nodes(set, &mut |(at, _)| {
        nodes.insert(at);
        Ok(())
    })?;
    Ok(nodes)
}

/// The walked nodes are exactly the stored ones. Their contents were checked by the walk, which
/// loaded every reachable one against its parent's digest; what is left is the unreachable.
fn check_nodes(set: &str, walk: &Walk, stored: &BTreeSet<NodeKey>) -> Result<(), StoreError> {
    if walk.nodes == *stored {
        return Ok(());
    }
    // The walk loaded every node it reached, so a reached node is stored: only orphans remain.
    Err(StoreError::Corrupt(format!(
        "the {set} tree has {} stored node(s) its root does not reach",
        stored.difference(&walk.nodes).count(),
    )))
}

/// The tip carries the stored state's root, and the stored blocks end at the tip.
fn check_tip(
    store: &(impl StateStore + ?Sized),
    tip: Option<&BlockHeader>,
    state_root: [u8; 32],
) -> Result<(), StoreError> {
    let Some(tip) = tip else {
        return match store.block(0)? {
            None => Ok(()),
            Some(_) => Err(StoreError::Corrupt("a block is stored but no tip".into())),
        };
    };
    if tip.state_root != state_root {
        return Err(StoreError::Corrupt(format!(
            "the tip at height {} does not carry the stored state's root",
            tip.height
        )));
    }
    if let Some(block) = store.block(tip.height)?
        && block.header != *tip
    {
        return Err(StoreError::Corrupt(format!(
            "the block stored at height {} is not the tip",
            tip.height
        )));
    }
    if let Some(above) = tip.height.checked_add(1)
        && store.block(above)?.is_some()
    {
        return Err(StoreError::Corrupt(format!(
            "a block is stored above the tip at height {}",
            tip.height
        )));
    }
    Ok(())
}
