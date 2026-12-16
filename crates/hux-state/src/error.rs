//! Errors from the ledger's storage layer.

/// A store could not serve what the ledger asked of it.
///
/// Distinct from a transaction or block being **invalid**: an invalid block is the block's fault
/// and is refused, while a `StoreError` is the node's own fault and must stop it rather than be
/// folded into a validity verdict. A node that treated a corrupt read as "invalid block" would
/// reject the honest chain and fork itself off.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The stored data contradicts itself: a node missing or not matching the digest that points
    /// at it, or a record that does not decode.
    #[error("state store is corrupt: {0}")]
    Corrupt(String),

    /// Changes computed against roots that are no longer the committed ones: another commit got
    /// there first. Recompute them against the current state (see `store` § optimistic
    /// concurrency). Not corruption, and not an invalid block.
    #[error("state changes were computed against roots that are no longer committed")]
    Stale,

    /// Changes that contradict the store or themselves: a block that does not extend the tip, or
    /// whose `state_root` is not the state committed with it. A caller bug, refused before
    /// anything is written.
    #[error("state changes are inconsistent: {0}")]
    Inconsistent(String),

    /// The storage backend failed: I/O, or the database refused the operation.
    #[error("state store backend error: {0}")]
    Backend(String),
}
