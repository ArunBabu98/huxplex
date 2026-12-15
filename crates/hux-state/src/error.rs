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

    /// The storage backend failed: I/O, or the database refused the operation.
    #[error("state store backend error: {0}")]
    Backend(String),
}
