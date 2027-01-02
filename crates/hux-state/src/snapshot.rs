//! Snapshots: the whole state at one block, exported, sent and restored (G3 · S8, decision D13).
//!
//! Once witnesses are pruned (decision D12, [`StateStore::prune_witnesses`]), history no longer
//! replays: a pruned block's signature proofs have nothing to verify against. A new node
//! therefore joins from a **snapshot**, the state after some block, and validates onward from
//! there. G3-T4 is that this works: the restored node and a node that replayed the full history
//! agree on every later root.
//!
//! # What a snapshot is
//!
//! ```text
//! Snapshot = version: u8 (= 1)
//!          ‖ header: BlockHeader                      // the block the state is the state after
//!          ‖ resources: len ‖ Resource…               // every live resource, ascending by commitment
//!          ‖ spent: len ‖ Nullifier…                  // every spent nullifier, ascending
//! ```
//!
//! in the canonical [`Codec`]. The order is part of the format, and a decoder refuses anything
//! else, so **one state at one block has exactly one snapshot encoding**: two honest nodes
//! export byte-identical snapshots, and a snapshot can be named by its bytes' hash when G6 signs
//! and gossips them. The trees' nodes are not included. They are derived data, and a restore
//! rebuilds them, which is also what checks the content.
//!
//! # Why a restored snapshot can be trusted
//!
//! A snapshot proves nothing by itself: anyone can write a header and a list of resources.
//! [`Snapshot::restore`] therefore takes the [`BlockId`] the caller **already trusts**, and:
//!
//! 1. refuses a snapshot whose header is not that block;
//! 2. rebuilds both sparse Merkle sets from the listed keys and refuses unless the result is the
//!    header's `state_root`.
//!
//! A `state_root` commits to the sets exactly (BLAKE3 collision resistance, decision D3), so a
//! restored state is the trusted block's state, or the restore fails. Where the trusted id comes
//! from is consensus's question: at G6, a block's finality certificate. Until then the caller
//! supplies it, such as a test's full-history node, or an operator's checkpoint.
//!
//! # Size
//!
//! A snapshot is one value in memory, bounded by [`MAX_SNAPSHOT_LEN`] at decode. That suits a
//! devnet. Chunked state sync for a large state is a later gate's (storage.md § Pruning &
//! snapshots).

use std::collections::{BTreeMap, BTreeSet};

use hux_types::{
    codec::{Codec, CodecError, from_canonical, to_canonical},
    consensus::{BlockHeader, BlockId, Hash32, Nullifier, Resource},
};
use serde::{Deserialize, Serialize};

use crate::{
    error::StoreError,
    smt::{SparseMerkleSet, reference_root},
    store::{CommitmentNodes, NullifierNodes, SetRoots, StateChanges, StateStore, state_root_of},
};

/// The snapshot format this build writes and reads.
pub const SNAPSHOT_VERSION: u8 = 1;

/// The largest snapshot [`Codec::decode`] accepts: 256 MiB, checked before any decoding work. A
/// bound against memory exhaustion from an untrusted peer, sized for a devnet state (about a
/// million live resources). A larger state needs chunked sync, not a larger bound.
pub const MAX_SNAPSHOT_LEN: usize = 256 * 1024 * 1024;

/// The state after one block: its header, every live resource, every spent nullifier. See the
/// [module docs](self).
///
/// The fields are private: a `Snapshot` is always in canonical order, whether built by
/// [`Self::new`], [`Self::export`] or [`Codec::decode`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SnapshotWire")]
pub struct Snapshot {
    version: u8,
    header: BlockHeader,
    resources: Vec<Resource>,
    spent: Vec<Nullifier>,
}

/// The wire form [`Snapshot`] decodes through, so the canonical order is checked at decode.
#[derive(Deserialize)]
struct SnapshotWire {
    version: u8,
    header: BlockHeader,
    resources: Vec<Resource>,
    spent: Vec<Nullifier>,
}

impl TryFrom<SnapshotWire> for Snapshot {
    type Error = NonCanonicalSnapshot;

    fn try_from(wire: SnapshotWire) -> Result<Self, NonCanonicalSnapshot> {
        if wire.version != SNAPSHOT_VERSION {
            return Err(NonCanonicalSnapshot::Version(wire.version));
        }
        Snapshot::new(wire.header, wire.resources, wire.spent)
    }
}

/// Why a snapshot is not in its one canonical form.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NonCanonicalSnapshot {
    /// A version this build does not read.
    #[error("snapshot version {0}; this build reads version {SNAPSHOT_VERSION}")]
    Version(u8),
    /// `resources[index]`'s commitment is not above the previous one's: out of order, or a
    /// duplicate.
    #[error("resource {index} is out of order or repeated")]
    ResourceOrder {
        /// The position of the first resource out of order.
        index: usize,
    },
    /// `spent[index]` is not above the previous nullifier.
    #[error("nullifier {index} is out of order or repeated")]
    NullifierOrder {
        /// The position of the first nullifier out of order.
        index: usize,
    },
}

/// Why [`Snapshot::restore`] refused a snapshot. Nothing is written in any case.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RestoreError {
    /// The snapshot is of another block than the one the caller trusts.
    #[error("the snapshot is of block {actual:?}, not the trusted {trusted:?}")]
    Untrusted {
        /// The block the caller trusts.
        trusted: BlockId,
        /// The block the snapshot's header is.
        actual: BlockId,
    },
    /// The listed resources and nullifiers are not the header's state.
    #[error("the snapshot's sets have state_root {computed:?}, its header declares {declared:?}")]
    StateRootMismatch {
        /// The header's `state_root`.
        declared: Hash32,
        /// The root of the listed sets.
        computed: Hash32,
    },
    /// The store already holds a state: a snapshot is restored only into an empty one.
    #[error("the store is not empty")]
    NotEmpty,
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl Snapshot {
    /// The snapshot of `resources` and `spent` after the block `header`, which must be in
    /// canonical order: resources strictly ascending by commitment, nullifiers strictly
    /// ascending. Checks the order only: whether the content is `header`'s state is
    /// [`Self::restore`]'s to check.
    pub fn new(
        header: BlockHeader,
        resources: Vec<Resource>,
        spent: Vec<Nullifier>,
    ) -> Result<Self, NonCanonicalSnapshot> {
        let commitments: Vec<_> = resources.iter().map(Resource::commitment).collect();
        if let Some(index) = first_not_ascending(&commitments) {
            return Err(NonCanonicalSnapshot::ResourceOrder { index });
        }
        if let Some(index) = first_not_ascending(&spent) {
            return Err(NonCanonicalSnapshot::NullifierOrder { index });
        }
        Ok(Snapshot {
            version: SNAPSHOT_VERSION,
            header,
            resources,
            spent,
        })
    }

    /// The snapshot of `store`'s committed state at its tip.
    ///
    /// Checked before it is returned: the root recomputed from the exported keys, straight from
    /// the definition ([`reference_root`]), must be the tip's `state_root`. A store that
    /// disagrees with itself never exports. That fails as [`StoreError::Corrupt`], as exporting
    /// before genesis fails as [`StoreError::Inconsistent`].
    pub fn export(store: &(impl StateStore + ?Sized)) -> Result<Self, StoreError> {
        let header = store.tip()?.ok_or_else(|| {
            StoreError::Inconsistent("there is no state to snapshot before genesis".into())
        })?;
        let mut resources = Vec::new();
        store.scan_resources(&mut |(_, resource)| {
            resources.push(resource);
            Ok(())
        })?;
        let mut spent = Vec::new();
        store.scan_spent(&mut |nullifier| {
            spent.push(nullifier);
            Ok(())
        })?;
        let snapshot = Snapshot::new(header, resources, spent).map_err(|error| {
            StoreError::Corrupt(format!("the store scanned out of order: {error}"))
        })?;
        let computed = snapshot.reference_state_root();
        if computed != snapshot.header.state_root {
            return Err(StoreError::Corrupt(
                "the stored sets are not the tip's state".into(),
            ));
        }
        Ok(snapshot)
    }

    /// Restores this snapshot into the empty `store`, if it is the state of the block `trusted`.
    ///
    /// Checks the header is `trusted` and rebuilds both trees, comparing the result to the
    /// header's `state_root` (see the [module docs](self)), then commits everything in one
    /// [`StateStore::restore`]. On success the store's tip is the snapshot's header, and a
    /// [`crate::ledger::Ledger`] over it validates the next block exactly as a node that
    /// replayed the full history would. No block at or below the tip is stored.
    pub fn restore(
        &self,
        store: &mut (impl StateStore + ?Sized),
        trusted: &BlockId,
    ) -> Result<(), RestoreError> {
        if store.roots()? != SetRoots::EMPTY || store.tip()?.is_some() {
            return Err(RestoreError::NotEmpty);
        }
        let actual = self.header.id();
        if actual != *trusted {
            return Err(RestoreError::Untrusted {
                trusted: *trusted,
                actual,
            });
        }

        let mut commitments = SparseMerkleSet::new();
        let mut resources = BTreeMap::new();
        for resource in &self.resources {
            let commitment = resource.commitment();
            commitments.insert(&CommitmentNodes(&*store), &commitment.0)?;
            resources.insert(commitment, Some(resource.clone()));
        }
        let mut nullifiers = SparseMerkleSet::new();
        for nullifier in &self.spent {
            nullifiers.insert(&NullifierNodes(&*store), &nullifier.0)?;
        }
        let roots = SetRoots {
            commitments: commitments.root_child(),
            nullifiers: nullifiers.root_child(),
        };
        let computed = roots.state_root();
        if computed != self.header.state_root {
            return Err(RestoreError::StateRootMismatch {
                declared: self.header.state_root,
                computed,
            });
        }

        let changes = StateChanges {
            base: SetRoots::EMPTY,
            base_tip: None,
            roots,
            resources,
            spent: self.spent.iter().copied().collect::<BTreeSet<_>>(),
            commitment_nodes: commitments.take_changes(),
            nullifier_nodes: nullifiers.take_changes(),
            block: None,
            // A restore applies no transaction, so it burns nothing.
            burned: 0,
        };
        store.restore(changes, self.header.clone())?;
        Ok(())
    }

    /// The block this is the state after.
    pub fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// Every live resource, ascending by commitment.
    pub fn resources(&self) -> &[Resource] {
        &self.resources
    }

    /// Every spent nullifier, ascending.
    pub fn spent(&self) -> &[Nullifier] {
        &self.spent
    }

    /// The `state_root` of the listed sets, computed from the definition.
    fn reference_state_root(&self) -> Hash32 {
        let commitments: Vec<_> = self.resources.iter().map(|r| r.commitment().0).collect();
        let nullifiers: Vec<_> = self.spent.iter().map(|n| n.0).collect();
        state_root_of(&reference_root(&commitments), &reference_root(&nullifiers))
    }
}

impl Codec for Snapshot {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_SNAPSHOT_LEN)
    }
}

/// The first position whose item is not strictly above the one before it.
fn first_not_ascending<T: Ord>(items: &[T]) -> Option<usize> {
    items
        .windows(2)
        .position(|pair| pair[0] >= pair[1])
        .map(|i| i + 1)
}
