//! The ledger on disk: [`RedbStore`], a [`StateStore`] in one redb file (ADR-0024 §2, G3 · S7).
//!
//! # Atomicity and durability
//!
//! [`RedbStore::commit`] writes a whole [`StateChanges`] (resources, nullifiers, the node changes of
//! both trees, the roots, the block and the tip) in **one redb write transaction**, committed with
//! [`Durability::Immediate`] and two-phase commit:
//!
//! - **Atomic.** redb commits a transaction by flipping one commit slot, so after a crash the file
//!   holds the state before the commit or after it, never a mixture. That is the property G3-T5
//!   tests by killing a process mid-commit: the stored tip always carries the stored roots.
//! - **Durable when acknowledged.** `commit` returns only once the data is fsynced. A block a node
//!   has acknowledged (voted on, gossiped, answered a client about) survives a crash.
//! - **Two-phase commit.** redb's own docs describe an attack in which a process that controls
//!   flush order and can crash the writer gets a single-phase commit to apply partially.
//!   Two-phase commit closes it for one extra fsync per commit, once a block: cheap at block
//!   rate, and a ledger is exactly what such an attacker wants.
//!
//! A commit refused for staleness or inconsistency is refused **before** the transaction opens,
//! and a commit that fails inside it is dropped, which aborts it. Either way nothing is written.
//!
//! # Concurrency
//!
//! redb locks the file, so one `RedbStore` per file per machine, and `commit` takes `&mut self`,
//! so one writer. The committed roots and tip are therefore cached in memory: nothing else can
//! move them.
//!
//! # Memory
//!
//! redb caches the pages it reads and writes, by default up to 1 GiB **per open file**. A ledger
//! keeps every block, so under that default a node's memory follows its ledger's size for the
//! first gigabyte: growth no operator asked for, and one that hides a real leak. The cache is
//! capped at [`CACHE_BYTES`] instead (G7 · S13, D27). A cap changes what is read from the file
//! again, never what is read: the file is the state, the cache only a copy of some of its pages.
//!
//! # On-disk format, version 1
//!
//! Tables, by name ([`tables`]). Keys sort as redb compares them: arrays element by element,
//! integers by value.
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | `resources` | commitment, 32 B | the resource, in the canonical [`Codec`] |
//! | `spent` | nullifier, 32 B | `()` |
//! | `commitment_nodes`, `nullifier_nodes` | position: `depth ‖ prefix`, 33 B | node: `left ‖ right`, 66 B |
//! | `blocks` | height, `u64` | the block, in the canonical [`Codec`] |
//! | `meta` | `"format"`, `"roots"`, `"tip"`, `"pruned_through"` | [`FORMAT`]; roots `commitments ‖ nullifiers`, 66 B; the tip header, in the canonical [`Codec`]; the pruning mark, `u64` little-endian, 8 B |
//!
//! A pruned block (G3 · S8) is stored as the same block with every transaction's witnesses
//! emptied, still in the canonical [`Codec`]. A restored store (S8) has a tip and no block at or
//! below it.
//!
//! A child (a root, or one side of a node) is 33 bytes: a tag (`0` empty, `1` leaf, `2` node)
//! then the key or digest, all zeros when empty. Decoding is strict: an unknown tag, a non-zero
//! empty child, a wrong length, or a position with bits set below its depth is
//! [`StoreError::Corrupt`]. This format is **local**, never hashed and never sent, so changing it
//! is a migration, not a fork. The consensus encodings it embeds are the [`Codec`]'s, so a
//! stored block re-encodes to the bytes that were hashed.

use std::path::{Path, PathBuf};

use hux_types::{
    codec::Codec,
    consensus::{Block, BlockHeader, Nullifier, Resource, ResourceCommitment},
};
use redb::{Database, Durability, ReadableTable, ReadableTableMetadata, TableDefinition};

use super::{
    Pruned, SetKind, SetRoots, StateChanges, StateStore, StoreSizes, Visit, check_extends,
    check_prune, check_restore, strip_witnesses,
};
use crate::{
    error::StoreError,
    smt::{Child, Key, Node, NodeKey, leading_bits},
};

/// The format this build reads and writes, stored under `meta["format"]`.
pub const FORMAT: &[u8] = b"huxplex-state/1";

/// The most memory redb's page cache may take for one ledger: 64 MiB (G7 · S13, D27; see the
/// module documentation). Room for the upper levels of both trees and the blocks being checked,
/// which are what each commit reads again.
pub const CACHE_BYTES: usize = 64 * 1024 * 1024;

/// The tables of format version 1. Public as the format's documentation, and so tools and tests
/// can inspect a store with redb directly.
pub mod tables {
    use redb::TableDefinition;

    /// Live resources by commitment.
    pub const RESOURCES: TableDefinition<[u8; 32], &[u8]> = TableDefinition::new("resources");
    /// Spent nullifiers.
    pub const SPENT: TableDefinition<[u8; 32], ()> = TableDefinition::new("spent");
    /// The CommitmentSet's tree nodes by position.
    pub const COMMITMENT_NODES: TableDefinition<[u8; 33], [u8; 66]> =
        TableDefinition::new("commitment_nodes");
    /// The NullifierSet's tree nodes by position.
    pub const NULLIFIER_NODES: TableDefinition<[u8; 33], [u8; 66]> =
        TableDefinition::new("nullifier_nodes");
    /// Committed blocks by height.
    pub const BLOCKS: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
    /// The format version, the committed roots, and the tip.
    pub const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
}

use tables::{BLOCKS, COMMITMENT_NODES, META, NULLIFIER_NODES, RESOURCES, SPENT};

const META_FORMAT: &str = "format";
const META_ROOTS: &str = "roots";
const META_TIP: &str = "tip";
const META_PRUNED_THROUGH: &str = "pruned_through";

/// Committed ledger state in a redb file.
pub struct RedbStore {
    db: Database,
    /// Where the file is: for [`StateStore::sizes`]'s disk size.
    path: PathBuf,
    /// The committed roots, as stored under `meta["roots"]`.
    roots: SetRoots,
    /// The committed tip, as stored under `meta["tip"]`.
    tip: Option<BlockHeader>,
    /// The pruning mark, as stored under `meta["pruned_through"]`.
    pruned_through: Option<u64>,
}

impl RedbStore {
    /// Opens the store at `path`, creating an empty one first if no file is there.
    ///
    /// Creation is **atomic**: the new store is initialized under a staging name beside `path`,
    /// committed, and renamed into place. A process killed while creating leaves no file at
    /// `path`, never a half-initialized one that redb cannot open (which G3-T5 found). The next
    /// open simply creates again.
    ///
    /// After an unclean shutdown redb repairs the file here, back to its last committed
    /// transaction. That restores redb's own consistency, not the ledger's: to check the ledger's,
    /// run [`super::audit()`] on the result. Opening an existing store writes nothing.
    ///
    /// Fails with [`StoreError::Corrupt`] if the file is a redb file but not a state store of this
    /// format, or its roots or tip do not decode. Fails with [`StoreError::Backend`] if redb
    /// cannot open it (for example, another process has it open) or creating it fails.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if !path.exists() {
            create(path)?;
        }
        let db = Database::builder()
            .set_cache_size(CACHE_BYTES)
            .open(path)
            .map_err(backend)?;
        let (roots, tip, pruned_through) = {
            let txn = db.begin_read().map_err(backend)?;
            // Every table exists from creation on; a missing one means this is not our file.
            let missing = |error: redb::TableError| match error {
                redb::TableError::TableDoesNotExist(table) => {
                    StoreError::Corrupt(format!("not a state store: it has no `{table}` table"))
                }
                other => backend(other),
            };
            txn.open_table(RESOURCES).map_err(missing)?;
            txn.open_table(SPENT).map_err(missing)?;
            txn.open_table(COMMITMENT_NODES).map_err(missing)?;
            txn.open_table(NULLIFIER_NODES).map_err(missing)?;
            txn.open_table(BLOCKS).map_err(missing)?;
            let meta = txn.open_table(META).map_err(missing)?;
            match meta.get(META_FORMAT).map_err(backend)? {
                Some(stored) if stored.value() == FORMAT => {}
                Some(stored) => {
                    return Err(StoreError::Corrupt(format!(
                        "store format {:?}, this build reads {:?}",
                        String::from_utf8_lossy(stored.value()),
                        String::from_utf8_lossy(FORMAT),
                    )));
                }
                None => return Err(StoreError::Corrupt("store has no format version".into())),
            }
            let roots = match meta.get(META_ROOTS).map_err(backend)? {
                Some(stored) => decode_roots(stored.value())?,
                None => return Err(StoreError::Corrupt("store has no roots".into())),
            };
            let tip = match meta.get(META_TIP).map_err(backend)? {
                Some(stored) => Some(decode::<BlockHeader>(stored.value(), "tip")?),
                None => None,
            };
            let pruned_through = match meta.get(META_PRUNED_THROUGH).map_err(backend)? {
                Some(stored) => Some(decode_height(stored.value())?),
                None => None,
            };
            (roots, tip, pruned_through)
        };
        Ok(RedbStore {
            db,
            path: path.to_path_buf(),
            roots,
            tip,
            pruned_through,
        })
    }

    /// Reads one value from `table`, in its own read transaction.
    fn get<K, V, T>(
        &self,
        table: TableDefinition<K, V>,
        key: &K::SelfType<'_>,
        read: impl FnOnce(V::SelfType<'_>) -> Result<T, StoreError>,
    ) -> Result<Option<T>, StoreError>
    where
        K: redb::Key + 'static,
        V: redb::Value + 'static,
    {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(table).map_err(backend)?;
        match table.get(key).map_err(backend)? {
            Some(stored) => read(stored.value()).map(Some),
            None => Ok(None),
        }
    }

    /// Visits every row of `table` in key order, in one read transaction.
    fn scan<K, V>(
        &self,
        table: TableDefinition<K, V>,
        mut visit: impl FnMut(K::SelfType<'_>, V::SelfType<'_>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError>
    where
        K: redb::Key + 'static,
        V: redb::Value + 'static,
    {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(table).map_err(backend)?;
        for row in table.iter().map_err(backend)? {
            let (key, value) = row.map_err(backend)?;
            visit(key.value(), value.value())?;
        }
        Ok(())
    }

    /// Writes `changes` in the open transaction `txn`. The caller has checked them.
    fn write(txn: &redb::WriteTransaction, changes: &StateChanges) -> Result<(), StoreError> {
        let mut resources = txn.open_table(RESOURCES).map_err(backend)?;
        for (commitment, resource) in &changes.resources {
            match resource {
                Some(resource) => {
                    resources
                        .insert(&commitment.0, resource.encode().as_slice())
                        .map_err(backend)?;
                }
                None => {
                    resources.remove(&commitment.0).map_err(backend)?;
                }
            }
        }
        let mut spent = txn.open_table(SPENT).map_err(backend)?;
        for nullifier in &changes.spent {
            spent.insert(&nullifier.0, ()).map_err(backend)?;
        }
        for (table, nodes) in [
            (COMMITMENT_NODES, &changes.commitment_nodes),
            (NULLIFIER_NODES, &changes.nullifier_nodes),
        ] {
            let mut table = txn.open_table(table).map_err(backend)?;
            for (at, node) in nodes {
                let at = encode_node_key(at);
                match node {
                    Some(node) => {
                        table.insert(&at, &encode_node(node)).map_err(backend)?;
                    }
                    None => {
                        table.remove(&at).map_err(backend)?;
                    }
                }
            }
        }
        let mut meta = txn.open_table(META).map_err(backend)?;
        meta.insert(META_ROOTS, encode_roots(&changes.roots).as_slice())
            .map_err(backend)?;
        if let Some(block) = &changes.block {
            meta.insert(META_TIP, block.header.encode().as_slice())
                .map_err(backend)?;
            let mut blocks = txn.open_table(BLOCKS).map_err(backend)?;
            blocks
                .insert(block.header.height, block.encode().as_slice())
                .map_err(backend)?;
        }
        Ok(())
    }
}

impl StateStore for RedbStore {
    fn resource(&self, commitment: &ResourceCommitment) -> Result<Option<Resource>, StoreError> {
        self.get(RESOURCES, &commitment.0, |bytes| decode(bytes, "resource"))
    }

    fn is_spent(&self, nullifier: &Nullifier) -> Result<bool, StoreError> {
        Ok(self.get(SPENT, &nullifier.0, |()| Ok(()))?.is_some())
    }

    fn commitment_node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError> {
        self.get(COMMITMENT_NODES, &encode_node_key(at), |bytes| {
            decode_node(&bytes)
        })
    }

    fn nullifier_node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError> {
        self.get(NULLIFIER_NODES, &encode_node_key(at), |bytes| {
            decode_node(&bytes)
        })
    }

    fn roots(&self) -> Result<SetRoots, StoreError> {
        Ok(self.roots)
    }

    fn tip(&self) -> Result<Option<BlockHeader>, StoreError> {
        Ok(self.tip.clone())
    }

    fn block(&self, height: u64) -> Result<Option<Block>, StoreError> {
        self.get(BLOCKS, &height, |bytes| decode(bytes, "block"))
    }

    fn scan_resources(
        &self,
        visit: Visit<'_, (ResourceCommitment, Resource)>,
    ) -> Result<(), StoreError> {
        self.scan(RESOURCES, |commitment, bytes| {
            visit((ResourceCommitment(commitment), decode(bytes, "resource")?))
        })
    }

    fn scan_spent(&self, visit: Visit<'_, Nullifier>) -> Result<(), StoreError> {
        self.scan(SPENT, |nullifier, ()| visit(Nullifier(nullifier)))
    }

    fn scan_nodes(
        &self,
        set: SetKind,
        visit: Visit<'_, (NodeKey, Node)>,
    ) -> Result<(), StoreError> {
        let table = match set {
            SetKind::Commitments => COMMITMENT_NODES,
            SetKind::Nullifiers => NULLIFIER_NODES,
        };
        self.scan(table, |at, node| {
            visit((decode_node_key(&at)?, decode_node(&node)?))
        })
    }

    fn pruned_through(&self) -> Result<Option<u64>, StoreError> {
        Ok(self.pruned_through)
    }

    /// The two set tables' lengths, read in one transaction (redb keeps each in the table's
    /// B-tree header, so neither is a scan), and the file's length. A file the filesystem cannot
    /// stat gives `disk_bytes: None` rather than an error: a meter must not stop the node.
    fn sizes(&self) -> Result<StoreSizes, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let resources = txn.open_table(RESOURCES).map_err(backend)?;
        let spent = txn.open_table(SPENT).map_err(backend)?;
        Ok(StoreSizes {
            resources: resources.len().map_err(backend)?,
            spent: spent.len().map_err(backend)?,
            disk_bytes: std::fs::metadata(&self.path).ok().map(|m| m.len()),
        })
    }

    fn prune_witnesses(&mut self, through: u64) -> Result<Pruned, StoreError> {
        check_prune(self.tip.as_ref(), through)?;
        let mut pruned = Pruned::default();
        if self.pruned_through.is_some_and(|mark| mark >= through) {
            return Ok(pruned);
        }
        let from = self.pruned_through.map_or(0, |mark| mark + 1);

        let mut txn = self.db.begin_write().map_err(backend)?;
        txn.set_durability(Durability::Immediate);
        txn.set_two_phase_commit(true);
        {
            let mut blocks = txn.open_table(BLOCKS).map_err(backend)?;
            let mut stored = Vec::new();
            for row in blocks.range(from..=through).map_err(backend)? {
                let (height, bytes) = row.map_err(backend)?;
                stored.push((height.value(), bytes.value().to_vec()));
            }
            for (height, bytes) in stored {
                let mut block: Block = decode(&bytes, "block")?;
                let witnesses = strip_witnesses(&mut block);
                if witnesses > 0 {
                    let rewritten = block.encode();
                    blocks
                        .insert(height, rewritten.as_slice())
                        .map_err(backend)?;
                    pruned.blocks += 1;
                    pruned.witnesses += witnesses;
                    pruned.bytes += (bytes.len() - rewritten.len()) as u64;
                }
            }
            txn.open_table(META)
                .map_err(backend)?
                .insert(META_PRUNED_THROUGH, through.to_le_bytes().as_slice())
                .map_err(backend)?;
        }
        // On error `txn` is dropped uncommitted: no block is half-pruned.
        txn.commit().map_err(backend)?;
        self.pruned_through = Some(through);
        Ok(pruned)
    }

    fn restore(&mut self, changes: StateChanges, tip: BlockHeader) -> Result<(), StoreError> {
        check_restore(&self.roots, self.tip.as_ref(), &changes, &tip)?;
        let mut txn = self.db.begin_write().map_err(backend)?;
        txn.set_durability(Durability::Immediate);
        txn.set_two_phase_commit(true);
        Self::write(&txn, &changes)?;
        txn.open_table(META)
            .map_err(backend)?
            .insert(META_TIP, tip.encode().as_slice())
            .map_err(backend)?;
        txn.commit().map_err(backend)?;
        self.roots = changes.roots;
        self.tip = Some(tip);
        Ok(())
    }

    fn commit(&mut self, changes: StateChanges) -> Result<(), StoreError> {
        // Refused before anything is opened, exactly as the in-memory store refuses.
        if changes.base != self.roots || changes.base_tip != self.tip.as_ref().map(BlockHeader::id)
        {
            return Err(StoreError::Stale);
        }
        if let Some(block) = &changes.block {
            check_extends(self.tip.as_ref(), block, &changes.roots)?;
        }

        let mut txn = self.db.begin_write().map_err(backend)?;
        txn.set_durability(Durability::Immediate);
        txn.set_two_phase_commit(true);
        // On error `txn` is dropped uncommitted, which aborts it: nothing is written.
        Self::write(&txn, &changes)?;
        txn.commit().map_err(backend)?;

        // Only now, with the commit durable, does the cache move.
        self.roots = changes.roots;
        if let Some(block) = changes.block {
            self.tip = Some(block.header);
        }
        Ok(())
    }
}

/// Creates an empty store at `path`, atomically: initialized under a staging name, committed,
/// then renamed into place, and the rename made durable.
fn create(path: &Path) -> Result<(), StoreError> {
    let mut staging = path.as_os_str().to_owned();
    staging.push(".creating");
    let staging = std::path::PathBuf::from(staging);
    // Left by a creation that was killed. Never in use: nothing opens a staging file but this.
    let _ = std::fs::remove_file(&staging);
    {
        let db = Database::create(&staging).map_err(backend)?;
        let mut txn = db.begin_write().map_err(backend)?;
        txn.set_durability(Durability::Immediate);
        txn.set_two_phase_commit(true);
        {
            txn.open_table(RESOURCES).map_err(backend)?;
            txn.open_table(SPENT).map_err(backend)?;
            txn.open_table(COMMITMENT_NODES).map_err(backend)?;
            txn.open_table(NULLIFIER_NODES).map_err(backend)?;
            txn.open_table(BLOCKS).map_err(backend)?;
            let mut meta = txn.open_table(META).map_err(backend)?;
            meta.insert(META_FORMAT, FORMAT).map_err(backend)?;
            meta.insert(META_ROOTS, encode_roots(&SetRoots::EMPTY).as_slice())
                .map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
    } // closed before the rename
    std::fs::rename(&staging, path).map_err(io)?;
    sync_directory_of(path)
}

/// Makes a rename in `path`'s directory durable. On Unix a rename reaches the disk only when the
/// directory is synced; elsewhere there is no portable way to sync a directory, and the rename
/// is as durable as the platform makes it.
fn sync_directory_of(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        std::fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(io)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// A filesystem failure, as the store's.
fn io(error: std::io::Error) -> StoreError {
    StoreError::Backend(format!("I/O error: {error}"))
}

/// A redb failure, as the store's.
fn backend(error: impl Into<redb::Error>) -> StoreError {
    StoreError::Backend(error.into().to_string())
}

/// A stored record in the canonical encoding. One that does not decode is corruption: this store
/// wrote it from a value that encoded.
fn decode<T: Codec>(bytes: &[u8], what: &str) -> Result<T, StoreError> {
    T::decode(bytes).map_err(|error| StoreError::Corrupt(format!("stored {what}: {error}")))
}

/// A stored height: a `u64`, little-endian, exactly 8 bytes.
fn decode_height(bytes: &[u8]) -> Result<u64, StoreError> {
    let bytes: [u8; 8] = bytes.try_into().map_err(|_| {
        StoreError::Corrupt(format!("a stored height is {} bytes, not 8", bytes.len()))
    })?;
    Ok(u64::from_le_bytes(bytes))
}

const CHILD_LEN: usize = 33;

fn encode_child(child: &Child) -> [u8; CHILD_LEN] {
    let mut out = [0u8; CHILD_LEN];
    match child {
        Child::Empty => {}
        Child::Leaf(key) => {
            out[0] = 1;
            out[1..].copy_from_slice(key);
        }
        Child::Node(digest) => {
            out[0] = 2;
            out[1..].copy_from_slice(digest);
        }
    }
    out
}

fn decode_child(bytes: &[u8]) -> Result<Child, StoreError> {
    let (&tag, rest) = bytes
        .split_first()
        .filter(|_| bytes.len() == CHILD_LEN)
        .ok_or_else(|| StoreError::Corrupt("a stored child is not 33 bytes".into()))?;
    let value: Key = rest.try_into().expect("32 bytes after the tag");
    match tag {
        0 if value == [0; 32] => Ok(Child::Empty),
        1 => Ok(Child::Leaf(value)),
        2 => Ok(Child::Node(value)),
        _ => Err(StoreError::Corrupt(format!(
            "a stored child has tag {tag}, or is empty with a non-zero value"
        ))),
    }
}

fn encode_pair(left: &Child, right: &Child) -> [u8; 2 * CHILD_LEN] {
    let mut out = [0u8; 2 * CHILD_LEN];
    out[..CHILD_LEN].copy_from_slice(&encode_child(left));
    out[CHILD_LEN..].copy_from_slice(&encode_child(right));
    out
}

fn decode_pair(bytes: &[u8]) -> Result<(Child, Child), StoreError> {
    if bytes.len() != 2 * CHILD_LEN {
        return Err(StoreError::Corrupt(format!(
            "a stored child pair is {} bytes, not 66",
            bytes.len()
        )));
    }
    Ok((
        decode_child(&bytes[..CHILD_LEN])?,
        decode_child(&bytes[CHILD_LEN..])?,
    ))
}

fn encode_node(node: &Node) -> [u8; 2 * CHILD_LEN] {
    encode_pair(&node.left, &node.right)
}

fn decode_node(bytes: &[u8; 2 * CHILD_LEN]) -> Result<Node, StoreError> {
    let (left, right) = decode_pair(bytes)?;
    Ok(Node { left, right })
}

fn encode_roots(roots: &SetRoots) -> [u8; 2 * CHILD_LEN] {
    encode_pair(&roots.commitments, &roots.nullifiers)
}

fn decode_roots(bytes: &[u8]) -> Result<SetRoots, StoreError> {
    let (commitments, nullifiers) = decode_pair(bytes)?;
    Ok(SetRoots {
        commitments,
        nullifiers,
    })
}

fn encode_node_key(at: &NodeKey) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = at.depth;
    out[1..].copy_from_slice(&at.prefix);
    out
}

fn decode_node_key(bytes: &[u8; 33]) -> Result<NodeKey, StoreError> {
    let depth = bytes[0];
    let prefix: Key = bytes[1..].try_into().expect("32 bytes after the depth");
    if leading_bits(&prefix, u16::from(depth)) != prefix {
        return Err(StoreError::Corrupt(format!(
            "a node position at depth {depth} has bits set below its depth"
        )));
    }
    Ok(NodeKey { depth, prefix })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn children_round_trip_and_reject_what_they_never_write() {
        for child in [Child::Empty, Child::Leaf([7; 32]), Child::Node([9; 32])] {
            assert_eq!(decode_child(&encode_child(&child)).unwrap(), child);
        }
        let mut empty_with_value = encode_child(&Child::Empty);
        empty_with_value[32] = 1;
        let mut bad_tag = encode_child(&Child::Leaf([7; 32]));
        bad_tag[0] = 3;
        for bytes in [&empty_with_value[..], &bad_tag[..], &[1u8; 32][..], &[][..]] {
            assert!(matches!(decode_child(bytes), Err(StoreError::Corrupt(_))));
        }
    }

    #[test]
    fn roots_round_trip_and_a_wrong_length_is_corrupt() {
        let roots = SetRoots {
            commitments: Child::Node([1; 32]),
            nullifiers: Child::Leaf([2; 32]),
        };
        assert_eq!(decode_roots(&encode_roots(&roots)).unwrap(), roots);
        assert!(matches!(
            decode_roots(&encode_roots(&roots)[..65]),
            Err(StoreError::Corrupt(_))
        ));
    }

    #[test]
    fn positions_round_trip_sort_by_depth_and_reject_stray_bits() {
        let shallow = NodeKey {
            depth: 1,
            prefix: {
                let mut p = [0; 32];
                p[0] = 0x80;
                p
            },
        };
        let deep = NodeKey {
            depth: 200,
            prefix: [0; 32],
        };
        for at in [shallow, deep] {
            assert_eq!(decode_node_key(&encode_node_key(&at)).unwrap(), at);
        }
        // redb compares the arrays element by element, so stored order is `NodeKey`'s order.
        assert!(encode_node_key(&shallow) < encode_node_key(&deep));
        assert!(shallow < deep);

        let mut stray = encode_node_key(&shallow);
        stray[1] |= 0x40; // bit 1, at a node of depth 1
        assert!(matches!(
            decode_node_key(&stray),
            Err(StoreError::Corrupt(_))
        ));
    }
}
