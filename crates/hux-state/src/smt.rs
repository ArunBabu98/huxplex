//! The sparse Merkle set — **G3 · S3**, defined by
//! [ADR-0024 §3](../../../../docs/adr/0024-g3-ledger-foundations.md).
//!
//! # Definition (normative)
//!
//! A set `S` of 256-bit keys, bits read most-significant first, has the root
//!
//! ```text
//! root(∅)          = EMPTY = 0³²                         (not a hash output)
//! root({k})        = H(smt:leaf, k)                      (a one-key subtree collapses to a leaf)
//! root(S), |S| ≥ 2 = H(smt:node, root(S₀) ‖ root(S₁))    (S split on the next key bit)
//! ```
//!
//! with `H` BLAKE3-256 in `derive_key` mode under the two registered domains. This is the
//! Jellyfish shape: no node exists for a subtree holding fewer than two keys. The root is a
//! function of **the set alone**, never of the order keys were inserted or removed in, which is
//! what G3-T2 (determinism under permutation) rests on. [`reference_root`] computes it straight
//! from the definition; the incremental tree must agree with it after every operation.
//!
//! # The incremental tree
//!
//! A subtree is a [`Child`]: [`Empty`](Child::Empty), a [`Leaf`](Child::Leaf) holding its one key,
//! or a [`Node`](Child::Node) holding the digest of an internal [`Node`] stored at a [`NodeKey`]:
//! its depth and the key prefix every key beneath it shares. Insert and remove walk one root-to-leaf
//! path, so each costs O(depth) node loads and hashes. Depth is about log₂ of the set size for
//! uniformly distributed keys, and commitments and nullifiers are hash outputs.
//!
//! A block changes thousands of keys, and one-at-a-time updates redo the top of the tree for each.
//! [`SparseMerkleSet::apply_batch`] applies a [`Batch`] in one walk down the union of its paths,
//! each node on it loaded, checked and rehashed once (G4 · S9a). It reaches the same tree as the
//! same changes made one at a time, because the tree is a function of the set alone.
//!
//! Two invariants keep the stored tree canonical (one set, one set of stored nodes):
//!
//! 1. **Every stored node has at least two keys beneath it.** Insertion splits a leaf into nodes
//!    only down to the bit where the two keys diverge; removal collapses a node back into a leaf
//!    as soon as one key remains beneath it.
//! 2. **No node outlives its subtree.** A collapsed node is deleted, not orphaned. The tests check
//!    that a tree reached by any history stores exactly the nodes of one built afresh.
//!
//! # Integrity
//!
//! A parent stores each child's digest, so a loaded node is checked against the digest that
//! points at it. A store that returns the wrong node (corruption, or a half-written commit) is
//! reported as [`StoreError::Corrupt`], never folded into a root.
//!
//! # Writes
//!
//! A [`SparseMerkleSet`] never writes to its [`NodeSource`]. Changes accumulate in an overlay that
//! the caller commits atomically with the rest of a block ([`SparseMerkleSet::take_changes`], or
//! [`SparseMerkleSet::take_diff`] for the order-independent net change the ledger commits), or
//! drops to discard a proposal that failed validation (G3 decision D11).

use std::collections::{BTreeMap, BTreeSet};

use hux_crypto::{hash::domain::HashDomain, traits::state_hasher};

use crate::error::StoreError;

/// A key in a set: a commitment or a nullifier, 256 bits.
pub type Key = [u8; 32];
/// A subtree's digest.
pub type Digest = [u8; 32];

/// The digest of the empty set. All zeros, which BLAKE3 never outputs except with negligible
/// probability, so an empty subtree cannot be confused with a hashed one.
pub const EMPTY: Digest = [0; 32];

/// Bits in a key, and so the deepest a leaf can sit.
const KEY_BITS: u16 = 256;

/// Bit `depth` of `key`, most significant first: `false` is the left subtree.
fn bit(key: &Key, depth: u16) -> bool {
    debug_assert!(depth < KEY_BITS);
    (key[usize::from(depth / 8)] >> (7 - depth % 8)) & 1 == 1
}

/// `H(smt:leaf, key)`: the root of a one-key subtree, wherever it sits.
pub fn leaf_digest(key: &Key) -> Digest {
    state_hasher().hash(HashDomain::SMT_LEAF, key)
}

/// `H(smt:node, left ‖ right)`: the root of a subtree with keys on both sides, or with two or
/// more keys on one side.
pub fn node_digest(left: &Digest, right: &Digest) -> Digest {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(left);
    input[32..].copy_from_slice(right);
    state_hasher().hash(HashDomain::SMT_NODE, &input)
}

/// A subtree, as its parent records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Child {
    /// No keys.
    Empty,
    /// Exactly one key.
    Leaf(Key),
    /// Two or more keys: an internal [`Node`], stored at the position its keys' prefix names,
    /// whose digest is this.
    Node(Digest),
}

impl Child {
    /// This subtree's root.
    pub fn digest(&self) -> Digest {
        match self {
            Child::Empty => EMPTY,
            Child::Leaf(key) => leaf_digest(key),
            Child::Node(digest) => *digest,
        }
    }
}

/// An internal node: a subtree holding at least two keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Node {
    /// Keys whose bit at this node's depth is 0.
    pub left: Child,
    /// Keys whose bit at this node's depth is 1.
    pub right: Child,
}

impl Node {
    const EMPTY: Node = Node {
        left: Child::Empty,
        right: Child::Empty,
    };

    /// This node's digest, `H(smt:node, left ‖ right)`.
    pub fn digest(&self) -> Digest {
        node_digest(&self.left.digest(), &self.right.digest())
    }

    fn child(&self, right: bool) -> Child {
        if right { self.right } else { self.left }
    }

    fn with(mut self, right: bool, child: Child) -> Node {
        if right {
            self.right = child;
        } else {
            self.left = child;
        }
        self
    }
}

/// Where an internal node is stored: its depth, and the first `depth` bits shared by every key
/// beneath it (the remaining bits zero). Distinct nodes of one tree have distinct positions.
///
/// Ordered by depth first, so a scan visits the tree top-down.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeKey {
    /// 0 for the root node; at most 255, since a node's children sit one bit deeper.
    pub depth: u8,
    /// The shared prefix, bits at and beyond `depth` cleared.
    pub prefix: Key,
}

impl NodeKey {
    /// The position at `depth` on the path to `key`.
    fn on_path(key: &Key, depth: u16) -> NodeKey {
        NodeKey {
            depth: u8::try_from(depth).expect("an internal node is never deeper than bit 255"),
            prefix: leading_bits(key, depth),
        }
    }
}

/// `key` with every bit at and beyond `depth` cleared. `depth` may be 256, the whole key.
pub(crate) fn leading_bits(key: &Key, depth: u16) -> Key {
    debug_assert!(depth <= KEY_BITS);
    let mut prefix = *key;
    let whole = usize::from(depth / 8);
    let bits = depth % 8;
    if whole < prefix.len() {
        if bits > 0 {
            prefix[whole] &= 0xFF << (8 - bits);
            prefix[whole + 1..].fill(0);
        } else {
            prefix[whole..].fill(0);
        }
    }
    prefix
}

/// Everything a committed tree holds, found by walking it from its root: what
/// [`SparseMerkleSet::walk`] returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Walk {
    /// Every key in the set, ascending.
    pub keys: Vec<Key>,
    /// The position of every internal node reachable from the root.
    pub nodes: BTreeSet<NodeKey>,
}

/// Read access to committed nodes: the in-memory store in tests, the database in a node (S7).
pub trait NodeSource {
    /// The node stored at `at`, if any.
    fn node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError>;
}

/// A set's committed nodes plus the changes to them that have not been committed: `Some` writes a
/// node, `None` deletes one.
pub type NodeChanges = BTreeMap<NodeKey, Option<Node>>;

/// What a [`Batch`] does to one key: whether the key must be in the set **before** the batch,
/// and whether it is **after**. A change with `before == after` changes nothing and only checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    /// Whether the key is in the set before the batch.
    pub before: bool,
    /// Whether the key is in the set after it.
    pub after: bool,
}

impl Change {
    /// The key is added: absent before, present after.
    pub const INSERT: Change = Change {
        before: false,
        after: true,
    };
    /// The key is removed: present before, absent after.
    pub const REMOVE: Change = Change {
        before: true,
        after: false,
    };
}

/// Changes to many keys of one set, applied together by [`SparseMerkleSet::apply_batch`]. Ordered
/// by key, which is the order the tree splits them in.
pub type Batch = BTreeMap<Key, Change>;

/// A sparse Merkle set over a [`NodeSource`], with an uncommitted write overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparseMerkleSet {
    root: Child,
    changes: NodeChanges,
}

impl SparseMerkleSet {
    /// The empty set.
    pub fn new() -> Self {
        Self::at(Child::Empty)
    }

    /// The set whose committed root is `root`. Its nodes are read from the source passed to each
    /// operation; nothing is checked until a node is loaded.
    pub fn at(root: Child) -> Self {
        SparseMerkleSet {
            root,
            changes: NodeChanges::new(),
        }
    }

    /// The root digest, including uncommitted changes.
    pub fn root(&self) -> Digest {
        self.root.digest()
    }

    /// The root as a [`Child`]: what a store persists to reopen the set with [`Self::at`].
    pub fn root_child(&self) -> Child {
        self.root
    }

    /// Whether `key` is in the set.
    pub fn contains(&self, source: &dyn NodeSource, key: &Key) -> Result<bool, StoreError> {
        let mut child = self.root;
        let mut depth = 0u16;
        loop {
            match child {
                Child::Empty => return Ok(false),
                Child::Leaf(k) => return Ok(k == *key),
                Child::Node(digest) => {
                    let node = self.load(source, &NodeKey::on_path(key, depth), &digest)?;
                    child = node.child(bit(key, depth));
                    depth += 1;
                }
            }
        }
    }

    /// Adds `key`. Returns `false`, changing nothing, if it was already present.
    pub fn insert(&mut self, source: &dyn NodeSource, key: &Key) -> Result<bool, StoreError> {
        match self.insert_at(source, self.root, 0, key)? {
            Some(root) => {
                self.root = root;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Removes `key`. Returns `false`, changing nothing, if it was absent.
    pub fn remove(&mut self, source: &dyn NodeSource, key: &Key) -> Result<bool, StoreError> {
        match self.remove_at(source, self.root, 0, key)? {
            Some(root) => {
                self.root = root;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Applies every change of `batch` at once (G4 · S9a): afterwards the set holds exactly the
    /// keys it held that the batch does not name, and the keys whose [`Change::after`] is true.
    ///
    /// The tree is walked once, down the union of the batch's paths: each node on it is loaded
    /// once, checked against its parent's digest once and rehashed once, and each subtree the
    /// batch reaches is rebuilt from its resulting keys. One-at-a-time [`Self::insert`] and
    /// [`Self::remove`] walk a whole root-to-leaf path per key instead, so the top of the tree is
    /// loaded and rehashed once per key. The tree is a function of the set alone (invariant 1),
    /// so the root, and the stored nodes after [`Self::take_diff`], are exactly those of the same
    /// inserts and removes made one at a time in any order.
    ///
    /// A key whose presence before the batch is not its [`Change::before`] is
    /// [`StoreError::Corrupt`]: the caller states what it knows from tables kept in step with
    /// the tree, and a tree that disagrees is out of step with them. After an error the set may
    /// be half-updated and must be dropped, as after a failed insert or remove.
    pub fn apply_batch(
        &mut self,
        source: &dyn NodeSource,
        batch: &Batch,
    ) -> Result<(), StoreError> {
        let changes: Vec<(Key, Change)> =
            batch.iter().map(|(key, change)| (*key, *change)).collect();
        self.root = self.update_at(source, self.root, 0, &changes)?;
        Ok(())
    }

    /// The new subtree after applying `changes` to `child` at `depth`. `changes` are sorted by
    /// key, and every key in them is on `child`'s path: they share its first `depth` bits.
    fn update_at(
        &mut self,
        source: &dyn NodeSource,
        child: Child,
        depth: u16,
        changes: &[(Key, Change)],
    ) -> Result<Child, StoreError> {
        if changes.is_empty() {
            return Ok(child);
        }
        match child {
            Child::Node(digest) => {
                let at = NodeKey::on_path(&changes[0].0, depth);
                let node = self.load(source, &at, &digest)?;
                // Sorted keys sharing `depth` leading bits are split on the next one by a partition.
                let split = changes.partition_point(|(key, _)| !bit(key, depth));
                let left = self.update_at(source, node.left, depth + 1, &changes[..split])?;
                let right = self.update_at(source, node.right, depth + 1, &changes[split..])?;
                Ok(match (left, right) {
                    _ if left == node.left && right == node.right => child,
                    // Invariant 1: a subtree left with fewer than two keys is no node.
                    (Child::Empty, Child::Empty) => {
                        self.changes.insert(at, None);
                        Child::Empty
                    }
                    (Child::Empty, Child::Leaf(only)) | (Child::Leaf(only), Child::Empty) => {
                        self.changes.insert(at, None);
                        Child::Leaf(only)
                    }
                    _ => self.put(at, Node { left, right }),
                })
            }
            // A subtree of at most one key: work out the keys it holds after, and build them.
            Child::Leaf(_) | Child::Empty => {
                let existing = match child {
                    Child::Leaf(key) => Some(key),
                    _ => None,
                };
                let mut keys = Vec::with_capacity(changes.len() + 1);
                for &(key, change) in changes {
                    if change.before != (existing == Some(key)) {
                        return Err(StoreError::Corrupt(format!(
                            "a key's presence in the set, at depth {depth}, is not what the batch states"
                        )));
                    }
                    if change.after {
                        keys.push(key);
                    }
                }
                // The existing key stays unless the batch names it, and keys stay sorted.
                if let Some(key) = existing.filter(|key| !changes.iter().any(|(k, _)| k == key)) {
                    let at = keys.partition_point(|k| *k < key);
                    keys.insert(at, key);
                }
                Ok(self.build(depth, &keys))
            }
        }
    }

    /// The subtree at `depth` holding exactly `keys` (sorted, distinct, sharing their first
    /// `depth` bits), its nodes written to the overlay: a chain of nodes down the bits they all
    /// share, then a split, as the definition and [`Self::split`] shape it.
    fn build(&mut self, depth: u16, keys: &[Key]) -> Child {
        match keys {
            [] => Child::Empty,
            [only] => Child::Leaf(*only),
            _ => {
                let split = keys.partition_point(|key| !bit(key, depth));
                let left = self.build(depth + 1, &keys[..split]);
                let right = self.build(depth + 1, &keys[split..]);
                self.put(NodeKey::on_path(&keys[0], depth), Node { left, right })
            }
        }
    }

    /// The uncommitted node writes and deletions, leaving the overlay empty. The caller writes
    /// them to the source's store in the same atomic commit as the new root; if it does not, the
    /// set is out of step with its store and the next load reports [`StoreError::Corrupt`].
    pub fn take_changes(&mut self) -> NodeChanges {
        std::mem::take(&mut self.changes)
    }

    /// The uncommitted changes reduced to **exactly the difference** from `source`: a write only
    /// where the node differs from the committed one, a deletion only where a committed node goes
    /// away. Leaves the overlay empty.
    ///
    /// [`Self::take_changes`] can also hold no-op entries: a node created and deleted within one
    /// overlay leaves a deletion of a node the store never had, and a node changed and changed
    /// back leaves a write of what is already there. Which no-ops appear depends on the order of
    /// operations, while the diff does not. So two overlays that reach one set from one base,
    /// by any route, commit identical changes (G3-T2). Costs one read per touched node.
    pub fn take_diff(&mut self, source: &dyn NodeSource) -> Result<NodeChanges, StoreError> {
        let mut diff = NodeChanges::new();
        for (at, node) in self.take_changes() {
            if source.node(&at)? != node {
                diff.insert(at, node);
            }
        }
        Ok(diff)
    }

    /// The uncommitted changes, without taking them.
    pub fn changes(&self) -> &NodeChanges {
        &self.changes
    }

    /// Every key and every node position of the set, found by walking the whole tree from its
    /// root, with each node checked as it is loaded. O(n), for audits (G3-T5) and snapshots (S8),
    /// never on the block path.
    ///
    /// Checks what the incremental operations rely on and never re-check:
    ///
    /// - every node matches the digest its parent recorded (as every load does);
    /// - every node sits at the position its path names, and every leaf's key lies on that path,
    ///   so `contains` would find it;
    /// - the tree is **canonical**: every internal node holds at least two keys. A node with one
    ///   key would give a root different from [`reference_root`] for the same set.
    ///
    /// Any failure is [`StoreError::Corrupt`].
    pub fn walk(&self, source: &dyn NodeSource) -> Result<Walk, StoreError> {
        let mut walk = Walk::default();
        self.walk_at(source, self.root, 0, [0; 32], &mut walk)?;
        Ok(walk)
    }

    /// Walks `child`, found at `depth` on the path `prefix`, and returns how many keys it holds.
    fn walk_at(
        &self,
        source: &dyn NodeSource,
        child: Child,
        depth: u16,
        prefix: Key,
        walk: &mut Walk,
    ) -> Result<usize, StoreError> {
        match child {
            Child::Empty => Ok(0),
            Child::Leaf(key) => {
                if leading_bits(&key, depth) != prefix {
                    return Err(StoreError::Corrupt(format!(
                        "a leaf at depth {depth} is off its key's path"
                    )));
                }
                walk.keys.push(key);
                Ok(1)
            }
            Child::Node(digest) => {
                let at = NodeKey {
                    depth: u8::try_from(depth).map_err(|_| {
                        StoreError::Corrupt("an internal node below bit 255".into())
                    })?,
                    prefix,
                };
                let node = self.load(source, &at, &digest)?;
                walk.nodes.insert(at);
                let mut right = prefix;
                right[usize::from(depth / 8)] |= 0x80 >> (depth % 8);
                let held = self.walk_at(source, node.left, depth + 1, prefix, walk)?
                    + self.walk_at(source, node.right, depth + 1, right, walk)?;
                if held < 2 {
                    return Err(StoreError::Corrupt(format!(
                        "the node at depth {depth} holds {held} key(s); a canonical node holds two or more"
                    )));
                }
                Ok(held)
            }
        }
    }

    /// The new subtree after inserting `key` into `child` at `depth`, or `None` if it is present.
    fn insert_at(
        &mut self,
        source: &dyn NodeSource,
        child: Child,
        depth: u16,
        key: &Key,
    ) -> Result<Option<Child>, StoreError> {
        Ok(match child {
            Child::Empty => Some(Child::Leaf(*key)),
            Child::Leaf(existing) if existing == *key => None,
            Child::Leaf(existing) => Some(self.split(depth, existing, *key)),
            Child::Node(digest) => {
                let at = NodeKey::on_path(key, depth);
                let node = self.load(source, &at, &digest)?;
                let side = bit(key, depth);
                self.insert_at(source, node.child(side), depth + 1, key)?
                    .map(|updated| self.put(at, node.with(side, updated)))
            }
        })
    }

    /// The subtree at `depth` holding exactly the two distinct keys `a` and `b`: a chain of nodes
    /// down the bits they share, then one node with a leaf on each side.
    fn split(&mut self, depth: u16, a: Key, b: Key) -> Child {
        debug_assert_ne!(a, b, "two distinct keys diverge before bit 256");
        let at = NodeKey::on_path(&a, depth);
        let (side_a, side_b) = (bit(&a, depth), bit(&b, depth));
        let node = if side_a == side_b {
            let below = self.split(depth + 1, a, b);
            Node::EMPTY.with(side_a, below)
        } else {
            Node::EMPTY
                .with(side_a, Child::Leaf(a))
                .with(side_b, Child::Leaf(b))
        };
        self.put(at, node)
    }

    /// The new subtree after removing `key` from `child` at `depth`, or `None` if it is absent.
    fn remove_at(
        &mut self,
        source: &dyn NodeSource,
        child: Child,
        depth: u16,
        key: &Key,
    ) -> Result<Option<Child>, StoreError> {
        Ok(match child {
            Child::Empty => None,
            Child::Leaf(existing) if existing == *key => Some(Child::Empty),
            Child::Leaf(_) => None,
            Child::Node(digest) => {
                let at = NodeKey::on_path(key, depth);
                let node = self.load(source, &at, &digest)?;
                let side = bit(key, depth);
                let Some(updated) = self.remove_at(source, node.child(side), depth + 1, key)?
                else {
                    return Ok(None);
                };
                let node = node.with(side, updated);
                // Invariant 1: a subtree left with one key is that key's leaf, wherever it sits.
                match (node.left, node.right) {
                    (Child::Empty, Child::Leaf(only)) | (Child::Leaf(only), Child::Empty) => {
                        self.changes.insert(at, None);
                        Some(Child::Leaf(only))
                    }
                    (Child::Empty, Child::Empty) => {
                        return Err(StoreError::Corrupt(format!(
                            "node at depth {depth} held fewer than two keys"
                        )));
                    }
                    _ => Some(self.put(at, node)),
                }
            }
        })
    }

    /// Records `node` at `at` in the overlay and returns the child that points at it.
    fn put(&mut self, at: NodeKey, node: Node) -> Child {
        self.changes.insert(at, Some(node));
        Child::Node(node.digest())
    }

    /// The node at `at`, from the overlay or else the source, checked against the digest its
    /// parent recorded.
    fn load(
        &self,
        source: &dyn NodeSource,
        at: &NodeKey,
        expected: &Digest,
    ) -> Result<Node, StoreError> {
        let node = match self.changes.get(at) {
            Some(Some(node)) => *node,
            // Deleted earlier in this overlay, yet a live parent still points at it.
            Some(None) => return Err(missing(at)),
            None => source.node(at)?.ok_or_else(|| missing(at))?,
        };
        if node.digest() != *expected {
            return Err(StoreError::Corrupt(format!(
                "node at depth {} does not match its parent's digest",
                at.depth
            )));
        }
        Ok(node)
    }
}

impl Default for SparseMerkleSet {
    fn default() -> Self {
        Self::new()
    }
}

fn missing(at: &NodeKey) -> StoreError {
    StoreError::Corrupt(format!(
        "node at depth {} is referenced but not stored",
        at.depth
    ))
}

/// The root of `keys`, computed **directly from the definition**, recursively, with no stored
/// nodes. The oracle the incremental tree is checked against, and the way a snapshot's sets are
/// checked against a header's `state_root` (S8). O(n·depth).
///
/// `keys` must be sorted ascending and free of duplicates; a `BTreeSet` iterated in order is.
pub fn reference_root(keys: &[Key]) -> Digest {
    debug_assert!(
        keys.windows(2).all(|pair| pair[0] < pair[1]),
        "keys must be strictly ascending"
    );
    reference_at(keys, 0)
}

fn reference_at(keys: &[Key], depth: u16) -> Digest {
    match keys {
        [] => EMPTY,
        [only] => leaf_digest(only),
        _ => {
            // Sorted keys sharing `depth` leading bits are split on the next one by a partition.
            let split = keys.partition_point(|k| !bit(k, depth));
            node_digest(
                &reference_at(&keys[..split], depth + 1),
                &reference_at(&keys[split..], depth + 1),
            )
        }
    }
}

/// An in-memory [`NodeSource`]: the committed nodes of one set. The test store, and the shape of
/// the redb table S7 adds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryNodes {
    nodes: BTreeMap<NodeKey, Node>,
}

impl MemoryNodes {
    /// Applies a set's taken changes, as a store's commit does.
    pub fn apply(&mut self, changes: NodeChanges) {
        for (at, node) in changes {
            match node {
                Some(node) => self.nodes.insert(at, node),
                None => self.nodes.remove(&at),
            };
        }
    }

    /// Every stored node, in position order.
    pub fn nodes(&self) -> &BTreeMap<NodeKey, Node> {
        &self.nodes
    }
}

impl NodeSource for MemoryNodes {
    fn node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError> {
        Ok(self.nodes.get(at).copied())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_are_read_most_significant_first() {
        let mut key = [0u8; 32];
        key[0] = 0b1000_0000;
        key[31] = 0b0000_0001;
        assert!(bit(&key, 0));
        assert!(!bit(&key, 1));
        assert!(!bit(&key, 254));
        assert!(bit(&key, 255));
    }

    #[test]
    fn a_node_position_keeps_exactly_the_shared_prefix() {
        let key = [0xFF; 32];
        assert_eq!(NodeKey::on_path(&key, 0).prefix, [0; 32]);
        let at = NodeKey::on_path(&key, 12);
        assert_eq!(at.depth, 12);
        assert_eq!(&at.prefix[..2], &[0xFF, 0xF0]);
        assert!(at.prefix[2..].iter().all(|&b| b == 0));
        let at = NodeKey::on_path(&key, 255);
        assert_eq!(at.prefix[31], 0xFE);
        assert!(at.prefix[..31].iter().all(|&b| b == 0xFF));
    }
}
