//! **G3 · S3** — the sparse Merkle set ([ADR-0024 §3](../../../docs/adr/0024-g3-ledger-foundations.md)).
//!
//! | Test | Property |
//! |---|---|
//! | definition | small roots derived **from the formula**, through the raw BLAKE3 primitive and the literal domain strings, not through the tree; then pinned as hex |
//! | differential | random insert/remove histories agree with [`reference_root`] after every step, and with a `BTreeSet` on membership |
//! | permutation | one set, any insertion order: one root and identical stored nodes (the base of G3-T2) |
//! | canonical storage | a tree reached by any history stores exactly the nodes of one built afresh: nothing orphaned |
//! | overlay | nothing reaches the store until committed; committing per step or per batch is the same |
//! | integrity | a missing, altered or substituted node is reported as corrupt, never hashed into a root |
//! | batch (G4 · S9a) | random batches, applied at once, reach the root, diff and stored nodes of the same changes made one at a time in any order; a batch that misstates a key's presence, or meets a tampered node, is corrupt |

use std::collections::BTreeSet;

use hux_crypto::hash::blake3_256::blake3_256_in_context;
use hux_state::{
    StoreError,
    smt::{
        Batch, Change, Child, EMPTY, Key, MemoryNodes, Node, NodeKey, SparseMerkleSet,
        reference_root,
    },
};

// ─── The definition, written out independently of the tree ──────────────────────────────────

/// `H(smt:leaf, k)` from the literal domain string — if the registry's string drifted, these
/// expectations would not follow it.
fn leaf(key: &Key) -> [u8; 32] {
    blake3_256_in_context("huxplex:smt:leaf:v1", key)
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut input = left.to_vec();
    input.extend_from_slice(right);
    blake3_256_in_context("huxplex:smt:node:v1", &input)
}

/// A key whose bytes are all zero except the given (index, value) pairs.
fn key(bytes: &[(usize, u8)]) -> Key {
    let mut k = [0u8; 32];
    for &(i, v) in bytes {
        k[i] = v;
    }
    k
}

/// Builds a tree by inserting `keys` in order, committing after each insert.
fn build(keys: &[Key]) -> (SparseMerkleSet, MemoryNodes) {
    let mut store = MemoryNodes::default();
    let mut set = SparseMerkleSet::new();
    for k in keys {
        assert!(set.insert(&store, k).unwrap(), "fresh key reported present");
        store.apply(set.take_changes());
    }
    (set, store)
}

fn sorted(keys: &[Key]) -> Vec<Key> {
    keys.iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[test]
fn small_roots_follow_the_definition() {
    // ∅
    assert_eq!(SparseMerkleSet::new().root(), [0; 32]);
    assert_eq!(reference_root(&[]), EMPTY);

    // One key: a leaf, at the root, whatever its bits.
    let a = key(&[(0, 0x5A)]);
    assert_eq!(build(&[a]).0.root(), leaf(&a));

    // Two keys diverging at bit 0: one node, a leaf on each side.
    let left = key(&[]);
    let right = key(&[(0, 0x80)]);
    let expected = node(&leaf(&left), &leaf(&right));
    assert_eq!(build(&[left, right]).0.root(), expected);
    assert_eq!(build(&[right, left]).0.root(), expected);

    // Two keys diverging at bit 255: 255 nodes whose right side is empty, then the split.
    let last = key(&[(31, 0x01)]);
    let mut expected = node(&leaf(&left), &leaf(&last));
    for _ in 0..255 {
        expected = node(&expected, &EMPTY);
    }
    assert_eq!(build(&[left, last]).0.root(), expected);

    // Three keys: {00…, 01…} share bit 0 and split at bit 1; {1…} is alone on the right.
    let k00 = key(&[]);
    let k01 = key(&[(0, 0x40)]);
    let k1 = key(&[(0, 0x80)]);
    let expected = node(&node(&leaf(&k00), &leaf(&k01)), &leaf(&k1));
    assert_eq!(build(&[k1, k01, k00]).0.root(), expected);
    assert_eq!(reference_root(&sorted(&[k1, k01, k00])), expected);
}

#[test]
fn golden_roots_are_pinned() {
    // The values `small_roots_follow_the_definition` derives, frozen: that test proves they are
    // the definition's, this one that they never move. A change here re-roots every state ever
    // committed — a hard fork, never a refactor.
    let left = key(&[]);
    let right = key(&[(0, 0x80)]);
    let last = key(&[(31, 0x01)]);
    let cases: [(&str, Vec<Key>, &str); 3] = [
        (
            "one key",
            vec![key(&[(0, 0x5A)])],
            "8ec82e9f02dbcb4646c0985fd39abbc960ca4a84ccbe9e95d9e367d1de2a2394",
        ),
        (
            "split at bit 0",
            vec![left, right],
            "bd512a2e6f8eeaef5f21974b2dfd8e1ca6252498271d1694f4d074a0d5d23d23",
        ),
        (
            "split at bit 255",
            vec![left, last],
            "6097019713eeeceadf557d7bf17a17a93b51908110f31c3e929180e804f4d9bb",
        ),
    ];
    for (what, keys, pinned) in cases {
        assert_eq!(hex::encode(build(&keys).0.root()), pinned, "{what}");
    }
}

// ─── Random histories against the reference ─────────────────────────────────────────────────

/// xorshift64*: deterministic, dependency-free, the same generator the G2b suite uses.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn key(&mut self) -> Key {
        let mut k = [0u8; 32];
        for chunk in k.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes()[..chunk.len()]);
        }
        k
    }

    /// A key that shares a long prefix with `near`: one bit flipped, anywhere from bit 0 to 255.
    /// Uniformly random keys almost never share more than a few bits; these build the deep
    /// single-child chains that insert and collapse must get right.
    fn neighbour(&mut self, near: &Key) -> Key {
        let mut k = *near;
        let at = self.below(256);
        k[at / 8] ^= 0x80 >> (at % 8);
        k
    }
}

/// One random operation: insert a fresh key, insert a neighbour of a present key, re-insert a
/// present key, remove a present key, or remove an absent one.
fn random_step(rng: &mut Rng, present: &BTreeSet<Key>) -> (bool, Key) {
    let pick = |rng: &mut Rng| *present.iter().nth(rng.below(present.len())).unwrap();
    match rng.below(10) {
        0..=2 => (true, rng.key()),
        3..=4 if !present.is_empty() => {
            let near = pick(rng);
            (true, rng.neighbour(&near))
        }
        5 if !present.is_empty() => (true, pick(rng)),
        6..=8 if !present.is_empty() => (false, pick(rng)),
        _ => (false, rng.key()),
    }
}

#[test]
fn random_histories_agree_with_the_reference_after_every_step() {
    let mut rng = Rng(0x5EED_0000_0000_0003);
    let mut steps = 0;
    for _ in 0..200 {
        let mut store = MemoryNodes::default();
        let mut set = SparseMerkleSet::new();
        let mut model = BTreeSet::new();
        for _ in 0..60 {
            let (insert, k) = random_step(&mut rng, &model);
            let changed = if insert {
                set.insert(&store, &k).unwrap()
            } else {
                set.remove(&store, &k).unwrap()
            };
            let expected = if insert {
                model.insert(k)
            } else {
                model.remove(&k)
            };
            assert_eq!(changed, expected, "insert={insert}: wrong change report");
            if !changed {
                assert!(set.changes().is_empty(), "a no-op wrote to the overlay");
            }
            store.apply(set.take_changes());

            let keys: Vec<Key> = model.iter().copied().collect();
            assert_eq!(set.root(), reference_root(&keys), "root after step {steps}");
            assert!(set.contains(&store, &k).unwrap() == model.contains(&k));
            steps += 1;
        }
        // Drain the set: every removal collapses correctly, down to nothing stored.
        for k in model.clone() {
            assert!(set.remove(&store, &k).unwrap());
            model.remove(&k);
            store.apply(set.take_changes());
            let keys: Vec<Key> = model.iter().copied().collect();
            assert_eq!(set.root(), reference_root(&keys));
        }
        assert_eq!(set.root(), EMPTY);
        assert!(store.nodes().is_empty(), "nodes survived an empty set");
    }
    assert_eq!(steps, 12_000);
}

#[test]
fn one_set_in_any_order_has_one_root_and_one_set_of_nodes() {
    let mut rng = Rng(0xFACE_0000_0000_0001);
    for _ in 0..50 {
        let mut keys: Vec<Key> = (0..40).map(|_| rng.key()).collect();
        let base = keys[0];
        keys.extend((0..20).map(|_| rng.neighbour(&base)));
        let keys = sorted(&keys);
        let (expected_set, expected_store) = build(&keys);
        assert_eq!(expected_set.root(), reference_root(&keys));
        for _ in 0..5 {
            // Fisher–Yates with the test generator.
            let mut shuffled = keys.clone();
            for i in (1..shuffled.len()).rev() {
                shuffled.swap(i, rng.below(i + 1));
            }
            let (set, store) = build(&shuffled);
            assert_eq!(set.root(), expected_set.root());
            assert_eq!(store, expected_store, "same set, different stored nodes");
        }
    }
}

#[test]
fn any_history_stores_exactly_the_nodes_of_a_fresh_build() {
    let mut rng = Rng(0xC0DE_0000_0000_0007);
    for _ in 0..100 {
        let mut store = MemoryNodes::default();
        let mut set = SparseMerkleSet::new();
        let mut model = BTreeSet::new();
        for _ in 0..80 {
            let (insert, k) = random_step(&mut rng, &model);
            if insert {
                set.insert(&store, &k).unwrap();
                model.insert(k);
            } else {
                set.remove(&store, &k).unwrap();
                model.remove(&k);
            }
            store.apply(set.take_changes());
        }
        let keys: Vec<Key> = model.into_iter().collect();
        let (fresh, fresh_store) = build(&keys);
        assert_eq!(set.root_child(), fresh.root_child());
        assert_eq!(
            store, fresh_store,
            "orphaned or missing nodes after a history"
        );
    }
}

// ─── The overlay ────────────────────────────────────────────────────────────────────────────

#[test]
fn nothing_reaches_the_store_until_committed_and_batches_commit_alike() {
    let mut rng = Rng(0xBA7C_0000_0000_0005);
    let keys: Vec<Key> = (0..64).map(|_| rng.key()).collect();
    let (per_step, per_step_store) = build(&keys);

    let store = MemoryNodes::default();
    let mut batched = SparseMerkleSet::new();
    for k in &keys {
        batched.insert(&store, k).unwrap();
    }
    assert!(
        store.nodes().is_empty(),
        "an uncommitted insert reached the store"
    );
    assert_eq!(batched.root(), per_step.root());

    // Removing half inside the same overlay: nodes created and deleted before any commit.
    let mut store = store;
    for k in keys.iter().step_by(2) {
        batched.remove(&store, k).unwrap();
    }
    store.apply(batched.take_changes());
    let survivors: Vec<Key> = sorted(&keys.iter().skip(1).step_by(2).copied().collect::<Vec<_>>());
    let (fresh, fresh_store) = build(&survivors);
    assert_eq!(batched.root(), fresh.root());
    assert_eq!(store, fresh_store);

    // A discarded overlay leaves the committed tree exactly as it was.
    let committed = per_step.clone();
    let mut proposal = per_step;
    proposal.insert(&per_step_store, &rng.key()).unwrap();
    proposal.remove(&per_step_store, &keys[3]).unwrap();
    drop(proposal);
    let reopened = SparseMerkleSet::at(committed.root_child());
    assert_eq!(reopened.root(), committed.root());
    for k in &keys {
        assert!(reopened.contains(&per_step_store, k).unwrap());
    }
}

#[test]
fn the_diff_depends_on_the_result_and_never_on_the_route() {
    let mut rng = Rng(0xD1FF_0000_0000_0009);
    for _ in 0..40 {
        // A committed base, then a target that keeps some keys, drops others and adds new ones.
        let base_keys: Vec<Key> = (0..30).map(|_| rng.key()).collect();
        let (base_set, base_store) = build(&base_keys);
        let mut target: BTreeSet<Key> = base_keys.iter().copied().skip(10).collect();
        let near = base_keys[15];
        target.extend((0..10).map(|_| rng.key()));
        target.extend((0..5).map(|_| rng.neighbour(&near)));

        // Route one: straight there, every change made once.
        let mut direct = SparseMerkleSet::at(base_set.root_child());
        for k in &base_keys[..10] {
            direct.remove(&base_store, k).unwrap();
        }
        for k in &target {
            direct.insert(&base_store, k).unwrap();
        }
        let direct_diff = direct.take_diff(&base_store).unwrap();

        // Route two: a detour through keys that come and go, and base keys removed and restored,
        // which leaves no-op entries in the raw changes (a deletion of a node the store never had,
        // a write of the node it already has).
        let mut detour = SparseMerkleSet::at(base_set.root_child());
        let passing: Vec<Key> = (0..12).map(|_| rng.neighbour(&near)).collect();
        for k in &passing {
            detour.insert(&base_store, k).unwrap();
        }
        for k in &base_keys {
            detour.remove(&base_store, k).unwrap();
        }
        let mut order: Vec<Key> = target.iter().copied().collect();
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i + 1));
        }
        for k in &order {
            detour.insert(&base_store, k).unwrap();
        }
        for k in passing.iter().filter(|k| !target.contains(*k)) {
            detour.remove(&base_store, k).unwrap();
        }
        assert_eq!(detour.root(), direct.root());
        let detour_diff = detour.take_diff(&base_store).unwrap();
        assert!(
            detour.changes().is_empty(),
            "take_diff left the overlay full"
        );

        assert_eq!(detour_diff, direct_diff, "the diff followed the route");
        for (at, node) in &detour_diff {
            assert_ne!(
                base_store.nodes().get(at).copied(),
                *node,
                "a no-op entry survived"
            );
        }
        // And it is the right diff: applied to the base, it gives a fresh build of the target.
        let mut store = base_store.clone();
        store.apply(detour_diff);
        let keys: Vec<Key> = target.into_iter().collect();
        assert_eq!(store, build(&keys).1);
    }

    // A key added and removed within one overlay changes nothing at all.
    let (set, store) = build(&[[0x11; 32], [0x22; 32]]);
    let mut round_trip = SparseMerkleSet::at(set.root_child());
    round_trip.insert(&store, &[0x12; 32]).unwrap();
    round_trip.remove(&store, &[0x11; 32]).unwrap();
    round_trip.insert(&store, &[0x11; 32]).unwrap();
    round_trip.remove(&store, &[0x12; 32]).unwrap();
    assert!(
        !round_trip.changes().is_empty(),
        "the route left no trace to remove"
    );
    assert!(round_trip.take_diff(&store).unwrap().is_empty());
}

// ─── Integrity ──────────────────────────────────────────────────────────────────────────────

/// A store that serves one wrong answer.
struct Tampered<'a> {
    inner: &'a MemoryNodes,
    at: NodeKey,
    serve: Option<Node>,
}

impl hux_state::smt::NodeSource for Tampered<'_> {
    fn node(&self, at: &NodeKey) -> Result<Option<Node>, StoreError> {
        if *at == self.at {
            Ok(self.serve)
        } else {
            self.inner.node(at)
        }
    }
}

#[test]
fn a_missing_altered_or_substituted_node_is_corrupt() {
    let mut rng = Rng(0xDEAD_0000_0000_0009);
    let keys: Vec<Key> = (0..32).map(|_| rng.key()).collect();
    let (set, store) = build(&keys);
    let (&root_at, &root_node) = store.nodes().iter().next().unwrap();
    assert_eq!(root_at.depth, 0, "the first stored node is the root");
    let other_node = *store.nodes().values().nth(1).unwrap();

    let altered = Node {
        left: root_node.right,
        right: root_node.left,
    };
    for (what, serve) in [
        ("missing", None),
        ("altered (children swapped)", Some(altered)),
        ("substituted (another real node)", Some(other_node)),
    ] {
        let source = Tampered {
            inner: &store,
            at: root_at,
            serve,
        };
        let probe = keys[0];
        assert!(
            matches!(set.contains(&source, &probe), Err(StoreError::Corrupt(_))),
            "{what}: contains"
        );
        let mut copy = set.clone();
        assert!(
            matches!(
                copy.insert(&source, &rng.key()),
                Err(StoreError::Corrupt(_))
            ),
            "{what}: insert"
        );
        let mut copy = set.clone();
        assert!(
            matches!(copy.remove(&source, &probe), Err(StoreError::Corrupt(_))),
            "{what}: remove"
        );
    }
    // The untampered store still answers, so the failures above were the tampering.
    assert!(set.contains(&store, &keys[0]).unwrap());
}

// ─── The walk (S7) ──────────────────────────────────────────────────────────────────────────

#[test]
fn a_walk_finds_exactly_the_set_and_its_stored_nodes() {
    let mut rng = Rng(0x3A1C_0000_0000_000B);
    for _ in 0..50 {
        let mut store = MemoryNodes::default();
        let mut set = SparseMerkleSet::new();
        let mut model = BTreeSet::new();
        for _ in 0..60 {
            let (insert, k) = random_step(&mut rng, &model);
            if insert {
                set.insert(&store, &k).unwrap();
                model.insert(k);
            } else {
                set.remove(&store, &k).unwrap();
                model.remove(&k);
            }
            store.apply(set.take_changes());
        }
        let walk = set.walk(&store).unwrap();
        assert_eq!(walk.keys, model.into_iter().collect::<Vec<_>>());
        assert_eq!(
            walk.nodes,
            store.nodes().keys().copied().collect::<BTreeSet<_>>()
        );
    }
    assert!(
        SparseMerkleSet::new()
            .walk(&store_of(&[]))
            .unwrap()
            .keys
            .is_empty()
    );
}

/// A store holding exactly `nodes`.
fn store_of(nodes: &[(NodeKey, Node)]) -> MemoryNodes {
    let mut store = MemoryNodes::default();
    store.apply(nodes.iter().map(|(at, node)| (*at, Some(*node))).collect());
    store
}

#[test]
fn a_walk_refuses_trees_no_operation_builds_even_with_consistent_digests() {
    let root = NodeKey {
        depth: 0,
        prefix: [0; 32],
    };
    let walk = |node: Node| {
        SparseMerkleSet::at(Child::Node(node.digest())).walk(&store_of(&[(root, node)]))
    };
    let left = key(&[]); // first bit 0
    let right = key(&[(0, 0x80)]); // first bit 1

    // The control: the canonical two-key tree.
    let canonical = Node {
        left: Child::Leaf(left),
        right: Child::Leaf(right),
    };
    assert_eq!(walk(canonical).unwrap().keys, vec![left, right]);

    // One key under a node: a set of one is a leaf, so this root is not the set's root.
    let lonely = Node {
        left: Child::Leaf(left),
        right: Child::Empty,
    };
    assert!(matches!(walk(lonely), Err(StoreError::Corrupt(_))));
    assert_ne!(lonely.digest(), reference_root(&[left]));

    // A leaf on the wrong side: `contains` would look for it on the other one and miss it.
    let off_path = Node {
        left: Child::Leaf(right),
        right: Child::Leaf(left),
    };
    assert!(matches!(walk(off_path), Err(StoreError::Corrupt(_))));
}

#[test]
fn present_and_absent_keys_are_no_ops() {
    let a = key(&[(0, 1)]);
    let b = key(&[(0, 2)]);
    let (mut set, store) = build(&[a, b]);
    let root = set.root();
    assert!(!set.insert(&store, &a).unwrap());
    assert!(!set.remove(&store, &key(&[(0, 3)])).unwrap());
    assert!(!set.remove(&store, &key(&[(5, 9)])).unwrap());
    assert_eq!(set.root(), root);
    assert!(set.changes().is_empty());
    assert_eq!(set.root_child(), Child::Node(root));
}

// ─── The batch (G4 · S9a) ───────────────────────────────────────────────────────────────────

/// A committed set reached by a random history (fresh keys and neighbours, inserts and removes),
/// with the keys it holds.
fn random_base(rng: &mut Rng, steps: usize) -> (SparseMerkleSet, MemoryNodes, BTreeSet<Key>) {
    let mut store = MemoryNodes::default();
    let mut set = SparseMerkleSet::new();
    let mut model = BTreeSet::new();
    for _ in 0..steps {
        let (insert, k) = random_step(rng, &model);
        if insert {
            set.insert(&store, &k).unwrap();
            model.insert(k);
        } else {
            set.remove(&store, &k).unwrap();
            model.remove(&k);
        }
        store.apply(set.take_changes());
    }
    (set, store, model)
}

/// A random batch that is true to `present`: inserts of fresh keys and of neighbours of present
/// ones (the deep chains), removals of present keys, and entries that only check a key is present
/// or absent. At most one entry per key, as a [`Batch`] holds.
fn random_batch(rng: &mut Rng, present: &BTreeSet<Key>, entries: usize) -> Batch {
    let mut batch = Batch::new();
    let pick = |rng: &mut Rng| *present.iter().nth(rng.below(present.len())).unwrap();
    for _ in 0..entries {
        let (key, change) = match rng.below(10) {
            0..=2 => (rng.key(), Change::INSERT),
            3..=4 if !present.is_empty() => {
                let near = pick(rng);
                let key = rng.neighbour(&near);
                let before = present.contains(&key);
                (
                    key,
                    Change {
                        before,
                        after: true,
                    },
                )
            }
            5..=7 if !present.is_empty() => (pick(rng), Change::REMOVE),
            8 if !present.is_empty() => {
                let key = pick(rng);
                (
                    key,
                    Change {
                        before: true,
                        after: true,
                    },
                )
            }
            _ => (
                rng.key(),
                Change {
                    before: false,
                    after: false,
                },
            ),
        };
        batch.entry(key).or_insert(change);
    }
    batch
}

/// The keys after `batch` is applied to `present`.
fn after(present: &BTreeSet<Key>, batch: &Batch) -> BTreeSet<Key> {
    let mut keys = present.clone();
    for (key, change) in batch {
        if change.after {
            keys.insert(*key);
        } else {
            keys.remove(key);
        }
    }
    keys
}

#[test]
fn a_batch_reaches_the_tree_of_the_same_changes_made_one_at_a_time() {
    let mut rng = Rng(0xBA7C_4000_0000_0011);
    for trial in 0..300 {
        let steps = rng.below(80);
        let (base, store, model) = random_base(&mut rng, steps);
        // Up to three batches into one overlay before it is committed, as a block whose roots
        // are asked for part-way would make.
        let mut batched = base.clone();
        let mut one_by_one = base.clone();
        let mut keys = model;
        for _ in 0..1 + rng.below(3) {
            let entries = rng.below(60);
            let batch = random_batch(&mut rng, &keys, entries);
            batched.apply_batch(&store, &batch).unwrap();

            // The same changes, one at a time, in a shuffled order: the order must not matter.
            let mut order: Vec<(&Key, &Change)> = batch.iter().collect();
            for i in (1..order.len()).rev() {
                order.swap(i, rng.below(i + 1));
            }
            for (key, change) in order {
                let changed = match (change.before, change.after) {
                    (false, true) => one_by_one.insert(&store, key).unwrap(),
                    (true, false) => one_by_one.remove(&store, key).unwrap(),
                    _ => {
                        assert_eq!(one_by_one.contains(&store, key).unwrap(), change.before);
                        false
                    }
                };
                assert_eq!(changed, change.before != change.after, "trial {trial}");
            }
            keys = after(&keys, &batch);
            let expected: Vec<Key> = keys.iter().copied().collect();
            assert_eq!(batched.root(), one_by_one.root(), "trial {trial}: roots");
            assert_eq!(
                batched.root(),
                reference_root(&expected),
                "trial {trial}: reference"
            );
        }

        let diff = batched.take_diff(&store).unwrap();
        assert_eq!(
            diff,
            one_by_one.take_diff(&store).unwrap(),
            "trial {trial}: diffs"
        );
        let mut committed = store.clone();
        committed.apply(diff);
        let expected: Vec<Key> = keys.iter().copied().collect();
        assert_eq!(committed, build(&expected).1, "trial {trial}: stored nodes");
        assert_eq!(
            batched.walk(&committed).unwrap().keys,
            expected,
            "trial {trial}: walk"
        );
    }
}

#[test]
fn a_batch_that_misstates_a_key_is_corrupt() {
    let mut rng = Rng(0xBAD0_4000_0000_0013);
    for _ in 0..100 {
        let steps = 1 + rng.below(80);
        let (base, store, model) = random_base(&mut rng, steps);
        let mut absent = vec![rng.key()];
        if let Some(near) = model.iter().next() {
            // A neighbour reaches the bottom of a deep chain before it is found missing.
            absent.extend((0..4).map(|_| rng.neighbour(near)));
        }
        absent.retain(|key| !model.contains(key));
        let mut claims: Vec<(Key, Change)> = Vec::new();
        for key in absent {
            claims.push((key, Change::REMOVE));
            claims.push((
                key,
                Change {
                    before: true,
                    after: true,
                },
            ));
        }
        if let Some(&key) = model.iter().nth(rng.below(model.len().max(1))) {
            claims.push((key, Change::INSERT));
            claims.push((
                key,
                Change {
                    before: false,
                    after: false,
                },
            ));
        }
        for (key, claim) in claims {
            // The false claim among true ones: it is found wherever it falls in the walk.
            let mut batch = random_batch(&mut rng, &model, 20);
            batch.insert(key, claim);
            let mut copy = base.clone();
            assert!(
                matches!(
                    copy.apply_batch(&store, &batch),
                    Err(StoreError::Corrupt(_))
                ),
                "{claim:?} accepted"
            );
        }
    }
    // An empty set has no key to remove.
    let mut empty = SparseMerkleSet::new();
    let batch = Batch::from([([7; 32], Change::REMOVE)]);
    assert!(matches!(
        empty.apply_batch(&MemoryNodes::default(), &batch),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn a_batch_loads_every_node_it_passes_as_checked() {
    let mut rng = Rng(0xDEAD_4000_0000_0015);
    let keys: Vec<Key> = (0..32).map(|_| rng.key()).collect();
    let (set, store) = build(&keys);
    let (&root_at, &root_node) = store.nodes().iter().next().unwrap();
    let altered = Node {
        left: root_node.right,
        right: root_node.left,
    };
    for serve in [None, Some(altered)] {
        let source = Tampered {
            inner: &store,
            at: root_at,
            serve,
        };
        let batch = Batch::from([(rng.key(), Change::INSERT)]);
        let mut copy = set.clone();
        assert!(matches!(
            copy.apply_batch(&source, &batch),
            Err(StoreError::Corrupt(_))
        ));
    }
}

#[test]
fn edge_batches_empty_fill_and_drain() {
    let mut rng = Rng(0xED6E_4000_0000_0017);
    let keys: Vec<Key> = (0..40).map(|_| rng.key()).collect();
    let (set, store) = build(&keys);

    // Nothing to do: the same tree, nothing written.
    let mut same = set.clone();
    same.apply_batch(&store, &Batch::new()).unwrap();
    assert_eq!(same, set);
    // A batch that only checks walks its paths, and rewrites none of them: a node whose children
    // come back unchanged is the node it was.
    let checks: Batch = keys
        .iter()
        .map(|k| {
            (
                *k,
                Change {
                    before: true,
                    after: true,
                },
            )
        })
        .chain((0..20).map(|_| {
            (
                rng.key(),
                Change {
                    before: false,
                    after: false,
                },
            )
        }))
        .collect();
    same.apply_batch(&store, &checks).unwrap();
    assert_eq!(same, set, "a batch of checks wrote to the overlay");

    // Filling an empty set in one batch is a fresh build.
    let mut filled = SparseMerkleSet::new();
    let fill: Batch = keys.iter().map(|k| (*k, Change::INSERT)).collect();
    let empty = MemoryNodes::default();
    filled.apply_batch(&empty, &fill).unwrap();
    let mut filled_store = MemoryNodes::default();
    filled_store.apply(filled.take_diff(&empty).unwrap());
    assert_eq!((filled.root(), &filled_store), (set.root(), &store));

    // Draining every key in one batch deletes every node.
    let mut drained = set.clone();
    let drain: Batch = keys.iter().map(|k| (*k, Change::REMOVE)).collect();
    drained.apply_batch(&store, &drain).unwrap();
    assert_eq!(drained.root(), EMPTY);
    let mut drained_store = store.clone();
    drained_store.apply(drained.take_diff(&store).unwrap());
    assert!(drained_store.nodes().is_empty());

    // Two keys that differ only in their last bit: a chain 255 nodes deep, built and drained.
    let a = [0u8; 32];
    let b = key(&[(31, 1)]);
    let mut deep = SparseMerkleSet::new();
    deep.apply_batch(
        &empty,
        &Batch::from([(a, Change::INSERT), (b, Change::INSERT)]),
    )
    .unwrap();
    assert_eq!(deep.root(), build(&[a, b]).0.root());
    let mut deep_store = MemoryNodes::default();
    deep_store.apply(deep.take_diff(&empty).unwrap());
    assert_eq!(deep_store.nodes().len(), 256);
    deep.apply_batch(&deep_store, &Batch::from([(b, Change::REMOVE)]))
        .unwrap();
    assert_eq!(deep.root(), leaf(&a));
    let diff = deep.take_diff(&deep_store).unwrap();
    assert_eq!(diff.len(), 256);
    assert!(diff.values().all(Option::is_none));
}
