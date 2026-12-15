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

use std::collections::BTreeSet;

use hux_crypto::hash::blake3_256::blake3_256_in_context;
use hux_state::{
    StoreError,
    smt::{Child, EMPTY, Key, MemoryNodes, Node, NodeKey, SparseMerkleSet, reference_root},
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
