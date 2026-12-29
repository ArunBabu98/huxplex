//! **G3 · S8** — witness pruning and snapshots; gate test **G3-T4**
//! ([plan](../../../docs/18-implementation-plan/06-g3-hrm-state.md), decisions D12 and D13).
//!
//! > G3-T4: drop every witness of finalized blocks, and `state_root` is unchanged; the chain
//! > validates onward from a snapshot. The restored node and a node replaying full history agree
//! > on every later root.
//!
//! | Test | Property |
//! |---|---|
//! | **G3-T4 · pruning** | on both stores: roots, tip, block ids, `TxId`s, `tx_root`s and outputs unchanged, witnesses gone at and below the mark and intact above, the state's snapshot byte-identical, and the chain goes on; incremental, monotone, refused above the tip; on redb, durable across reopening |
//! | pruned history | a pruned block does not re-validate, which is why new nodes join by snapshot |
//! | **G3-T4 · restore** | a node restored from a snapshot, through its encoding, and a node replaying full history agree on every later root, tip and set, on both stores, and end at the same snapshot |
//! | refusals | an untrusted block, any change to the sets, or a non-empty store: refused, writing nothing; a store that disagrees with itself, or has no tip, never exports |
//! | one encoding | out-of-order or repeated entries and unknown versions are refused at decode and construction |
//! | freeze | the fixture chain's snapshot is pinned byte for byte, and restores |

mod common;

use common::*;
use hux_state::{
    error::StoreError,
    ledger::{BlockError, InvalidBlock, Ledger},
    snapshot::{NonCanonicalSnapshot, RestoreError, SNAPSHOT_VERSION, Snapshot},
    stf::InvalidTx,
    store::{
        Pruned, SetRoots, StateChanges, StateStore, audit,
        memory::MemoryStore,
        redb::{RedbStore, tables},
    },
};
use hux_types::{
    codec::{Codec, CodecError, to_canonical},
    consensus::{Block, BlockId, Nullifier, Resource},
};
use redb::ReadableTable;

/// The fixture chain's tip height.
const TIP: u64 = 5;

/// What pruning must not move, for every stored block.
#[derive(Debug, PartialEq, Eq)]
struct Identity {
    id: BlockId,
    tx_root: [u8; 32],
    txids: Vec<hux_types::consensus::TxId>,
    outputs: Vec<Vec<Resource>>,
}

fn identity(block: &Block) -> Identity {
    Identity {
        id: block.header.id(),
        tx_root: block.compute_tx_root(),
        txids: block.body.iter().map(|tx| tx.id()).collect(),
        outputs: block.body.iter().map(|tx| tx.outputs.clone()).collect(),
    }
}

fn witnesses(block: &Block) -> usize {
    block.body.iter().map(|tx| tx.witnesses.len()).sum()
}

// ─── G3-T4 · pruning ────────────────────────────────────────────────────────────────────────

/// G3-T4's pruning half, on any store. Returns the ledger, pruned through height 3.
fn pruning_keeps_everything_but_witnesses<S: StateStore>(store: S) -> Ledger<S> {
    let mut ledger = chain_on(store);
    let blocks: Vec<Block> = (0..=TIP)
        .map(|h| ledger.store().block(h).unwrap().unwrap())
        .collect();
    let roots = ledger.store().roots().unwrap();
    let tip = ledger.tip().unwrap().unwrap();
    let snapshot = ledger.snapshot().unwrap().encode();
    assert_eq!(ledger.store().pruned_through().unwrap(), None);

    let pruned = ledger.prune_witnesses(3).unwrap();
    let expected_witnesses: usize = blocks[..=3].iter().map(witnesses).sum();
    assert_eq!(pruned.witnesses, expected_witnesses as u64);
    assert_eq!(
        pruned.blocks,
        blocks[..=3].iter().filter(|b| witnesses(b) > 0).count() as u64
    );
    assert!(
        pruned.bytes > 2_000 * pruned.witnesses,
        "an ML-DSA-44 witness is 2,420 B"
    );

    // The state is untouched: roots, tip, and the snapshot to the byte.
    assert_eq!(ledger.store().roots().unwrap(), roots);
    assert_eq!(ledger.tip().unwrap().unwrap(), tip);
    assert_eq!(ledger.snapshot().unwrap().encode(), snapshot);
    assert_eq!(ledger.store().pruned_through().unwrap(), Some(3));
    for (height, before) in blocks.iter().enumerate() {
        let after = ledger.store().block(height as u64).unwrap().unwrap();
        // Every block keeps its identity and still encodes canonically...
        assert_eq!(identity(&after), identity(before), "height {height}");
        assert_eq!(after.header, before.header);
        assert_eq!(after.compute_tx_root(), after.header.tx_root);
        assert_eq!(Block::decode(&after.encode()).unwrap(), after);
        // ...and only the witnesses at or below the mark are gone.
        if height <= 3 {
            assert_eq!(witnesses(&after), 0, "height {height} kept witnesses");
        } else {
            assert_eq!(&after, before, "height {height} above the mark changed");
        }
    }
    audit(ledger.store()).unwrap();

    // Incremental and monotone: a lower mark prunes nothing, and one above the tip is refused.
    assert_eq!(ledger.prune_witnesses(2).unwrap(), Pruned::default());
    assert_eq!(ledger.store().pruned_through().unwrap(), Some(3));
    assert!(matches!(
        ledger.prune_witnesses(TIP + 1),
        Err(StoreError::Inconsistent(_))
    ));
    assert_eq!(ledger.store().pruned_through().unwrap(), Some(3));

    // The chain goes on from a pruned store.
    extend(&mut ledger, vec![]);
    assert_eq!(ledger.tip().unwrap().unwrap().height, TIP + 1);
    audit(ledger.store()).unwrap();
    ledger
}

#[test]
fn g3_t4_pruning_keeps_every_root_and_identity_in_memory() {
    pruning_keeps_everything_but_witnesses(MemoryStore::new());
}

#[test]
fn g3_t4_pruning_keeps_every_root_and_identity_on_disk_and_lasts() {
    let dir = TempDir::new("prune");
    let path = dir.path().join("ledger.redb");
    let ledger = pruning_keeps_everything_but_witnesses(RedbStore::open(&path).unwrap());
    let blocks: Vec<Block> = (0..=TIP + 1)
        .map(|h| ledger.store().block(h).unwrap().unwrap())
        .collect();
    drop(ledger);

    let reopened = RedbStore::open(&path).unwrap();
    assert_eq!(reopened.pruned_through().unwrap(), Some(3));
    for (height, block) in blocks.iter().enumerate() {
        assert_eq!(&reopened.block(height as u64).unwrap().unwrap(), block);
    }
    // Pruning the rest picks up where the mark was, after reopening.
    let mut reopened = reopened;
    let rest = reopened.prune_witnesses(TIP + 1).unwrap();
    assert_eq!(
        rest.witnesses,
        blocks[4..].iter().map(witnesses).sum::<usize>() as u64
    );
    audit(&reopened).unwrap();
}

#[test]
fn pruned_history_does_not_replay_so_new_nodes_join_by_snapshot() {
    let mut source = chain_on(MemoryStore::new());
    source.prune_witnesses(1).unwrap();
    let pruned = source.store().block(1).unwrap().unwrap();

    // A new node cannot re-validate it. The first check to notice is the weight (D10): the
    // declared weight counted the witnesses' bytes, as it must, since that is what the block
    // cost when proposed. And the weight is in the signed body, so it cannot be re-declared
    // without changing the TxId, the tx_root and the block id: pruned history is final as is.
    let w = World::new();
    let mut replica = ledger_on(MemoryStore::new(), &w);
    match replica.apply_block(&pruned).unwrap_err() {
        BlockError::Invalid(InvalidBlock::Transaction {
            index: 0,
            error: InvalidTx::WeightMismatch { declared, computed },
        }) => assert!(
            computed.bytes < declared.bytes,
            "pruning shrank nothing: {computed:?} vs {declared:?}"
        ),
        other => panic!("a pruned block was not refused for its weight: {other:?}"),
    }
}

// ─── G3-T4 · restore ────────────────────────────────────────────────────────────────────────

/// Restores the fixture chain's height-2 snapshot, through its encoding, into `store`, and runs
/// it beside a node replaying the full history up to the tip.
fn restored_node_agrees_with_full_replay<S: StateStore>(store: S) {
    let source = chain_on(MemoryStore::new());
    let block = |h: u64| source.store().block(h).unwrap().unwrap();
    let w = World::new();

    // The full-history node, at height 2: where the snapshot is taken.
    let mut full = ledger_on(MemoryStore::new(), &w);
    for h in 1..=2 {
        full.apply_block(&block(h)).unwrap();
    }
    let bytes = full.snapshot().unwrap().encode();
    let trusted = block(2).header.id();

    // The new node: nothing but the snapshot's bytes and a block id it trusts.
    let mut store = store;
    Snapshot::decode(&bytes)
        .unwrap()
        .restore(&mut store, &trusted)
        .unwrap();
    let mut restored = Ledger::open(store, params());
    assert_eq!(restored.tip().unwrap().unwrap(), block(2).header);
    assert_eq!(restored.store().block(2).unwrap(), None, "no history kept");
    audit(restored.store()).unwrap();

    for h in 3..=TIP {
        full.apply_block(&block(h)).unwrap();
        restored.apply_block(&block(h)).unwrap();
        assert_eq!(
            restored.store().roots().unwrap(),
            full.store().roots().unwrap(),
            "root at height {h}"
        );
        assert_eq!(restored.tip().unwrap(), full.tip().unwrap());
        audit(restored.store()).unwrap();
    }
    // Same state, same block: the same snapshot, to the byte, as the source's.
    assert_eq!(
        restored.snapshot().unwrap().encode(),
        source.snapshot().unwrap().encode()
    );
}

#[test]
fn g3_t4_a_restored_node_agrees_with_full_replay_in_memory() {
    restored_node_agrees_with_full_replay(MemoryStore::new());
}

#[test]
fn g3_t4_a_restored_node_agrees_with_full_replay_on_disk() {
    let dir = TempDir::new("restore");
    let path = dir.path().join("ledger.redb");
    restored_node_agrees_with_full_replay(RedbStore::open(&path).unwrap());
    // And the restored chain is what reopens.
    let reopened = RedbStore::open(&path).unwrap();
    assert_eq!(reopened.tip().unwrap().unwrap().height, TIP);
    audit(&reopened).unwrap();
}

#[test]
fn a_restore_on_disk_is_durable_before_any_block_follows() {
    let source = chain_on(MemoryStore::new());
    let block = |h: u64| source.store().block(h).unwrap().unwrap();
    let w = World::new();
    let mut full = ledger_on(MemoryStore::new(), &w);
    for h in 1..=2 {
        full.apply_block(&block(h)).unwrap();
    }
    let snapshot = full.snapshot().unwrap();

    let dir = TempDir::new("restore-reopen");
    let path = dir.path().join("ledger.redb");
    {
        let mut store = RedbStore::open(&path).unwrap();
        snapshot.restore(&mut store, &block(2).header.id()).unwrap();
    } // closed straight after the restore
    let reopened = RedbStore::open(&path).unwrap();
    assert_eq!(reopened.tip().unwrap().unwrap(), block(2).header);
    assert_eq!(reopened.roots().unwrap(), full.store().roots().unwrap());
    audit(&reopened).unwrap();
    let mut ledger = Ledger::open(reopened, params());
    ledger.apply_block(&block(3)).unwrap();
}

// ─── Refusals ───────────────────────────────────────────────────────────────────────────────

#[test]
fn a_snapshot_is_restored_only_if_it_is_exactly_the_trusted_state() {
    let source = chain_on(MemoryStore::new());
    let snapshot = source.snapshot().unwrap();
    let tip = snapshot.header().clone();
    let trusted = tip.id();
    let empty = || {
        let store = MemoryStore::new();
        assert_eq!(store, MemoryStore::new());
        store
    };
    let refuse = |snapshot: &Snapshot, trusted: &BlockId| {
        let mut store = empty();
        let error = snapshot.restore(&mut store, trusted).unwrap_err();
        assert_eq!(
            store,
            MemoryStore::new(),
            "{error}: a refused restore wrote"
        );
        error
    };

    // Of another block.
    let other = source.store().block(TIP - 1).unwrap().unwrap().header.id();
    assert_eq!(
        refuse(&snapshot, &other),
        RestoreError::Untrusted {
            trusted: other,
            actual: trusted
        }
    );

    // The trusted header, with any change to the sets.
    let resources = snapshot.resources().to_vec();
    let spent = snapshot.spent().to_vec();
    let w = World::new();
    let extra = owned(&w.bob, HUX, 1, 999);
    let mut with_extra = resources.clone();
    with_extra.push(extra);
    with_extra.sort_by_key(Resource::commitment);
    let tampered = [
        ("a resource dropped", resources[1..].to_vec(), spent.clone()),
        ("a resource added", with_extra, spent.clone()),
        (
            "a nullifier dropped",
            resources.clone(),
            spent[1..].to_vec(),
        ),
        ("the nullifiers dropped", resources.clone(), Vec::new()),
    ];
    for (what, resources, spent) in tampered {
        let forged = Snapshot::new(tip.clone(), resources, spent).unwrap();
        assert!(
            matches!(
                refuse(&forged, &trusted),
                RestoreError::StateRootMismatch { declared, .. } if declared == tip.state_root
            ),
            "{what}: not refused as a state_root mismatch"
        );
    }

    // Into a store that already holds a state: refused by the restore, and by the store itself.
    let mut occupied = chain_on(MemoryStore::new()).into_store();
    let before = occupied.clone();
    assert_eq!(
        snapshot.restore(&mut occupied, &trusted).unwrap_err(),
        RestoreError::NotEmpty
    );
    let bare = StateChanges {
        base: SetRoots::EMPTY,
        base_tip: None,
        roots: occupied.roots().unwrap(),
        resources: Default::default(),
        spent: Default::default(),
        commitment_nodes: Default::default(),
        nullifier_nodes: Default::default(),
        block: None,
        // G7 · S3 added the field; a bare change set burns nothing.
        burned: 0,
    };
    assert!(matches!(
        occupied.restore(bare, tip.clone()),
        Err(StoreError::Inconsistent(_))
    ));
    assert_eq!(occupied, before);
}

#[test]
fn a_store_that_disagrees_with_itself_never_exports() {
    let dir = TempDir::new("export-damaged");
    let path = dir.path().join("ledger.redb");
    assert!(matches!(
        Snapshot::export(&RedbStore::open(&path).unwrap()),
        Err(StoreError::Inconsistent(_))
    ));
    drop(chain_on(RedbStore::open(&path).unwrap()));
    {
        // A live resource's row lost, the tree and the tip left as they were.
        let db = redb::Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(tables::RESOURCES).unwrap();
            let first = table.first().unwrap().unwrap().0.value();
            table.remove(&first).unwrap();
        }
        txn.commit().unwrap();
    }
    assert!(matches!(
        Snapshot::export(&RedbStore::open(&path).unwrap()),
        Err(StoreError::Corrupt(_))
    ));
}

// ─── One encoding ───────────────────────────────────────────────────────────────────────────

#[test]
fn a_snapshot_has_exactly_one_encoding() {
    let snapshot = chain_on(MemoryStore::new()).snapshot().unwrap();
    let header = snapshot.header().clone();
    let resources = snapshot.resources().to_vec();
    let spent = snapshot.spent().to_vec();
    assert!(resources.len() >= 2 && spent.len() >= 2);

    // Raw encodings of the wire shape, bypassing the constructor, as a peer could send them.
    let raw = |version: u8, resources: &[Resource], spent: &[Nullifier]| {
        to_canonical(&(version, &header, resources, spent))
    };
    assert_eq!(
        raw(SNAPSHOT_VERSION, &resources, &spent),
        snapshot.encode(),
        "the raw shape is the encoding"
    );
    let swapped = |items: &[Resource]| {
        let mut v = items.to_vec();
        v.swap(0, 1);
        v
    };
    let mut spent_swapped = spent.clone();
    spent_swapped.swap(0, 1);
    let repeated_resource = [&resources[..], &resources[..1]].concat();
    let repeated_nullifier = [&spent[..], &spent[..1]].concat();
    let cases: [(&str, Vec<u8>); 5] = [
        ("an unknown version", raw(2, &resources, &spent)),
        (
            "resources out of order",
            raw(1, &swapped(&resources), &spent),
        ),
        ("a resource repeated", raw(1, &repeated_resource, &spent)),
        (
            "nullifiers out of order",
            raw(1, &resources, &spent_swapped),
        ),
        (
            "a nullifier repeated",
            raw(1, &resources, &repeated_nullifier),
        ),
    ];
    for (what, bytes) in cases {
        assert!(
            matches!(Snapshot::decode(&bytes), Err(CodecError::Malformed(_))),
            "{what}: decoded"
        );
    }

    // The constructor refuses the same, naming where.
    assert_eq!(
        Snapshot::new(header.clone(), swapped(&resources), spent.clone()).unwrap_err(),
        NonCanonicalSnapshot::ResourceOrder { index: 1 }
    );
    assert_eq!(
        Snapshot::new(header.clone(), resources.clone(), repeated_nullifier).unwrap_err(),
        NonCanonicalSnapshot::NullifierOrder { index: spent.len() }
    );
    // And a trailing byte is not another spelling.
    let mut trailing = snapshot.encode();
    trailing.push(0);
    assert!(Snapshot::decode(&trailing).is_err());
}

// ─── Freeze ─────────────────────────────────────────────────────────────────────────────────

fn golden() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/snapshot_v1.hex");
    let text = std::fs::read_to_string(path).unwrap();
    hex::decode(text.split_whitespace().collect::<String>()).unwrap()
}

#[test]
fn snapshot_v1_golden_encoding_is_frozen_and_restores() {
    // The fixture chain's snapshot at its tip, pinned: a change is a format change, and the
    // fuzz target's seed (scripts/fuzz.sh) is this file.
    let bytes = golden();
    assert_eq!(
        chain_on(MemoryStore::new()).snapshot().unwrap().encode(),
        bytes
    );
    let snapshot = Snapshot::decode(&bytes).unwrap();
    assert_eq!(snapshot.encode(), bytes);
    assert_eq!(snapshot.header().height, TIP);
    // The tip pinned in tests/ledger.rs: the snapshot is that block's state.
    assert_eq!(
        hex::encode(snapshot.header().id().0),
        "1bb9ae39a99bb3ac3062e2433c2b08552677f3259e69b3fd86ed9b347d5331c0"
    );
    let mut store = MemoryStore::new();
    snapshot
        .restore(&mut store, &snapshot.header().id())
        .unwrap();
    audit(&store).unwrap();
}
