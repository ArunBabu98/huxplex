//! **G3 · S7** — the ledger on disk
//! ([plan](../../../docs/18-implementation-plan/06-g3-hrm-state.md), decision D2; ADR-0024 §2).
//!
//! | Test | Property |
//! |---|---|
//! | conformance | replayed block by block, redb holds **exactly** what the in-memory reference store holds: roots, tip, blocks, every resource, nullifier and tree node; each store's `sizes` counts exactly the members a scan finds, and redb's disk size is its file's (G7 · S9) |
//! | reopen | closing and reopening gives back exactly what was committed, and the chain continues from it |
//! | refusals | a stale or inconsistent commit writes nothing **to disk**, checked after reopening |
//! | damage | every kind of damage a half-applied or corrupted file could hold is caught, by [`audit`] or on open |
//! | one owner | a second handle on an open store is refused |
//!
//! G3-T5, crash consistency under `SIGKILL`, is `tests/crash.rs`.

mod common;

use std::path::Path;

use common::*;
use hux_state::{
    error::StoreError,
    ledger::Ledger,
    smt::{Node, NodeKey},
    store::{
        Audit, SetKind, StateStore, audit,
        memory::MemoryStore,
        redb::{FORMAT, RedbStore, tables},
    },
};
use hux_types::{
    codec::Codec,
    consensus::{Block, BlockHeader, Nullifier, Resource, ResourceCommitment},
};
use redb::{Database, ReadableTable};

/// Everything a store holds, read through the trait: two stores with equal contents hold the
/// same ledger.
#[derive(Debug, PartialEq, Eq)]
struct Contents {
    roots: hux_state::store::SetRoots,
    tip: Option<BlockHeader>,
    blocks: Vec<Block>,
    resources: Vec<(ResourceCommitment, Resource)>,
    spent: Vec<Nullifier>,
    commitment_nodes: Vec<(NodeKey, Node)>,
    nullifier_nodes: Vec<(NodeKey, Node)>,
}

fn contents(store: &impl StateStore) -> Contents {
    let mut resources = Vec::new();
    store
        .scan_resources(&mut |row| {
            resources.push(row);
            Ok(())
        })
        .unwrap();
    let mut spent = Vec::new();
    store
        .scan_spent(&mut |nullifier| {
            spent.push(nullifier);
            Ok(())
        })
        .unwrap();
    let nodes = |set| {
        let mut nodes = Vec::new();
        store
            .scan_nodes(set, &mut |row| {
                nodes.push(row);
                Ok(())
            })
            .unwrap();
        nodes
    };
    let tip = store.tip().unwrap();
    let blocks = match &tip {
        Some(tip) => (0..=tip.height)
            .map(|height| store.block(height).unwrap().unwrap())
            .collect(),
        None => Vec::new(),
    };
    Contents {
        roots: store.roots().unwrap(),
        tip,
        blocks,
        resources,
        spent,
        commitment_nodes: nodes(SetKind::Commitments),
        nullifier_nodes: nodes(SetKind::Nullifiers),
    }
}

fn db_path(dir: &TempDir) -> std::path::PathBuf {
    dir.path().join("ledger.redb")
}

// ─── Conformance ────────────────────────────────────────────────────────────────────────────

#[test]
fn redb_holds_exactly_what_the_memory_store_holds_after_every_block() {
    let reference = chain_on(MemoryStore::new());
    let tip = reference.tip().unwrap().unwrap();

    let dir = TempDir::new("conformance");
    let genesis = reference.store().block(0).unwrap().unwrap();
    let mut on_disk = Ledger::open(RedbStore::open(db_path(&dir)).unwrap(), params());
    // Genesis is not "applied", it is derived from the config: the same config gives the same one.
    on_disk
        .init_genesis(&config(genesis_allocations()))
        .unwrap();
    assert_eq!(on_disk.tip().unwrap().unwrap(), genesis.header);

    let replica = |height: u64| {
        // The memory reference, replayed to `height`.
        let mut ledger = Ledger::open(MemoryStore::new(), params());
        ledger.init_genesis(&config(genesis_allocations())).unwrap();
        for h in 1..=height {
            ledger
                .apply_block(&reference.store().block(h).unwrap().unwrap())
                .unwrap();
        }
        ledger
    };
    for height in 1..=tip.height {
        let block = reference.store().block(height).unwrap().unwrap();
        on_disk.apply_block(&block).unwrap();
        let memory = replica(height);
        assert_eq!(
            contents(on_disk.store()),
            contents(memory.store()),
            "height {height}"
        );
        assert_eq!(
            audit(on_disk.store()).unwrap(),
            audit(memory.store()).unwrap()
        );
        // The sizes the node's metrics read (G7 · S9, plan D20): each store's counts are exactly
        // its sets' members, as a scan finds them; only redb's are on disk, and its disk size is
        // the file's.
        sizes_match_a_scan(on_disk.store(), true, height);
        sizes_match_a_scan(memory.store(), false, height);
        assert_eq!(
            on_disk.store().sizes().unwrap().disk_bytes,
            Some(std::fs::metadata(db_path(&dir)).unwrap().len())
        );
    }
}

/// `store`'s sizes count the live resources and spent nullifiers a scan finds, and give a disk
/// size if and only if `disk`.
fn sizes_match_a_scan(store: &impl StateStore, disk: bool, height: u64) {
    let (mut resources, mut spent) = (0, 0);
    store
        .scan_resources(&mut |_| {
            resources += 1;
            Ok(())
        })
        .unwrap();
    store
        .scan_spent(&mut |_| {
            spent += 1;
            Ok(())
        })
        .unwrap();
    let sizes = store.sizes().unwrap();
    assert_eq!(
        sizes.resources, resources,
        "height {height}: live resources"
    );
    assert_eq!(sizes.spent, spent, "height {height}: spent nullifiers");
    assert_eq!(sizes.disk_bytes.is_some(), disk, "height {height}: on disk");
}

/// The world's genesis allocations, as `ledger_on` makes them.
fn genesis_allocations() -> Vec<Resource> {
    let w = World::new();
    vec![w.a, w.a2, w.g, w.b]
}

// ─── Reopening ──────────────────────────────────────────────────────────────────────────────

#[test]
fn reopening_gives_back_exactly_what_was_committed_and_the_chain_goes_on() {
    let dir = TempDir::new("reopen");
    let before = {
        let ledger = chain_on(RedbStore::open(db_path(&dir)).unwrap());
        contents(ledger.store())
    }; // closed here
    let reopened = RedbStore::open(db_path(&dir)).unwrap();
    assert_eq!(contents(&reopened), before);
    let Audit { tip, .. } = audit(&reopened).unwrap();
    assert_eq!(tip.map(|(height, _)| height), Some(5));

    // The cached roots and tip were restored, not just the tables: the next block commits.
    let mut ledger = Ledger::open(reopened, params());
    let block = extend(&mut ledger, vec![]);
    drop(ledger);
    let again = RedbStore::open(db_path(&dir)).unwrap();
    assert_eq!(again.tip().unwrap().unwrap(), block.header);
    audit(&again).unwrap();
}

#[test]
fn an_empty_store_reopens_empty() {
    let dir = TempDir::new("empty");
    drop(RedbStore::open(db_path(&dir)).unwrap());
    let store = RedbStore::open(db_path(&dir)).unwrap();
    assert_eq!(contents(&store), contents(&MemoryStore::new()));
    assert_eq!(
        audit(&store).unwrap(),
        Audit {
            tip: None,
            live: 0,
            spent: 0,
            nodes: 0
        }
    );
}

// ─── Refused commits write nothing to disk ──────────────────────────────────────────────────

#[test]
fn a_refused_commit_leaves_the_file_as_it_was() {
    let dir = TempDir::new("refused");
    let w = World::new();
    let ledger = ledger_on(RedbStore::open(db_path(&dir)).unwrap(), &w);
    let tip = ledger.tip().unwrap().unwrap();
    let to_bob = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.bob, HUX, 100, 70)],
    );
    let block = ledger.propose(vec![to_bob], proposal(&tip)).unwrap();
    let good = ledger.check_block(&block).unwrap();
    let before = contents(ledger.store());
    let mut store = ledger.into_store();

    // Inconsistent: a block that does not carry the new roots.
    let mut misfit = good.clone();
    misfit.block.as_mut().unwrap().header.state_root[0] ^= 1;
    assert!(matches!(
        store.commit(misfit),
        Err(StoreError::Inconsistent(_))
    ));
    // Stale: computed on a base that has since moved.
    let mut stale = good.clone();
    stale.base = stale.roots;
    assert_eq!(store.commit(stale).unwrap_err(), StoreError::Stale);
    drop(store);

    let reopened = RedbStore::open(db_path(&dir)).unwrap();
    assert_eq!(
        contents(&reopened),
        before,
        "a refused commit reached the file"
    );
    // And the good one still commits on top.
    let mut store = reopened;
    store.commit(good).unwrap();
    assert_eq!(store.tip().unwrap().unwrap(), block.header);
}

// ─── Damage ─────────────────────────────────────────────────────────────────────────────────

/// A copy of the committed fixture chain's file, damaged by `damage` through redb directly.
fn damaged(source: &Path, name: &str, damage: impl FnOnce(&redb::WriteTransaction)) -> TempDir {
    let dir = TempDir::new(name);
    std::fs::copy(source, db_path(&dir)).unwrap();
    let db = Database::create(db_path(&dir)).unwrap();
    let txn = db.begin_write().unwrap();
    damage(&txn);
    txn.commit().unwrap();
    dir
}

/// The first row of a node table: the root node, at depth 0.
fn first_node(txn: &redb::WriteTransaction) -> ([u8; 33], [u8; 66]) {
    let table = txn.open_table(tables::COMMITMENT_NODES).unwrap();
    let (at, node) = table.first().unwrap().unwrap();
    (at.value(), node.value())
}

#[test]
fn every_kind_of_damage_is_caught() {
    let source = TempDir::new("damage-source");
    let w = World::new();
    {
        chain_on(RedbStore::open(db_path(&source)).unwrap());
    }
    const TIP_HEIGHT: u64 = 5;
    // A canonical position no node of this small tree occupies.
    let mut stray_position = [0x55u8; 33];
    stray_position[0] = 255;
    stray_position[32] &= 0xFE;

    type Damage = Box<dyn FnOnce(&redb::WriteTransaction)>;
    let cases: Vec<(&str, Damage)> = vec![
        (
            "a resource row deleted",
            Box::new(|txn| {
                let mut table = txn.open_table(tables::RESOURCES).unwrap();
                let first = table.first().unwrap().unwrap().0.value();
                table.remove(&first).unwrap();
            }),
        ),
        (
            "a resource row the tree does not hold",
            Box::new(move |txn| {
                let extra = owned(&w.bob, HUX, 1, 999);
                txn.open_table(tables::RESOURCES)
                    .unwrap()
                    .insert(&extra.commitment().0, extra.encode().as_slice())
                    .unwrap();
            }),
        ),
        (
            "a resource stored under another commitment",
            Box::new(|txn| {
                let mut table = txn.open_table(tables::RESOURCES).unwrap();
                let (at, bytes) = {
                    let (at, bytes) = table.first().unwrap().unwrap();
                    (at.value(), bytes.value().to_vec())
                };
                table.remove(&at).unwrap();
                let mut elsewhere = at;
                elsewhere[31] ^= 1;
                table.insert(&elsewhere, bytes.as_slice()).unwrap();
            }),
        ),
        (
            "a spent nullifier forgotten",
            Box::new(|txn| {
                let mut table = txn.open_table(tables::SPENT).unwrap();
                let first = table.first().unwrap().unwrap().0.value();
                table.remove(&first).unwrap();
            }),
        ),
        (
            "an orphan node",
            Box::new(move |txn| {
                let (_, node) = first_node(txn);
                txn.open_table(tables::COMMITMENT_NODES)
                    .unwrap()
                    .insert(&stray_position, &node)
                    .unwrap();
            }),
        ),
        (
            "a node deleted",
            Box::new(|txn| {
                let (at, _) = first_node(txn);
                txn.open_table(tables::COMMITMENT_NODES)
                    .unwrap()
                    .remove(&at)
                    .unwrap();
            }),
        ),
        (
            "a node altered",
            Box::new(|txn| {
                let (at, mut node) = first_node(txn);
                // A byte of a non-empty child's key or digest: the node still decodes, but no
                // longer matches the digest its parent (the stored root) recorded.
                let side = if node[0] != 0 { 0 } else { 33 };
                node[side + 5] ^= 1;
                txn.open_table(tables::COMMITMENT_NODES)
                    .unwrap()
                    .insert(&at, &node)
                    .unwrap();
            }),
        ),
        (
            "the tip one block behind the state",
            Box::new(|txn| {
                let previous = {
                    let blocks = txn.open_table(tables::BLOCKS).unwrap();
                    let bytes = blocks.get(TIP_HEIGHT - 1).unwrap().unwrap();
                    Block::decode(bytes.value()).unwrap().header
                };
                txn.open_table(tables::META)
                    .unwrap()
                    .insert("tip", previous.encode().as_slice())
                    .unwrap();
                // And the block it no longer reaches, so the one thing wrong is the half-applied
                // shape itself: the state one block ahead of its tip.
                txn.open_table(tables::BLOCKS)
                    .unwrap()
                    .remove(TIP_HEIGHT)
                    .unwrap();
            }),
        ),
        (
            "a block stored above the tip",
            Box::new(|txn| {
                let mut blocks = txn.open_table(tables::BLOCKS).unwrap();
                let copy = blocks.get(TIP_HEIGHT).unwrap().unwrap().value().to_vec();
                blocks.insert(TIP_HEIGHT + 1, copy.as_slice()).unwrap();
            }),
        ),
    ];
    let count = cases.len();
    for (what, damage) in cases {
        let dir = damaged(&db_path(&source), "damage", damage);
        let store = RedbStore::open(db_path(&dir)).unwrap();
        assert!(
            matches!(audit(&store), Err(StoreError::Corrupt(_))),
            "{what}: not caught, audit gave {:?}",
            audit(&store)
        );
    }
    assert_eq!(count, 9);

    // Damage to the store's own records is caught on open, before any read trusts them.
    let opened = |damage: Damage| {
        let dir = damaged(&db_path(&source), "damage-meta", damage);
        RedbStore::open(db_path(&dir)).err()
    };
    let foreign = opened(Box::new(|txn| {
        txn.open_table(tables::META)
            .unwrap()
            .insert("format", b"huxplex-state/0".as_slice())
            .unwrap();
    }));
    assert!(matches!(foreign, Some(StoreError::Corrupt(_))));
    let torn_roots = opened(Box::new(|txn| {
        txn.open_table(tables::META)
            .unwrap()
            .insert("roots", [2u8; 65].as_slice())
            .unwrap();
    }));
    assert!(matches!(torn_roots, Some(StoreError::Corrupt(_))));

    // The control: an undamaged copy passes, so the cases above failed for their damage alone.
    let control = damaged(&db_path(&source), "damage-control", |_| {});
    audit(&RedbStore::open(db_path(&control)).unwrap()).unwrap();
    assert_eq!(FORMAT, b"huxplex-state/1");
}

// ─── One owner ──────────────────────────────────────────────────────────────────────────────

#[test]
fn a_second_handle_on_an_open_store_is_refused() {
    let dir = TempDir::new("locked");
    let first = RedbStore::open(db_path(&dir)).unwrap();
    assert!(matches!(
        RedbStore::open(db_path(&dir)),
        Err(StoreError::Backend(_))
    ));
    drop(first);
    RedbStore::open(db_path(&dir)).unwrap();
}
