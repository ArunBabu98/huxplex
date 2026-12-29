//! **G3 · S6** — blocks, genesis and the ledger
//! ([plan](../../../docs/18-implementation-plan/06-g3-hrm-state.md), decisions D5, D6, D11).
//!
//! | Test | Property |
//! |---|---|
//! | genesis | one config, one genesis on every node; allocation obeys D8; nothing is committed on failure; genesis is committed once |
//! | every block error | each [`InvalidBlock`] variant from its own fault, and a refused block leaves the store **exactly** as it was |
//! | the causal stamp (G7 · S2, D5) | a block's stamp is exactly its parent's plus one on shard 0, with an HLC not below; each other stamp refused by its `StampFault`; a genesis stamp for another shard refused; an exhausted counter admits no block | `the_causal_stamp_is_exactly_the_parents_plus_one`, `a_genesis_stamp_counts_only_shard_0` |
//! | the store's checks | a commit on a moved tip is `Stale` even when the roots match; a block that does not extend the tip or carry the new `state_root` is `Inconsistent`; neither writes anything |
//! | intra-block chains | a resource created and spent in one block never reaches the store, while its nullifier does |
//! | **G3-T2** | non-conflicting transactions in any order: one `state_root`, and one set of state changes |
//! | **replay** | a chain replayed from genesis on a fresh node reaches the same root at every height, and the final root and tip are pinned (the G3 exit criterion) |

mod common;

use std::collections::BTreeSet;

use common::*;
use hux_state::{
    error::StoreError,
    ledger::{BlockError, InvalidBlock, Ledger},
    params::LedgerParams,
    state::nullifier_of,
    stf::{Dimension, InvalidTx},
    store::{StateStore, memory::MemoryStore},
};
use hux_types::consensus::{Block, BlockHeader, BlockId, CausalStamp, Resource, StampFault};

/// A ledger at genesis over the world's four resources, in memory.
fn ledger(w: &World) -> Ledger<MemoryStore> {
    ledger_on(MemoryStore::new(), w)
}

// ─── Genesis ────────────────────────────────────────────────────────────────────────────────

#[test]
fn one_config_gives_one_genesis_and_it_is_committed_once() {
    let w = World::new();
    let (one, two) = (ledger(&w), ledger(&w));
    let genesis = one.tip().unwrap().unwrap();
    assert_eq!(genesis.id(), two.tip().unwrap().unwrap().id());
    assert_eq!(genesis.height, 0);
    assert_eq!(genesis.parent, BlockId([0; 32]));
    assert_eq!(genesis.tx_root, [0; 32]);
    assert_eq!(
        genesis.state_root,
        one.store().roots().unwrap().state_root()
    );
    assert_eq!(one.store().block(0).unwrap().unwrap().qc, None);
    assert_roots_match_sets(one.store());

    let mut one = one;
    assert_eq!(
        one.init_genesis(&config(vec![])).unwrap_err(),
        BlockError::Invalid(InvalidBlock::AlreadyInitialized)
    );
}

#[test]
fn a_bad_allocation_commits_nothing_and_no_block_precedes_genesis() {
    let w = World::new();
    let mut empty = Ledger::open(MemoryStore::new(), params());
    let block = ledger(&w).store().block(0).unwrap().unwrap();
    assert_eq!(
        empty.apply_block(&block).unwrap_err(),
        BlockError::Invalid(InvalidBlock::NoGenesis)
    );
    let ephemeral = Resource {
        ephemeral: true,
        ..w.b.clone()
    };
    assert_eq!(
        empty
            .init_genesis(&config(vec![w.a.clone(), ephemeral]))
            .unwrap_err(),
        BlockError::Invalid(InvalidBlock::Allocation(InvalidTx::OutputEphemeral {
            output: 1
        }))
    );
    assert_eq!(
        empty.store(),
        &MemoryStore::new(),
        "a refused genesis wrote something"
    );
}

// ─── The causal stamp (G7 · S2, D5) ──────────────────────────────────────────────────────────

#[test]
fn the_causal_stamp_is_exactly_the_parents_plus_one() {
    let w = World::new();
    let ledger = ledger(&w);
    let tip = ledger.tip().unwrap().unwrap();
    let good = ledger.propose(Vec::new(), proposal(&tip)).unwrap();
    let parent_counter = tip.causal_stamp.vclock[&0];
    assert_eq!(
        good.header.causal_stamp.vclock,
        std::collections::BTreeMap::from([(0, parent_counter + 1)]),
        "the fixture's proposer stamps the parent's counter plus one"
    );
    assert!(ledger.check_block(&good).is_ok());

    let refused = |change: &dyn Fn(&mut CausalStamp), fault: StampFault| {
        let mut block = good.clone();
        change(&mut block.header.causal_stamp);
        assert_eq!(
            ledger.check_block(&block),
            Err(BlockError::Invalid(InvalidBlock::CausalRegression(fault))),
        );
    };
    let next = parent_counter + 1;
    // Skipped ahead, repeated, gone back: only the parent's plus one follows.
    for actual in [next + 1, next + 1_000, parent_counter, 0] {
        refused(
            &|stamp| {
                stamp.vclock.insert(0, actual);
            },
            StampFault::NotNext {
                expected: next,
                actual: Some(actual),
            },
        );
    }
    // Another shard's entry claims an event no v1 block can have observed, with shard 0's entry
    // right or missing; it is named before the counter.
    refused(
        &|stamp| {
            stamp.vclock.insert(1, 5);
        },
        StampFault::ForeignShard(1),
    );
    refused(
        &|stamp| {
            stamp.vclock = std::collections::BTreeMap::from([(7, next)]);
        },
        StampFault::ForeignShard(7),
    );
    // The HLC may equal the parent's (time is advisory), but not fall below it (the block-error
    // test refuses one below).
    let mut same_time = good.clone();
    same_time.header.causal_stamp.hlc = tip.causal_stamp.hlc;
    assert!(ledger.check_block(&same_time).is_ok());
}

#[test]
fn a_genesis_stamp_counts_only_shard_0() {
    let w = World::new();
    let mut with_foreign = config(vec![w.a.clone()]);
    with_foreign.causal_stamp.vclock.insert(3, 9);
    assert_eq!(
        Ledger::open(MemoryStore::new(), params()).init_genesis(&with_foreign),
        Err(BlockError::Invalid(InvalidBlock::CausalRegression(
            StampFault::ForeignShard(3)
        ))),
    );
    // An empty genesis clock counts as 0: the first block stamps 1.
    let mut empty = config(vec![w.a.clone()]);
    empty.causal_stamp.vclock.clear();
    let mut ledger = Ledger::open(MemoryStore::new(), params());
    ledger.init_genesis(&empty).unwrap();
    let tip = ledger.tip().unwrap().unwrap();
    let block = ledger.propose(Vec::new(), proposal(&tip)).unwrap();
    assert_eq!(block.header.causal_stamp.vclock[&0], 1);
    ledger.apply_block(&block).unwrap();
    // A genesis counter at its maximum admits no block: no stamp can follow it.
    let mut full = config(vec![w.a.clone()]);
    full.causal_stamp.vclock.insert(0, u64::MAX);
    let mut ledger = Ledger::open(MemoryStore::new(), params());
    ledger.init_genesis(&full).unwrap();
    let tip = ledger.tip().unwrap().unwrap();
    // Built by hand: the fixture's `proposal` adds one to the counter, which cannot be done here.
    let mut stamp = tip.causal_stamp.clone();
    stamp.hlc += 1;
    let block = ledger
        .propose(
            Vec::new(),
            hux_state::ledger::Proposal {
                qc: qc_for(&tip),
                proposer: hux_types::consensus::ValidatorId([7; 32]),
                causal_stamp: stamp,
                timestamp: tip.timestamp + 1,
            },
        )
        .unwrap();
    assert_eq!(
        ledger.check_block(&block),
        Err(BlockError::Invalid(InvalidBlock::CausalRegression(
            StampFault::Exhausted
        ))),
    );
}

// ─── Every block error ──────────────────────────────────────────────────────────────────────

fn name(error: &InvalidBlock) -> &'static str {
    match error {
        InvalidBlock::UnsupportedSuite => "UnsupportedSuite",
        InvalidBlock::WrongHeight { .. } => "WrongHeight",
        InvalidBlock::WrongParent => "WrongParent",
        InvalidBlock::WrongShard(_) => "WrongShard",
        InvalidBlock::MissingQc => "MissingQc",
        InvalidBlock::QcNotForParent => "QcNotForParent",
        InvalidBlock::CausalRegression(_) => "CausalRegression",
        InvalidBlock::TxRootMismatch => "TxRootMismatch",
        InvalidBlock::OverLimit(_) => "OverLimit",
        InvalidBlock::Transaction { .. } => "Transaction",
        InvalidBlock::StateRootMismatch { .. } => "StateRootMismatch",
        InvalidBlock::AlreadyInitialized => "AlreadyInitialized",
        InvalidBlock::NoGenesis => "NoGenesis",
        InvalidBlock::Allocation(_) => "Allocation",
        InvalidBlock::AuthorityMismatch => "AuthorityMismatch",
        InvalidBlock::BondForNonValidator { .. } => "BondForNonValidator",
        InvalidBlock::SecondBond { .. } => "SecondBond",
        InvalidBlock::BondBelowMinimum { .. } => "BondBelowMinimum",
        InvalidBlock::SecondParameters { .. } => "SecondParameters",
        InvalidBlock::Unbonded(_) => "Unbonded",
    }
}

#[test]
fn every_invalid_block_variant_is_produced_by_its_own_fault() {
    let w = World::new();
    let mut ledger = ledger(&w);
    // Height 1 first, so the tip has a parent and a non-trivial causal stamp to regress below.
    extend(
        &mut ledger,
        vec![transfer(
            &[w.b.clone()],
            &[&w.bob],
            vec![owned(&w.alice, HUX, 50, 30)],
        )],
    );
    let before = ledger.store().clone();
    let tip = ledger.tip().unwrap().unwrap();
    let to_bob = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.bob, HUX, 100, 31)],
    );
    let good = ledger
        .propose(vec![to_bob.clone()], proposal(&tip))
        .unwrap();
    ledger
        .check_block(&good)
        .expect("the control block is valid");

    let mut produced = BTreeSet::new();
    let mut expect = |ledger: &Ledger<MemoryStore>, block: &Block, want: InvalidBlock| {
        let mut ledger_mut = Ledger::open(ledger.store().clone(), *ledger.params());
        assert_eq!(
            ledger_mut.apply_block(block).unwrap_err(),
            BlockError::Invalid(want.clone())
        );
        assert_eq!(
            ledger_mut.store(),
            &before,
            "{want}: a refused block changed the store"
        );
        produced.insert(name(&want));
    };
    let with = |change: &dyn Fn(&mut Block)| {
        let mut block = good.clone();
        change(&mut block);
        block
    };

    expect(
        &ledger,
        &with(&|b| b.header.height += 1),
        InvalidBlock::WrongHeight {
            expected: tip.height + 1,
            actual: tip.height + 2,
        },
    );
    expect(
        &ledger,
        &with(&|b| b.header.parent = BlockId([9; 32])),
        InvalidBlock::WrongParent,
    );
    expect(
        &ledger,
        &with(&|b| b.header.shard_id = 1),
        InvalidBlock::WrongShard(1),
    );
    expect(&ledger, &with(&|b| b.qc = None), InvalidBlock::MissingQc);
    let genesis = ledger.store().block(0).unwrap().unwrap().header;
    expect(
        &ledger,
        &with(&|b| b.qc = Some(qc_for(&genesis))),
        InvalidBlock::QcNotForParent,
    );
    // Each half of "for the parent" on its own: the right height for another block, and the
    // right block at another height.
    let elsewhere = qc_at(tip.height, BlockId([9; 32]));
    expect(
        &ledger,
        &with(&|b| b.qc = Some(elsewhere.clone())),
        InvalidBlock::QcNotForParent,
    );
    let other_height = qc_at(tip.height + 1, tip.id());
    expect(
        &ledger,
        &with(&|b| b.qc = Some(other_height.clone())),
        InvalidBlock::QcNotForParent,
    );
    // Changed at G7 · S2: the refusal now names which rule the stamp breaks (D5).
    expect(
        &ledger,
        &with(&|b| b.header.causal_stamp.hlc = tip.causal_stamp.hlc - 1),
        InvalidBlock::CausalRegression(StampFault::HlcRegression {
            parent: tip.causal_stamp.hlc,
            next: tip.causal_stamp.hlc - 1,
        }),
    );
    expect(
        &ledger,
        &with(&|b| {
            b.header.causal_stamp.vclock.clear();
        }),
        InvalidBlock::CausalRegression(StampFault::NotNext {
            expected: tip.causal_stamp.vclock[&0] + 1,
            actual: None,
        }),
    );
    expect(
        &ledger,
        &with(&|b| b.header.tx_root[0] ^= 1),
        InvalidBlock::TxRootMismatch,
    );
    let declared = {
        let mut root = good.header.state_root;
        root[0] ^= 1;
        root
    };
    expect(
        &ledger,
        &with(&|b| b.header.state_root = declared),
        InvalidBlock::StateRootMismatch {
            declared,
            computed: good.header.state_root,
        },
    );
    // A double spend inside the body: the second transaction is the one refused.
    let again = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.alice, HUX, 100, 32)],
    );
    expect(
        &ledger,
        &with(&|b| {
            b.body.push(again.clone());
            b.header.tx_root = b.compute_tx_root();
        }),
        InvalidBlock::Transaction {
            index: 1,
            error: InvalidTx::InputNotLive { input: 0 },
        },
    );
    // Over a block limit with two transactions each within the transaction limit.
    let mut tight: LedgerParams = params();
    tight.block_limits.inputs = 1;
    let tight_ledger = Ledger::open(ledger.store().clone(), tight);
    let two = with(&|b| {
        b.body.push(transfer(
            &[w.g.clone()],
            &[&w.alice],
            vec![owned(&w.bob, GOLD, 7, 33)],
        ));
        b.header.tx_root = b.compute_tx_root();
    });
    let mut tight_ledger = tight_ledger;
    assert_eq!(
        tight_ledger.apply_block(&two).unwrap_err(),
        BlockError::Invalid(InvalidBlock::OverLimit(Dimension::Inputs))
    );
    produced.insert("OverLimit");

    // Produced by the genesis tests above.
    produced.extend(["AlreadyInitialized", "NoGenesis", "Allocation"]);
    // Produced by the genesis bond rules in `tests/stake.rs` (G7 · S4), each by its own fault.
    produced.extend([
        "AuthorityMismatch",
        "BondForNonValidator",
        "SecondBond",
        "BondBelowMinimum",
        "Unbonded",
    ]);
    // Produced in `tests/parameters.rs` (G7 · S5). S5 also removed S4's `BondBelowFee`, by the
    // owner's decision that a slash owes no fee, so the count is unchanged.
    produced.insert("SecondParameters");
    // Unreachable while suite v1 is the only version, as for transactions.
    produced.insert("UnsupportedSuite");
    // 20 since G7 · S4 (14 before); still 20 at S5, one variant gone and one added.
    assert_eq!(produced.len(), 20, "variants produced: {produced:?}");

    // And the control still applies: the refusals did not poison anything.
    ledger.apply_block(&good).unwrap();
}

// ─── The store's own checks ─────────────────────────────────────────────────────────────────

/// One way to spoil a header that is otherwise right.
type Misfit = fn(&mut BlockHeader);

#[test]
fn the_store_refuses_a_stale_tip_and_a_block_that_does_not_fit() {
    let w = World::new();
    let ledger = ledger(&w);
    let tip = ledger.tip().unwrap().unwrap();

    // Two empty blocks on one tip, differing only in their timestamp: the same roots, so only
    // `base_tip` tells the second it is stale once the first is committed (G3-T1's concurrent
    // shape, at block level).
    let first = ledger.propose(vec![], proposal(&tip)).unwrap();
    let mut later = proposal(&tip);
    later.timestamp += 1;
    let second = ledger.propose(vec![], later).unwrap();
    let (first, second) = (
        ledger.check_block(&first).unwrap(),
        ledger.check_block(&second).unwrap(),
    );
    assert_eq!(first.base, second.base);
    let mut store = ledger.store().clone();
    store.commit(first).unwrap();
    let committed = store.clone();
    assert_eq!(store.commit(second).unwrap_err(), StoreError::Stale);
    assert_eq!(store, committed, "a stale commit changed the store");

    // Changes that are current but whose block does not fit them: refused by the store itself,
    // whatever the caller checked. The stored tip never disagrees with the stored state.
    let good = ledger
        .check_block(&ledger.propose(vec![], proposal(&tip)).unwrap())
        .unwrap();
    let misfits: [(&str, Misfit); 3] = [
        ("height", |h| h.height += 1),
        ("parent", |h| h.parent = BlockId([9; 32])),
        ("state_root", |h| h.state_root[0] ^= 1),
    ];
    for (what, misfit) in misfits {
        let mut changes = good.clone();
        misfit(&mut changes.block.as_mut().unwrap().header);
        let mut store = ledger.store().clone();
        assert!(
            matches!(store.commit(changes), Err(StoreError::Inconsistent(_))),
            "a block with the wrong {what} was committed"
        );
        assert_eq!(&store, ledger.store(), "{what}: a refused commit wrote");
    }
}

#[test]
fn a_resource_created_and_spent_in_one_block_is_never_stored() {
    let w = World::new();
    let mut ledger = ledger(&w);
    let carol = key(3);
    let passing = owned(&carol, HUX, 100, 60);
    let last = owned(&w.bob, HUX, 100, 61);
    let tip = ledger.tip().unwrap().unwrap();
    let block = ledger
        .propose(
            vec![
                transfer(&[w.a.clone()], &[&w.alice], vec![passing.clone()]),
                transfer(&[passing.clone()], &[&carol], vec![last.clone()]),
            ],
            proposal(&tip),
        )
        .unwrap();
    let changes = ledger.check_block(&block).unwrap();
    // The store never held it, so there is nothing to delete: no entry at all (it would be a
    // no-op that one order of the body leaves and another does not).
    assert!(!changes.resources.contains_key(&passing.commitment()));
    assert_eq!(
        changes.resources.get(&last.commitment()),
        Some(&Some(last.clone()))
    );
    // Its nullifier, though, is spent for ever: that is what stops a replay of the second
    // transaction.
    let spent = nullifier_of(&params(), &passing);
    assert!(changes.spent.contains(&spent));

    ledger.apply_block(&block).unwrap();
    assert!(ledger.store().is_spent(&spent).unwrap());
    assert!(
        !ledger
            .store()
            .live_resources()
            .contains_key(&passing.commitment())
    );
    assert_roots_match_sets(ledger.store());
}

// ─── G3-T2 ──────────────────────────────────────────────────────────────────────────────────

/// xorshift64*, as in the other suites.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[test]
fn g3_t2_any_order_of_non_conflicting_transactions_gives_one_state() {
    // Twelve owners, each holding two resources; twelve transfers, each spending one owner's
    // pair: no two touch the same resource.
    let owners: Vec<_> = (10..22).map(key).collect();
    let mut allocations = Vec::new();
    let mut txs = Vec::new();
    for (i, owner) in owners.iter().enumerate() {
        let nonce = 100 * i as u64;
        let pair = [
            owned(owner, HUX, 10 + i as u128, nonce),
            owned(owner, GOLD, 3, nonce + 1),
        ];
        allocations.extend(pair.clone());
        let to = &owners[(i + 1) % owners.len()];
        txs.push(transfer(
            &pair,
            &[owner, owner],
            vec![
                owned(to, HUX, 10 + i as u128, nonce + 50),
                owned(to, GOLD, 1, nonce + 51),
                owned(owner, GOLD, 2, nonce + 52),
            ],
        ));
    }
    let fresh = || {
        let mut ledger = Ledger::open(MemoryStore::new(), params());
        ledger.init_genesis(&config(allocations.clone())).unwrap();
        ledger
    };

    let reference = fresh();
    let tip = reference.tip().unwrap().unwrap();
    let in_order = reference.propose(txs.clone(), proposal(&tip)).unwrap();
    let expected = reference.check_block(&in_order).unwrap();

    let mut rng = Rng(0x0DE7_0000_0000_0002);
    let mut tx_roots = BTreeSet::new();
    for _ in 0..24 {
        let mut order = txs.clone();
        for i in (1..order.len()).rev() {
            order.swap(i, (rng.next() % (i as u64 + 1)) as usize);
        }
        let mut ledger = fresh();
        let block = ledger.propose(order, proposal(&tip)).unwrap();
        assert_eq!(
            block.header.state_root, in_order.header.state_root,
            "the root moved with order"
        );
        let changes = ledger.check_block(&block).unwrap();
        // Not only the root: every resource, nullifier and tree node written is the same.
        assert_eq!(changes.roots, expected.roots);
        assert_eq!(changes.resources, expected.resources);
        assert_eq!(changes.spent, expected.spent);
        assert_eq!(changes.commitment_nodes, expected.commitment_nodes);
        assert_eq!(changes.nullifier_nodes, expected.nullifier_nodes);
        tx_roots.insert(block.header.tx_root);
        ledger.apply_block(&block).unwrap();
        assert_roots_match_sets(ledger.store());
    }
    // The orders really differed: tx_root commits to order (D5) even though the state does not.
    assert!(
        tx_roots.len() > 20,
        "only {} distinct orders",
        tx_roots.len()
    );
}

// ─── Replay from genesis ────────────────────────────────────────────────────────────────────

/// The fixture chain (`common::chain_on`), in memory.
fn build_chain() -> Ledger<MemoryStore> {
    chain_on(MemoryStore::new())
}

#[test]
fn replay_from_genesis_reaches_the_same_root_at_every_height() {
    let source = build_chain();
    let tip = source.tip().unwrap().unwrap();
    assert_eq!(tip.height, 5);

    // A second node, from the same genesis config, applying the stored blocks.
    let genesis = source.store().block(0).unwrap().unwrap();
    let w = World::new();
    let mut replica = ledger(&w);
    assert_eq!(replica.tip().unwrap().unwrap(), genesis.header);
    for height in 1..=tip.height {
        let block = source.store().block(height).unwrap().unwrap();
        replica.apply_block(&block).unwrap();
        assert_eq!(
            replica.tip().unwrap().unwrap(),
            block.header,
            "height {height}"
        );
        assert_roots_match_sets(replica.store());
    }
    assert_eq!(
        replica.store().roots().unwrap(),
        source.store().roots().unwrap()
    );
    assert_eq!(
        replica.store().live_resources(),
        source.store().live_resources()
    );
}

#[test]
fn the_replayed_chain_ends_at_a_pinned_root_and_tip() {
    // G3 exit criterion: "the ledger replays from genesis to a fixed root". Fixed here, on every
    // architecture CI runs. A change is a change to the state transition or to a hash: a fork.
    let ledger = build_chain();
    let tip = ledger.tip().unwrap().unwrap();
    assert_eq!(
        hex::encode(tip.state_root),
        "297c5ac0b29abc0ad40949552924ad6f1ad00f54365ce0921efb4ed63638d952"
    );
    assert_eq!(
        hex::encode(tip.id().0),
        "1bb9ae39a99bb3ac3062e2433c2b08552677f3259e69b3fd86ed9b347d5331c0"
    );
}
