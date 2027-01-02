//! **G7 · S4** — bonds, slashes and the authority, in the ledger
//! ([ADR-0027 §3](../../../docs/adr/0027-g7-economy-and-devnet-foundations.md), plan D3, D4, D8;
//! gate tests G7-E2 and G7-E3). The live half of G7-E2 is `hux-node`'s.
//!
//! The chain is `common::stake`'s: four validators, each bonded with 10,000,000 HUX at genesis,
//! `min_bond` 1,000,000 and `gas_price` 1: a real fee for every other transaction. A slash owes
//! none (G7 · S5, owner's decision), so it burns its bond whatever the price.
//!
//! | Test | Property |
//! |---|---|
//! | `the_genesis_bond_rules_each_refuse_by_name` | an authority for another chain; a bond for a non-validator; a second bond; a bond under `min_bond`; an unbonded validator when `min_bond` > 0; a malformed bond; a bond without a validator set: each refused by name, and nothing committed. At `min_bond` 0 a validator may hold none; a bond below the largest fee is accepted, and slashed (S5) |
//! | **`g7_e2_a_double_sign_is_slashed_once`** | evidence of a double-sign burns the offender's bond, all of it, through a block; HUX falls by exactly the bond; a second slash of the burned bond, forged evidence, and an honest validator's bond are each refused by name |
//! | **`g7_e3_a_causal_regression_is_slashed_from_headers_alone`** | evidence of a causal regression, whose parent header no ledger here ever held, burns the proposer's bond; forged or misdirected, it is refused |
//! | `a_bond_is_spent_only_by_a_slash` | a bond's owner cannot spend it: not by a signature proof, nor a program proof; evidence cannot spend a coin; a slash cannot be bundled with another input |
//! | `a_slash_block_validates_alike_in_parallel_and_in_sequence` | parallel validation and its sequential oracle agree on a block holding slashes, burn included |

mod common;

use std::sync::Arc;

use common::{stake::*, *};
use hux_state::{
    builder,
    fee::{fee, hux_label},
    ledger::{BlockError, InvalidBlock, Ledger},
    logic::bond,
    params::LedgerParams,
    stf::InvalidTx,
    store::{StateStore, memory::MemoryStore},
};
use hux_types::consensus::{Evidence, LogicProof, Resource, Transaction, TxWeight, ValidatorId};

/// The genesis `config` refused under `params` and the staked authority, and nothing committed.
fn genesis_refused(
    params: LedgerParams,
    config: &hux_state::ledger::GenesisConfig,
) -> InvalidBlock {
    let mut ledger = Ledger::open(MemoryStore::new(), params);
    ledger.set_authority(Arc::new(TestAuthority::staked()));
    let error = match ledger.init_genesis(config) {
        Err(BlockError::Invalid(error)) => error,
        other => panic!("genesis not refused as invalid: {other:?}"),
    };
    assert!(
        ledger.tip().unwrap().is_none(),
        "{error}: genesis committed"
    );
    error
}

/// The staked genesis with validator `i`'s bond replaced by `bond`.
fn with_bond(i: u8, replacement: Resource) -> hux_state::ledger::GenesisConfig {
    let mut config = staked_config(vec![]);
    config.allocations[usize::from(i)] = replacement;
    config
}

#[test]
fn the_genesis_bond_rules_each_refuse_by_name() {
    let p = staked_params();
    // The control.
    staked_ledger(vec![]);

    // The authority was built from another spec than genesis commits, or genesis commits none.
    let elsewhere = hux_state::ledger::GenesisConfig {
        chain_spec: Some([0x5D; 32]),
        ..staked_config(vec![])
    };
    assert_eq!(
        genesis_refused(p, &elsewhere),
        InvalidBlock::AuthorityMismatch
    );
    let none = hux_state::ledger::GenesisConfig {
        chain_spec: None,
        ..staked_config(vec![])
    };
    assert_eq!(genesis_refused(p, &none), InvalidBlock::AuthorityMismatch);

    // A bond for someone outside the set; a validator's second bond.
    let stranger = bond(suite(), ValidatorId([0xEE; 32]), BOND, 9);
    assert_eq!(
        genesis_refused(p, &staked_config(vec![stranger])),
        InvalidBlock::BondForNonValidator { allocation: 4 }
    );
    let second = bond(suite(), validator(0), BOND, 99);
    assert_eq!(
        genesis_refused(p, &staked_config(vec![second])),
        InvalidBlock::SecondBond { allocation: 4 }
    );

    // Under min_bond.
    let small = bond(suite(), validator(1), MIN_BOND - 1, 1);
    assert_eq!(
        genesis_refused(p, &with_bond(1, small)),
        InvalidBlock::BondBelowMinimum { allocation: 1 }
    );
    // At min_bond, though below the largest fee (gas_price × tx_limits.scalar): accepted since
    // S5, which removed S4's `BondBelowFee` (owner's decision): a slash owes no fee, so a bond of
    // any size can always be slashed, whatever price a quorum later sets. Shown by slashing it.
    let largest_fee = u128::from(p.gas_price) * p.tx_limits.scalar;
    assert!(MIN_BOND < largest_fee, "the bond is below the largest fee");
    let modest = bond(suite(), validator(1), MIN_BOND, 1);
    let mut cheap = Ledger::open(MemoryStore::new(), p);
    cheap.set_authority(Arc::new(TestAuthority::staked()));
    cheap
        .init_genesis(&with_bond(1, modest.clone()))
        .expect("a bond of min_bond is enough");
    let burn = builder::slash(NET, &modest, double_sign(1, 2)).unwrap();
    assert!(
        fee(&p, &burn.body.weight).unwrap() > 0,
        "a fee an ordinary transaction would owe"
    );
    assert_eq!(commit(&mut cheap, vec![burn]).unwrap(), MIN_BOND);

    // A validator without a bond, while min_bond is above 0.
    let mut unbonded = staked_config(vec![]);
    unbonded.allocations.remove(3);
    assert_eq!(
        genesis_refused(p, &unbonded),
        InvalidBlock::Unbonded(validator(3))
    );

    // A bond that is not HUX is not a well-formed bond: refused as the allocation it is.
    let gold = Resource {
        label: GOLD,
        ..bond_of(2)
    };
    assert_eq!(
        genesis_refused(p, &with_bond(2, gold)),
        InvalidBlock::Allocation(InvalidTx::OutputMalformedBond { output: 2 })
    );

    // Without a validator set (the ledger's default), no bond names a validator.
    let mut bare = Ledger::open(MemoryStore::new(), p);
    let bare_config = hux_state::ledger::GenesisConfig {
        chain_spec: None,
        ..staked_config(vec![])
    };
    assert_eq!(
        bare.init_genesis(&bare_config).unwrap_err(),
        BlockError::Invalid(InvalidBlock::BondForNonValidator { allocation: 0 })
    );
    assert!(bare.tip().unwrap().is_none());

    // At min_bond 0 a validator may hold none: every chain made before G7 is one.
    let free = LedgerParams { min_bond: 0, ..p };
    let mut g6_style = Ledger::open(MemoryStore::new(), free);
    g6_style.set_authority(Arc::new(TestAuthority::staked()));
    let no_bonds = hux_state::ledger::GenesisConfig {
        allocations: vec![],
        ..staked_config(vec![])
    };
    g6_style.init_genesis(&no_bonds).unwrap();
}

/// Proposes `txs` on `ledger`'s tip and applies the block, returning the HUX it burned.
fn commit(ledger: &mut Ledger<MemoryStore>, txs: Vec<Transaction>) -> Result<u128, BlockError> {
    let tip = ledger.tip().unwrap().unwrap();
    let block = ledger.propose(txs, proposal(&tip))?;
    ledger.apply_block_on(&block, 2).0
}

/// The HUX over the store's live resources.
fn hux_supply(store: &MemoryStore) -> u128 {
    store
        .live_resources()
        .values()
        .filter(|r| r.label == hux_label())
        .map(|r| r.quantity)
        .sum()
}

/// `ledger`'s verdict on `tx` proposed alone, as the error a block holding it gets.
fn refused_in_block(ledger: &Ledger<MemoryStore>, tx: Transaction) -> InvalidTx {
    let tip = ledger.tip().unwrap().unwrap();
    match ledger.propose(vec![tx], proposal(&tip)) {
        Err(BlockError::Invalid(InvalidBlock::Transaction { index: 0, error })) => error,
        other => panic!("not refused as an invalid transaction: {other:?}"),
    }
}

/// The slash of validator `i`'s bond on `evidence`.
fn slash(i: u8, evidence: Evidence) -> Transaction {
    builder::slash(NET, &bond_of(i), evidence).unwrap()
}

#[test]
fn g7_e2_a_double_sign_is_slashed_once() {
    let mut ledger = staked_ledger(vec![]);
    let before = hux_supply(ledger.store());
    assert_eq!(before, 4 * BOND);

    // Validator 2 double-signed at height 5: its bond burns, all of it. (An ordinary transaction
    // of this weight would owe a fee; a slash owes none since S5, and burns the bond regardless.)
    let burn = slash(2, double_sign(2, 5));
    let owed = fee(&staked_params(), &burn.body.weight).unwrap();
    assert!(owed > 0 && owed < BOND, "a fee at this price: {owed}");
    assert_eq!(commit(&mut ledger, vec![burn]).unwrap(), BOND);
    assert_eq!(hux_supply(ledger.store()), before - BOND);
    assert!(
        ledger
            .store()
            .resource(&bond_of(2).commitment())
            .unwrap()
            .is_none()
    );

    // Once: the same slash again, and a slash on other evidence against the same validator,
    // find the bond gone.
    assert_eq!(
        refused_in_block(&ledger, slash(2, double_sign(2, 5))),
        InvalidTx::InputNotLive { input: 0 }
    );
    assert_eq!(
        refused_in_block(&ledger, slash(2, double_sign(2, 9))),
        InvalidTx::InputNotLive { input: 0 }
    );
    // Forged: validator 3's "double-sign", signed with validator 2's key.
    assert_eq!(
        refused_in_block(&ledger, slash(3, double_sign_by(2, 3, 5))),
        InvalidTx::BadEvidence { input: 0 }
    );
    // An honest validator's bond, on another validator's genuine evidence.
    assert_eq!(
        refused_in_block(&ledger, slash(1, double_sign(2, 5))),
        InvalidTx::SlashNotOffender { input: 0 }
    );
    // The others' bonds are untouched.
    for i in [0, 1, 3] {
        assert!(
            ledger
                .store()
                .resource(&bond_of(i).commitment())
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(hux_supply(ledger.store()), 3 * BOND);
}

#[test]
fn g7_e3_a_causal_regression_is_slashed_from_headers_alone() {
    let mut ledger = staked_ledger(vec![]);
    // The evidence's parent header is at height 7 of a chain this ledger never saw: it holds
    // genesis only. Nothing of the parent's state is needed.
    assert_eq!(ledger.tip().unwrap().unwrap().height, 0);
    let regression = causal_regression(1);
    assert_eq!(
        commit(&mut ledger, vec![slash(1, regression.clone())]).unwrap(),
        BOND
    );
    assert!(
        ledger
            .store()
            .resource(&bond_of(1).commitment())
            .unwrap()
            .is_none()
    );

    // Misdirected: validator 1's regression against validator 0's bond.
    assert_eq!(
        refused_in_block(&ledger, slash(0, causal_regression(1))),
        InvalidTx::SlashNotOffender { input: 0 }
    );
    // Forged: the same shape, the PrePrepare signed with another validator's key.
    let Evidence::CausalRegression(genuine) = causal_regression(3) else {
        unreachable!()
    };
    let forged_vote = vote_by(
        0,
        3,
        genuine.header().height,
        hux_types::consensus::VotePhase::PrePrepare,
        genuine.header().id(),
    );
    let forged = Evidence::CausalRegression(Box::new(
        hux_types::consensus::CausalRegression::new(
            forged_vote,
            genuine.header().clone(),
            genuine.parent().clone(),
        )
        .unwrap(),
    ));
    assert_eq!(
        refused_in_block(&ledger, slash(3, forged)),
        InvalidTx::BadEvidence { input: 0 }
    );
}

#[test]
fn a_bond_is_spent_only_by_a_slash() {
    let alice = key(1);
    let coin = owned(&alice, hux_label(), 5_000_000, 1);
    let ledger = staked_ledger(vec![coin.clone()]);

    // With a signature, as a coin is spent: the bond's logic takes no signature proof.
    let mut by_signature = builder::body(suite(), NET, &[bond_of(0)], &[]).unwrap();
    builder::seal_weight(&mut by_signature, &[], 1).unwrap();
    let by_signature = builder::sign(by_signature, vec![], &[&alice], NET).unwrap();
    assert_eq!(
        refused_in_block(&ledger, by_signature),
        InvalidTx::ProofKindMismatch { input: 0 }
    );
    // Nor a program proof.
    let mut by_program = slash(0, double_sign(0, 3));
    by_program.body.proofs = vec![LogicProof::Program { bytes: vec![] }];
    by_program.body.weight = TxWeight::default();
    builder::seal_weight(&mut by_program.body, &[], 0).unwrap();
    assert_eq!(
        refused_in_block(&ledger, by_program),
        InvalidTx::ProofKindMismatch { input: 0 }
    );
    // Evidence cannot spend a coin under signature logic.
    let on_a_coin = builder::slash(NET, &coin, double_sign(0, 3)).unwrap();
    assert_eq!(
        refused_in_block(&ledger, on_a_coin),
        InvalidTx::ProofKindMismatch { input: 0 }
    );
    // A slash bundled with another input, or creating anything, is refused before any lookup.
    let mut bundled = slash(0, double_sign(0, 3));
    bundled.body.consumed.push(coin.commitment());
    bundled
        .body
        .nullifiers
        .push(coin.nullifier(&hux_state::logic::spender_binding(NET)));
    bundled
        .body
        .proofs
        .push(LogicProof::Signature { witness: 0 });
    assert_eq!(refused_in_block(&ledger, bundled), InvalidTx::SlashShape);
    let mut creating = slash(0, double_sign(0, 3));
    let reward = owned(&alice, hux_label(), 1, 2);
    creating.body.created.push(reward.commitment());
    creating.outputs.push(reward);
    assert_eq!(refused_in_block(&ledger, creating), InvalidTx::SlashShape);
}

#[test]
fn a_slash_block_validates_alike_in_parallel_and_in_sequence() {
    let ledger = staked_ledger(vec![]);
    let tip = ledger.tip().unwrap().unwrap();
    let block = ledger
        .propose(
            vec![slash(0, double_sign(0, 4)), slash(3, causal_regression(3))],
            proposal(&tip),
        )
        .unwrap();
    let parallel = ledger.check_block_on(&block, 2).0.unwrap();
    let sequential = ledger.check_block_sequential(&block).unwrap();
    assert_eq!(parallel, sequential);
    assert_eq!(parallel.burned, 2 * BOND);
}
