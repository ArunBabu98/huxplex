//! **G7 · S5**: the chain's parameters in state, changed by a quorum of validators
//! ([ADR-0027 §4](../../../docs/adr/0027-g7-economy-and-devnet-foundations.md), plan D6; gate test
//! G7-E4), with the owner's two decisions of 2026-12-29: a slash or a parameter change owes no
//! fee, and a change that could shut governance out is refused.
//!
//! The chain is `common::governance`'s: the staked chain of four validators (`gas_price` 1,
//! `min_bond` 1,000,000), its parameters allocated at genesis. A quorum is three.
//!
//! | Test | Property |
//! |---|---|
//! | **`g7_e4_a_change_is_in_force_from_the_next_block`** | the block that includes a change is checked, every transaction in it, under the old parameters; the next block under the new: a fee right at the old price is `Underpaid` there; a later quorum brings the old price back the same way |
//! | `block_limits_changed_bind_the_next_block` | a block over a lowered limit is valid as the block of inclusion and refused, `OverLimit`, as the next; within the new limit it is valid |
//! | `the_parameters_are_renewed_never_forked_nor_destroyed` | a change consumes the parameters, so a second change of the same resource is `InputNotLive`; changes chain, each nonce fresh, back to the genesis values too; a change whose output is not the parameters, a quorum on a coin, and a signature or program proof on the parameters are refused by name |
//! | `a_change_carries_nothing_else` | a change bundling another input, creating a coin beside the parameters, or creating nothing, is `QuorumShape`: the fee exemption cannot carry a transfer |
//! | `slashes_and_changes_owe_no_fee_at_any_price` | at a price whose fee no bond could pay, and at the highest price, a slash still burns its bond and a change still passes, while an ordinary transfer is `Underpaid` |
//! | `genesis_decides_the_first_parameters` | the genesis's own parameters decide its bond rules and its fees; a second parameters resource is `SecondParameters`, unsafe genesis limits `ParametersUnsafe`; without the resource the configuration governs |
//! | `the_parameters_in_force_survive_a_reopen_and_a_snapshot` | a ledger reopened on its store, and one restored from a snapshot, find the parameters in force in state |
//! | `without_a_validator_set_no_quorum_is_met` | under `NoAuthority` no signer is a validator |
//! | `a_change_validates_alike_in_parallel_and_in_sequence` | parallel validation and its sequential oracle agree on a block holding a change between transfers |
//! | `the_parameters_layout_and_names_are_pinned` | `Codec(Parameters)` is the committed `tests/vectors/parameters_v1.hex`, field for field; the logic and label are the hashes of `"parameters"` in their domains, pinned |
//! | `only_the_one_shape_reads_as_parameters` | under the parameters logic, any other label, quantity, ephemerality, or data not exactly one canonical `Parameters`, is not parameters |

mod common;

use std::sync::Arc;

use common::{governance::*, stake::*, *};
use hux_crypto::{hash::blake3_256::blake3_256_in_context, signature::Keypair};
use hux_state::{
    builder,
    fee::{fee, hux_label},
    ledger::{BlockError, GenesisConfig, InvalidBlock, Ledger},
    logic::{
        parameters_label, parameters_logic, parameters_resource, read_parameters, spender_binding,
    },
    params::{LedgerParams, Parameters, WeightLimits},
    stf::{Dimension, InvalidTx},
    store::{StateStore, memory::MemoryStore},
};
use hux_types::{
    codec::to_canonical,
    consensus::{Block, LogicProof, Resource, Transaction, TxBody, TxWeight},
};

/// The block a proposer builds from `txs` on `ledger`'s tip. `propose` checks the
/// transactions, not the block limits, so an over-limit block can be built and then checked.
fn propose(ledger: &Ledger<MemoryStore>, txs: Vec<Transaction>) -> Block {
    let tip = ledger.tip().unwrap().unwrap();
    ledger.propose(txs, proposal(&tip)).unwrap()
}

/// Proposes `txs` on `ledger`'s tip and applies the block, returning what it burned.
fn commit(ledger: &mut Ledger<MemoryStore>, txs: Vec<Transaction>) -> u128 {
    let block = propose(ledger, txs);
    ledger.apply_block_on(&block, 2).0.unwrap()
}

/// The error of transaction `index` in a block of `txs` on `ledger`'s tip.
fn refused_in_block(
    ledger: &Ledger<MemoryStore>,
    txs: Vec<Transaction>,
    index: usize,
) -> InvalidTx {
    let tip = ledger.tip().unwrap().unwrap();
    match ledger.propose(txs, proposal(&tip)) {
        Err(BlockError::Invalid(InvalidBlock::Transaction { index: at, error })) if at == index => {
            error
        }
        other => panic!("transaction {index} not refused: {other:?}"),
    }
}

/// Alice's HUX coin `i`, of 10⁹: what pays the fees here.
fn hux_coin(i: u64) -> Resource {
    owned(&key(1), hux_label(), 1_000_000_000, i)
}

/// Alice spends `coin` into `outputs` coins of her own, numbered from `nonce`, burning the fee
/// `params` asks for the transaction's weight (found by `builder::paying`). Every output holds 1
/// but the first, which keeps the rest.
fn fan_out(params: &LedgerParams, coin: &Resource, outputs: u64, nonce: u64) -> Transaction {
    let alice = key(1);
    builder::paying(params, |burn| {
        let rest = coin.quantity - burn - u128::from(outputs - 1);
        let created = (0..outputs)
            .map(|i| {
                owned(
                    &alice,
                    hux_label(),
                    if i == 0 { rest } else { 1 },
                    nonce + i,
                )
            })
            .collect();
        Ok(transfer(std::slice::from_ref(coin), &[&alice], created))
    })
    .unwrap()
}

/// Alice spends `coin` to herself, burning the fee `params` asks.
fn pay(params: &LedgerParams, coin: &Resource, nonce: u64) -> Transaction {
    fan_out(params, coin, 1, nonce)
}

/// The parameters resource a change from `current` to `next` creates.
fn renewed(current: &Resource, next: &Parameters) -> Resource {
    parameters_resource(current.suite, next, current.nonce + 1)
}

/// `tx` with its weight sealed again for its quorum's signers and re-signed by them, validators
/// `0..n` with their `Transaction` keys: a test's edit of a change's body, made self-consistent
/// so that only the edit is wrong.
fn resealed(mut tx: Transaction, n: u8) -> Transaction {
    tx.body.weight = TxWeight::default();
    builder::seal_weight(&mut tx.body, &tx.outputs, usize::from(n)).unwrap();
    let keys: Vec<Keypair> = (0..n).map(tx_key).collect();
    let refs: Vec<&Keypair> = keys.iter().collect();
    builder::sign(tx.body, tx.outputs, &refs, NET).unwrap()
}

#[test]
fn g7_e4_a_change_is_in_force_from_the_next_block() {
    let mut ledger = governed_ledger(vec![hux_coin(1), hux_coin(2), hux_coin(3)]);
    let old = ledger.parameters().unwrap();
    assert_eq!(old, staked_params());
    let new = staked_params().governed_by(&priced(1_000));

    // The block of inclusion: the change to price 1,000 and, beside it, a transfer paying
    // exactly the fee at price 1. Valid: every transaction in it is checked under the old price.
    let genesis = parameters_at_genesis();
    let cheap = pay(&old, &hux_coin(1), 101);
    let at_old = fee(&old, &cheap.body.weight).unwrap();
    assert!(at_old > 0 && at_old < fee(&new, &cheap.body.weight).unwrap());
    let raise = change(&genesis, &new.governed(), &[0, 1, 2]);
    assert_eq!(commit(&mut ledger, vec![raise, cheap]), at_old);
    assert_eq!(
        ledger.parameters().unwrap(),
        new,
        "in force from the next block"
    );
    assert_eq!(
        ledger.params(),
        &old,
        "the configuration is not what changes"
    );

    // The next block: the same payment at the old price is underpaid; at the new one, valid.
    let stale = pay(&old, &hux_coin(2), 102);
    assert_eq!(
        refused_in_block(&ledger, vec![stale.clone()], 0),
        InvalidTx::Underpaid {
            fee: fee(&new, &stale.body.weight).unwrap(),
            burned: fee(&old, &stale.body.weight).unwrap(),
        }
    );
    commit(&mut ledger, vec![pay(&new, &hux_coin(2), 103)]);

    // And back, by another quorum: the old price is in force from the block after that one.
    let lower = change(
        &renewed(&genesis, &new.governed()),
        &old.governed(),
        &[1, 2, 3],
    );
    let refund = pay(&old, &hux_coin(3), 104);
    assert_eq!(
        refused_in_block(&ledger, vec![lower.clone(), refund.clone()], 1),
        InvalidTx::Underpaid {
            fee: fee(&new, &refund.body.weight).unwrap(),
            burned: fee(&old, &refund.body.weight).unwrap(),
        },
        "the block that lowers the price is still under the high one"
    );
    commit(&mut ledger, vec![lower]);
    assert_eq!(ledger.parameters().unwrap(), old);
    commit(&mut ledger, vec![refund]);
}

#[test]
fn block_limits_changed_bind_the_next_block() {
    let mut ledger = governed_ledger((1..=4).map(hux_coin).collect());
    let p = ledger.parameters().unwrap();
    // A block's outputs lowered to one transaction's: the least the safety rule allows.
    let tight = Parameters {
        block_limits: WeightLimits {
            outputs: p.tx_limits.outputs,
            ..p.block_limits
        },
        ..p.governed()
    };
    let limit = tight.block_limits.outputs;
    assert_eq!(limit, 256);

    // The block of inclusion holds the change and 257 more outputs: over the new limit, within
    // the old, so valid.
    let lower = change(&parameters_at_genesis(), &tight, &[0, 1, 2]);
    commit(
        &mut ledger,
        vec![
            lower,
            fan_out(&p, &hux_coin(1), 200, 1_000),
            fan_out(&p, &hux_coin(2), 57, 2_000),
        ],
    );
    assert_eq!(ledger.parameters().unwrap().block_limits.outputs, limit);

    // The next block, at 257 outputs, is over it.
    let over = propose(
        &ledger,
        vec![
            fan_out(&p, &hux_coin(3), 200, 3_000),
            fan_out(&p, &hux_coin(4), 57, 4_000),
        ],
    );
    assert_eq!(
        ledger.check_block(&over).map(drop),
        Err(BlockError::Invalid(InvalidBlock::OverLimit(
            Dimension::Outputs
        )))
    );
    // At 256, exactly the limit, it is valid.
    let within = propose(
        &ledger,
        vec![
            fan_out(&p, &hux_coin(3), 200, 3_000),
            fan_out(&p, &hux_coin(4), 56, 4_000),
        ],
    );
    ledger.apply_block_on(&within, 2).0.unwrap();
}

#[test]
fn the_parameters_are_renewed_never_forked_nor_destroyed() {
    let coin = hux_coin(1);
    let mut ledger = governed_ledger(vec![coin.clone()]);
    let genesis = parameters_at_genesis();
    let first = priced(5);
    commit(&mut ledger, vec![change(&genesis, &first, &[0, 1, 2])]);

    // The genesis parameters are spent: a second change of them, by another quorum, finds them
    // gone. There is never more than one parameters resource.
    assert_eq!(
        refused_in_block(&ledger, vec![change(&genesis, &priced(6), &[1, 2, 3])], 0),
        InvalidTx::InputNotLive { input: 0 }
    );
    // Changes chain: each consumes the last and raises the nonce, so even a return to the
    // genesis values is a fresh resource.
    let second = renewed(&genesis, &first);
    commit(
        &mut ledger,
        vec![change(&second, &genesis_parameters(), &[0, 2, 3])],
    );
    assert_eq!(ledger.parameters().unwrap(), staked_params());
    let third = renewed(&second, &genesis_parameters());
    assert_eq!(third.nonce, 2);
    assert!(
        ledger
            .store()
            .resource(&third.commitment())
            .unwrap()
            .is_some()
    );

    // A "change" whose one output is Alice's coin of the parameters' label: balanced and
    // quorate, and refused, for it would destroy the parameters.
    let theft = owned(&key(1), parameters_label(), 1, 7);
    let body = TxBody {
        suite: suite(),
        consumed: vec![third.commitment()],
        nullifiers: vec![third.nullifier(&spender_binding(NET))],
        created: vec![theft.commitment()],
        proofs: vec![LogicProof::Quorum {
            signers: (0..3).map(validator).collect(),
        }],
        weight: TxWeight::default(),
    };
    let destroy = resealed(
        Transaction {
            body,
            witnesses: vec![],
            outputs: vec![theft],
        },
        3,
    );
    assert_eq!(
        refused_in_block(&ledger, vec![destroy], 0),
        InvalidTx::OutputMalformedParameters { output: 0 }
    );

    // A quorum on a coin.
    let mut on_coin = change(&third, &first, &[0, 1, 2]);
    on_coin.body.consumed = vec![coin.commitment()];
    on_coin.body.nullifiers = vec![coin.nullifier(&spender_binding(NET))];
    assert_eq!(
        refused_in_block(&ledger, vec![resealed(on_coin, 3)], 0),
        InvalidTx::ProofKindMismatch { input: 0 }
    );
    // A signature proof, and a program proof, on the parameters.
    for proof in [
        LogicProof::Signature { witness: 0 },
        LogicProof::Program {
            bytes: accepting_program(),
        },
    ] {
        let mut wrong = change(&third, &first, &[0, 1, 2]);
        wrong.body.proofs = vec![proof];
        assert_eq!(
            refused_in_block(&ledger, vec![resealed(wrong, 3)], 0),
            InvalidTx::ProofKindMismatch { input: 0 }
        );
    }
}

#[test]
fn a_change_carries_nothing_else() {
    // A change owes no fee, so its shape is what keeps the exemption to the change itself: one
    // input, the parameters; one output, the next; nothing else to move value.
    let coin = hux_coin(1);
    let ledger = governed_ledger(vec![coin.clone()]);
    let current = parameters_at_genesis();
    let next = priced(5);
    let alice = key(1);

    // A coin spent beside the parameters, by a signature proof on one of the quorum's witnesses.
    let mut bundled = change(&current, &next, &[0, 1, 2]);
    bundled.body.consumed.push(coin.commitment());
    bundled
        .body
        .nullifiers
        .push(coin.nullifier(&spender_binding(NET)));
    bundled
        .body
        .proofs
        .push(LogicProof::Signature { witness: 0 });
    // A coin created beside the next parameters: a mint, if the shape let it through.
    let paid = owned(&alice, hux_label(), 1_000, 77);
    let mut minting = change(&current, &next, &[0, 1, 2]);
    minting.body.created.push(paid.commitment());
    minting.outputs.push(paid);
    // Nothing created: the parameters destroyed.
    let mut destroying = change(&current, &next, &[0, 1, 2]);
    destroying.body.created.clear();
    destroying.outputs.clear();

    for (case, tx) in [
        ("another input", bundled),
        ("another output", minting),
        ("no output", destroying),
    ] {
        assert_eq!(
            refused_in_block(&ledger, vec![resealed(tx, 3)], 0),
            InvalidTx::QuorumShape,
            "{case}"
        );
    }
}

#[test]
fn slashes_and_changes_owe_no_fee_at_any_price() {
    let mut ledger = governed_ledger(vec![hux_coin(1)]);
    // 10¹² HUX per unit of scalar weight: a slash's fee would be far beyond any bond here.
    let steep = priced(1_000_000_000_000);
    let genesis = parameters_at_genesis();
    commit(&mut ledger, vec![change(&genesis, &steep, &[0, 1, 2])]);
    let p = ledger.parameters().unwrap();
    let burn = builder::slash(NET, &bond_of(1), double_sign(1, 4)).unwrap();
    assert!(fee(&p, &burn.body.weight).unwrap() > BOND);
    // The slash burns its bond, as at any price.
    assert_eq!(commit(&mut ledger, vec![burn]), BOND);
    // An ordinary transfer is held to the steep fee, which its coin cannot pay.
    let tx = pay(&staked_params(), &hux_coin(1), 5);
    assert!(matches!(
        refused_in_block(&ledger, vec![tx.clone()], 0),
        InvalidTx::Underpaid { .. }
    ));

    // At the highest price as well.
    let current = renewed(&genesis, &steep);
    let top = priced(u64::MAX);
    commit(&mut ledger, vec![change(&current, &top, &[0, 2, 3])]);
    assert!(matches!(
        refused_in_block(&ledger, vec![tx.clone()], 0),
        InvalidTx::Underpaid { .. }
    ));
    // And the validators can always bring the price back: a change owes nothing either.
    let current = renewed(&current, &top);
    commit(
        &mut ledger,
        vec![change(&current, &priced(PRICE), &[1, 2, 3])],
    );
    assert_eq!(ledger.parameters().unwrap(), staked_params());
    commit(&mut ledger, vec![tx]);
}

/// A ledger at the staked chain's configuration under its authority, before genesis.
fn empty_ledger() -> Ledger<MemoryStore> {
    let mut ledger = Ledger::open(MemoryStore::new(), staked_params());
    ledger.set_authority(Arc::new(TestAuthority::staked()));
    ledger
}

/// Genesis `config`'s refusal, with nothing committed.
fn genesis_refused(config: &GenesisConfig) -> InvalidBlock {
    let mut ledger = empty_ledger();
    let error = match ledger.init_genesis(config) {
        Err(BlockError::Invalid(error)) => error,
        other => panic!("genesis not refused: {other:?}"),
    };
    assert!(ledger.tip().unwrap().is_none());
    error
}

/// The staked chain's genesis with `parameters` as its parameters, allocated last.
fn staked_with(parameters: &Parameters) -> GenesisConfig {
    let mut config = staked_config(vec![]);
    config
        .allocations
        .push(parameters_resource(suite(), parameters, 0));
    config
}

#[test]
fn genesis_decides_the_first_parameters() {
    // A second parameters resource, whatever its values.
    let mut twice = governed_config(vec![]);
    twice
        .allocations
        .push(parameters_resource(suite(), &priced(9), 1));
    assert_eq!(
        genesis_refused(&twice),
        InvalidBlock::SecondParameters {
            allocation: twice.allocations.len() - 1
        }
    );
    // Unsafe limits at genesis: a block that holds less than one transaction may.
    let mut cramped = genesis_parameters();
    cramped.block_limits.scalar = staked_params().tx_limits.scalar - 1;
    let config = staked_with(&cramped);
    assert_eq!(
        genesis_refused(&config),
        InvalidBlock::Allocation(InvalidTx::ParametersUnsafe {
            output: config.allocations.len() - 1,
            dimension: Dimension::Scalar,
        })
    );
    // The genesis's own `min_bond` decides its bond rules, not the configuration's: above
    // every bond here, the first bond is under it.
    let demanding = Parameters {
        min_bond: BOND + 1,
        ..genesis_parameters()
    };
    assert_eq!(
        genesis_refused(&staked_with(&demanding)),
        InvalidBlock::BondBelowMinimum { allocation: 0 }
    );
    // With the resource, its values govern from genesis on.
    let mut ledger = empty_ledger();
    ledger.init_genesis(&staked_with(&priced(7))).unwrap();
    assert_eq!(ledger.parameters().unwrap().gas_price, 7);
    // Without it the configuration governs, opened fresh or not.
    let ledger = staked_ledger(vec![]);
    assert_eq!(ledger.parameters().unwrap(), staked_params());
    let reopened = Ledger::open(ledger.into_store(), staked_params());
    assert_eq!(reopened.parameters().unwrap(), staked_params());
}

#[test]
fn the_parameters_in_force_survive_a_reopen_and_a_snapshot() {
    let mut ledger = governed_ledger(vec![]);
    let changed = priced(42);
    commit(
        &mut ledger,
        vec![change(&parameters_at_genesis(), &changed, &[0, 1, 2])],
    );
    let expected = staked_params().governed_by(&changed);
    assert_eq!(ledger.parameters().unwrap(), expected);
    let snapshot = ledger.snapshot().unwrap();
    let tip = ledger.tip().unwrap().unwrap().id();

    // Reopened on its store with the genesis configuration: found in state, not configured.
    let reopened = Ledger::open(ledger.into_store(), staked_params());
    assert_eq!(reopened.parameters().unwrap(), expected);

    // Restored from a snapshot into an empty store: carried in the snapshot's state.
    let mut store = MemoryStore::new();
    snapshot.restore(&mut store, &tip).unwrap();
    let restored = Ledger::open(store, staked_params());
    assert_eq!(restored.parameters().unwrap(), expected);
}

#[test]
fn without_a_validator_set_no_quorum_is_met() {
    // A chain keeping its parameters in state with no validator set (no bonds, no authority):
    // no signer is a validator, so its parameters never change.
    let mut ledger = Ledger::open(MemoryStore::new(), staked_params());
    ledger
        .init_genesis(&config(vec![parameters_at_genesis()]))
        .unwrap();
    assert_eq!(
        refused_in_block(
            &ledger,
            vec![change(&parameters_at_genesis(), &priced(2), &[0, 1, 2, 3])],
            0
        ),
        InvalidTx::QuorumNonValidator { signer: 0 }
    );
}

#[test]
fn a_change_validates_alike_in_parallel_and_in_sequence() {
    let ledger = governed_ledger(vec![hux_coin(1), hux_coin(2)]);
    let p = ledger.parameters().unwrap();
    let block = propose(
        &ledger,
        vec![
            pay(&p, &hux_coin(1), 11),
            change(&parameters_at_genesis(), &priced(3), &[1, 2, 3]),
            pay(&p, &hux_coin(2), 12),
        ],
    );
    let parallel = ledger.check_block_on(&block, 2).0.unwrap();
    assert_eq!(parallel, ledger.check_block_sequential(&block).unwrap());
}

/// `PARAMETERS_LOGIC_V1`, pinned: a change is a hard fork of every chain keeping parameters.
const PARAMETERS_LOGIC_V1: &str =
    "fee060fb7022e202161b3b19f8ac02403da18d68cc6e7a6fb0b6e9f6ee6c09dd";
/// `PARAMETERS_LABEL`, pinned likewise.
const PARAMETERS_LABEL_V1: &str =
    "799727b0927d03cc5e735223f85a60e8be0dcb35d80cf63f116a8e16e40d4872";

/// The golden's values: every field distinct from the others, and `min_bond` past `u64`, so a
/// reordered or narrowed field changes the bytes.
fn golden_parameters() -> Parameters {
    Parameters {
        gas_price: 1_000,
        min_bond: 10_000_000_000_000_000_000_000,
        block_limits: WeightLimits {
            bytes: 16 * 1024 * 1024,
            inputs: 8_192,
            outputs: 4_096,
            wasm_gas: 10_000_000,
            causal_complexity: 7,
            scalar: 20_000_000,
        },
    }
}

fn parameters_golden_path() -> String {
    format!(
        "{}/tests/vectors/parameters_v1.hex",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn the_parameters_layout_and_names_are_pinned() {
    // New at G7 · S5. A failure means the parameters resource changed shape in state: its
    // commitment, so every chain's state root from genesis, moves with it — never a refactor.
    let text =
        std::fs::read_to_string(parameters_golden_path()).expect("missing parameters_v1.hex");
    let bytes = hex::decode(text.split_whitespace().collect::<String>()).unwrap();
    assert_eq!(to_canonical(&golden_parameters()), bytes);
    let resource = parameters_resource(suite(), &golden_parameters(), 0);
    assert_eq!(resource.data, bytes);
    assert_eq!(read_parameters(&resource), Some(golden_parameters()));

    assert_eq!(
        parameters_logic(),
        blake3_256_in_context("huxplex:builtin-logic:v1", b"parameters")
    );
    assert_eq!(
        parameters_label(),
        blake3_256_in_context("huxplex:label:v1", b"parameters")
    );
    assert_eq!(hex::encode(parameters_logic()), PARAMETERS_LOGIC_V1);
    assert_eq!(hex::encode(parameters_label()), PARAMETERS_LABEL_V1);
    // Each its own: the label is no logic, and no fee is paid in it.
    assert_ne!(parameters_logic(), parameters_label());
    assert_ne!(parameters_label(), hux_label());
}

/// Writes `parameters_v1.hex`. Run once with `HUX_WRITE_GOLDEN=1`; otherwise inert.
#[test]
fn write_parameters_golden_when_asked() {
    if std::env::var("HUX_WRITE_GOLDEN").as_deref() != Ok("1") {
        return;
    }
    let hex = hex::encode(to_canonical(&golden_parameters()));
    std::fs::write(parameters_golden_path(), hex + "\n").unwrap();
}

#[test]
fn only_the_one_shape_reads_as_parameters() {
    let p = golden_parameters();
    let good = parameters_resource(suite(), &p, 3);
    assert_eq!(read_parameters(&good), Some(p));
    // `good` with one thing changed.
    let with = |edit: fn(&mut Resource)| {
        let mut bad = good.clone();
        edit(&mut bad);
        bad
    };
    for (case, bad) in [
        ("another logic", with(|r| r.logic_ref = [0x11; 32])),
        ("another label", with(|r| r.label = hux_label())),
        ("quantity 0", with(|r| r.quantity = 0)),
        ("quantity 2", with(|r| r.quantity = 2)),
        ("ephemeral", with(|r| r.ephemeral = true)),
        ("a trailing byte", with(|r| r.data.push(0))),
        ("truncated", with(|r| r.data.truncate(r.data.len() - 1))),
        ("no data", with(|r| r.data.clear())),
    ] {
        assert_eq!(read_parameters(&bad), None, "{case}");
    }
}
