//! The economy target (G7 · S6): blocks of fees, slashes and parameter changes in orders nobody
//! wrote, checked in parallel and sequentially, on two states of a governed chain.
//!
//! G7's economy enters the consensus path at check 3 (a slash's and a change's shape), check 6
//! (whose bond, whose parameters), check 8 (the parameters created), check 9 (the fee and its
//! exemption) and check 10 (evidence and quorums), and in what the ledger reads as the parameters
//! in force. A rule that parallel validation applied differently from sequential application
//! would fork the chain. The `parallel_block` target holds the two paths together on G4-T4's
//! transactions, which carry no HUX, no evidence and no quorum; this one does the same on the
//! economy's.
//!
//! Signing is slow and randomized, so nothing is signed while fuzzing. The world (two ledgers and
//! the pool of transactions below, signed once) is built on the first input and reused.
//!
//! # The chain
//!
//! `hux-state`'s governed chain (`tests/common/governance.rs`): four validators, each bonded,
//! parameters in state at price 1, and Alice's HUX coins, which pay the fees. Two states of it:
//!
//! - **at genesis**, the price 1;
//! - **after a change**: one block on, committing the change to price 2, so the parameters in
//!   force are the renewed resource's, read from state.
//!
//! # The pool
//!
//! Each transaction is valid on one state or both, or refused by name, alone or after another:
//!
//! | # | What | At genesis | After the change |
//! |---|---|---|---|
//! | 0–3 | Alice pays coin 0–3 to herself, burning price 1's fee | valid | `Underpaid` |
//! | 4–5 | the same for coins 4 and 5, at price 2's fee | valid | valid |
//! | 6 | coin 0 again, at price 2's fee | valid; a double spend after 0 | valid |
//! | 7 | coin 5, burning nothing | `Underpaid` | `Underpaid` |
//! | 8 | validator 0's double-sign, slashing its bond | valid | valid |
//! | 9 | validator 0's double-sign at another height, the same bond | valid; spent after 8 | as at genesis |
//! | 10 | validator 1's "double-sign", signed by validator 2's key | `BadEvidence` | `BadEvidence` |
//! | 11 | validator 2's causal regression, slashing its bond | valid | valid |
//! | 12 | validator 2's double-sign, spending validator 3's bond | `SlashNotOffender` | `SlashNotOffender` |
//! | 13 | the genesis parameters to price 2, validators 0–2 | valid | `InputNotLive` |
//! | 14 | the genesis parameters to price 3, validators 1–3 | valid; spent after 13 | `InputNotLive` |
//! | 15 | the genesis parameters, validators 0 and 1 only | `QuorumShort` | `InputNotLive` |
//! | 16 | the genesis parameters, validator 0 twice and 1 | `QuorumDuplicateSigner` | `InputNotLive` |
//! | 17 | the genesis parameters, validators 0, 1 and a stranger | `QuorumNonValidator` | `InputNotLive` |
//! | 18 | the genesis parameters to unsafe block limits | `ParametersUnsafe` | `InputNotLive` |
//! | 19 | the renewed parameters back to price 1, validators 0, 1 and 3 | `InputNotLive` | valid |
//! | 20 | the renewed parameters to a lower outputs limit, validators 1–3 | `InputNotLive` | valid; spent after 19 |
//!
//! So a block can hold a fee paid under one price and judged under another, a bond slashed twice,
//! a change and a payment it reprices, two changes of one resource, and every refusal between
//! valid transactions.
//!
//! # The input
//!
//! `[flags] [item]*`:
//!
//! - `flags`: bit 0 declares a wrong `state_root`, bit 1 picks the state (0 at genesis, 1 after
//!   the change), and bits 2–4 the worker count, 1 to 8;
//! - each item names a transaction of the pool, modulo its size.
//!
//! The body is cut at [`MAX_TXS`] transactions.

use std::sync::OnceLock;

use hux_crypto::signature::Keypair;
use hux_state::{
    builder,
    fee::hux_label,
    ledger::{BlockError, InvalidBlock, Ledger, Proposal},
    params::{LedgerParams, Parameters, WeightLimits},
    state::PendingState,
    stf::StfError,
    store::memory::MemoryStore,
};
use hux_types::consensus::{Block, Resource, Transaction};

use crate::{
    canary,
    state_fixtures::{
        NET,
        governance::{self, change, change_as_given, governed_ledger, parameters_at_genesis},
        key, owned, proposal,
        stake::{
            bond_of, causal_regression, double_sign, double_sign_by, staked_params, tx_key,
            validator,
        },
        transfer,
    },
};

/// The most transactions a fuzzed block holds: a quorum costs three signature verifications, and
/// a fuzz run is worth more inputs than larger blocks.
pub const MAX_TXS: usize = 12;

/// Each of Alice's HUX coins: 10⁹, so any fee here is paid from one.
const COIN: u128 = 1_000_000_000;

/// Alice's HUX coins.
const COINS: u64 = 6;

/// One state of the chain, and the proposal every block on it uses.
struct Base {
    ledger: Ledger<MemoryStore>,
    proposal: Proposal,
}

impl Base {
    fn on(ledger: Ledger<MemoryStore>) -> Self {
        let tip = ledger.tip().unwrap().unwrap();
        // One proposal for every block on this state: its QC's signature is randomized.
        let proposal = proposal(&tip);
        Base { ledger, proposal }
    }
}

/// The two states of the chain and the pool: built once.
struct World {
    /// At genesis, then after the change to price 2.
    bases: [Base; 2],
    pool: Vec<Transaction>,
}

/// Alice's HUX coin `i`.
fn coin(i: u64) -> Resource {
    owned(&key(1), hux_label(), COIN, i)
}

/// The staked chain's parameters with `gas_price` set to `price`: what a fee is reckoned under.
fn at_price(price: u64) -> LedgerParams {
    staked_params().governed_by(&governance::priced(price))
}

/// Alice pays `coin` to herself, as output `nonce`, burning `burn` HUX.
fn pay_burning(coin: &Resource, burn: u128, nonce: u64) -> Transaction {
    let alice = key(1);
    let created = vec![owned(&alice, hux_label(), COIN - burn, nonce)];
    transfer(std::slice::from_ref(coin), &[&alice], created)
}

/// Alice pays `coin` to herself, as output `nonce`, burning exactly the fee it owes at `price`
/// (found by [`builder::paying`]).
fn pay(coin: &Resource, price: u64, nonce: u64) -> Transaction {
    builder::paying(&at_price(price), |burn| Ok(pay_burning(coin, burn, nonce))).unwrap()
}

/// The pool, in the [module documentation](self)'s order. `renewed` is the parameters resource
/// the change to price 2 created.
fn pool(renewed: &Resource) -> Vec<Transaction> {
    let genesis = parameters_at_genesis();
    let slash = |bond: u8, evidence| builder::slash(NET, &bond_of(bond), evidence).unwrap();
    // A block may take only one input: below one transaction's limit, so unsafe.
    let unsafe_limits = Parameters {
        block_limits: WeightLimits {
            inputs: 1,
            ..governance::genesis_parameters().block_limits
        },
        ..governance::genesis_parameters()
    };
    // A block may create only as many outputs as one transaction may: the least that is safe.
    let fewer_outputs = Parameters {
        block_limits: WeightLimits {
            outputs: staked_params().tx_limits.outputs,
            ..governance::priced(2).block_limits
        },
        ..governance::priced(2)
    };
    let stranger: (_, Keypair) = (validator(9), tx_key(9));
    let mut pool: Vec<Transaction> = (0..4).map(|i| pay(&coin(i), 1, 100 + i)).collect();
    pool.extend((4..6).map(|i| pay(&coin(i), 2, 100 + i)));
    pool.push(pay(&coin(0), 2, 200));
    pool.push(pay_burning(&coin(5), 0, 201));
    pool.extend([
        slash(0, double_sign(0, 5)),
        slash(0, double_sign(0, 6)),
        slash(1, double_sign_by(2, 1, 5)),
        slash(2, causal_regression(2)),
        slash(3, double_sign(2, 7)),
    ]);
    pool.extend([
        change(&genesis, &governance::priced(2), &[0, 1, 2]),
        change(&genesis, &governance::priced(3), &[1, 2, 3]),
        change(&genesis, &governance::priced(2), &[0, 1]),
        change_as_given(
            &genesis,
            &governance::priced(2),
            &[
                governance::signer(0),
                governance::signer(0),
                governance::signer(1),
            ],
        ),
        change_as_given(
            &genesis,
            &governance::priced(2),
            &[governance::signer(0), governance::signer(1), stranger],
        ),
        change(&genesis, &unsafe_limits, &[0, 1, 2]),
        change(renewed, &governance::priced(1), &[0, 1, 3]),
        change(renewed, &fewer_outputs, &[1, 2, 3]),
    ]);
    pool
}

fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        let coins: Vec<Resource> = (0..COINS).map(coin).collect();
        let genesis = governed_ledger(coins.clone());
        // The second state: one block on, committing the change to price 2.
        let mut changed = governed_ledger(coins);
        let raise = change(&parameters_at_genesis(), &governance::priced(2), &[0, 1, 2]);
        let renewed = raise.outputs[0].clone();
        let tip = changed.tip().unwrap().unwrap();
        let block = changed.propose(vec![raise], proposal(&tip)).unwrap();
        changed.apply_block(&block).unwrap();
        assert_eq!(changed.parameters().unwrap().gas_price, 2);
        World {
            bases: [Base::on(genesis), Base::on(changed)],
            pool: pool(&renewed),
        }
    })
}

/// The block of `txs` on `base`: proposed empty, then given the body, its transaction root, and,
/// if every transaction applies in turn under the chain's authority and the parameters in force,
/// the state root that yields (spoiled if `wrong_root`). As `parallel_block`'s `block_of`, but
/// judged as the ledger judges the economy's transactions.
fn block_of(base: &Base, txs: &[Transaction], wrong_root: bool) -> Block {
    let ledger = &base.ledger;
    let mut block = ledger.propose(vec![], base.proposal.clone()).unwrap();
    block.body = txs.to_vec();
    block.header.tx_root = block.compute_tx_root();
    let params = ledger.parameters().unwrap();
    let mut pending = PendingState::open(ledger.store()).unwrap();
    if txs.iter().all(|tx| {
        pending
            .apply_under(&params, ledger.authority(), tx, None)
            .is_ok()
    }) {
        block.header.state_root = pending.state_root().unwrap();
        if wrong_root {
            block.header.state_root[0] ^= 1;
        }
    }
    block
}

/// **`economy_block`**: the block `data` describes (see the [module docs](self)), validated by
/// [`Ledger::check_block_on`] and by `check_block_sequential`, and proposed.
///
/// # Panics
///
/// (A panic is the finding.) If either validation panics; if their results differ; if the
/// parallel run used other than the workers asked for, or computed inline a check its memo
/// should have answered; or if a proposal of the same transactions differs from their sequential
/// application under the chain's authority and the parameters in force. With the `canary`
/// feature, when a valid block holds a slash or a parameter change.
pub fn block(data: &[u8]) {
    let Some((&flags, items)) = data.split_first() else {
        return;
    };
    let world = world();
    let txs: Vec<Transaction> = items
        .iter()
        .take(MAX_TXS)
        .map(|&item| world.pool[usize::from(item) % world.pool.len()].clone())
        .collect();
    if txs.is_empty() {
        return;
    }
    let wrong_root = flags & 1 == 1;
    let base = &world.bases[usize::from(flags >> 1) & 1];
    let workers = 1 + usize::from(flags >> 2) % 8;
    let ledger = &base.ledger;
    let block = block_of(base, &txs, wrong_root);

    let oracle = ledger.check_block_sequential(&block);
    let (result, validation) = ledger.check_block_on(&block, workers);
    assert_eq!(
        result, oracle,
        "{workers} workers: parallel and sequential differ"
    );
    assert_eq!(validation.workers, workers);
    assert_eq!(
        validation.inline, 0,
        "{workers} workers: Apply computed a check the memo should have answered"
    );

    // A proposal is held to sequential application of its own transactions, under the chain's
    // authority and the parameters in force (it checks no header).
    let params = ledger.parameters().unwrap();
    let mut pending = PendingState::open(ledger.store()).unwrap();
    let sequential = txs.iter().enumerate().find_map(|(index, tx)| {
        pending
            .apply_under(&params, ledger.authority(), tx, None)
            .err()
            .map(|error| match error {
                StfError::Invalid(error) => {
                    BlockError::Invalid(InvalidBlock::Transaction { index, error })
                }
                StfError::Store(error) => BlockError::Store(error),
            })
    });
    match (
        ledger.propose(txs.clone(), base.proposal.clone()),
        sequential,
    ) {
        (Ok(proposed), None) => {
            assert_eq!(proposed.header.state_root, pending.state_root().unwrap());
            if !wrong_root {
                assert_eq!(
                    proposed, block,
                    "a proposal is not the block applied sequentially"
                );
            }
        }
        (Err(error), Some(want)) => assert_eq!(error, want, "a proposal's first error"),
        (got, want) => panic!("proposal {got:?}, sequential application {want:?}"),
    }

    if oracle.is_ok() && txs.iter().any(hux_state::stf::is_fee_exempt) {
        canary("economy_block:valid");
    }
}
