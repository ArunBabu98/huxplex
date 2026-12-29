//! **G7-E1 — fees burn, and nothing else changes supply** (G7 · S3;
//! [ADR-0027 §2](../../../docs/adr/0027-g7-economy-and-devnet-foundations.md), plan D1, D2).
//!
//! | Test | Property |
//! |---|---|
//! | `hux_is_the_label_hash_of_its_name` | `HUX_LABEL` is BLAKE3 `derive_key` under `huxplex:label:v1` of `"HUX"`, computed without the crate's hasher plumbing; pinned; not the builtin-logic hash of the same name |
//! | `the_fee_is_the_price_times_fee_models_scalar` | `fee = gas_price × (bytes×1 + inputs×10 + outputs×5 + wasm_gas×2 + causal_complexity×3)`; 0 at price 0; `None` past `u128` |
//! | `each_fee_fault_is_refused_by_name` | underpaid (by nothing, by one), HUX minted, another label burned, a burn paying for another label's mint: each refused by name; an overpayment is valid and burned whole; at price 0 a voluntary burn is valid |
//! | **`g7_e1_fees_burn_and_nothing_else_changes_supply`** | at four prices, random blocks of honest fee-paying transfers, with forgeries refused beside them: every label but HUX keeps its genesis supply; HUX falls by exactly the burns; each burn is at least its fee; a block's burn is the sum of its transactions', as `check_block` and `apply_block_on` report it |
//! | `paying_settles_or_says_so` | the builder's fee loop returns a transaction that burns at least its own fee, and stops with `FeeDiverged` or `FeeOverflow` rather than loop |
//!
//! Burns are computed here from the resources themselves (Σ HUX in − Σ HUX out), never read back
//! from the ledger, so the ledger's figure is checked against an independent one.

mod common;

use std::collections::BTreeMap;

use common::*;
use hux_crypto::{hash::blake3_256::blake3_256_in_context, signature::Keypair};
use hux_state::{
    builder::{self, BuildError, MAX_FEE_ROUNDS},
    fee::{HUX_NAME, fee, hux_label},
    ledger::Ledger,
    params::LedgerParams,
    state::PendingState,
    stf::{InvalidTx, StfError, validate},
    store::memory::MemoryStore,
};
use hux_types::consensus::{Hash32, Resource, Transaction, TxWeight};

/// `HUX_LABEL`, G7 · S3 (ADR-0027 §2). Every chain that charges fees holds its supply under it.
const HUX_LABEL_V1: &str = "9633bcc19e719496ef493c9214e29cfd208c1e4358faf5296f09e3bb56275914";

/// xorshift64*, as in the other suites.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// `params()` at `gas_price`.
fn at_price(gas_price: u64) -> LedgerParams {
    LedgerParams {
        gas_price,
        ..params()
    }
}

/// Σ HUX consumed − Σ HUX created, from the resources: the burn, computed independently of the
/// ledger. Panics on a transaction that creates more HUX than it consumes.
fn burn_of(inputs: &[Resource], tx: &Transaction) -> u128 {
    let hux = |resources: &[Resource]| -> u128 {
        resources
            .iter()
            .filter(|r| r.label == hux_label())
            .map(|r| r.quantity)
            .sum()
    };
    hux(inputs) - hux(&tx.outputs)
}

/// Whether `resource` is a HUX coin large enough to pay any test payment and fee from: 10⁹.
fn large(resource: &Resource) -> bool {
    resource.label == hux_label() && resource.quantity >= 1_000_000_000
}

/// The supply of each label over the store's live resources.
fn supply(store: &MemoryStore) -> BTreeMap<Hash32, u128> {
    let mut totals = BTreeMap::new();
    for resource in store.live_resources().values() {
        *totals.entry(resource.label).or_default() += resource.quantity;
    }
    totals
}

/// `validate`'s invalidity, failing on acceptance or a store error.
fn refused(params: &LedgerParams, view: &MemoryStore, tx: &Transaction) -> InvalidTx {
    let pending = PendingState::open(view).unwrap();
    match validate(params, &pending, tx) {
        Err(StfError::Invalid(e)) => e,
        Err(StfError::Store(e)) => panic!("store error, not a verdict: {e}"),
        Ok(_) => panic!("accepted"),
    }
}

/// `validate`'s burn, failing on refusal.
fn accepted(params: &LedgerParams, view: &MemoryStore, tx: &Transaction) -> u128 {
    let pending = PendingState::open(view).unwrap();
    validate(params, &pending, tx).unwrap().burned
}

/// The fee `tx` owes under `params`.
fn due(params: &LedgerParams, tx: &Transaction) -> u128 {
    fee(params, &tx.body.weight).unwrap()
}

#[test]
fn hux_is_the_label_hash_of_its_name() {
    assert_eq!(HUX_NAME, b"HUX");
    assert_eq!(
        hux_label(),
        blake3_256_in_context("huxplex:label:v1", HUX_NAME)
    );
    assert_eq!(hex::encode(hux_label()), HUX_LABEL_V1);
    // Its own domain: no builtin logic of the same name, and no test fixture's label, is it.
    assert_ne!(
        hux_label(),
        blake3_256_in_context("huxplex:builtin-logic:v1", HUX_NAME)
    );
    assert_ne!(hux_label(), HUX);
}

#[test]
fn the_fee_is_the_price_times_fee_models_scalar() {
    // A one-input, two-output transfer's weight (G3's measured 5,340 bytes), with every
    // dimension non-zero so that each coefficient is exercised.
    let weight = TxWeight {
        bytes: 5_340,
        inputs: 1,
        outputs: 2,
        wasm_gas: 7,
        causal_complexity: 4,
    };
    let scalar = 5_340 + 10 + 2 * 5 + 7 * 2 + 4 * 3;
    assert_eq!(fee(&at_price(0), &weight), Some(0));
    assert_eq!(fee(&at_price(1), &weight), Some(scalar));
    assert_eq!(fee(&at_price(3), &weight), Some(3 * scalar));
    assert_eq!(
        fee(&at_price(u64::MAX), &weight),
        Some(u128::from(u64::MAX) * scalar)
    );
    // Past u128 only with coefficients no chain would set; the fee must not wrap.
    let mut absurd = at_price(u64::MAX);
    absurd.coefficients.bytes = u64::MAX;
    assert_eq!(fee(&absurd, &weight), None);
}

/// Alice holds HUX (two coins) and GOLD; Bob holds HUX. All under the real fee label.
struct Economy {
    alice: Keypair,
    bob: Keypair,
    coin: Resource,
    coin2: Resource,
    gold: Resource,
    store: MemoryStore,
}

impl Economy {
    fn new() -> Self {
        let alice = key(1);
        let bob = key(2);
        let coin = owned(&alice, hux_label(), 10_000_000, 1);
        let coin2 = owned(&alice, hux_label(), 10_000_000, 2);
        let gold = owned(&alice, GOLD, 7, 3);
        let store = genesis(&[
            coin.clone(),
            coin2.clone(),
            gold.clone(),
            owned(&bob, hux_label(), 50, 4),
        ]);
        Economy {
            alice,
            bob,
            coin,
            coin2,
            gold,
            store,
        }
    }

    /// Alice pays Bob 1,000 HUX from `coin`, keeping the change less `burn`.
    fn pay(&self, burn: u128) -> Transaction {
        let change = self.coin.quantity - 1_000 - burn;
        transfer(
            std::slice::from_ref(&self.coin),
            &[&self.alice],
            vec![
                owned(&self.bob, hux_label(), 1_000, 10),
                owned(&self.alice, hux_label(), change, 11),
            ],
        )
    }
}

#[test]
fn each_fee_fault_is_refused_by_name() {
    let e = Economy::new();
    let p = at_price(2);

    // The control: paid by the builder's loop, valid, and burned whole.
    let paid = builder::paying(&p, |burn| Ok(e.pay(burn))).unwrap();
    let burned = accepted(&p, &e.store, &paid);
    assert_eq!(burned, burn_of(std::slice::from_ref(&e.coin), &paid));
    assert!(burned >= due(&p, &paid));

    // Underpaid: burning nothing, and burning one short of the fee.
    let free = e.pay(0);
    assert_eq!(
        refused(&p, &e.store, &free),
        InvalidTx::Underpaid {
            fee: due(&p, &free),
            burned: 0,
        }
    );
    let short = e.pay(due(&p, &paid) - 1);
    assert_eq!(
        refused(&p, &e.store, &short),
        InvalidTx::Underpaid {
            fee: due(&p, &short),
            burned: due(&p, &paid) - 1,
        }
    );
    assert_eq!(due(&p, &short), due(&p, &paid), "same length, same fee");

    // HUX minted: one more out than in. A rise is a mint, unbalanced like any label's.
    let minted = transfer(
        std::slice::from_ref(&e.coin),
        &[&e.alice],
        vec![owned(&e.bob, hux_label(), e.coin.quantity + 1, 10)],
    );
    assert_eq!(
        refused(&p, &e.store, &minted),
        InvalidTx::Unbalanced {
            label: hux_label(),
            consumed: e.coin.quantity,
            created: e.coin.quantity + 1,
        }
    );

    // Another label burned, the fee paid in HUX besides: only HUX may fall.
    let burn_gold = |burn: u128| {
        transfer(
            &[e.coin.clone(), e.gold.clone()],
            &[&e.alice, &e.alice],
            vec![
                owned(&e.alice, hux_label(), e.coin.quantity - burn, 12),
                owned(&e.alice, GOLD, e.gold.quantity - 1, 13),
            ],
        )
    };
    let gold_burned = builder::paying(&p, |burn| Ok(burn_gold(burn))).unwrap();
    assert_eq!(
        refused(&p, &e.store, &gold_burned),
        InvalidTx::Unbalanced {
            label: GOLD,
            consumed: 7,
            created: 6,
        }
    );

    // A burn cannot pay for a mint: HUX falls by far more than the fee, and GOLD rises by the
    // difference. The fall is not a credit any other label can draw on.
    let converted = transfer(
        &[e.coin.clone(), e.gold.clone()],
        &[&e.alice, &e.alice],
        vec![
            owned(&e.alice, hux_label(), e.coin.quantity - 1_000_000, 14),
            owned(&e.alice, GOLD, e.gold.quantity + 1, 15),
        ],
    );
    assert_eq!(
        refused(&p, &e.store, &converted),
        InvalidTx::Unbalanced {
            label: GOLD,
            consumed: 7,
            created: 8,
        }
    );

    // An overpayment is valid, and nothing of it goes anywhere: all of it is burned.
    let generous = e.pay(due(&p, &paid) + 1_234);
    assert_eq!(
        accepted(&p, &e.store, &generous),
        due(&p, &paid) + 1_234,
        "the excess is burned too"
    );

    // At price 0 the fee is 0: a transaction burning nothing is valid, and so is a voluntary
    // burn, counted as one.
    let free_chain = at_price(0);
    assert_eq!(accepted(&free_chain, &e.store, &free), 0);
    assert_eq!(accepted(&free_chain, &e.store, &e.pay(17)), 17);
}

/// One price's run of G7-E1: `blocks` blocks of up to three honest transfers each, forgeries
/// refused beside them, and every supply checked after every block. Returns how many
/// transactions were committed, and how many of them moved GOLD.
fn economy_at(gas_price: u64, seed: u64, blocks: usize) -> (usize, usize) {
    let p = at_price(gas_price);
    let mut rng = Rng(seed);
    let owners: Vec<Keypair> = (1..=3).map(key).collect();
    // Each owner: two HUX coins of 10¹², and one GOLD coin, so value moves under two labels.
    let mut nonce = 0u64;
    let mut fresh = || {
        nonce += 1;
        nonce
    };
    let mut wallet: Vec<(usize, Resource)> = Vec::new();
    for (i, owner) in owners.iter().enumerate() {
        for _ in 0..2 {
            wallet.push((i, owned(owner, hux_label(), 1_000_000_000_000, fresh())));
        }
        wallet.push((i, owned(owner, GOLD, 1_000, fresh())));
    }
    let allocations: Vec<Resource> = wallet.iter().map(|(_, r)| r.clone()).collect();
    let mut ledger = Ledger::open(MemoryStore::new(), p);
    ledger.init_genesis(&config(allocations)).unwrap();
    let genesis_supply = supply(ledger.store());
    let mut burned_so_far = 0u128;
    let (mut committed, mut gold_moves) = (0, 0);

    for _ in 0..blocks {
        let mut txs = Vec::new();
        let mut burns = Vec::new();
        let mut spent: Vec<usize> = Vec::new();
        for _ in 0..1 + rng.below(3) {
            // A large HUX coin not yet spent in this block, and a recipient. Only large coins are
            // spent, so a payment and its fee always fit: each owner's two genesis coins stay
            // large, as their change, so six are always there for at most four spends a block.
            let candidates: Vec<usize> = (0..wallet.len())
                .filter(|i| large(&wallet[*i].1) && !spent.contains(i))
                .collect();
            let at = candidates[rng.below(candidates.len() as u64) as usize];
            spent.push(at);
            let (from, coin) = wallet[at].clone();
            let to = rng.below(3) as usize;
            let amount = 1 + u128::from(rng.below(1_000_000));
            let overpay = if rng.below(3) == 0 {
                u128::from(rng.below(50))
            } else {
                0
            };
            let (n1, n2) = (fresh(), fresh());
            let make = |burn: u128| -> Transaction {
                let change = coin.quantity - amount - burn - overpay;
                transfer(
                    std::slice::from_ref(&coin),
                    &[&owners[from]],
                    vec![
                        owned(&owners[to], hux_label(), amount, n1),
                        owned(&owners[from], hux_label(), change, n2),
                    ],
                )
            };
            let tx = builder::paying(&p, |burn| Ok(make(burn))).unwrap();
            let burn = burn_of(std::slice::from_ref(&coin), &tx);
            assert!(burn >= due(&p, &tx), "the builder pays at least the fee");

            // Forgeries of the same spend, each refused by name against the committed state.
            let store = ledger.store();
            if gas_price > 0 {
                // One HUX short of the honest transaction's fee. `make` adds the overpayment, so
                // it is taken off; the change is then a few units larger, the same length.
                let target = due(&p, &tx) - 1;
                let short = make(target - overpay);
                assert_eq!(burn_of(std::slice::from_ref(&coin), &short), target);
                assert_eq!(
                    refused(&p, store, &short),
                    InvalidTx::Underpaid {
                        fee: due(&p, &short),
                        burned: target,
                    }
                );
            }
            let minted = transfer(
                std::slice::from_ref(&coin),
                &[&owners[from]],
                vec![owned(&owners[to], hux_label(), coin.quantity + 1, fresh())],
            );
            assert!(matches!(
                refused(&p, store, &minted),
                InvalidTx::Unbalanced { label, .. } if label == hux_label()
            ));

            txs.push(tx);
            burns.push(burn);
        }

        // Now and then, GOLD moves too, exactly, its fee paid from a large HUX coin of its
        // owner's; not this block if the owner's large coins are all spent in it already.
        let gold_spend = (rng.below(2) == 0)
            .then(|| (0..wallet.len()).find(|i| wallet[*i].1.label == GOLD && !spent.contains(i)))
            .flatten()
            .and_then(|gold_at| {
                let owner = wallet[gold_at].0;
                (0..wallet.len())
                    .find(|i| wallet[*i].0 == owner && large(&wallet[*i].1) && !spent.contains(i))
                    .map(|hux_at| (gold_at, hux_at))
            });
        if let Some((gold_at, hux_at)) = gold_spend {
            let owner = wallet[gold_at].0;
            spent.extend([gold_at, hux_at]);
            let (gold, coin) = (wallet[gold_at].1.clone(), wallet[hux_at].1.clone());
            let to = rng.below(3) as usize;
            let (n1, n2) = (fresh(), fresh());
            let make = |burn: u128, gold_out: u128| -> Transaction {
                transfer(
                    &[coin.clone(), gold.clone()],
                    &[&owners[owner], &owners[owner]],
                    vec![
                        owned(&owners[owner], hux_label(), coin.quantity - burn, n1),
                        owned(&owners[to], GOLD, gold_out, n2),
                    ],
                )
            };
            let tx = builder::paying(&p, |burn| Ok(make(burn, gold.quantity))).unwrap();
            // The forgery: the same, burning one GOLD as well.
            let forged = builder::paying(&p, |burn| Ok(make(burn, gold.quantity - 1))).unwrap();
            assert_eq!(
                refused(&p, ledger.store(), &forged),
                InvalidTx::Unbalanced {
                    label: GOLD,
                    consumed: gold.quantity,
                    created: gold.quantity - 1,
                }
            );
            burns.push(burn_of(&[coin.clone(), gold.clone()], &tx));
            txs.push(tx);
            gold_moves += 1;
        }

        // The block: its burn, as the ledger reports it twice, is the sum of its transactions'.
        let tip = ledger.tip().unwrap().unwrap();
        let block = ledger.propose(txs.clone(), proposal(&tip)).unwrap();
        let sum: u128 = burns.iter().sum();
        let (checked, _) = ledger.check_block_on(&block, 2);
        assert_eq!(checked.unwrap().burned, sum, "check_block's burn");
        let (applied, _) = ledger.apply_block_on(&block, 2);
        assert_eq!(applied.unwrap(), sum, "apply_block_on's burn");
        burned_so_far += sum;
        committed += txs.len();

        // Supplies: every label but HUX unchanged; HUX down by exactly the burns.
        let now = supply(ledger.store());
        for (label, total) in &genesis_supply {
            let expected = if *label == hux_label() {
                total - burned_so_far
            } else {
                *total
            };
            assert_eq!(now.get(label).copied().unwrap_or(0), expected);
        }

        // The wallet follows the block: inputs gone, outputs owned by their key's holder.
        spent.sort_unstable();
        for at in spent.into_iter().rev() {
            wallet.remove(at);
        }
        for tx in &txs {
            for output in &tx.outputs {
                // Its holder: the owner whose key it carries, found by rebuilding it.
                let holder = owners
                    .iter()
                    .position(|o| owned(o, output.label, output.quantity, output.nonce) == *output)
                    .unwrap();
                wallet.push((holder, output.clone()));
            }
        }
    }
    if gas_price > 0 {
        assert!(burned_so_far > 0, "a priced chain burned something");
    }
    (committed, gold_moves)
}

#[test]
fn g7_e1_fees_burn_and_nothing_else_changes_supply() {
    for (gas_price, seed) in [
        (0, 0x7E57_0000_0007_E100),
        (1, 0x7E57_0000_0007_E101),
        (3, 0x7E57_0000_0007_E103),
        (250, 0x7E57_0000_0007_E1FA),
    ] {
        let (committed, gold_moves) = economy_at(gas_price, seed, 8);
        // The run did what it says: several transfers a block, and GOLD among them.
        assert!(
            committed >= 8 + gold_moves,
            "price {gas_price}: {committed}"
        );
        assert!(gold_moves > 0, "price {gas_price}: GOLD never moved");
    }
}

#[test]
fn paying_settles_or_says_so() {
    let e = Economy::new();
    let p = at_price(5);
    // Settles: the burn covers the fee of the very transaction returned.
    let mut calls = Vec::new();
    let tx = builder::paying(&p, |burn| {
        calls.push(burn);
        Ok(e.pay(burn))
    })
    .unwrap();
    assert!(burn_of(std::slice::from_ref(&e.coin), &tx) >= due(&p, &tx));
    assert_eq!(calls[0], 0, "it starts from no burn");
    assert!(
        calls.windows(2).all(|w| w[0] <= w[1]),
        "the burn never falls"
    );
    assert!(
        calls.len() <= 3,
        "a plain transfer settles at once: {calls:?}"
    );
    // At price 0, one build.
    let mut free_calls = 0;
    builder::paying(&at_price(0), |burn| {
        free_calls += 1;
        Ok(e.pay(burn))
    })
    .unwrap();
    assert_eq!(free_calls, 1);

    // A build that grows with its burn, past what it pays, never settles: bounded, and named.
    let mut grows = 0;
    let diverged = builder::paying(&p, |_| {
        grows += 1;
        // Ever more outputs: each round owes more than the burn it was given.
        let outputs = (0..grows)
            .map(|i| owned(&e.bob, hux_label(), 1, 100 + i))
            .collect();
        Ok(transfer(
            std::slice::from_ref(&e.coin2),
            &[&e.alice],
            outputs,
        ))
    });
    assert!(matches!(diverged, Err(BuildError::FeeDiverged)));
    assert_eq!(grows, MAX_FEE_ROUNDS as u64);

    // A fee past u128, named rather than wrapped.
    let mut absurd = at_price(u64::MAX);
    absurd.coefficients.bytes = u64::MAX;
    assert!(matches!(
        builder::paying(&absurd, |burn| Ok(e.pay(burn))),
        Err(BuildError::FeeOverflow)
    ));
}
