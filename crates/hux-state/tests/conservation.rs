//! **G3-T3 — kind balance is conserved.** No transaction creates or destroys value; in v1 the
//! only supply is genesis (ADR-0024 §4), so total supply per label is a constant of the chain.
//!
//! Adversarial, not asserted: random honest transfers are interleaved with forgeries built to
//! break balance in each way a buggy check could miss:
//!
//! | Attack | Breaks a naive check that… |
//! |---|---|
//! | `+1` on one output | …compares only output count, or tolerates rounding |
//! | `−1` on one output (a silent burn) | …only checks Σ created ≤ Σ consumed |
//! | move value to another label | …balances across labels in aggregate |
//! | drop an output | …only checks outputs it sees |
//! | add an output of a label not consumed (mint from nothing) | …only iterates the consumed labels |
//! | an output of `u128::MAX` (overflow) | …wraps its sums |
//! | swap two labels' quantities | …sums quantities without their labels |
//!
//! After **every** step, accepted or refused, each label's total over the live resources equals
//! its genesis total, and the stored roots are the reference roots of the stored sets.

mod common;

use std::collections::BTreeMap;

use common::*;
use hux_crypto::signature::Keypair;
use hux_state::{
    logic::owner_key,
    state::PendingState,
    stf::{InvalidTx, StfError},
    store::{StateStore, memory::MemoryStore},
};
use hux_types::consensus::{Hash32, Resource};

/// A label whose genesis supply is within 3 of `u128::MAX`: overflow is reachable, not
/// hypothetical.
const GIANT: Hash32 = [0xC3; 32];

/// xorshift64*, as in the other suites.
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
}

fn supply(store: &MemoryStore) -> BTreeMap<Hash32, u128> {
    let mut totals = BTreeMap::new();
    for resource in store.live_resources().values() {
        let total: &mut u128 = totals.entry(resource.label).or_default();
        *total = total
            .checked_add(resource.quantity)
            .expect("live supply overflowed");
    }
    totals
}

#[test]
fn g3_t3_no_transaction_creates_or_destroys_value() {
    let owners: Vec<Keypair> = (1..=4).map(key).collect();
    let owner_of = |resource: &Resource| {
        let key = owner_key(resource).expect("a signature-logic resource");
        owners
            .iter()
            .position(|k| *k.public_key() == key)
            .expect("every live resource has a known owner")
    };

    // Genesis: each owner holds two HUX, one GOLD and one quarter of GIANT.
    let mut allocation = Vec::new();
    let mut nonce = 0u64;
    let mut fresh = || {
        nonce += 1;
        nonce
    };
    for owner in &owners {
        allocation.push(owned(owner, HUX, 1_000_000, fresh()));
        allocation.push(owned(owner, HUX, 250_000, fresh()));
        allocation.push(owned(owner, GOLD, 77, fresh()));
        allocation.push(owned(owner, GIANT, u128::MAX / 4, fresh()));
    }
    let mut store = genesis(&allocation);
    let genesis_supply = supply(&store);
    assert_eq!(genesis_supply[&GIANT], u128::MAX - 3);

    let mut rng = Rng(0x7E57_0000_0000_0033);
    let (mut accepted, mut refused) = (0, BTreeMap::<&str, usize>::new());
    for step in 0..400 {
        // Inputs: 1–3 distinct live resources.
        let live: Vec<Resource> = store.live_resources().values().cloned().collect();
        let mut inputs: Vec<Resource> = Vec::new();
        for _ in 0..1 + rng.below(3) {
            let pick = live[rng.below(live.len())].clone();
            if !inputs.contains(&pick) {
                inputs.push(pick);
            }
        }

        // Honest outputs: each consumed label's total, split over 1–3 new owners, every share ≥ 1.
        let mut per_label: BTreeMap<Hash32, u128> = BTreeMap::new();
        for input in &inputs {
            *per_label.entry(input.label).or_default() += input.quantity;
        }
        let mut outputs: Vec<Resource> = Vec::new();
        for (&label, &total) in &per_label {
            let parts = (1 + rng.below(3) as u128).min(total);
            let mut left = total;
            // `remaining` counts this share and those after it; each later one needs at least 1.
            for remaining in (1..=parts).rev() {
                let share = if remaining == 1 {
                    left
                } else {
                    1 + rng.next() as u128 % (left - remaining + 1)
                };
                left -= share;
                outputs.push(owned(
                    &owners[rng.below(owners.len())],
                    label,
                    share,
                    fresh(),
                ));
            }
        }

        // Half the time, forge.
        let attack = (rng.below(2) == 0).then(|| rng.below(7));
        let labels: Vec<Hash32> = per_label.keys().copied().collect();
        match attack {
            Some(0) => {
                let o = rng.below(outputs.len());
                outputs[o].quantity = outputs[o].quantity.checked_add(1).unwrap_or(0);
            }
            Some(1) => {
                let o = rng.below(outputs.len());
                outputs[o].quantity -= 1;
            }
            Some(2) => {
                let o = rng.below(outputs.len());
                outputs[o].label = if outputs[o].label == HUX { GOLD } else { HUX };
            }
            Some(3) => {
                outputs.remove(rng.below(outputs.len()));
            }
            Some(4) => outputs.push(owned(&owners[0], [0xD4; 32], 1, fresh())),
            Some(5) => {
                let o = rng.below(outputs.len());
                outputs[o].quantity = u128::MAX;
            }
            Some(_) => {
                // Swap the quantities of the first outputs of two labels, or, with one label,
                // pair the swap with a relabel so value still crosses labels.
                let first = |label: Hash32, outs: &[Resource]| {
                    outs.iter().position(|o| o.label == label).unwrap()
                };
                if labels.len() >= 2 {
                    let (i, j) = (first(labels[0], &outputs), first(labels[1], &outputs));
                    let (qi, qj) = (outputs[i].quantity, outputs[j].quantity);
                    if qi == qj {
                        outputs[i].quantity += 1;
                    } else {
                        outputs[i].quantity = qj;
                        outputs[j].quantity = qi;
                    }
                } else {
                    let o = rng.below(outputs.len());
                    outputs[o].label = [0xE5; 32];
                }
            }
            None => {}
        }
        // Outputs re-created from a forgery may collide with each other (e.g. two zeroed
        // shares); keep them distinct so only the balance can be at fault.
        for output in outputs.iter_mut() {
            output.nonce = fresh();
        }

        let signers: Vec<&Keypair> = inputs.iter().map(|i| &owners[owner_of(i)]).collect();
        let tx = transfer(&inputs, &signers, outputs);
        let mut pending = PendingState::open(&store).unwrap();
        match (attack, pending.apply(&params(), &tx)) {
            (None, Ok(_)) => {
                let changes = pending.into_changes().unwrap();
                store.commit(changes).unwrap();
                accepted += 1;
            }
            (None, Err(e)) => panic!("step {step}: an honest transfer was refused: {e}"),
            (Some(kind), Err(StfError::Invalid(e))) => {
                assert!(
                    matches!(
                        e,
                        InvalidTx::Unbalanced { .. } | InvalidTx::BalanceOverflow { .. }
                    ),
                    "step {step}, attack {kind}: refused, but not for balance: {e}"
                );
                *refused
                    .entry(if matches!(e, InvalidTx::Unbalanced { .. }) {
                        "unbalanced"
                    } else {
                        "overflow"
                    })
                    .or_default() += 1;
            }
            (Some(kind), Err(e)) => panic!("step {step}, attack {kind}: store error {e}"),
            (Some(kind), Ok(_)) => panic!("step {step}: attack {kind} was ACCEPTED"),
        }

        assert_eq!(supply(&store), genesis_supply, "step {step}: supply moved");
        assert_roots_match_sets(&store);
    }

    eprintln!("G3-T3: {accepted} honest transfers accepted; forgeries refused: {refused:?}");
    // Not vacuous: plenty of each outcome, both refusal reasons included.
    assert!(accepted >= 150, "only {accepted} honest transfers");
    assert!(
        refused.get("unbalanced").copied().unwrap_or(0) >= 100,
        "{refused:?}"
    );
    assert!(
        refused.get("overflow").copied().unwrap_or(0) >= 5,
        "{refused:?}"
    );
    assert!(
        store.spent_nullifiers().len() >= accepted,
        "accepted transfers spent nothing"
    );
}
