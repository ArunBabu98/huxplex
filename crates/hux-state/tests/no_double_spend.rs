//! **G3-T1 — no double spend.** Consuming one resource twice fails in every shape the action
//! plan names ([plan](../../../docs/18-implementation-plan/06-g3-hrm-state.md) § gate tests):
//!
//! | Shape | Where it is caught |
//! |---|---|
//! | within one transaction | structure: a repeated input (HRM §2.5) |
//! | within one block, two transactions each valid alone | the overlay: the second sees the first's spend. **The case implementations miss** |
//! | across two blocks | committed state |
//! | two concurrent submissions, each validated against the same state | the store: the second commit is stale, and recomputed it is a double spend |
//!
//! Each shape is checked from both sides: the double spend fails, **and** each transaction alone
//! is valid, so the failure is the double spend and not some other fault.

mod common;

use common::*;
use hux_state::{
    StoreError,
    state::PendingState,
    stf::{InvalidTx, StfError, validate},
    store::StateStore,
};

#[test]
fn g3_t1_within_one_transaction() {
    let w = World::new();
    let pending = PendingState::open(&w.store).unwrap();
    // Twice the input on the consuming side, twice its value on the creating side: balanced, so
    // only the repetition can refuse it.
    let tx = transfer(
        &[w.a.clone(), w.a.clone()],
        &[&w.alice, &w.alice],
        vec![owned(&w.bob, HUX, 200, 10)],
    );
    assert_eq!(
        validate(&params(), &pending, &tx).unwrap_err(),
        StfError::Invalid(InvalidTx::DuplicateInput { input: 1 })
    );
    // Same resource under two different commitments is impossible (a commitment is a hash of the
    // resource), so the remaining in-transaction shape is one nullifier twice: refused too.
    let mut tx = transfer(
        &[w.a.clone(), w.a2.clone()],
        &[&w.alice, &w.alice],
        vec![owned(&w.bob, HUX, 200, 10)],
    );
    validate(&params(), &pending, &tx).expect("the control: two distinct inputs are fine");
    tx.body.nullifiers[1] = tx.body.nullifiers[0];
    assert_eq!(
        validate(&params(), &pending, &tx).unwrap_err(),
        StfError::Invalid(InvalidTx::DuplicateNullifier { input: 1 })
    );
}

#[test]
fn g3_t1_within_one_block() {
    let w = World::new();
    let to_bob = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.bob, HUX, 100, 10)],
    );
    let to_alice = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.alice, HUX, 100, 11)],
    );
    assert_ne!(to_bob.id(), to_alice.id(), "two different spends");

    let mut block = PendingState::open(&w.store).unwrap();
    // Each is valid against the block's starting state…
    validate(&params(), &block, &to_bob).unwrap();
    validate(&params(), &block, &to_alice).unwrap();
    // …and the second is refused once the first is in the block, in either order.
    block.apply(&params(), &to_bob).unwrap();
    assert_eq!(
        block.apply(&params(), &to_alice).unwrap_err(),
        StfError::Invalid(InvalidTx::InputNotLive { input: 0 })
    );
    let mut reversed = PendingState::open(&w.store).unwrap();
    reversed.apply(&params(), &to_alice).unwrap();
    assert_eq!(
        reversed.apply(&params(), &to_bob).unwrap_err(),
        StfError::Invalid(InvalidTx::InputNotLive { input: 0 })
    );
    // The refused transaction changed nothing: the overlay is exactly one spend.
    let mut only_one = PendingState::open(&w.store).unwrap();
    only_one.apply(&params(), &to_alice).unwrap();
    assert_eq!(reversed.roots(), only_one.roots());
}

#[test]
fn g3_t1_across_two_blocks() {
    let mut w = World::new();
    let first = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.bob, HUX, 100, 10)],
    );
    let again = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.alice, HUX, 100, 11)],
    );
    commit_block(&mut w.store, &[first]).unwrap();
    assert_eq!(
        commit_block(&mut w.store, &[again.clone()]).unwrap_err(),
        StfError::Invalid(InvalidTx::InputNotLive { input: 0 })
    );
    // The same refusal on a resource that is gone but whose nullifier is recorded: a replay of
    // the *same* transaction is refused too.
    let mut w = World::new();
    let tx = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.bob, HUX, 100, 10)],
    );
    commit_block(&mut w.store, &[tx.clone()]).unwrap();
    assert!(w.store.is_spent(&tx.body.nullifiers[0]).unwrap());
    assert!(
        commit_block(&mut w.store, &[tx]).is_err(),
        "a replayed transaction"
    );
}

#[test]
fn g3_t1_two_concurrent_submissions() {
    let mut w = World::new();
    let to_bob = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.bob, HUX, 100, 10)],
    );
    let to_alice = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.alice, HUX, 100, 11)],
    );

    // Two proposals built at once on the same committed state: both are valid there.
    let mut one = PendingState::open(&w.store).unwrap();
    let mut two = PendingState::open(&w.store).unwrap();
    one.apply(&params(), &to_bob).unwrap();
    two.apply(&params(), &to_alice).unwrap();
    let (one, two) = (one.into_changes().unwrap(), two.into_changes().unwrap());

    // Only the first commit lands. The second was computed against a state that no longer exists.
    w.store.commit(one).unwrap();
    let after_first = w.store.clone();
    assert_eq!(w.store.commit(two).unwrap_err(), StoreError::Stale);
    assert_eq!(w.store, after_first, "a refused commit changed the store");

    // Recomputed against what is committed now, the second is a plain double spend.
    assert_eq!(
        commit_block(&mut w.store, &[to_alice]).unwrap_err(),
        StfError::Invalid(InvalidTx::InputNotLive { input: 0 })
    );
    assert_roots_match_sets(&w.store);
}
