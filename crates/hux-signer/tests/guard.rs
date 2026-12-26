//! **G6 · S2** — the guard's decision, by property (plan D21; ADR-0026 §4).
//!
//! The pure [`Guard`] is driven through long random request sequences against an **oracle**
//! that remembers every signature ever made, pruned or not. The property G6-T3 needs:
//!
//! > never two signatures for one `(height, round, phase)` with different content.
//!
//! The oracle makes it checkable: `Sign` is only ever answered for a slot the oracle has never
//! seen, `Resend` only for the block it recorded there, and `Conflicting` names exactly that
//! block. The other rules (epochs, the cap, retirement, pruning) have deterministic tests below.

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use common::Rng;
use hux_signer::{Decision, Guard, SIGNATURE_CAP, SignRefusal, Slot};
use hux_types::consensus::{BlockId, VotePhase};

const PHASES: [VotePhase; 3] = VotePhase::ALL;

fn block(b: u64) -> BlockId {
    if b == 0 {
        BlockId::NIL
    } else {
        BlockId([b as u8; 32])
    }
}

fn guard(epoch_heights: u64, registered: u64, imported: impl IntoIterator<Item = u64>) -> Guard {
    Guard::new(
        epoch_heights,
        registered,
        BTreeMap::new(),
        BTreeMap::new(),
        imported.into_iter().collect(),
    )
}

#[test]
fn slots_order_as_tendermint_signs() {
    let s = |h, r, p| Slot::new(h, r, p);
    assert!(s(1, 0, VotePhase::PrePrepare) < s(1, 0, VotePhase::Prepare));
    assert!(s(1, 0, VotePhase::Prepare) < s(1, 0, VotePhase::Commit));
    assert!(
        s(1, 0, VotePhase::Commit) < s(1, 1, VotePhase::PrePrepare),
        "a round after a phase"
    );
    assert!(
        s(1, 9, VotePhase::Commit) < s(2, 0, VotePhase::PrePrepare),
        "a height after a round"
    );
}

/// One random run: `steps` requests near the high-water mark, every answer held to the oracle.
fn run(seed: u64, steps: usize) -> (usize, usize, usize) {
    let mut rng = Rng(seed);
    // Every epoch registered and imported: this test is about slots, not keys.
    let mut g = guard(1_000_000, u64::MAX, 0..1);
    let mut ever: HashMap<Slot, BlockId> = HashMap::new();
    let (mut signed, mut resent, mut refused) = (0, 0, 0);
    // The last few signatures, for replays.
    let mut recent: Vec<(Slot, BlockId)> = Vec::new();
    for step in 0..steps {
        let high = g
            .high_water()
            .unwrap_or(Slot::new(2, 0, VotePhase::PrePrepare));
        let (slot, b) = if !recent.is_empty() && rng.below(4) == 0 {
            // A replay of a recent signature: a restarted node re-broadcasting (same block), or
            // one that rebuilt a different proposal (another block).
            let (slot, was) = recent[rng.below(recent.len() as u64) as usize];
            (
                slot,
                if rng.below(2) == 0 {
                    was
                } else {
                    block(rng.below(4))
                },
            )
        } else {
            // Heights from two below to two above the mark: pruned, kept and new slots all occur.
            let height = (high.height + rng.below(5)).saturating_sub(2);
            let slot = Slot::new(height, rng.below(3) as u32, PHASES[rng.below(3) as usize]);
            (slot, block(rng.below(4)))
        };
        match g.decide(slot, b) {
            Ok(Decision::Sign { epoch }) => {
                assert!(
                    !ever.contains_key(&slot),
                    "seed {seed} step {step}: signing {slot:?} a second time"
                );
                assert!(
                    g.high_water().is_none_or(|h| slot > h),
                    "not above the mark"
                );
                g.record(slot, b, epoch);
                ever.insert(slot, b);
                recent.push((slot, b));
                if recent.len() > 16 {
                    recent.remove(0);
                }
                signed += 1;
            }
            Ok(Decision::Resend) => {
                assert_eq!(ever.get(&slot), Some(&b), "seed {seed} step {step}: resend");
                resent += 1;
            }
            Err(SignRefusal::Conflicting {
                slot: s,
                signed: was,
            }) => {
                assert_eq!((s, ever.get(&slot)), (slot, Some(&was)));
                assert_ne!(was, b);
                refused += 1;
            }
            Err(SignRefusal::NotAdvancing {
                requested,
                high_water,
            }) => {
                assert_eq!(requested, slot);
                assert!(slot <= high_water);
                // Below the mark and not kept: either never signed, or pruned with its height.
                assert_eq!(g.signed(&slot), None);
                if ever.contains_key(&slot) {
                    assert!(
                        slot.height + 1 < high_water.height,
                        "a kept height was pruned"
                    );
                }
                refused += 1;
            }
            Err(other) => panic!("seed {seed} step {step}: unexpected {other:?}"),
        }
        // Only the last two heights are kept, and the mark is always among them.
        if let Some(high) = g.high_water() {
            assert_eq!(g.signed(&high), ever.get(&high).copied());
        }
    }
    (signed, resent, refused)
}

#[test]
fn never_two_signatures_for_one_slot() {
    let mut totals = (0, 0, 0);
    for seed in 1..=100u64 {
        let (s, r, f) = run(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), 5_000);
        totals = (totals.0 + s, totals.1 + r, totals.2 + f);
    }
    // Every kind of answer was exercised many times, or the property says little.
    let (signed, resent, refused) = totals;
    assert!(
        signed > 10_000 && resent > 10_000 && refused > 10_000,
        "{totals:?}"
    );
}

#[test]
fn a_restarted_guard_answers_as_before() {
    // A guard rebuilt from what a log keeps answers every request exactly as the original.
    let mut rng = Rng(0xC0FF_EE00_1234_5678);
    let mut g = guard(1_000_000, u64::MAX, 0..1);
    for _ in 0..2_000 {
        let high = g
            .high_water()
            .unwrap_or(Slot::new(0, 0, VotePhase::PrePrepare));
        let slot = Slot::new(
            high.height + rng.below(2),
            rng.below(3) as u32,
            PHASES[rng.below(3) as usize],
        );
        let b = block(rng.below(4));
        if let Ok(Decision::Sign { epoch }) = g.decide(slot, b) {
            g.record(slot, b, epoch);
        }
    }
    let high = g.high_water().unwrap();
    let kept: BTreeMap<Slot, BlockId> = (high.height.saturating_sub(1)..=high.height)
        .flat_map(|h| g.slots_at(h).collect::<Vec<_>>())
        .map(|s| (s, g.signed(&s).unwrap()))
        .collect();
    let counts = BTreeMap::from([(0, g.count(0))]);
    let rebuilt = Guard::new(1_000_000, u64::MAX, kept, counts, BTreeSet::from([0]));
    assert_eq!(rebuilt, g);
}

#[test]
fn only_the_last_two_heights_are_kept() {
    let mut g = guard(100, 10, 0..1);
    for h in 0..5 {
        for p in PHASES {
            let slot = Slot::new(h, 0, p);
            let Ok(Decision::Sign { epoch }) = g.decide(slot, block(1)) else {
                panic!()
            };
            g.record(slot, block(1), epoch);
        }
    }
    for h in 0..3 {
        assert_eq!(g.slots_at(h).count(), 0, "height {h} should be pruned");
    }
    assert_eq!(g.slots_at(3).count(), 3);
    assert_eq!(g.slots_at(4).count(), 3);
}

#[test]
fn keys_follow_epochs_and_retire() {
    use SignRefusal as R;
    // 10 heights per epoch, 3 epochs registered, keys 0 and 1 imported.
    let mut g = guard(10, 3, [0, 1]);
    let commit = |h| Slot::new(h, 0, VotePhase::Commit);

    let Ok(Decision::Sign { epoch: 0 }) = g.decide(commit(9), block(1)) else {
        panic!()
    };
    assert!(g.plan_record(commit(9)).retired.is_empty());
    g.record(commit(9), block(1), 0);

    // The first signature in epoch 1 retires epoch 0's key, in the same record.
    let Ok(Decision::Sign { epoch: 1 }) = g.decide(commit(10), block(1)) else {
        panic!()
    };
    assert_eq!(g.record(commit(10), block(1), 1).retired, vec![0]);
    assert!(!g.has_key(0));
    assert_eq!(g.first_live_epoch(), 1);

    // Epoch 2 is registered but not imported; epoch 3 is not registered.
    assert_eq!(g.decide(commit(20), block(1)), Err(R::NoKey { epoch: 2 }));
    assert_eq!(
        g.decide(commit(30), block(1)),
        Err(R::PastLastEpoch {
            epoch: 3,
            registered: 3
        })
    );
    assert_eq!(
        g.decide(commit(u64::MAX), block(1)),
        Err(R::PastLastEpoch {
            epoch: u64::MAX / 10,
            registered: 3
        })
    );
}

#[test]
fn a_key_signs_at_most_the_cap() {
    // The count is read from the log; start one short of the cap.
    let mut g = Guard::new(
        1_000_000,
        2,
        BTreeMap::new(),
        BTreeMap::from([(0, SIGNATURE_CAP - 1)]),
        BTreeSet::from([0, 1]),
    );
    let slot = Slot::new(1, 0, VotePhase::Prepare);
    let Ok(Decision::Sign { epoch: 0 }) = g.decide(slot, block(1)) else {
        panic!()
    };
    g.record(slot, block(1), 0);
    assert_eq!(g.count(0), SIGNATURE_CAP);
    // The 50,001st is refused; resending the 50,000th is not a new signature, and still works.
    assert_eq!(
        g.decide(Slot::new(1, 0, VotePhase::Commit), block(1)),
        Err(SignRefusal::CapReached { epoch: 0 })
    );
    assert_eq!(g.decide(slot, block(1)), Ok(Decision::Resend));
    // The next epoch's key is fresh.
    assert_eq!(
        g.decide(Slot::new(1_000_000, 0, VotePhase::Prepare), block(1)),
        Ok(Decision::Sign { epoch: 1 })
    );
}

#[test]
#[should_panic(expected = "does not advance the high-water mark")]
fn recording_below_the_mark_is_a_bug() {
    let mut g = guard(10, 1, [0]);
    g.record(Slot::new(5, 0, VotePhase::Commit), block(1), 0);
    g.record(Slot::new(5, 0, VotePhase::Prepare), block(1), 0);
}
