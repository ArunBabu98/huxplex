//! **G6 · S2** — [`LocalSigner`] on its own redb log (ADR-0026 §4; plan D21).
//!
//! | Rule | Tests |
//! |---|---|
//! | 1 · strictly advancing | `a_slot_at_or_below_the_mark_is_refused` |
//! | 2 · the stored signature for the identical vote | `the_identical_vote_is_resent_never_re_signed` |
//! | 3 · written and synced before returned | `everything_survives_a_reopen`; `tests/crash.rs` by SIGKILL |
//! | 4 · the cap and the epochs | `a_key_signs_at_most_the_cap_across_reopens`, `keys_are_per_epoch_imported_checked_and_retired` |
//! | one log, one validator | `a_log_opens_only_for_its_own_validator`, `a_log_is_not_shared` |
//! | the log is checked, not trusted | `a_forged_stored_vote_is_found_at_open` |
//! | random sequences, with reopens | `random_requests_never_sign_one_slot_twice` |

mod common;

use std::collections::HashMap;

use common::*;
use hux_crypto::context::Network;
use hux_signer::{LocalSigner, SIGNATURE_CAP, SignRefusal, SignerError, Slot, VoteSigner, store};
use hux_types::{
    codec::Codec,
    consensus::{BlockId, Vote, VotePhase},
};
use redb::Database;

fn block(b: u8) -> BlockId {
    BlockId([b; 32])
}

fn slot(h: u64, r: u32, p: VotePhase) -> Slot {
    Slot::new(h, r, p)
}

fn reopen(dir: &TempDir) -> LocalSigner {
    LocalSigner::open(dir.path().join("signer.redb"), NET, registration()).unwrap()
}

fn refusal(result: Result<Vote, SignerError>) -> SignRefusal {
    match result {
        Err(SignerError::Refused(r)) => r,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_signed_vote_is_this_validators_under_its_epochs_key() {
    let dir = TempDir::new("signed");
    let mut s = signer_with(dir.path(), 0..2);
    let r = registration();
    for (h, epoch) in [(3, 0), (EPOCH_HEIGHTS, 1)] {
        let v = s.sign(slot(h, 1, VotePhase::Prepare), block(9)).unwrap();
        assert_eq!(
            (v.voter, v.height, v.round, v.phase, v.block_id),
            (r.validator_id(), h, 1, VotePhase::Prepare, block(9))
        );
        assert_eq!(v.suite, r.terms().vote_suite);
        assert!(
            v.verify(&r.terms().vote_keys[epoch], NET).unwrap(),
            "epoch {epoch}'s key"
        );
        assert!(
            !v.verify(&r.terms().vote_keys[1 - epoch], NET).unwrap(),
            "not the other epoch's"
        );
    }
}

#[test]
fn the_identical_vote_is_resent_never_re_signed() {
    let dir = TempDir::new("resend");
    let mut s = signer_with(dir.path(), 0..1);
    let first = s.sign(slot(1, 0, VotePhase::PrePrepare), block(1)).unwrap();
    let count = s.signatures(0);
    // ML-DSA signing is hedged: a second signature would differ. The same bytes back means the
    // stored vote was returned.
    assert_eq!(
        s.sign(slot(1, 0, VotePhase::PrePrepare), block(1)).unwrap(),
        first
    );
    assert_eq!(s.signatures(0), count, "a resend is not a signature");
    // Also once the mark has moved past it, and after a restart.
    s.sign(slot(1, 0, VotePhase::Commit), block(1)).unwrap();
    assert_eq!(
        s.sign(slot(1, 0, VotePhase::PrePrepare), block(1)).unwrap(),
        first
    );
    drop(s);
    let mut s = reopen(&dir);
    assert_eq!(
        s.sign(slot(1, 0, VotePhase::PrePrepare), block(1)).unwrap(),
        first
    );
}

#[test]
fn a_conflicting_vote_is_refused_before_and_after_a_restart() {
    let dir = TempDir::new("conflict");
    let mut s = signer_with(dir.path(), 0..1);
    s.sign(slot(2, 0, VotePhase::PrePrepare), block(1)).unwrap();
    let conflict = SignRefusal::Conflicting {
        slot: slot(2, 0, VotePhase::PrePrepare),
        signed: block(1),
    };
    assert_eq!(
        refusal(s.sign(slot(2, 0, VotePhase::PrePrepare), block(2))),
        conflict
    );
    // nil is a block like any other here: a nil vote in a signed slot conflicts too.
    assert_eq!(
        refusal(s.sign(slot(2, 0, VotePhase::PrePrepare), BlockId::NIL)),
        conflict
    );
    // G6-T3's case: the leader restarts with a different mempool, rebuilds a different proposal.
    drop(s);
    let mut s = reopen(&dir);
    assert_eq!(
        refusal(s.sign(slot(2, 0, VotePhase::PrePrepare), block(2))),
        conflict
    );
}

#[test]
fn a_slot_at_or_below_the_mark_is_refused() {
    let dir = TempDir::new("mark");
    let mut s = signer_with(dir.path(), 0..1);
    s.sign(slot(3, 2, VotePhase::Prepare), block(1)).unwrap();
    let high = slot(3, 2, VotePhase::Prepare);
    for below in [
        slot(3, 2, VotePhase::PrePrepare),
        slot(3, 1, VotePhase::Commit),
        slot(2, 9, VotePhase::Commit),
    ] {
        assert_eq!(
            refusal(s.sign(below, block(1))),
            SignRefusal::NotAdvancing {
                requested: below,
                high_water: high
            }
        );
    }
    assert_eq!(s.high_water(), Some(high));
}

#[test]
fn signed_at_reports_the_kept_heights() {
    let dir = TempDir::new("signed-at");
    let mut s = signer_with(dir.path(), 0..1);
    let mut at_one = Vec::new();
    for p in VotePhase::ALL {
        at_one.push(s.sign(slot(1, 0, p), block(1)).unwrap());
    }
    at_one.push(s.sign(slot(1, 1, VotePhase::Commit), BlockId::NIL).unwrap());
    assert_eq!(s.signed_at(1).unwrap(), at_one);
    s.sign(slot(2, 0, VotePhase::Prepare), block(2)).unwrap();
    assert_eq!(
        s.signed_at(1).unwrap(),
        at_one,
        "the previous height is kept"
    );
    s.sign(slot(3, 0, VotePhase::Prepare), block(3)).unwrap();
    assert!(
        s.signed_at(1).unwrap().is_empty(),
        "two heights back is pruned"
    );
    drop(s);
    let s = reopen(&dir);
    assert_eq!(s.signed_at(2).unwrap().len(), 1);
    assert!(
        s.signed_at(1).unwrap().is_empty(),
        "pruned in the log too, not only in memory"
    );
}

#[test]
fn everything_survives_a_reopen() {
    let dir = TempDir::new("reopen");
    let mut s = signer_with(dir.path(), 0..2);
    let v = s.sign(slot(4, 0, VotePhase::Commit), block(4)).unwrap();
    let w = s.sign(slot(5, 0, VotePhase::Commit), block(5)).unwrap();
    let state = (
        s.high_water(),
        s.signatures(0),
        s.signatures(1),
        s.has_key(0),
        s.has_key(1),
    );
    drop(s);
    let s = reopen(&dir);
    assert_eq!(
        (
            s.high_water(),
            s.signatures(0),
            s.signatures(1),
            s.has_key(0),
            s.has_key(1)
        ),
        state
    );
    assert_eq!(
        state,
        (Some(slot(5, 0, VotePhase::Commit)), 1, 1, false, true)
    );
    assert_eq!(s.signed_at(4).unwrap(), vec![v]);
    assert_eq!(s.signed_at(5).unwrap(), vec![w]);
}

#[test]
fn keys_are_per_epoch_imported_checked_and_retired() {
    let dir = TempDir::new("keys");
    let mut s = signer_with(dir.path(), 0..1);
    // Not imported yet.
    assert_eq!(
        refusal(s.sign(slot(EPOCH_HEIGHTS, 0, VotePhase::Prepare), block(1))),
        SignRefusal::NoKey { epoch: 1 }
    );
    // A seed for another epoch's key is not accepted as this one's.
    assert_eq!(
        s.import_key(1, &seed(2)),
        Err(SignerError::KeyMismatch { epoch: 1 })
    );
    assert_eq!(
        s.import_key(EPOCHS, &seed(EPOCHS)),
        Err(SignerError::NotRegistered { epoch: EPOCHS })
    );
    s.import_key(1, &seed(1)).unwrap();
    s.import_key(1, &seed(1)).unwrap(); // idempotent
    s.sign(slot(EPOCH_HEIGHTS, 0, VotePhase::Prepare), block(1))
        .unwrap();
    // Signing in epoch 1 retired epoch 0: its seed is gone, and cannot come back.
    assert!(!s.has_key(0));
    assert_eq!(
        s.import_key(0, &seed(0)),
        Err(SignerError::KeyRetired { epoch: 0 })
    );
    let raw = Database::open(dir.path().join("signer.redb"));
    assert!(raw.is_err(), "the log is locked while the signer holds it");
    drop(s);
    {
        let db = Database::open(dir.path().join("signer.redb")).unwrap();
        let txn = db.begin_read().unwrap();
        let keys = txn.open_table(store::tables::KEYS).unwrap();
        assert!(
            keys.get(0).unwrap().is_none(),
            "epoch 0's seed is deleted on disk"
        );
        assert!(keys.get(1).unwrap().is_some());
    }
    // After the last registered epoch there is nothing to sign with.
    let mut s = reopen(&dir);
    for e in 2..EPOCHS {
        s.import_key(e, &seed(e)).unwrap();
    }
    assert_eq!(
        refusal(s.sign(
            slot(EPOCHS * EPOCH_HEIGHTS, 0, VotePhase::Prepare),
            block(1)
        )),
        SignRefusal::PastLastEpoch {
            epoch: EPOCHS,
            registered: EPOCHS
        }
    );
}

#[test]
fn a_key_signs_at_most_the_cap_across_reopens() {
    let dir = TempDir::new("cap");
    drop(signer_with(dir.path(), 0..2));
    // Set epoch 0's count one short of the cap, as 49,999 signatures would have left it.
    {
        let db = Database::open(dir.path().join("signer.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(store::tables::COUNTS)
            .unwrap()
            .insert(0, SIGNATURE_CAP - 1)
            .unwrap();
        txn.commit().unwrap();
    }
    let mut s = reopen(&dir);
    s.sign(slot(1, 0, VotePhase::Prepare), block(1)).unwrap();
    assert_eq!(s.signatures(0), SIGNATURE_CAP);
    assert_eq!(
        refusal(s.sign(slot(1, 0, VotePhase::Commit), block(1))),
        SignRefusal::CapReached { epoch: 0 }
    );
    drop(s);
    let mut s = reopen(&dir);
    assert_eq!(
        refusal(s.sign(slot(1, 0, VotePhase::Commit), block(1))),
        SignRefusal::CapReached { epoch: 0 }
    );
    // The next epoch's key takes over at its first height.
    assert!(
        s.sign(slot(EPOCH_HEIGHTS, 0, VotePhase::Prepare), block(1))
            .is_ok()
    );
}

#[test]
fn a_log_opens_only_for_its_own_validator() {
    let dir = TempDir::new("wrong");
    let path = dir.path().join("signer.redb");
    drop(signer_with(dir.path(), 0..1));
    // Another identity with the same vote keys: another registration, another history.
    let other = register(8, NET);
    assert!(matches!(
        LocalSigner::open(&path, NET, other),
        Err(SignerError::WrongStore(_))
    ));
    // The same registration does not verify on mainnet, and a mainnet one is not this log's.
    assert_eq!(
        LocalSigner::open(&path, Network::Mainnet, registration()).err(),
        Some(SignerError::BadRegistration(Network::Mainnet))
    );
    let mainnet = register(7, Network::Mainnet);
    assert!(matches!(
        LocalSigner::open(&path, Network::Mainnet, mainnet),
        Err(SignerError::WrongStore(_))
    ));
}

#[test]
fn a_log_is_not_shared() {
    let dir = TempDir::new("shared");
    let first = signer_with(dir.path(), 0..1);
    let second = LocalSigner::open(dir.path().join("signer.redb"), NET, registration());
    assert!(
        matches!(second, Err(SignerError::Backend(_))),
        "a second open must fail"
    );
    drop(first);
}

#[test]
fn a_forged_stored_vote_is_found_at_open() {
    let dir = TempDir::new("forged");
    let mut s = signer_with(dir.path(), 0..1);
    let v = s.sign(slot(1, 0, VotePhase::Commit), block(1)).unwrap();
    drop(s);
    // Overwrite the stored vote with the same vote for another block, signature unchanged.
    {
        let db = Database::open(dir.path().join("signer.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        let forged = Vote {
            block_id: block(2),
            ..v
        };
        txn.open_table(store::tables::VOTES)
            .unwrap()
            .insert((1, 0, 3), forged.encode().as_slice())
            .unwrap();
        txn.commit().unwrap();
    }
    assert!(matches!(
        LocalSigner::open(dir.path().join("signer.redb"), NET, registration()),
        Err(SignerError::Corrupt(_))
    ));
}

#[test]
fn random_requests_never_sign_one_slot_twice() {
    let dir = TempDir::new("random");
    let mut s = signer_with(dir.path(), 0..EPOCHS);
    let mut rng = Rng(0x5167_4E52_0000_0002);
    // Every vote ever returned, by slot: a second, different one would be equivocation.
    let mut returned: HashMap<Slot, Vote> = HashMap::new();
    let mut high = slot(0, 0, VotePhase::PrePrepare);
    let (mut fresh, mut resent, mut refused, mut conflicting) = (0, 0, 0, 0);
    for step in 0..600 {
        if step % 100 == 99 {
            drop(s);
            s = reopen(&dir);
        }
        let recent: Vec<(Slot, BlockId)> = returned
            .iter()
            .filter(|(slot, _)| slot.height + 1 >= high.height)
            .map(|(slot, v)| (*slot, v.block_id))
            .collect();
        let (request, b) = if !recent.is_empty() && rng.below(4) == 0 {
            // A replay of a kept vote: a re-broadcast (same block) or a rebuilt one (another).
            let (slot, was) = recent[rng.below(recent.len() as u64) as usize];
            let other = if rng.below(2) == 0 {
                was
            } else {
                block(1 + rng.below(2) as u8)
            };
            (slot, other)
        } else {
            // Near the mark: one below (refused), the next height (fresh while the epochs last), or
            // the mark's height at its round or the next (fresh when past the mark, else refused).
            let last = EPOCHS * EPOCH_HEIGHTS - 1;
            let request = match rng.below(8) {
                0 => slot(
                    high.height.saturating_sub(1),
                    rng.below(4) as u32,
                    VotePhase::ALL[rng.below(3) as usize],
                ),
                1 => slot(
                    (high.height + 1).min(last),
                    0,
                    VotePhase::ALL[rng.below(3) as usize],
                ),
                _ => slot(
                    high.height,
                    high.round + rng.below(2) as u32,
                    VotePhase::ALL[rng.below(3) as usize],
                ),
            };
            let b = if rng.below(4) == 0 {
                BlockId::NIL
            } else {
                block(1 + rng.below(2) as u8)
            };
            (request, b)
        };
        match s.sign(request, b) {
            Ok(v) => {
                assert_eq!(
                    (v.height, v.round, v.phase, v.block_id),
                    (request.height, request.round, request.phase, b)
                );
                if let Some(earlier) = returned.get(&request) {
                    assert_eq!(
                        &v, earlier,
                        "step {step}: two different votes for {request:?}"
                    );
                    resent += 1;
                } else {
                    fresh += 1;
                }
                returned.insert(request, v);
                high = high.max(request);
            }
            Err(SignerError::Refused(why)) => {
                refused += 1;
                if matches!(why, SignRefusal::Conflicting { .. }) {
                    // Only a slot already answered can conflict, and with another block.
                    assert_ne!(returned[&request].block_id, b, "step {step}");
                    conflicting += 1;
                }
            }
            Err(other) => panic!("step {step}: {other}"),
        }
    }
    // Each kind of answer must have happened often, across the reopens, or the run says little.
    let counts =
        format!("fresh {fresh}, resent {resent}, refused {refused} ({conflicting} conflicting)");
    eprintln!("{counts}");
    assert!(
        fresh >= 150 && resent >= 60 && refused >= 100 && conflicting >= 30,
        "{counts}"
    );
}
