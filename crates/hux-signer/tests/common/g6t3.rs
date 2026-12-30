//! G6-T3's checks, shared (G6 · S2; moved here at G7 · S7 so the signer **process** is held to
//! them too): everything a parent knows was signed on a log, its check of a log after a kill,
//! and the request stream a signing child makes near the high-water mark.
//!
//! `tests/crash.rs` kills a process signing through [`hux_signer::LocalSigner`];
//! `tests/process.rs` kills the `hux-signer` binary, and the node talking to it. Both fold what
//! was acknowledged into one [`Known`] and call [`Known::check`] on the log the kill left.

use std::{collections::HashMap, fs, path::Path};

use hux_signer::{LocalSigner, SignRefusal, SignerError, Slot, VoteSigner};
use hux_types::{
    codec::Codec,
    consensus::{BlockId, ValidatorRegistration, Vote, VotePhase},
};

use super::{EPOCH_HEIGHTS, EPOCHS, NET, Rng};

/// The last registered height.
pub const LAST: u64 = EPOCHS * EPOCH_HEIGHTS - 1;

/// Everything the parent knows was signed on the current log.
#[derive(Default)]
pub struct Known {
    /// Every vote ever returned or found stored, by slot.
    pub votes: HashMap<Slot, Vote>,
    /// The highest slot among them.
    pub high: Option<Slot>,
}

impl Known {
    /// Folds in a run's acknowledged votes, then reopens the log and checks G6-T3's properties.
    /// Returns whether the log held a vote that was never acknowledged (the one in flight).
    pub fn check(&mut self, log: &Path, acknowledged: &[Vote], rng: &mut Rng) -> bool {
        // 2 · across runs, one slot has one vote.
        for vote in acknowledged {
            self.learn(vote.clone(), "acknowledged");
        }
        if !log.exists() {
            // Killed while creating: the rename had not happened, so nothing was signed.
            assert!(self.votes.is_empty(), "the log vanished with votes signed");
            return false;
        }
        // 1 · it opens, which re-verifies the kept votes.
        let mut signer = LocalSigner::open(log, NET, stored_registration(log))
            .expect("the log did not reopen after a kill");

        // 3, 4 · the mark covers every acknowledged vote, and at most one more is stored.
        let mark = signer.high_water();
        assert!(
            mark >= self.high,
            "the mark {mark:?} is below {:?}",
            self.high
        );
        let mut kept = Vec::new();
        if let Some(mark) = mark {
            for height in mark.height.saturating_sub(1)..=mark.height {
                kept.extend(signer.signed_at(height).unwrap());
            }
        }
        let mut unacknowledged = Vec::new();
        for vote in &kept {
            let slot = Slot::new(vote.height, vote.round, vote.phase);
            match self.votes.get(&slot) {
                Some(earlier) => assert_eq!(vote, earlier, "the log changed the vote for {slot:?}"),
                None => unacknowledged.push(slot),
            }
        }
        assert!(
            unacknowledged.len() <= 1 && unacknowledged.iter().all(|s| Some(*s) == mark),
            "votes stored but never acknowledged: {unacknowledged:?} (mark {mark:?}, last \
             acknowledged {:?})",
            self.high
        );
        let landed = !unacknowledged.is_empty();
        for vote in kept {
            self.learn(vote, "stored");
        }
        for (slot, vote) in &self.votes {
            let stored = signer.signed_at(slot.height).unwrap();
            if mark.is_some_and(|m| slot.height + 1 >= m.height) {
                assert!(
                    stored.contains(vote),
                    "the acknowledged vote at {slot:?} was lost"
                );
            } else {
                assert!(
                    stored.is_empty(),
                    "height {} was not pruned from the log",
                    slot.height
                );
            }
        }

        // 5 · each epoch's count is exactly the votes signed in it.
        for epoch in 0..EPOCHS {
            let signed = self
                .votes
                .keys()
                .filter(|s| s.height / EPOCH_HEIGHTS == epoch);
            assert_eq!(
                signer.signatures(epoch),
                signed.count() as u64,
                "epoch {epoch}'s count is wrong after the kill"
            );
        }

        // 6 · no slot ever signed takes another block; the mark's own vote comes back as stored.
        for (slot, vote) in &self.votes {
            let other = BlockId([vote.block_id.0[0].wrapping_add(1 + rng.below(200) as u8); 32]);
            match signer.sign(*slot, other) {
                Err(SignerError::Refused(
                    SignRefusal::Conflicting { .. } | SignRefusal::NotAdvancing { .. },
                )) => {}
                other => panic!("a second block at {slot:?} was not refused: {other:?}"),
            }
        }
        if let Some(mark) = mark {
            let stored = self.votes[&mark].clone();
            assert!(matches!(
                signer.sign(mark, BlockId([0xEE; 32])),
                Err(SignerError::Refused(SignRefusal::Conflicting { .. }))
            ));
            assert_eq!(signer.sign(mark, stored.block_id).unwrap(), stored);
        }
        landed
    }

    /// Records `vote`, failing if its slot already has a different one.
    pub fn learn(&mut self, vote: Vote, how: &str) {
        let slot = Slot::new(vote.height, vote.round, vote.phase);
        if let Some(earlier) = self.votes.get(&slot) {
            assert_eq!(&vote, earlier, "equivocation at {slot:?} ({how})");
        }
        self.high = self.high.max(Some(slot));
        self.votes.insert(slot, vote);
    }
}

/// The registration the parent wrote for the children.
pub fn stored_registration(log: &Path) -> ValidatorRegistration {
    let bytes = fs::read(log.with_file_name("registration.bin")).unwrap();
    ValidatorRegistration::decode(&bytes).unwrap()
}

/// A slot near `mark`: mostly at its height, at its round or the next; sometimes the next height;
/// sometimes one height below, which is refused.
pub fn near(mark: Option<Slot>, rng: &mut Rng) -> Slot {
    let mark = mark.unwrap_or(Slot::new(0, 0, VotePhase::PrePrepare));
    let phase = VotePhase::ALL[rng.below(3) as usize];
    match rng.below(8) {
        0 => Slot::new(mark.height.saturating_sub(1), rng.below(4) as u32, phase),
        1 => Slot::new((mark.height + 1).min(LAST), 0, phase),
        _ => Slot::new(mark.height, mark.round + rng.below(2) as u32, phase),
    }
}

/// Nil a quarter of the time, else one of three blocks.
pub fn any_block(rng: &mut Rng) -> BlockId {
    match rng.below(4) {
        0 => BlockId::NIL,
        b => BlockId([b as u8; 32]),
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes `text` spells, or `None` if it is not whole hex (a line the kill cut short).
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}
