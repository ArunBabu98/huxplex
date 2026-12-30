//! The guard — what the signer answers, as a pure function (plan D21).
//!
//! [`Guard`] holds everything persisted that bears on a decision, and nothing else: the votes
//! signed in the last two heights (by slot), how many signatures each key epoch has made, and
//! which epochs' keys are imported. [`Guard::decide`] answers a request from that state alone;
//! [`Guard::record`] advances it after a signature has been made durable. Keeping the decision
//! pure means its safety can be tested by property over millions of random requests, apart from
//! the I/O that a crash can interrupt ([`crate::store`]).
//!
//! # The order of the answer (plan D21)
//!
//! | # | Condition | Answer |
//! |---|---|---|
//! | 1 | the slot was signed, for the same block | [`Decision::Resend`]: the stored vote |
//! | 2 | the slot was signed, for another block | [`SignRefusal::Conflicting`] |
//! | 3 | the slot is at or below the high-water mark | [`SignRefusal::NotAdvancing`] |
//! | 4 | the slot's epoch is past the last registered one | [`SignRefusal::PastLastEpoch`] |
//! | 5 | the epoch's key is not imported | [`SignRefusal::NoKey`] |
//! | 6 | the epoch's key has made [`SIGNATURE_CAP`] signatures | [`SignRefusal::CapReached`] |
//! | 7 | otherwise | [`Decision::Sign`] |
//!
//! Rules 1 and 2 come first so that a restarted node can re-broadcast what it signed (rule 1),
//! and a node that rebuilt a different proposal after a crash learns exactly why it may not
//! (rule 2), even though both slots are below the high-water mark.
//!
//! # Why the high-water mark is enough
//!
//! A slot is `(height, round, phase)`, ordered lexicographically with `PrePrepare < Prepare <
//! Commit`, which is the order Tendermint signs in within a round. Every new signature is for a
//! slot strictly above every earlier one, so no slot can be signed twice: the second request is
//! at or below the mark, and is answered by rules 1–3. That holds whatever is pruned, because the
//! mark is the newest vote, which is never pruned.

use std::collections::{BTreeMap, BTreeSet};

use hux_types::consensus::{BlockId, VotePhase};

/// The most signatures one vote key makes: ADR-0014's cadence, ADR-0026 §4 rule 4. The
/// 50,001st request under one key is refused, and the validator stops voting until the next
/// epoch's key takes over, rather than give an attacker more than ADR-0014 allows.
pub const SIGNATURE_CAP: u64 = 50_000;

/// A vote's position: `(height, round, phase)`, ordered as signed. Serializable so that a
/// refusal naming it crosses the signer's wire intact (G7 · S7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Slot {
    pub height: u64,
    pub round: u32,
    pub phase: VotePhase,
}

impl Slot {
    pub fn new(height: u64, round: u32, phase: VotePhase) -> Self {
        Slot {
            height,
            round,
            phase,
        }
    }

    /// The ordering key: the phase by its wire code, `PrePrepare (1) < Prepare (2) < Commit (3)`.
    fn key(&self) -> (u64, u32, u8) {
        (self.height, self.round, u8::from(self.phase))
    }
}

impl Ord for Slot {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for Slot {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Why the signer will not sign. Each is a distinct, named refusal, and crosses the signer's
/// wire as itself (G7 · S7).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, serde::Serialize, serde::Deserialize)]
pub enum SignRefusal {
    #[error("{slot:?} is already signed, for another block ({signed:?}): signing would equivocate")]
    Conflicting { slot: Slot, signed: BlockId },
    #[error("{requested:?} does not advance the high-water mark {high_water:?}")]
    NotAdvancing { requested: Slot, high_water: Slot },
    #[error("epoch {epoch} is past the last registered epoch ({registered} registered)")]
    PastLastEpoch { epoch: u64, registered: u64 },
    #[error("no key is imported for epoch {epoch}")]
    NoKey { epoch: u64 },
    #[error("epoch {epoch}'s key has made {SIGNATURE_CAP} signatures, its limit")]
    CapReached { epoch: u64 },
}

/// What to do about a request that is not refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The slot is signed for this block already: return the stored vote. No new signature.
    Resend,
    /// Sign, with the key of `epoch`, then [`Guard::record`] once the vote is durable.
    Sign { epoch: u64 },
}

/// What recording a signature removes from the log, for the store to delete in the same
/// transaction that adds the vote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recorded {
    /// Slots of heights now more than one below the newest: no longer kept.
    pub pruned: Vec<Slot>,
    /// Epochs before the newest vote's: their keys are retired, and their seeds deleted.
    pub retired: Vec<u64>,
}

/// The guard's state: everything persisted that a decision reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guard {
    epoch_heights: u64,
    registered: u64,
    signed: BTreeMap<Slot, BlockId>,
    counts: BTreeMap<u64, u64>,
    imported: BTreeSet<u64>,
}

impl Guard {
    /// A guard for a registration of `registered` epochs of `epoch_heights` heights each, over
    /// the state read back from the log.
    ///
    /// # Panics
    ///
    /// If `epoch_heights` is 0: a registration never has that (it is refused at decode).
    pub fn new(
        epoch_heights: u64,
        registered: u64,
        signed: BTreeMap<Slot, BlockId>,
        counts: BTreeMap<u64, u64>,
        imported: BTreeSet<u64>,
    ) -> Self {
        assert!(epoch_heights > 0, "an epoch is at least one height");
        Guard {
            epoch_heights,
            registered,
            signed,
            counts,
            imported,
        }
    }

    /// The newest slot signed: the high-water mark.
    pub fn high_water(&self) -> Option<Slot> {
        self.signed.keys().next_back().copied()
    }

    /// The key epoch of `height`.
    pub fn epoch(&self, height: u64) -> u64 {
        height / self.epoch_heights
    }

    /// The first epoch whose key may still sign: the high-water mark's. Every earlier key is
    /// retired, since no slot it could sign is above the mark.
    pub fn first_live_epoch(&self) -> u64 {
        self.high_water().map_or(0, |slot| self.epoch(slot.height))
    }

    /// Signatures made under `epoch`'s key.
    pub fn count(&self, epoch: u64) -> u64 {
        self.counts.get(&epoch).copied().unwrap_or(0)
    }

    /// Whether `epoch`'s key is imported.
    pub fn has_key(&self, epoch: u64) -> bool {
        self.imported.contains(&epoch)
    }

    /// The block signed at `slot`, if the slot is kept.
    pub fn signed(&self, slot: &Slot) -> Option<BlockId> {
        self.signed.get(slot).copied()
    }

    /// The kept slots at `height`, in order.
    pub fn slots_at(&self, height: u64) -> impl Iterator<Item = Slot> + '_ {
        self.signed
            .range(Slot::new(height, 0, VotePhase::PrePrepare)..)
            .take_while(move |(slot, _)| slot.height == height)
            .map(|(slot, _)| *slot)
    }

    /// The answer to "sign `block_id` in `slot`", in the order of the module documentation.
    pub fn decide(&self, slot: Slot, block_id: BlockId) -> Result<Decision, SignRefusal> {
        if let Some(signed) = self.signed.get(&slot) {
            return if *signed == block_id {
                Ok(Decision::Resend)
            } else {
                Err(SignRefusal::Conflicting {
                    slot,
                    signed: *signed,
                })
            };
        }
        if let Some(high_water) = self.high_water()
            && slot <= high_water
        {
            return Err(SignRefusal::NotAdvancing {
                requested: slot,
                high_water,
            });
        }
        let epoch = self.epoch(slot.height);
        if epoch >= self.registered {
            return Err(SignRefusal::PastLastEpoch {
                epoch,
                registered: self.registered,
            });
        }
        if !self.imported.contains(&epoch) {
            return Err(SignRefusal::NoKey { epoch });
        }
        if self.count(epoch) >= SIGNATURE_CAP {
            return Err(SignRefusal::CapReached { epoch });
        }
        Ok(Decision::Sign { epoch })
    }

    /// What recording a new signature at `slot` will prune and retire, without changing
    /// anything: the store writes these in the vote's transaction, then calls [`Self::record`].
    pub fn plan_record(&self, slot: Slot) -> Recorded {
        let keep_from = slot.height.saturating_sub(1);
        let epoch = self.epoch(slot.height);
        Recorded {
            pruned: self
                .signed
                .keys()
                .take_while(|s| s.height < keep_from)
                .copied()
                .collect(),
            retired: self.imported.range(..epoch).copied().collect(),
        }
    }

    /// Records a signature at `slot` for `block_id`, made with `epoch`'s key and **already
    /// durable**. Applies [`Self::plan_record`]'s pruning and retirement.
    ///
    /// # Panics
    ///
    /// If `slot` does not advance the high-water mark: [`Self::decide`] said `Sign`, so this would
    /// be a bug in the caller, and recording it would break the guard's one invariant.
    pub fn record(&mut self, slot: Slot, block_id: BlockId, epoch: u64) -> Recorded {
        assert!(
            self.high_water().is_none_or(|high| slot > high),
            "record called for a slot that does not advance the high-water mark"
        );
        let recorded = self.plan_record(slot);
        for pruned in &recorded.pruned {
            self.signed.remove(pruned);
        }
        for retired in &recorded.retired {
            self.imported.remove(retired);
        }
        self.signed.insert(slot, block_id);
        *self.counts.entry(epoch).or_insert(0) += 1;
        recorded
    }

    /// Records that `epoch`'s key is imported.
    pub fn import(&mut self, epoch: u64) {
        self.imported.insert(epoch);
    }
}
