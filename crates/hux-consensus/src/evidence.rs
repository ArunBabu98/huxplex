//! Double-sign detection, and how much evidence is enough — **G6 · S3**
//! ([ADR-0026](../../../../docs/adr/0026-g6-consensus-foundations.md)
//! §5; [plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D5, D22); the cap
//! added at **G7 · S14** ([plan](../../../../docs/18-implementation-plan/09-g7-devnet.md) D32).
//!
//! Two verified votes from one validator for one `(height, round, phase)` with different blocks
//! (`nil` included) convict it. The keeper keeps the first and the first conflicting one, and
//! counts each for the block it names (plan D30); this module turns the pair into
//! [`Evidence::DoubleSign`], **once** per slot, so a validator that keeps
//! equivocating at one slot produces one piece of evidence, not one per message.
//!
//! Both votes already passed verification, so the evidence verifies with the set alone
//! ([`crate::qc::verify_evidence`]) wherever it is sent.
//!
//! # Enough is enough (G7 D32)
//!
//! Slots are free to whoever signs for them: a faulty validator can sign two blocks at every
//! round of every height there has been, and make a new, valid piece of evidence against itself
//! from each. Every node would write each to disk, for good, and pass it on. One piece already
//! burns the whole bond and nothing more can be taken, so at most [`EVIDENCE_CAP`] pieces are
//! wanted against any one validator. [`Docket`] keeps the count, for the pipeline (what is taken
//! from the network or found here, over the store's life) and for the [`Detector`] (one height's).

use std::collections::{BTreeMap, BTreeSet};

use hux_types::consensus::{DoubleSign, Evidence, EvidenceSlot, ValidatorId};

use crate::qc::VerifiedVote;

/// The most pieces of evidence kept against one validator. One burns its bond; the rest are a
/// record of what else it did (each phase, a causal regression, more than one height), and a
/// spare should one slash be lost. At most `EVIDENCE_CAP × n` are kept and passed on in all.
pub const EVIDENCE_CAP: usize = 16;

/// Whether a piece of evidence is wanted, by its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Need {
    Wanted,
    /// One for this slot is held, whichever two blocks it names.
    Held,
    /// [`EVIDENCE_CAP`] pieces against this validator are held.
    Enough,
}

/// The slots evidence is held for, at most [`EVIDENCE_CAP`] for each offender.
#[derive(Debug, Default)]
pub(crate) struct Docket {
    held: BTreeMap<ValidatorId, BTreeSet<EvidenceSlot>>,
}

impl Docket {
    pub(crate) fn need(&self, slot: &EvidenceSlot) -> Need {
        match self.held.get(&slot.offender) {
            Some(held) if held.contains(slot) => Need::Held,
            Some(held) if held.len() >= EVIDENCE_CAP => Need::Enough,
            _ => Need::Wanted,
        }
    }

    /// Holds `slot` if it is wanted, and returns whether it was.
    pub(crate) fn hold(&mut self, slot: EvidenceSlot) -> bool {
        let wanted = self.need(&slot) == Need::Wanted;
        if wanted {
            self.held.entry(slot.offender).or_default().insert(slot);
        }
        wanted
    }

    pub(crate) fn forget(&mut self, slot: &EvidenceSlot) {
        if let Some(held) = self.held.get_mut(&slot.offender) {
            held.remove(slot);
        }
    }
}

/// Remembers which slots of one height have been reported, so each is reported once, and no
/// validator more than [`EVIDENCE_CAP`] times.
#[derive(Debug, Default)]
pub(crate) struct Detector {
    reported: Docket,
}

impl Detector {
    /// The evidence that `kept` and `other` convict their voter, the first time this slot
    /// conflicts; `None` after that, once the voter is at the cap, or if the two do not conflict
    /// (a caller bug, as the keeper only calls this for one voter's different blocks at one slot).
    pub(crate) fn conflict(
        &mut self,
        kept: &VerifiedVote,
        other: &VerifiedVote,
    ) -> Option<Evidence> {
        let double = DoubleSign::new(kept.vote().clone(), other.vote().clone()).ok()?;
        let evidence = Evidence::DoubleSign(double);
        self.reported.hold(evidence.slot()).then_some(evidence)
    }
}
