//! Double-sign detection — **G6 · S3** ([ADR-0026](../../../../docs/adr/0026-g6-consensus-foundations.md)
//! §5; [plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D5, D22).
//!
//! Two verified votes from one validator for one `(height, round, phase)` with different blocks
//! (`nil` included) convict it. The keeper keeps the first and the first conflicting one, and
//! counts each for the block it names (plan D30); this module turns the pair into
//! [`Evidence::DoubleSign`], **once** per slot, so a validator that keeps
//! equivocating at one slot produces one piece of evidence, not one per message.
//!
//! Both votes already passed verification, so the evidence verifies with the set alone
//! ([`crate::qc::verify_evidence`]) wherever it is sent.

use std::collections::BTreeSet;

use hux_types::consensus::{DoubleSign, Evidence, ValidatorId};

use crate::qc::VerifiedVote;

/// Remembers which slots have been reported, so each is reported once.
#[derive(Debug, Default)]
pub(crate) struct Detector {
    reported: BTreeSet<(ValidatorId, u32, u8)>,
}

impl Detector {
    /// The evidence that `kept` and `other` convict their voter, the first time this slot
    /// conflicts; `None` after that, or if the two do not conflict (a caller bug, as the keeper
    /// only calls this for one voter's different blocks at one slot).
    pub(crate) fn conflict(
        &mut self,
        kept: &VerifiedVote,
        other: &VerifiedVote,
    ) -> Option<Evidence> {
        let (a, b) = (kept.vote(), other.vote());
        let double = DoubleSign::new(a.clone(), b.clone()).ok()?;
        self.reported
            .insert((a.voter, a.round, u8::from(a.phase)))
            .then_some(Evidence::DoubleSign(double))
    }
}
