//! `Evidence` — proof that a validator misbehaved, checkable with the validator set alone.
//! **G6 · S1** ([ADR-0026](../../../../docs/adr/0026-g6-consensus-foundations.md) §5,
//! [plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D5).
//!
//! v1 has exactly one kind: **double-sign**, two valid votes by one validator for the same
//! `(height, round, phase)` with different `block_id`s, `nil` included. It is the one
//! misbehaviour that is unambiguous and needs no state to check: any node with the chain spec
//! verifies both signatures under the voter's key for that height, and is done. In v1, evidence
//! is detected, gossiped, persisted and exported; **no stake moves** (ADR-0026 §5).
//!
//! The consensus spec's "conflicting commit" condition is deliberately absent. Under Tendermint
//! an honest validator may precommit different blocks at the same height in different rounds,
//! after unlocking on a newer proof-of-lock; punishing that would punish the protocol.
//!
//! # What is checked where
//!
//! The **shape** is checked when evidence is built or decoded, by [`check_double_sign`]: same
//! voter, suite, height, round and phase; different blocks; the lower `block_id` first. Whether
//! both **signatures** verify under the voter's key is the validator set's step
//! (`hux-consensus`), as for a vote.
//!
//! # Layout — new at G6, pinned by a golden vector in `tests/consensus/`
//!
//! ```text
//! Evidence = kind: u8 (1 = DoubleSign; 0 never) ‖ first: Vote ‖ second: Vote
//!            (same voter, suite, height, round, phase; first.block_id < second.block_id)
//! ```
//!
//! The two votes are ordered by `block_id`, so one pair of votes has one encoding whichever was
//! seen first, and two nodes that detect the same double-sign gossip the same bytes.

use serde::{Deserialize, Serialize};

use super::{MAX_VOTE_LEN, ValidatorId, Vote, VotePhase};
use crate::codec::{Codec, CodecError, from_canonical, to_canonical};

/// The largest evidence encoding: the kind and two maximal votes.
pub const MAX_EVIDENCE_LEN: usize = 2 * MAX_VOTE_LEN + 16;

/// Proof of a validator's misbehaviour (consensus spec §5, as ADR-0026 §5 amends it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "EvidenceWire", try_from = "EvidenceWire")]
pub enum Evidence {
    /// Two votes by one validator for one `(height, round, phase)` and two blocks.
    DoubleSign(DoubleSign),
}

impl Evidence {
    /// The wire kind of [`Evidence::DoubleSign`].
    pub const KIND_DOUBLE_SIGN: u8 = 1;

    /// The validator the evidence accuses.
    pub fn offender(&self) -> ValidatorId {
        match self {
            Evidence::DoubleSign(d) => d.voter(),
        }
    }

    /// The height the misbehaviour happened at.
    pub fn height(&self) -> u64 {
        match self {
            Evidence::DoubleSign(d) => d.height(),
        }
    }
}

/// Two conflicting votes, in canonical order. Fields are private: a value exists only if
/// [`check_double_sign`] accepted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleSign {
    first: Vote,
    second: Vote,
}

/// Why two votes are not a double-sign. Each is a distinct refusal.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceFault {
    #[error("the votes are by two different validators")]
    DifferentVoters,
    #[error("the votes are under two different suites")]
    DifferentSuites,
    #[error("the votes are for two different (height, round, phase) slots")]
    DifferentSlots,
    #[error("the votes are for the same block: a repeat, not a conflict")]
    SameBlock,
    #[error("the votes are not in canonical order (lower block_id first)")]
    NotOrdered,
}

/// Every rule of a double-sign's shape, for votes already in the order they will be stored.
/// Shared by [`DoubleSign::new`] (after it orders them) and the decoder (which does not).
pub fn check_double_sign(first: &Vote, second: &Vote) -> Result<(), EvidenceFault> {
    if first.voter != second.voter {
        return Err(EvidenceFault::DifferentVoters);
    }
    if first.suite != second.suite {
        return Err(EvidenceFault::DifferentSuites);
    }
    if (first.height, first.round, first.phase) != (second.height, second.round, second.phase) {
        return Err(EvidenceFault::DifferentSlots);
    }
    if first.block_id == second.block_id {
        return Err(EvidenceFault::SameBlock);
    }
    if first.block_id > second.block_id {
        return Err(EvidenceFault::NotOrdered);
    }
    Ok(())
}

impl DoubleSign {
    /// Two conflicting votes, in either order: they are stored lower `block_id` first.
    pub fn new(a: Vote, b: Vote) -> Result<Self, EvidenceFault> {
        let (first, second) = if a.block_id <= b.block_id {
            (a, b)
        } else {
            (b, a)
        };
        check_double_sign(&first, &second)?;
        Ok(DoubleSign { first, second })
    }

    /// The two votes, lower `block_id` first.
    pub fn votes(&self) -> (&Vote, &Vote) {
        (&self.first, &self.second)
    }

    pub fn voter(&self) -> ValidatorId {
        self.first.voter
    }

    pub fn height(&self) -> u64 {
        self.first.height
    }

    pub fn round(&self) -> u32 {
        self.first.round
    }

    pub fn phase(&self) -> VotePhase {
        self.first.phase
    }
}

/// The explicit-kind form: kind codes are part of the layout, so adding a kind later cannot move
/// a byte of this one (data-model §1 rules 6 and 8).
#[derive(Clone, Serialize, Deserialize)]
struct EvidenceWire {
    kind: u8,
    first: Vote,
    second: Vote,
}

impl From<Evidence> for EvidenceWire {
    fn from(evidence: Evidence) -> Self {
        match evidence {
            Evidence::DoubleSign(DoubleSign { first, second }) => EvidenceWire {
                kind: Evidence::KIND_DOUBLE_SIGN,
                first,
                second,
            },
        }
    }
}

impl TryFrom<EvidenceWire> for Evidence {
    type Error = String;

    fn try_from(w: EvidenceWire) -> Result<Self, String> {
        match w.kind {
            Evidence::KIND_DOUBLE_SIGN => {
                check_double_sign(&w.first, &w.second).map_err(|fault| fault.to_string())?;
                Ok(Evidence::DoubleSign(DoubleSign {
                    first: w.first,
                    second: w.second,
                }))
            }
            kind => Err(format!("unknown evidence kind {kind}")),
        }
    }
}

impl Codec for Evidence {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_EVIDENCE_LEN)
    }
}
