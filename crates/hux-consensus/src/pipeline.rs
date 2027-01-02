//! The message pipeline — **G6 · S5**
//! ([plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D10, D24; **G6-T4**).
//!
//! Every consensus message a node receives passes through [`Pipeline::check`] before the core
//! sees it: bytes in, a [`Checked`] message or a named [`Refusal`] out. The steps run in D10's
//! order, cheapest first, and each refuses by its own name, so G6-T4 can test them one by one:
//!
//! | Step | Refusal |
//! |---|---|
//! | 1–2 · canonical, bounded decode; a `QuorumCert` suite | [`Refusal::Undecodable`] (the decoder itself refuses another role, so a relabelled role never decodes) |
//! | — · a message seen before | [`Refusal::Duplicate`], before any signature work |
//! | 3 · the voter is in the set | [`Refusal::NotMember`] |
//! | 4 · the height is not below the node's window, `current − 1 ..= current + 1` | [`Refusal::OutsideWindow`] |
//! | 5 · the voter registered a key for the height's epoch | [`Refusal::NoKeyForEpoch`] |
//! | — · the vote's suite is the one it registered | [`Refusal::WrongSuite`] |
//! | 6 · the signature verifies under that key, the vote's own phase and the network | [`Refusal::BadSignature`] |
//! | 7 · an envelope: the round's leader, a fresh block built by its signer, the proof-of-lock | [`Refusal::NotLeader`], [`Refusal::WrongProposer`], [`Refusal::Proposal`] |
//! | 8 · the height is not above the window | [`Refusal::Ahead`], naming the signer |
//!
//! A `PrePrepare` travels only inside an envelope ([`Refusal::LoneProposal`]), and a lone
//! `PrePrepare` for `nil` is refused at the envelope's decode. Evidence is checked by its two
//! signatures, at any height up to `current + 1` ([`Refusal::Evidence`]); above it, it is
//! [`Refusal::OutsideWindow`], unverified.
//!
//! # Evidence already held
//!
//! Evidence is wanted once for each slot, and at most [`EVIDENCE_CAP`](crate::EVIDENCE_CAP) times
//! against one validator (G7 · S14, D32). A second piece for a slot is a [`Refusal::Duplicate`]
//! whichever two blocks it names, and one more against a validator at the cap is
//! [`Refusal::EnoughEvidence`]; both before any signature work. Unlike other messages, held slots
//! are not forgotten as the height moves: evidence about a past height can come at any time. The
//! node gives the pipeline what its store holds, at start, and what it finds itself
//! ([`Pipeline::hold_evidence`]), so one count covers every way evidence reaches the store.
//!
//! # Above the window
//!
//! A vote or proposal above the window is no use to the core, but it is how a node learns that it
//! is behind, and a node that acts on it stops to sync. So it goes through every check before it
//! is refused, and [`Refusal::Ahead`] means a validator really signed it (G7 · S14, D30). It is
//! not remembered: remembered, its copy would be a duplicate once the node reached its height
//! (D38's loss again). So a copy is verified each time it comes, as any message of the current
//! height is the first time: one signature for a vote, and its certificate too for a proposal
//! that carries one.
//!
//! # Duplicates and conflicts
//!
//! The pipeline remembers what it let through, by content, and drops a second copy before any
//! signature work: re-gossip costs a lookup, not an ML-DSA verification. A **conflicting** vote
//! (same voter and slot, another block) is not a duplicate: it is verified and passed on, so the
//! core reports the pair as evidence (D5) and counts both (D30). The memory forgets heights below
//! `current − 1` and is emptied if it ever holds [`SEEN_CAP`] entries, which costs only
//! re-verification.
//!
//! A message let through but then **not kept** downstream must be forgotten, or no copy of it
//! could ever arrive again: the core's keeper drops a vote at a lower future round than its
//! voter's highest (the keeper's bound), and the node drops a message for the next height when its
//! buffer is full. Such a vote can be the one a round needs, and its voter's re-broadcasts would
//! all be refused here as duplicates (plan D38, found by the soak on the CI matrix: two honest
//! validators held at a round for good, the third a round ahead). [`Pipeline::memory`] names what
//! the pipeline remembers of a checked message, and [`Pipeline::forget`] drops it, so a later copy
//! is verified and offered again. That costs a Byzantine voter's replayed message one
//! verification, as any new message of its costs. The keeper's other drop is the same loss
//! later: a voter's future-round messages, kept, are let go when its higher future round arrives;
//! the core reports them ([`crate::Output::Dropped`], plan D41) and the node forgets them here.

use std::{collections::BTreeSet, sync::Arc};

use hux_types::{
    codec::{Codec, CodecError},
    consensus::{
        BlockHeader, BlockId, ConsensusMessage, Evidence, EvidenceSlot, ProposalEnvelope,
        ValidatorId, Vote, VotePhase,
    },
};

use crate::{
    evidence::{Docket, Need},
    qc::{
        EvidenceRefusal, ProposalRefusal, VerifiedEvidence, VerifiedProposal, VerifiedVote,
        VoteRefusal, verify_evidence, verify_proposal, verify_vote,
    },
    set::ValidatorSet,
};

/// The most messages the duplicate memory holds before it is emptied.
pub const SEEN_CAP: usize = 100_000;

/// Why a message does not reach the core: D10's steps, each by name.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("not a canonical, bounded consensus message with a QuorumCert suite: {0}")]
    Undecodable(CodecError),
    #[error("a message already let through")]
    Duplicate,
    #[error("{0:?} is not in the validator set")]
    NotMember(ValidatorId),
    /// Below the window; or evidence above it. Nothing was verified.
    #[error("height {height} is outside the window around {current}")]
    OutsideWindow { height: u64, current: u64 },
    /// A vote or proposal above the window that passed every other step: `voter` did sign it.
    #[error("{voter:?} signed at height {height}, above the window around {current}")]
    Ahead {
        voter: ValidatorId,
        height: u64,
        current: u64,
    },
    #[error("{voter:?} registered no key for epoch {epoch}")]
    NoKeyForEpoch { voter: ValidatorId, epoch: u64 },
    #[error("{voter:?}'s vote is under a suite it did not register")]
    WrongSuite { voter: ValidatorId },
    #[error(
        "{voter:?}'s signature does not verify under its key, the vote's phase and the network"
    )]
    BadSignature { voter: ValidatorId },
    #[error("a PrePrepare travels only in a proposal envelope")]
    LoneProposal,
    #[error("round {round}'s leader is {leader:?}, not {signer:?}")]
    NotLeader {
        round: u32,
        signer: ValidatorId,
        leader: ValidatorId,
    },
    #[error("a fresh block must be built by the leader that proposes it, not {proposer:?}")]
    WrongProposer { proposer: ValidatorId },
    #[error("the proposal: {0}")]
    Proposal(ProposalRefusal),
    #[error("the evidence: {0}")]
    Evidence(EvidenceRefusal),
    /// As much evidence against `offender` is held as is wanted ([`crate::EVIDENCE_CAP`]).
    /// Nothing was verified, and it is no fault of whoever sent it: another node may hold less.
    #[error("enough evidence against {offender:?} is held")]
    EnoughEvidence { offender: ValidatorId },
}

/// A message that passed every step, ready for the core (or, for evidence, for the node's store).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Checked {
    /// A proposal, and the header of the block it proposes (its id is the proposal's block).
    Proposal {
        proposal: VerifiedProposal,
        header: BlockHeader,
    },
    Vote(VerifiedVote),
    Evidence(VerifiedEvidence),
}

/// What the duplicate memory remembers of a message: its height, then everything that makes it
/// the same message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Seen {
    Vote {
        height: u64,
        round: u32,
        phase: u8,
        voter: ValidatorId,
        block: BlockId,
    },
    Proposal {
        height: u64,
        round: u32,
        block: BlockId,
        valid_round: Option<u32>,
    },
}

impl Seen {
    fn height(&self) -> u64 {
        match self {
            Seen::Vote { height, .. } | Seen::Proposal { height, .. } => *height,
        }
    }

    fn vote(v: &Vote) -> Self {
        Seen::Vote {
            height: v.height,
            round: v.round,
            phase: u8::from(v.phase),
            voter: v.voter,
            block: v.block_id,
        }
    }
}

/// What the pipeline remembers of a message it let through: give it back to
/// [`Pipeline::forget`] when the message was not kept downstream (D38), or was kept and later
/// let go (D41, [`crate::Output::Dropped`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Memory(Remembered);

/// Where a message is remembered: with the messages of its height, or, for evidence, by its slot
/// for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Remembered {
    Message(Seen),
    Evidence(EvidenceSlot),
}

impl Memory {
    /// What [`Pipeline::check`] remembered of this prevote or precommit.
    pub(crate) fn of_vote(vote: &VerifiedVote) -> Self {
        Memory(Remembered::Message(Seen::vote(vote.vote())))
    }

    /// What [`Pipeline::check`] remembered of this proposal.
    pub(crate) fn of_proposal(proposal: &VerifiedProposal) -> Self {
        Memory(Remembered::Message(Seen::Proposal {
            height: proposal.height(),
            round: proposal.round(),
            block: proposal.block_id(),
            valid_round: proposal.valid_round(),
        }))
    }
}

/// D10's pipeline for one validator set. See the module documentation.
#[derive(Debug)]
pub struct Pipeline {
    set: Arc<ValidatorSet>,
    seen: BTreeSet<Seen>,
    /// The evidence held (D32).
    evidence: Docket,
}

impl Pipeline {
    pub fn new(set: Arc<ValidatorSet>) -> Self {
        Pipeline {
            set,
            seen: BTreeSet::new(),
            evidence: Docket::default(),
        }
    }

    /// Checks a message received while the node is at height `current`.
    pub fn check(&mut self, current: u64, bytes: &[u8]) -> Result<Checked, Refusal> {
        self.forget_below(current.saturating_sub(1));
        let message = ConsensusMessage::decode(bytes).map_err(Refusal::Undecodable)?;
        let (seen, checked) = match message {
            ConsensusMessage::Vote(vote) => {
                let seen = Seen::vote(&vote);
                self.fresh(&seen)?;
                (seen, Checked::Vote(self.vote(current, vote)?))
            }
            ConsensusMessage::Proposal(envelope) => {
                let p = envelope.pre_prepare();
                let seen = Seen::Proposal {
                    height: p.height,
                    round: p.round,
                    block: p.block_id,
                    valid_round: envelope.valid_round(),
                };
                self.fresh(&seen)?;
                (seen, self.proposal(current, envelope)?)
            }
            ConsensusMessage::Evidence(evidence) => {
                let checked = self.evidence(current, evidence)?;
                self.evidence.hold(checked.evidence().slot());
                return Ok(Checked::Evidence(checked));
            }
        };
        if self.seen.len() >= SEEN_CAP {
            self.seen.clear();
        }
        self.seen.insert(seen);
        Ok(checked)
    }

    /// What the pipeline remembers of `message`, as [`Self::check`] remembered it.
    pub fn memory(message: &Checked) -> Memory {
        match message {
            Checked::Vote(vote) => Memory::of_vote(vote),
            Checked::Proposal { proposal, .. } => Memory::of_proposal(proposal),
            Checked::Evidence(evidence) => Memory(Remembered::Evidence(evidence.evidence().slot())),
        }
    }

    /// Forgets a message it let through, so a later copy is checked again instead of refused as
    /// a duplicate: for a message the node did not keep (D38), or kept and then let go (D41).
    pub fn forget(&mut self, memory: Memory) {
        match memory.0 {
            Remembered::Message(seen) => {
                self.seen.remove(&seen);
            }
            Remembered::Evidence(slot) => self.evidence.forget(&slot),
        }
    }

    /// Counts evidence that did not come through [`Self::check`]: what the node's store holds,
    /// when it starts, and what the node found itself. Returns whether it is wanted, so to be
    /// kept and passed on: not if its slot is held, or enough against its offender is (D32).
    pub fn hold_evidence(&mut self, evidence: &Evidence) -> bool {
        self.evidence.hold(evidence.slot())
    }

    /// Forgets messages below `height`: the window has moved past them.
    fn forget_below(&mut self, height: u64) {
        self.seen.retain(|s| s.height() >= height);
    }

    fn fresh(&self, seen: &Seen) -> Result<(), Refusal> {
        if self.seen.contains(seen) {
            return Err(Refusal::Duplicate);
        }
        Ok(())
    }

    /// Steps 3–4 for a voter at a height, which is its sender's word until its signature has
    /// verified: nothing may be added to it.
    fn member_not_below(
        &self,
        current: u64,
        voter: ValidatorId,
        height: u64,
    ) -> Result<(), Refusal> {
        if !self.set.contains(&voter) {
            return Err(Refusal::NotMember(voter));
        }
        if height < current.saturating_sub(1) {
            return Err(Refusal::OutsideWindow { height, current });
        }
        Ok(())
    }

    /// Step 8, for a message whose every signature has verified.
    fn not_ahead(current: u64, voter: ValidatorId, height: u64) -> Result<(), Refusal> {
        if height > current.saturating_add(1) {
            return Err(Refusal::Ahead {
                voter,
                height,
                current,
            });
        }
        Ok(())
    }

    fn vote(&self, current: u64, vote: Vote) -> Result<VerifiedVote, Refusal> {
        if vote.phase == VotePhase::PrePrepare {
            return Err(Refusal::LoneProposal);
        }
        let (voter, height) = (vote.voter, vote.height);
        self.member_not_below(current, voter, height)?;
        let vote = verify_vote(&self.set, vote).map_err(signature_refusal)?;
        Self::not_ahead(current, voter, height)?;
        Ok(vote)
    }

    fn proposal(&self, current: u64, envelope: ProposalEnvelope) -> Result<Checked, Refusal> {
        let (pre_prepare, valid_round, proof, header) = envelope.into_parts();
        let (signer, height, round) = (pre_prepare.voter, pre_prepare.height, pre_prepare.round);
        self.member_not_below(current, signer, height)?;
        // D1: a fresh block is built by the leader that proposes it; a re-proposed one keeps the
        // header an earlier round's leader built.
        if valid_round.is_none() && header.proposer != signer {
            return Err(Refusal::WrongProposer {
                proposer: header.proposer,
            });
        }
        let proposal =
            verify_proposal(&self.set, pre_prepare, valid_round, proof).map_err(|refusal| {
                match refusal {
                    ProposalRefusal::NotLeader {
                        round,
                        signer,
                        leader,
                    } => Refusal::NotLeader {
                        round,
                        signer,
                        leader,
                    },
                    // The leader's own signature fails by the same names a vote's does.
                    ProposalRefusal::Signature(vote) => signature_refusal(vote),
                    other => Refusal::Proposal(other),
                }
            })?;
        debug_assert_eq!((proposal.height(), proposal.round()), (height, round));
        Self::not_ahead(current, signer, height)?;
        Ok(Checked::Proposal { proposal, header })
    }

    fn evidence(&self, current: u64, evidence: Evidence) -> Result<VerifiedEvidence, Refusal> {
        let offender = evidence.offender();
        if !self.set.contains(&offender) {
            return Err(Refusal::NotMember(offender));
        }
        if evidence.height() > current + 1 {
            return Err(Refusal::OutsideWindow {
                height: evidence.height(),
                current,
            });
        }
        // Before the signatures: what is not wanted costs no more than its decode.
        match self.evidence.need(&evidence.slot()) {
            Need::Wanted => {}
            Need::Held => return Err(Refusal::Duplicate),
            Need::Enough => return Err(Refusal::EnoughEvidence { offender }),
        }
        verify_evidence(&self.set, evidence).map_err(Refusal::Evidence)
    }
}

/// Steps 5–6 (and a vote's protocol rule), by their pipeline names.
fn signature_refusal(refusal: VoteRefusal) -> Refusal {
    match refusal {
        VoteRefusal::NotMember(voter) => Refusal::NotMember(voter),
        VoteRefusal::NoKeyForEpoch { voter, epoch } => Refusal::NoKeyForEpoch { voter, epoch },
        VoteRefusal::WrongSuite { voter } => Refusal::WrongSuite { voter },
        VoteRefusal::BadSignature { voter } => Refusal::BadSignature { voter },
        // A lone PrePrepare is refused before this, and an envelope's nil is refused at decode.
        VoteRefusal::NilProposal => Refusal::LoneProposal,
    }
}
