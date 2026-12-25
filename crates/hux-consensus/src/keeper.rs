//! The vote keeper — **G6 · S3** ([plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D22): every verified message of one height, by round, and the tallies Algorithm 1's rules ask
//! for.
//!
//! # What is kept
//!
//! Per round: the leader's proposal, and each voter's **first** prevote and precommit. A second
//! message from one voter for one `(round, phase)` is a duplicate when it names the same block and
//! a conflict when it does not: a conflict is not counted, and is reported once as evidence
//! ([`crate::evidence`]). A proposal seen again with a proof-of-lock where the first copy had none
//! replaces it: `vr` is outside the signed bytes, so a relayer may have stripped it.
//!
//! # The bound
//!
//! Rounds up to the core's current round are kept whole: they only grow as fast as honest
//! validators time out. **Above** the current round, only each voter's **highest** round is kept;
//! a message at a lower future round is dropped as stale, and one at a higher round replaces the
//! voter's older future messages. A Byzantine validator therefore holds at most one future
//! round's worth of messages, however many rounds it signs.
//!
//! # The round skip (line 55)
//!
//! Algorithm 1 skips to round `r > round_p` on `f + 1` messages of round `r`. With one future
//! round kept per voter, [`Keeper::skip_target`] skips to the `(f + 1)`-th highest round among the
//! voters seen above the current one. At least `f + 1` voters are at that round or beyond, so at
//! least one honest validator has reached it, which is the guarantee line 55 gives; whenever
//! `f + 1` messages share a round `r`, the target is `r` or higher.

use std::collections::BTreeMap;

use hux_types::consensus::{BlockId, Evidence, QuorumCertificate, ValidatorId, VotePhase};

use crate::{
    evidence::Detector,
    qc::{VerifiedProposal, VerifiedVote},
};

/// What adding a message did.
#[derive(Debug)]
pub(crate) enum Added {
    /// Kept and counted.
    New,
    /// A proposal seen again with the proof-of-lock its first copy lacked: replaced.
    Upgraded,
    /// The voter's message for this slot, seen before.
    Duplicate,
    /// Below the voter's highest future round: dropped (the module's bound).
    Stale,
    /// A second, different message for one slot: not counted. The evidence, the first time
    /// (boxed: two signed votes would make every `Added` that large).
    Conflict(Option<Box<Evidence>>),
}

/// One round's messages.
#[derive(Debug, Default)]
struct RoundVotes {
    proposal: Option<VerifiedProposal>,
    prevotes: BTreeMap<ValidatorId, VerifiedVote>,
    precommits: BTreeMap<ValidatorId, VerifiedVote>,
}

impl RoundVotes {
    fn votes(&self, phase: VotePhase) -> &BTreeMap<ValidatorId, VerifiedVote> {
        match phase {
            VotePhase::Commit => &self.precommits,
            _ => &self.prevotes,
        }
    }

    fn votes_mut(&mut self, phase: VotePhase) -> &mut BTreeMap<ValidatorId, VerifiedVote> {
        match phase {
            VotePhase::Commit => &mut self.precommits,
            _ => &mut self.prevotes,
        }
    }

    fn is_empty(&self) -> bool {
        self.proposal.is_none() && self.prevotes.is_empty() && self.precommits.is_empty()
    }
}

/// Every kept message of one height.
#[derive(Debug)]
pub(crate) struct Keeper {
    quorum: usize,
    max_faulty: usize,
    /// The core's round: rounds up to it are kept whole.
    current: u32,
    rounds: BTreeMap<u32, RoundVotes>,
    /// Each voter's highest round above `current` among the messages kept.
    ahead: BTreeMap<ValidatorId, u32>,
    detector: Detector,
}

impl Keeper {
    pub(crate) fn new(quorum: usize, max_faulty: usize) -> Self {
        Keeper {
            quorum,
            max_faulty,
            current: 0,
            rounds: BTreeMap::new(),
            ahead: BTreeMap::new(),
            detector: Detector::default(),
        }
    }

    /// The core moved to `round`: voters at or below it are no longer ahead, and their messages
    /// are kept whole from now on.
    pub(crate) fn set_current(&mut self, round: u32) {
        self.current = round;
        self.ahead.retain(|_, ahead| *ahead > round);
    }

    /// Adds a counted vote: a prevote or a precommit. (A proposal goes through
    /// [`Self::add_proposal`].)
    pub(crate) fn add_vote(&mut self, vote: VerifiedVote) -> Added {
        let (voter, round, phase) = (vote.vote().voter, vote.vote().round, vote.vote().phase);
        debug_assert_ne!(
            phase,
            VotePhase::PrePrepare,
            "a proposal is not a counted vote"
        );
        if !self.admit(voter, round) {
            return Added::Stale;
        }
        let votes = self.rounds.entry(round).or_default().votes_mut(phase);
        match votes.get(&voter) {
            Some(kept) if kept.vote().block_id == vote.vote().block_id => Added::Duplicate,
            Some(kept) => Added::Conflict(self.detector.conflict(kept, &vote).map(Box::new)),
            None => {
                votes.insert(voter, vote);
                Added::New
            }
        }
    }

    /// Adds the leader's proposal for its round.
    pub(crate) fn add_proposal(&mut self, proposal: VerifiedProposal) -> Added {
        let (leader, round) = (proposal.proposer(), proposal.round());
        if !self.admit(leader, round) {
            return Added::Stale;
        }
        let slot = &mut self.rounds.entry(round).or_default().proposal;
        match slot {
            Some(kept) if kept.block_id() == proposal.block_id() => {
                if kept.proof().is_none() && proposal.proof().is_some() {
                    *slot = Some(proposal);
                    Added::Upgraded
                } else {
                    Added::Duplicate
                }
            }
            Some(kept) => Added::Conflict(
                self.detector
                    .conflict(kept.verified_vote(), proposal.verified_vote())
                    .map(Box::new),
            ),
            None => {
                *slot = Some(proposal);
                Added::New
            }
        }
    }

    /// The module's bound: whether a message of `voter` at `round` is kept. A higher future round
    /// than the voter's last replaces that round's messages.
    fn admit(&mut self, voter: ValidatorId, round: u32) -> bool {
        if round <= self.current {
            return true;
        }
        match self.ahead.get(&voter).copied() {
            Some(highest) if round < highest => false,
            Some(highest) if round == highest => true,
            Some(highest) => {
                self.forget(voter, highest);
                self.ahead.insert(voter, round);
                true
            }
            None => {
                self.ahead.insert(voter, round);
                true
            }
        }
    }

    /// Drops every message of `voter` at `round`.
    fn forget(&mut self, voter: ValidatorId, round: u32) {
        if let Some(votes) = self.rounds.get_mut(&round) {
            votes.prevotes.remove(&voter);
            votes.precommits.remove(&voter);
            if votes
                .proposal
                .as_ref()
                .is_some_and(|p| p.proposer() == voter)
            {
                votes.proposal = None;
            }
            if votes.is_empty() {
                self.rounds.remove(&round);
            }
        }
    }

    /// The leader's proposal at `round`, if one was kept.
    pub(crate) fn proposal(&self, round: u32) -> Option<&VerifiedProposal> {
        self.rounds.get(&round)?.proposal.as_ref()
    }

    /// Every kept proposal, by round.
    pub(crate) fn proposals(&self) -> impl Iterator<Item = (u32, &VerifiedProposal)> {
        self.rounds
            .iter()
            .filter_map(|(round, votes)| Some((*round, votes.proposal.as_ref()?)))
    }

    /// Distinct voters whose `phase` vote at `round` is for `block_id` (`nil` included).
    pub(crate) fn count(&self, round: u32, phase: VotePhase, block_id: BlockId) -> usize {
        self.rounds.get(&round).map_or(0, |votes| {
            votes
                .votes(phase)
                .values()
                .filter(|v| v.vote().block_id == block_id)
                .count()
        })
    }

    /// Distinct voters with any `phase` vote at `round`: Algorithm 1's `⟨…, ∗⟩`.
    pub(crate) fn count_any(&self, round: u32, phase: VotePhase) -> usize {
        self.rounds
            .get(&round)
            .map_or(0, |votes| votes.votes(phase).len())
    }

    /// The certificate of a quorum of `phase` votes for `block_id` at `round`, if there is one:
    /// every kept vote for it, so at least a quorum. `None` below a quorum.
    pub(crate) fn certificate(
        &self,
        round: u32,
        phase: VotePhase,
        block_id: BlockId,
    ) -> Option<QuorumCertificate> {
        let votes: Vec<_> = self
            .rounds
            .get(&round)?
            .votes(phase)
            .values()
            .filter(|v| v.vote().block_id == block_id)
            .map(|v| v.vote().clone())
            .collect();
        if votes.len() < self.quorum {
            return None;
        }
        // Verified votes of one set, one suite (the core checks the set votes under one suite),
        // one height, round, phase and block, distinct voters: assembly cannot fail.
        QuorumCertificate::from_votes(&votes).ok()
    }

    /// Line 55's target: the `(f + 1)`-th highest round among voters seen above the current
    /// round, if at least `f + 1` are. Always above the current round.
    pub(crate) fn skip_target(&self) -> Option<u32> {
        let mut ahead: Vec<u32> = self.ahead.values().copied().collect();
        if ahead.len() <= self.max_faulty {
            return None;
        }
        ahead.sort_unstable_by(|a, b| b.cmp(a));
        Some(ahead[self.max_faulty])
    }
}
