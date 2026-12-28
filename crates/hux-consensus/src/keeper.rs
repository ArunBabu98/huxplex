//! The vote keeper — **G6 · S3** ([plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D22): every verified message of one height, by round, and the tallies Algorithm 1's rules ask
//! for.
//!
//! # What is kept
//!
//! Per round: the leader's proposal, and each voter's **first** prevote and precommit. A second
//! message from one voter for one `(round, phase)` is a duplicate when it names the same block and
//! a conflict when it does not. The **first conflict** at a slot is reported as evidence
//! ([`crate::evidence`]) and **kept and counted** for the block it names (plan D30); any later
//! one is dropped, so a voter holds at most two messages per slot. A proposal seen again with a
//! proof-of-lock where the first copy had none replaces it: `vr` is outside the signed bytes, so a
//! relayer may have stripped it.
//!
//! # Why a conflict is counted (D30)
//!
//! A two-faced validator can send one honest node a precommit for a block and the others a
//! precommit for `nil`. If the first node decides with it, the others, holding the `nil` first,
//! would never see that quorum, and with only one validator ahead nothing makes them catch up:
//! G6-T1 found exactly this stall. Counting the conflict is safe: two quorums of `2f + 1` in a set
//! of `3f + 1` share `f + 1` voters, at least one of them honest, and an honest validator never
//! votes twice in one slot, so no two conflicting quorums can form however equivocations are
//! counted. Likewise a leader's second proposal is kept, but only for Algorithm 1's decision
//! (line 49): the prevote and the polka (lines 22–36) follow the first proposal seen, as an honest
//! node's would.
//!
//! # The bound
//!
//! Rounds up to the core's current round are kept whole: they only grow as fast as honest
//! validators time out. **Above** the current round, only each voter's **highest** round is kept;
//! a message at a lower future round is dropped as stale, and one at a higher round replaces the
//! voter's older future messages. A Byzantine validator therefore holds at most one future
//! round's worth of messages, however many rounds it signs.
//!
//! Both drops lose a message the node's pipeline has already remembered, so its copies would be
//! refused as duplicates even once its round is reached and it is the one the round needs. A
//! message dropped as stale is reported by [`Added::Stale`] (plan D38); messages replaced are
//! recorded as they go and taken by the core with [`Keeper::take_dropped`] (plan D41), which
//! reports them as [`crate::Output::Dropped`]. Re-broadcasts resend a voter's messages of every
//! round of the height in round order, so a node a round or two behind can receive a voter's
//! round `r + 1` and then its round `r + 2`: the first is let go here, and must not stay
//! remembered.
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
    pipeline::Memory,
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
    /// A second, different message for one slot. The first such is kept and counted (D30), and
    /// its evidence returned (boxed: two signed votes would make every `Added` that large); a
    /// later one is dropped.
    Conflict {
        evidence: Option<Box<Evidence>>,
        counted: bool,
    },
}

/// One phase's votes in one round: each voter's first, and its first conflicting one (D30).
#[derive(Debug, Default)]
struct PhaseVotes {
    first: BTreeMap<ValidatorId, VerifiedVote>,
    conflicting: BTreeMap<ValidatorId, VerifiedVote>,
}

impl PhaseVotes {
    /// Every kept vote for `block_id`: at most one per voter, since a voter's two kept votes
    /// name different blocks.
    fn for_block(&self, block_id: BlockId) -> impl Iterator<Item = &VerifiedVote> {
        self.first
            .values()
            .chain(self.conflicting.values())
            .filter(move |v| v.vote().block_id == block_id)
    }
}

/// One round's messages.
#[derive(Debug, Default)]
struct RoundVotes {
    proposal: Option<VerifiedProposal>,
    /// The leader's conflicting proposal, kept for the decision only (D30).
    conflicting_proposal: Option<VerifiedProposal>,
    prevotes: PhaseVotes,
    precommits: PhaseVotes,
}

impl RoundVotes {
    fn votes(&self, phase: VotePhase) -> &PhaseVotes {
        match phase {
            VotePhase::Commit => &self.precommits,
            _ => &self.prevotes,
        }
    }

    fn votes_mut(&mut self, phase: VotePhase) -> &mut PhaseVotes {
        match phase {
            VotePhase::Commit => &mut self.precommits,
            _ => &mut self.prevotes,
        }
    }

    fn is_empty(&self) -> bool {
        self.proposal.is_none()
            && self.conflicting_proposal.is_none()
            && self.prevotes.first.is_empty()
            && self.precommits.first.is_empty()
    }
}

/// A proposal arriving at a slot that holds `kept`: the same block (with a proof-of-lock where
/// the kept copy had none, it replaces the copy), or not.
fn same_proposal(slot: &mut Option<VerifiedProposal>, proposal: VerifiedProposal) -> Added {
    match slot {
        Some(kept) if kept.proof().is_none() && proposal.proof().is_some() => {
            *slot = Some(proposal);
            Added::Upgraded
        }
        _ => Added::Duplicate,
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
    /// What the pipeline remembers of messages replaced since the core last took them (D41).
    dropped: Vec<Memory>,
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
            dropped: Vec::new(),
        }
    }

    /// The messages replaced by their voter's higher future round since the last call, as the
    /// pipeline remembers them: the core reports them so the node forgets them (D41).
    pub(crate) fn take_dropped(&mut self) -> Vec<Memory> {
        std::mem::take(&mut self.dropped)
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
        let block_id = vote.vote().block_id;
        let Some(kept) = votes.first.get(&voter) else {
            votes.first.insert(voter, vote);
            return Added::New;
        };
        if kept.vote().block_id == block_id {
            return Added::Duplicate;
        }
        match votes.conflicting.get(&voter) {
            Some(second) if second.vote().block_id == block_id => Added::Duplicate,
            Some(_) => Added::Conflict {
                evidence: self.detector.conflict(kept, &vote).map(Box::new),
                counted: false,
            },
            None => {
                let evidence = self.detector.conflict(kept, &vote).map(Box::new);
                votes.conflicting.insert(voter, vote);
                Added::Conflict {
                    evidence,
                    counted: true,
                }
            }
        }
    }

    /// Adds the leader's proposal for its round.
    pub(crate) fn add_proposal(&mut self, proposal: VerifiedProposal) -> Added {
        let (leader, round) = (proposal.proposer(), proposal.round());
        if !self.admit(leader, round) {
            return Added::Stale;
        }
        let votes = self.rounds.entry(round).or_default();
        let Some(kept) = &votes.proposal else {
            votes.proposal = Some(proposal);
            return Added::New;
        };
        if kept.block_id() == proposal.block_id() {
            return same_proposal(&mut votes.proposal, proposal);
        }
        let evidence = self
            .detector
            .conflict(kept.verified_vote(), proposal.verified_vote())
            .map(Box::new);
        match &votes.conflicting_proposal {
            Some(second) if second.block_id() == proposal.block_id() => {
                same_proposal(&mut votes.conflicting_proposal, proposal)
            }
            Some(_) => Added::Conflict {
                evidence,
                counted: false,
            },
            None => {
                votes.conflicting_proposal = Some(proposal);
                Added::Conflict {
                    evidence,
                    counted: true,
                }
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

    /// Drops every message of `voter` at `round`, recording each for [`Self::take_dropped`].
    fn forget(&mut self, voter: ValidatorId, round: u32) {
        if let Some(votes) = self.rounds.get_mut(&round) {
            for phase in [&mut votes.prevotes, &mut votes.precommits] {
                for kept in [&mut phase.first, &mut phase.conflicting] {
                    if let Some(vote) = kept.remove(&voter) {
                        self.dropped.push(Memory::of_vote(&vote));
                    }
                }
            }
            for slot in [&mut votes.proposal, &mut votes.conflicting_proposal] {
                if slot.as_ref().is_some_and(|p| p.proposer() == voter)
                    && let Some(proposal) = slot.take()
                {
                    self.dropped.push(Memory::of_proposal(&proposal));
                }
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

    /// Every kept proposal, by round, a leader's conflicting one included: what line 49 may
    /// decide (D30).
    pub(crate) fn proposals(&self) -> impl Iterator<Item = (u32, &VerifiedProposal)> {
        self.rounds.iter().flat_map(|(round, votes)| {
            [&votes.proposal, &votes.conflicting_proposal]
                .into_iter()
                .filter_map(move |p| Some((*round, p.as_ref()?)))
        })
    }

    /// Distinct voters with a kept `phase` vote at `round` for `block_id` (`nil` included), a
    /// voter's conflicting vote counted for the block it names (D30).
    pub(crate) fn count(&self, round: u32, phase: VotePhase, block_id: BlockId) -> usize {
        self.rounds
            .get(&round)
            .map_or(0, |votes| votes.votes(phase).for_block(block_id).count())
    }

    /// Every kept `phase` vote at `round` as `(voter, block)`, by voter, a voter's conflicting
    /// vote after its first: for a node's diagnosis of a round that does not end.
    pub(crate) fn voters(&self, round: u32, phase: VotePhase) -> Vec<(ValidatorId, BlockId)> {
        self.rounds.get(&round).map_or_else(Vec::new, |votes| {
            let votes = votes.votes(phase);
            votes
                .first
                .iter()
                .chain(&votes.conflicting)
                .map(|(voter, vote)| (*voter, vote.vote().block_id))
                .collect()
        })
    }

    /// Distinct voters with any `phase` vote at `round`: Algorithm 1's `⟨…, ∗⟩`. A voter that
    /// voted twice is one voter.
    pub(crate) fn count_any(&self, round: u32, phase: VotePhase) -> usize {
        self.rounds
            .get(&round)
            .map_or(0, |votes| votes.votes(phase).first.len())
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
            .for_block(block_id)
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
