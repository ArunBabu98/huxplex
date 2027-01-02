//! The Tendermint core — **G6 · S3** ([ADR-0026](../../../../docs/adr/0026-g6-consensus-foundations.md)
//! §1, §2, §4; [plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D1, D9,
//! D22).
//!
//! Algorithm 1 of Buchman, Kwon and Milosevic, *The latest gossip on BFT consensus*
//! ([arXiv:1807.04938](https://arxiv.org/abs/1807.04938)), as a pure state machine for **one
//! height**: [`Core::handle`] takes a verified input and returns the outputs it causes. Each
//! transition names the line of Algorithm 1 it implements; the tests in
//! `tests/machine.rs` are named after the same lines.
//!
//! | Algorithm 1 | Here |
//! |---|---|
//! | `⟨PROPOSAL, h, r, v, vr⟩` | [`Input::Proposal`]: a [`VerifiedProposal`] (the leader's `PrePrepare`, and the proof-of-lock when `vr` is given) |
//! | `⟨PREVOTE, h, r, id(v) \| nil⟩`, `⟨PRECOMMIT, …⟩` | [`Input::Vote`]: a verified `Prepare` or `Commit` vote; `nil` is the all-zero `BlockId` |
//! | `broadcast` of our own message | [`Output::Propose`], [`Output::Vote`]: the node has the signer sign it, then broadcasts it, and delivers it back as an input |
//! | `getValue()` | [`Output::GetValue`] out, [`Input::Value`] in |
//! | `valid(v)` | [`Output::Validate`] out, [`Input::Verdict`] in: the ledger's `check_block` on the parent state |
//! | `schedule OnTimeout…` | [`Output::Schedule`] out, [`Input::Timeout`] in; durations are the node's |
//! | `decision_p[h_p] = v` | [`Output::Decide`], with the `Commit` certificate the next block carries |
//! | (none: the keeper's bound) | [`Output::Dropped`]: messages kept and then let go, for the node to forget in its duplicate memory (D41) |
//!
//! # The lock is the votes (ADR-0026 §4, D22)
//!
//! `lockedValue` and `lockedRound` are not separate state: they are the highest-round non-`nil`
//! precommit among this validator's own votes ([`Core::lock`]). Line 36 sets the lock exactly
//! when it precommits, so the two are the same thing. The core records each vote it asks to
//! sign, and a restarted core is given what the signer holds at the height, so a crash cannot
//! forget a lock the signer remembers.
//!
//! # The valid value outlives a crash (G7 D29)
//!
//! A locked validator refuses every block but its own unless it is shown a newer polka, and it is
//! the one whose turn to lead releases the others: it re-proposes its `validValue` with the
//! prevotes that prove it (lines 15–16). A lock without that proof can therefore end a height's
//! progress for good: with `f` validators silent and one locked, or with two of four locked, too
//! few are left to outvote the lock, and nobody can re-propose the block. So the proof must
//! survive whatever the lock survives. The core asks for it to be kept ([`Output::KeepValid`])
//! **before** it asks for the precommit that locks, and a restarted core is given it back.
//!
//! # One height
//!
//! A core decides at most once. After [`Output::Decide`] it refuses further input, and the node
//! starts the next height with a new core: line 53's reset of the lock and `validValue` is that
//! construction.
//!
//! # Only a round that is reached is validated (G7 D32)
//!
//! Having the ledger judge a proposal means fetching its body, executing it and keeping it. A
//! faulty validator leads a round in every `n`, without end, and can propose in all of them at
//! once. So a proposal above the current round is kept (the keeper's bound: one round for each
//! voter) but the ledger is asked about it only once the core reaches its round, which takes
//! honest validators to get to. Nothing is lost by waiting: a quorum at a higher round moves the
//! core there first (line 55), and then the block is judged and, if it is decided, decided.
//!
//! # Deviations, each for liveness only (D22)
//!
//! - The proposer schedules `timeoutPropose` too (line 18 schedules it only for the others), so a
//!   proposer whose node never supplies a value prevotes `nil` instead of waiting for a round skip.
//! - Line 55 skips to the `(f + 1)`-th highest round seen above the current one (see
//!   the keeper, `keeper.rs`), because only each voter's highest future round is kept.
//!
//! None changes what is voted for, only when a round moves, so Algorithm 1's safety argument
//! applies unchanged.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::Arc,
};

use hux_types::consensus::{BlockId, Evidence, QuorumCertificate, ValidatorId, Vote, VotePhase};

use crate::{
    keeper::{Added, Keeper},
    pipeline::Memory,
    qc::{QcRefusal, VerifiedProposal, VerifiedVote, VoteRefusal, verify_qc, verify_vote},
    set::ValidatorSet,
};

/// Algorithm 1's `step_p`. Ordered: `Propose < Prevote < Precommit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    Propose,
    Prevote,
    Precommit,
}

/// A timeout the node schedules, and delivers back when it expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Timeout {
    pub height: u64,
    pub round: u32,
    pub step: Step,
}

/// A vote the core asks the node to have signed and broadcast.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VoteRequest {
    pub height: u64,
    pub round: u32,
    pub phase: VotePhase,
    pub block_id: BlockId,
}

/// The height's decision: the block, the round it was decided in, and the certificate of a
/// quorum of precommits for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub height: u64,
    pub round: u32,
    pub block_id: BlockId,
    pub commit: QuorumCertificate,
}

/// What the core is told. Every message is verified before it exists (plan D9, D10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    /// A round leader's proposal.
    Proposal(VerifiedProposal),
    /// A prevote (`Prepare`) or precommit (`Commit`).
    Vote(VerifiedVote),
    /// The value the core asked for with [`Output::GetValue`]: a block the node built.
    Value { round: u32, block_id: BlockId },
    /// The ledger's verdict on a block the core asked about with [`Output::Validate`].
    Verdict { block_id: BlockId, valid: bool },
    /// A timeout the core scheduled has expired.
    Timeout(Timeout),
}

/// What the core asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Build a block for this round (line 15's `getValue()`), and answer with [`Input::Value`].
    GetValue { height: u64, round: u32 },
    /// Have the signer sign this `PrePrepare`, and broadcast it in an envelope with
    /// `valid_round` and its proof-of-lock (line 16).
    Propose {
        vote: VoteRequest,
        valid_round: Option<u32>,
        proof: Option<QuorumCertificate>,
    },
    /// Have the signer sign this prevote or precommit, and broadcast it.
    Vote(VoteRequest),
    /// Keep this proof, a quorum of prevotes for a block the ledger accepted, and the block,
    /// durably: they are Algorithm 1's `validValue` and `validRound`. It comes before the
    /// precommit that locks the block, and must be durable before that is signed, so a lock is
    /// never without its proof. It replaces the one kept before, and is given back to
    /// [`Core::new`] at a restart (G7 D29).
    KeepValid(QuorumCertificate),
    /// Check this block against the parent state, fetching it first if need be, and answer
    /// with [`Input::Verdict`]. Asked once for each block, when the core holds a proposal of it
    /// at a round it has reached (G7 D32).
    Validate(BlockId),
    /// Deliver this timeout back when its duration, the node's configuration, has passed.
    Schedule(Timeout),
    /// The height is decided (line 51).
    Decide(Decision),
    /// A validator signed two different messages for one slot (D5).
    Evidence(Evidence),
    /// Messages the core had kept and has let go: a voter's future-round messages, replaced when
    /// its higher future round arrived (the keeper's bound). Forget them in the duplicate memory
    /// ([`crate::Pipeline::forget`]), so a later copy is checked and kept again once the round
    /// is reached (D41).
    Dropped(Vec<Memory>),
}

/// Why an input changed nothing. Each is named, so tests can tell them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Ignored {
    #[error("the input is for height {height}; this core is at {current}")]
    OtherHeight { height: u64, current: u64 },
    #[error("the height is decided")]
    Decided,
    #[error("a PrePrepare arrives as a proposal, not as a vote")]
    ProposalAsVote,
    #[error("a message seen before")]
    Duplicate,
    /// A third message for a slot whose conflict was already kept and reported: nothing changes.
    #[error("another conflicting message for a slot whose conflict was already reported")]
    ReportedConflict,
    #[error(
        "below the voter's highest future round, which is all that is kept above the current round"
    )]
    Stale,
    #[error("a value that was not asked for, or no longer is")]
    UnrequestedValue,
    #[error("a value is a block, never nil")]
    NilValue,
    #[error("a verdict on a block that was not asked about")]
    UnrequestedVerdict,
    #[error("a second verdict on one block")]
    AlreadyJudged,
    #[error("a timeout for a round or step the core has left")]
    StaleTimeout,
}

/// Why a core cannot start.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CoreError {
    #[error("{0:?} is not in the validator set")]
    NotMember(ValidatorId),
    /// A certificate carries one suite (G2b), so a set voting under several could not certify.
    #[error("the validators register their vote keys under different suites")]
    MixedVoteSuites,
    #[error("a restored vote is not this validator's at this height")]
    ForeignVote,
    #[error("two different restored votes for one slot")]
    ConflictingVotes,
    #[error("a restored vote does not verify: {0}")]
    Restore(VoteRefusal),
    #[error("the restored valid value is for height {height}; this core is at {current}")]
    ForeignValidValue { height: u64, current: u64 },
    #[error("the restored valid value's proof does not verify: {0}")]
    RestoreValidValue(QcRefusal),
}

/// The most passes the core's rule loop (applied after every input) can make for `n`
/// validators: `6 (n + 1) + 1`.
///
/// A pass that loops again changes state that cannot change back within one call. **In a
/// round**, each of lines 22/28, 34, 36, 44 and 47 fires at most once: each moves the step on
/// or sets its "first time" flag. **Round skips** (line 55) each raise the round strictly, and
/// each removes from the keeper's "ahead" set at least the voters at the target round, so one
/// call makes at most `n`. That is at most `n + 1` rounds of at most 6 passes (the one that
/// enters the round, and the five rules), and one last pass in which nothing fires. A decision
/// ends the loop at once.
pub const fn pass_limit(n: usize) -> usize {
    6 * (n + 1) + 1
}

/// Line 34's, 36's and 47's "for the first time", per round.
#[derive(Clone, Copy, Debug, Default)]
struct Fired {
    prevote_timeout: bool,
    polka: bool,
    precommit_timeout: bool,
}

/// The core for one height. See the module documentation.
#[derive(Debug)]
pub struct Core {
    set: Arc<ValidatorSet>,
    me: ValidatorId,
    height: u64,
    round: u32,
    step: Step,
    /// Every vote this validator asked to sign or had signed, by `(round, phase)`. The lock is
    /// derived from it.
    own: BTreeMap<(u32, u8), BlockId>,
    /// Algorithm 1's `validRound` and `validValue`, as the quorum of prevotes that proves them.
    valid: Option<QuorumCertificate>,
    /// `None` while the ledger has not answered.
    verdicts: BTreeMap<BlockId, Option<bool>>,
    keeper: Keeper,
    fired: Fired,
    /// Whether this round's value was asked for ([`Output::GetValue`]) and not yet given.
    value_asked: bool,
    decision: Option<Decision>,
}

impl Core {
    /// Starts, or resumes, `me`'s participation at `height`. `signed` is what the signer holds
    /// at this height (the signer's `signed_at`; empty for a fresh height): the round and step
    /// resume from the newest, and the lock is derived from them. `valid` is the last proof this
    /// validator was asked to keep at this height ([`Output::KeepValid`]), if any: it is verified
    /// again, since a file is not trusted for what a signature can show. Returns the core and its
    /// first outputs.
    pub fn new(
        set: Arc<ValidatorSet>,
        me: ValidatorId,
        height: u64,
        signed: Vec<Vote>,
        valid: Option<QuorumCertificate>,
    ) -> Result<(Core, Vec<Output>), CoreError> {
        if !set.contains(&me) {
            return Err(CoreError::NotMember(me));
        }
        let suite = set.vote_suite(&me);
        if set.ids().iter().any(|id| set.vote_suite(id) != suite) {
            return Err(CoreError::MixedVoteSuites);
        }
        if let Some(proof) = &valid {
            if proof.height != height {
                return Err(CoreError::ForeignValidValue {
                    height: proof.height,
                    current: height,
                });
            }
            verify_qc(&set, proof.clone(), VotePhase::Prepare)
                .map_err(CoreError::RestoreValidValue)?;
        }
        let (quorum, max_faulty) = (set.quorum(), set.max_faulty());
        let mut core = Core {
            set,
            me,
            height,
            round: 0,
            step: Step::Propose,
            own: BTreeMap::new(),
            valid,
            verdicts: BTreeMap::new(),
            keeper: Keeper::new(quorum, max_faulty),
            fired: Fired::default(),
            value_asked: false,
            decision: None,
        };
        let mut restored = Vec::new();
        for vote in signed {
            if vote.voter != me || vote.height != height {
                return Err(CoreError::ForeignVote);
            }
            let slot = (vote.round, u8::from(vote.phase));
            if core
                .own
                .insert(slot, vote.block_id)
                .is_some_and(|b| b != vote.block_id)
            {
                return Err(CoreError::ConflictingVotes);
            }
            restored.push(verify_vote(&core.set, vote).map_err(CoreError::Restore)?);
        }

        let mut out = Vec::new();
        match core.own.keys().next_back().copied() {
            None => core.start_round(0, &mut out),
            Some((round, phase)) => {
                // Resume in the round and step of the newest signed vote.
                core.round = round;
                core.keeper.set_current(round);
                core.step = match VotePhase::try_from(phase) {
                    Ok(VotePhase::Commit) => Step::Precommit,
                    Ok(VotePhase::Prepare) => Step::Prevote,
                    _ => Step::Propose,
                };
                if core.step == Step::Propose {
                    // It proposed and has not prevoted: wait for its proposal, as line 18 would.
                    out.push(Output::Schedule(core.timeout(Step::Propose)));
                }
                // Its own prevotes and precommits count; its proposal comes back from the node
                // with the envelope (the proof-of-lock is not in the signer's log).
                for vote in restored {
                    if vote.vote().phase != VotePhase::PrePrepare {
                        core.keeper.add_vote(vote);
                    }
                }
            }
        }
        core.progress(&mut out);
        Ok((core, out))
    }

    /// Takes one input and returns what it causes. An input that changes nothing says why.
    pub fn handle(&mut self, input: Input) -> Result<Vec<Output>, Ignored> {
        if self.decision.is_some() {
            return Err(Ignored::Decided);
        }
        let mut out = Vec::new();
        match input {
            Input::Proposal(proposal) => {
                self.check_height(proposal.height())?;
                let added = self.keeper.add_proposal(proposal);
                self.dropped(&added, &mut out);
                self.ask_verdicts(&mut out);
                Self::added(added, &mut out)?;
            }
            Input::Vote(vote) => {
                if vote.vote().phase == VotePhase::PrePrepare {
                    return Err(Ignored::ProposalAsVote);
                }
                self.check_height(vote.vote().height)?;
                let added = self.keeper.add_vote(vote);
                self.dropped(&added, &mut out);
                Self::added(added, &mut out)?;
            }
            Input::Value { round, block_id } => {
                // Asked for in this round, and still proposing: a value that arrives after
                // timeoutPropose moved the step on is too late.
                if !self.value_asked || round != self.round || self.step != Step::Propose {
                    return Err(Ignored::UnrequestedValue);
                }
                if block_id.is_nil() {
                    return Err(Ignored::NilValue);
                }
                self.value_asked = false;
                // Line 16, for a fresh value: `vr = −1`.
                self.propose(block_id, None, None, &mut out);
            }
            Input::Verdict { block_id, valid } => match self.verdicts.get_mut(&block_id) {
                None => return Err(Ignored::UnrequestedVerdict),
                Some(Some(_)) => return Err(Ignored::AlreadyJudged),
                Some(verdict) => *verdict = Some(valid),
            },
            Input::Timeout(timeout) => {
                self.check_height(timeout.height)?;
                self.on_timeout(timeout, &mut out)?;
            }
        }
        self.progress(&mut out);
        Ok(out)
    }

    /// Lines 57–65: a timeout acts only in the round and step it was scheduled for.
    fn on_timeout(&mut self, timeout: Timeout, out: &mut Vec<Output>) -> Result<(), Ignored> {
        if timeout.round != self.round {
            return Err(Ignored::StaleTimeout);
        }
        match (timeout.step, self.step) {
            // Line 57: OnTimeoutPropose: prevote nil.
            (Step::Propose, Step::Propose) => {
                self.step = Step::Prevote;
                self.vote(VotePhase::Prepare, BlockId::NIL, out);
            }
            // Line 61: OnTimeoutPrevote: precommit nil.
            (Step::Prevote, Step::Prevote) => {
                self.step = Step::Precommit;
                self.vote(VotePhase::Commit, BlockId::NIL, out);
            }
            // Line 65: OnTimeoutPrecommit, at any step: the next round. The last round has none.
            (Step::Precommit, _) => match self.round.checked_add(1) {
                Some(next) => self.start_round(next, out),
                None => return Err(Ignored::StaleTimeout),
            },
            _ => return Err(Ignored::StaleTimeout),
        }
        Ok(())
    }

    /// Applies every rule whose condition now holds, until none does. Each pass changes the
    /// state (a decision, a higher round, a later step or a rule's first firing), so it ends
    /// within [`pass_limit`] passes, and the limit is **asserted**: a bug that broke the
    /// argument would otherwise loop forever, pushing outputs until memory runs out.
    fn progress(&mut self, out: &mut Vec<Output>) {
        let quorum = self.set.quorum();
        let limit = pass_limit(self.set.len());
        let mut passes = 0;
        while self.decision.is_none() {
            passes += 1;
            assert!(
                passes <= limit,
                "the core's rule loop made {passes} passes, past its bound of {limit}: a rule \
                 fired without changing the state"
            );
            // Line 49: a proposal and a quorum of precommits for it, at any round: decide.
            if let Some(decision) = self.decidable() {
                out.push(Output::Decide(decision.clone()));
                self.decision = Some(decision);
                return;
            }
            // Line 55: f + 1 validators in a higher round: go there.
            if let Some(target) = self.keeper.skip_target()
                && target > self.round
            {
                self.start_round(target, out);
                continue;
            }
            let round = self.round;
            // Lines 22 and 28: the round's proposal, while in the propose step.
            if self.step == Step::Propose
                && let Some(block_id) = self.proposal_prevote()
            {
                self.step = Step::Prevote;
                self.vote(VotePhase::Prepare, block_id, out);
                continue;
            }
            // Line 34: a quorum of prevotes for anything, the first time: schedule
            // timeoutPrevote.
            if self.step == Step::Prevote
                && !self.fired.prevote_timeout
                && self.keeper.count_any(round, VotePhase::Prepare) >= quorum
            {
                self.fired.prevote_timeout = true;
                out.push(Output::Schedule(self.timeout(Step::Prevote)));
                continue;
            }
            // Line 36: the round's proposal, valid, with a quorum of prevotes (a "polka"), the
            // first time: lock and precommit it if still prevoting; either way it is the valid
            // value.
            if self.step >= Step::Prevote
                && !self.fired.polka
                && let Some(proposal) = self.keeper.proposal(round)
                && self.verdict(proposal.block_id()) == Some(true)
                && let Some(proof) =
                    self.keeper
                        .certificate(round, VotePhase::Prepare, proposal.block_id())
            {
                let block_id = proof.block_id;
                self.fired.polka = true;
                // Kept before the vote below is asked for, so the lock never outlives its proof.
                // A restarted core may hold a newer one than this round's: that one stays.
                if self.valid.as_ref().is_none_or(|kept| kept.round < round) {
                    out.push(Output::KeepValid(proof.clone()));
                    self.valid = Some(proof);
                }
                if self.step == Step::Prevote {
                    self.step = Step::Precommit;
                    // Recording this precommit is what locks `block_id` at `round` (line 38).
                    self.vote(VotePhase::Commit, block_id, out);
                }
                continue;
            }
            // Line 44: a quorum of prevotes for nil: precommit nil.
            if self.step == Step::Prevote
                && self.keeper.count(round, VotePhase::Prepare, BlockId::NIL) >= quorum
            {
                self.step = Step::Precommit;
                self.vote(VotePhase::Commit, BlockId::NIL, out);
                continue;
            }
            // Line 47: a quorum of precommits for anything, the first time: schedule
            // timeoutPrecommit.
            if !self.fired.precommit_timeout
                && self.keeper.count_any(round, VotePhase::Commit) >= quorum
            {
                self.fired.precommit_timeout = true;
                out.push(Output::Schedule(self.timeout(Step::Precommit)));
                continue;
            }
            break;
        }
    }

    /// Lines 22–33: the prevote the round's proposal earns, once it can be cast: `None` while
    /// there is no proposal, line 28's quorum at `vr` is missing, or the ledger has not answered.
    fn proposal_prevote(&self) -> Option<BlockId> {
        let proposal = self.keeper.proposal(self.round)?;
        let block_id = proposal.block_id();
        let lock = self.lock();
        let accept = match proposal.valid_round() {
            // Line 22: a fresh value. Line 23: valid, and not locked or locked on it.
            None => self.verdict(block_id)? && lock.is_none_or(|(_, locked)| locked == block_id),
            // Line 28: a re-proposal from round `vr < r` (verification checked `vr < r`), with
            // a quorum of prevotes for it at `vr`: the proof-of-lock, or the core's own tally.
            Some(valid_round) => {
                let polka = proposal.proof().is_some()
                    || self.keeper.count(valid_round, VotePhase::Prepare, block_id)
                        >= self.set.quorum();
                if !polka {
                    return None;
                }
                // Line 29: valid, and locked no later than `vr`, or locked on it.
                self.verdict(block_id)?
                    && lock.is_none_or(|(locked_round, locked)| {
                        locked_round <= valid_round || locked == block_id
                    })
            }
        };
        // Lines 24 and 30, or 26 and 32.
        Some(if accept { block_id } else { BlockId::NIL })
    }

    /// Line 49's condition, at any round: the leader's proposal, valid, and a quorum of
    /// precommits for it.
    fn decidable(&self) -> Option<Decision> {
        self.keeper.proposals().find_map(|(round, proposal)| {
            let block_id = proposal.block_id();
            if self.verdict(block_id) != Some(true) {
                return None;
            }
            // The quorum is counted once, where the certificate is assembled: no certificate,
            // no decision.
            let commit = self
                .keeper
                .certificate(round, VotePhase::Commit, block_id)?;
            Some(Decision {
                height: self.height,
                round,
                block_id,
                commit,
            })
        })
    }

    /// Asks for the ledger's verdict on every kept proposal of a round the core has reached that
    /// it has not asked about, in round order. Only a kept one needs it, a leader's conflicting
    /// one included, as line 49 may decide it (D30); one above the current round waits until its
    /// round is reached (G7 D32, the module documentation).
    fn ask_verdicts(&mut self, out: &mut Vec<Output>) {
        for (round, proposal) in self.keeper.proposals() {
            if round > self.round {
                break;
            }
            if let Entry::Vacant(unasked) = self.verdicts.entry(proposal.block_id()) {
                unasked.insert(None);
                out.push(Output::Validate(proposal.block_id()));
            }
        }
    }

    /// Lines 11–21: StartRound.
    fn start_round(&mut self, round: u32, out: &mut Vec<Output>) {
        self.round = round;
        self.step = Step::Propose;
        self.fired = Fired::default();
        self.value_asked = false;
        self.keeper.set_current(round);
        if self.set.leader(self.height, round) == self.me {
            // Lines 13–14: re-propose the valid value, with the prevotes that made it valid. It
            // is always from an earlier round, except in a core restarted below it: a crash
            // between keeping the proof and signing the precommit can leave that.
            match self.valid.clone().filter(|proof| proof.round < round) {
                Some(proof) => {
                    self.propose(proof.block_id, Some(proof.round), Some(proof), out);
                }
                // Line 15: a new value, which only the node can build.
                None => {
                    self.value_asked = true;
                    out.push(Output::GetValue {
                        height: self.height,
                        round,
                    });
                }
            }
        }
        // Line 18, for every validator, the proposer included (D22).
        out.push(Output::Schedule(self.timeout(Step::Propose)));
        // This round's proposals, if they came before it was reached.
        self.ask_verdicts(out);
    }

    /// Line 16: asks for the round's `PrePrepare`.
    fn propose(
        &mut self,
        block_id: BlockId,
        valid_round: Option<u32>,
        proof: Option<QuorumCertificate>,
        out: &mut Vec<Output>,
    ) {
        if let Some(vote) = self.request(VotePhase::PrePrepare, block_id) {
            out.push(Output::Propose {
                vote,
                valid_round,
                proof,
            });
        }
    }

    /// Asks for this round's prevote or precommit.
    fn vote(&mut self, phase: VotePhase, block_id: BlockId, out: &mut Vec<Output>) {
        if let Some(vote) = self.request(phase, block_id) {
            out.push(Output::Vote(vote));
        }
    }

    /// Records a vote this validator will sign, at the current round. `None` if it already
    /// asked for this slot: the core never asks twice, and never for a second block (the signer
    /// would refuse it anyway).
    fn request(&mut self, phase: VotePhase, block_id: BlockId) -> Option<VoteRequest> {
        let slot = (self.round, u8::from(phase));
        if let Some(asked) = self.own.get(&slot) {
            debug_assert_eq!(*asked, block_id, "the core asked for two votes at one slot");
            return None;
        }
        self.own.insert(slot, block_id);
        Some(VoteRequest {
            height: self.height,
            round: self.round,
            phase,
            block_id,
        })
    }

    fn timeout(&self, step: Step) -> Timeout {
        Timeout {
            height: self.height,
            round: self.round,
            step,
        }
    }

    fn check_height(&self, height: u64) -> Result<(), Ignored> {
        if height != self.height {
            return Err(Ignored::OtherHeight {
                height,
                current: self.height,
            });
        }
        Ok(())
    }

    /// Reports the messages the keeper let go while taking the last one (D41), so the node
    /// forgets them. A voter's older future round is replaced only by its message at a round the
    /// keeper held nothing of it at, so that message is always new and the outputs carrying the
    /// report reach the caller: an input refused as a duplicate or stale returns no outputs.
    fn dropped(&mut self, added: &Added, out: &mut Vec<Output>) {
        let dropped = self.keeper.take_dropped();
        if !dropped.is_empty() {
            debug_assert!(
                matches!(added, Added::New),
                "messages were replaced by one the keeper did not take as new: {added:?}"
            );
            out.push(Output::Dropped(dropped));
        }
    }

    /// What adding a message to the keeper means for the caller: evidence to report, or the
    /// reason it changed nothing.
    fn added(added: Added, out: &mut Vec<Output>) -> Result<(), Ignored> {
        match added {
            Added::New | Added::Upgraded => Ok(()),
            Added::Duplicate => Err(Ignored::Duplicate),
            Added::Stale => Err(Ignored::Stale),
            // The first conflict at a slot is evidence, and is counted (D30); a later one
            // changes nothing.
            Added::Conflict { evidence, counted } => {
                let reported = evidence.is_some();
                if let Some(evidence) = evidence {
                    out.push(Output::Evidence(*evidence));
                }
                if counted || reported {
                    Ok(())
                } else {
                    Err(Ignored::ReportedConflict)
                }
            }
        }
    }

    /// The ledger's verdict on `block_id`: `None` until it answers.
    fn verdict(&self, block_id: BlockId) -> Option<bool> {
        self.verdicts.get(&block_id).copied().flatten()
    }

    /// The lock: the round and block of this validator's highest-round non-`nil` precommit at
    /// this height, if any (ADR-0026 §4). Algorithm 1's `lockedRound` and `lockedValue`.
    pub fn lock(&self) -> Option<(u32, BlockId)> {
        self.own
            .iter()
            .rev()
            .find(|((_, phase), block_id)| {
                *phase == u8::from(VotePhase::Commit) && !block_id.is_nil()
            })
            .map(|((round, _), block_id)| (*round, *block_id))
    }

    /// Algorithm 1's `validRound` and `validValue`.
    pub fn valid(&self) -> Option<(u32, BlockId)> {
        self.valid
            .as_ref()
            .map(|proof| (proof.round, proof.block_id))
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn round(&self) -> u32 {
        self.round
    }

    pub fn step(&self) -> Step {
        self.step
    }

    /// The validator this core votes for.
    pub fn me(&self) -> ValidatorId {
        self.me
    }

    /// The height's decision, once made.
    pub fn decision(&self) -> Option<&Decision> {
        self.decision.as_ref()
    }

    /// What the keeper holds at `round`: distinct prevoters, distinct precommitters, and whether
    /// the round's leader's proposal is kept. For a node's diagnosis of a round that does not
    /// end: which phase is short of `2f + 1`.
    pub fn held(&self, round: u32) -> (usize, usize, bool) {
        (
            self.keeper.count_any(round, VotePhase::Prepare),
            self.keeper.count_any(round, VotePhase::Commit),
            self.keeper.proposal(round).is_some(),
        )
    }

    /// Every kept `phase` vote at `round` as `(voter, block)`, a voter's conflicting vote after
    /// its first. For a node's diagnosis: which voter a phase short of `2f + 1` lacks.
    pub fn voters(&self, round: u32, phase: VotePhase) -> Vec<(ValidatorId, BlockId)> {
        self.keeper.voters(round, phase)
    }

    /// Whether a proposal of `block_id` is kept, at any round: whether this core may still need
    /// the block. For the node, to let go of what it knows of proposals the core let go (D32).
    pub fn holds_proposal(&self, block_id: BlockId) -> bool {
        self.keeper
            .proposals()
            .any(|(_, proposal)| proposal.block_id() == block_id)
    }

    /// The block of the leader's proposal at `round`, if kept, and the ledger's verdict on it
    /// (`None` while unasked or unanswered). For a node's diagnosis.
    pub fn proposal_verdict(&self, round: u32) -> Option<(BlockId, Option<bool>)> {
        let block_id = self.keeper.proposal(round)?.block_id();
        Some((block_id, self.verdict(block_id)))
    }

    /// The block this validator asked to sign at `(round, phase)`, if any.
    pub fn own_vote(&self, round: u32, phase: VotePhase) -> Option<BlockId> {
        self.own.get(&(round, u8::from(phase))).copied()
    }
}
