//! Votes, certificates and evidence, verified against the validator set — **G6 · S1**
//! ([ADR-0026](../../../../docs/adr/0026-g6-consensus-foundations.md) §1, §3, §5;
//! [plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D10).
//!
//! Decoding already guarantees a message's **shape**: a vote's descriptor is a `QuorumCert`
//! one, a certificate's signers are strictly ascending (so none counts twice), evidence pairs
//! one voter's votes for one slot. What decoding cannot know is the **validator set**, and that
//! is this module's: whether the voter is a member, which key it may sign with at that height,
//! and whether the signature verifies under that key, the vote's own phase context and the
//! set's network.
//!
//! # One signature check, three callers
//!
//! [`check_signature`] is the one place a vote signature is checked against the set. Votes,
//! every vote inside a certificate, and both votes of a piece of evidence go through it, so the
//! three cannot drift apart. Its steps, in order, each a named [`VoteRefusal`]:
//!
//! 1. the voter is a member ([`VoteRefusal::NotMember`]);
//! 2. it registered a key for the height's epoch ([`VoteRefusal::NoKeyForEpoch`]);
//! 3. the vote's suite is the one it registered its keys under ([`VoteRefusal::WrongSuite`]);
//! 4. the signature verifies under **that epoch's key**, the context of the vote's **own
//!    phase**, and the **set's network** ([`VoteRefusal::BadSignature`]). Another epoch's key, a
//!    relabelled phase or another network all fail here, because each changes the key, the
//!    context or the signed bytes.
//!
//! # Protocol rules on top
//!
//! A vote that will be **counted** must also make sense to Tendermint: a `PrePrepare` proposes
//! a block, never `nil` ([`VoteRefusal::NilProposal`]). A certificate that will be **relied on**
//! must be for a block, in the phase the caller needs, with a quorum of distinct members. Evidence
//! needs only the signatures: a Byzantine validator's two signed messages convict it whatever
//! they say, so [`verify_evidence`] applies no protocol rule.
//!
//! Which height, round and block a message must be for is the core's question (S3), asked of
//! the verified value. Duplicates and windows are the node's (D10).

use hux_types::consensus::{
    BlockId, DoubleSign, Evidence, QuorumCertificate, ValidatorId, Vote, VotePhase,
};

use crate::set::{KeyRefusal, ValidatorSet};

/// Why a vote is not accepted. Each refusal names its rule (plan S1: "refused by name").
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VoteRefusal {
    #[error("{0:?} is not in the validator set")]
    NotMember(ValidatorId),
    #[error("{voter:?} registered no key for epoch {epoch}")]
    NoKeyForEpoch { voter: ValidatorId, epoch: u64 },
    #[error("{voter:?}'s vote is under a suite it did not register its keys under")]
    WrongSuite { voter: ValidatorId },
    #[error(
        "{voter:?}'s signature does not verify under its key for this height, phase and network"
    )]
    BadSignature { voter: ValidatorId },
    #[error("a PrePrepare proposes a block, never nil")]
    NilProposal,
}

impl From<KeyRefusal> for VoteRefusal {
    fn from(refusal: KeyRefusal) -> Self {
        match refusal {
            KeyRefusal::NotMember(voter) => VoteRefusal::NotMember(voter),
            KeyRefusal::NoKeyForEpoch { validator, epoch } => VoteRefusal::NoKeyForEpoch {
                voter: validator,
                epoch,
            },
        }
    }
}

/// Why a certificate is not accepted.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum QcRefusal {
    #[error("a {actual:?} certificate where a {expected:?} one is needed")]
    WrongPhase {
        expected: VotePhase,
        actual: VotePhase,
    },
    /// Tendermint certifies prevotes (a proof-of-lock) and precommits (a decision). A proposal
    /// has one signer, the leader, and is never certified.
    #[error("a PrePrepare is never certified")]
    PrePrepareCertificate,
    /// A `nil` quorum moves a round on; nothing needs a certificate for it, so none is accepted.
    #[error("a certificate for nil is never relied on")]
    NilCertificate,
    #[error("{signers} signers; a quorum is {quorum}")]
    ShortQuorum { signers: usize, quorum: usize },
    #[error("signer {index}: {refusal}")]
    Signer { index: usize, refusal: VoteRefusal },
}

/// Why evidence does not convict.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceRefusal {
    /// `vote` is 0 for the lower-`block_id` vote, 1 for the other.
    #[error("vote {vote}: {refusal}")]
    Vote { vote: usize, refusal: VoteRefusal },
}

/// A vote that passed [`verify_vote`]. Only verification constructs one: the field is private
/// and there is no other constructor, so the core cannot be handed an unchecked vote (plan D9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedVote(Vote);

impl VerifiedVote {
    pub fn vote(&self) -> &Vote {
        &self.0
    }

    pub fn into_vote(self) -> Vote {
        self.0
    }
}

/// A certificate that passed [`verify_qc`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedQc(QuorumCertificate);

impl VerifiedQc {
    pub fn qc(&self) -> &QuorumCertificate {
        &self.0
    }

    pub fn into_qc(self) -> QuorumCertificate {
        self.0
    }

    /// The certified block: never `nil`.
    pub fn block_id(&self) -> BlockId {
        self.0.block_id
    }
}

/// Evidence that passed [`verify_evidence`]: both votes are the offender's, signed with its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEvidence(Evidence);

impl VerifiedEvidence {
    pub fn evidence(&self) -> &Evidence {
        &self.0
    }

    pub fn into_evidence(self) -> Evidence {
        self.0
    }
}

/// The set's checks on one vote's signature, steps 1–4 of the module documentation.
pub fn check_signature(set: &ValidatorSet, vote: &Vote) -> Result<(), VoteRefusal> {
    let key = set.vote_key(&vote.voter, vote.height)?;
    if set.vote_suite(&vote.voter) != Some(vote.suite) {
        return Err(VoteRefusal::WrongSuite { voter: vote.voter });
    }
    // `Err` means a malformed key or signature; `Ok(false)` a wrong one. Both are a refusal:
    // verification fails closed.
    if !vote.verify(key, set.network()).unwrap_or(false) {
        return Err(VoteRefusal::BadSignature { voter: vote.voter });
    }
    Ok(())
}

/// Verifies a vote that will be counted: its signature against the set, and that it is a vote
/// Tendermint can count (a `PrePrepare` is never for `nil`).
pub fn verify_vote(set: &ValidatorSet, vote: Vote) -> Result<VerifiedVote, VoteRefusal> {
    if vote.phase == VotePhase::PrePrepare && vote.block_id.is_nil() {
        return Err(VoteRefusal::NilProposal);
    }
    check_signature(set, &vote)?;
    Ok(VerifiedVote(vote))
}

/// Verifies a certificate the caller will rely on as a `phase` certificate: a `Prepare` QC as a
/// proof-of-lock, a `Commit` QC as a decision. It must be for a block, in that phase, with at
/// least a quorum of signers, every one a member whose signature verifies under its key for the
/// certificate's height.
///
/// Signers are distinct by the certificate's type (strictly ascending, checked at decode and in
/// `from_votes`), so counting them counts distinct validators.
pub fn verify_qc(
    set: &ValidatorSet,
    qc: QuorumCertificate,
    phase: VotePhase,
) -> Result<VerifiedQc, QcRefusal> {
    if phase == VotePhase::PrePrepare || qc.phase == VotePhase::PrePrepare {
        return Err(QcRefusal::PrePrepareCertificate);
    }
    if qc.phase != phase {
        return Err(QcRefusal::WrongPhase {
            expected: phase,
            actual: qc.phase,
        });
    }
    if qc.block_id.is_nil() {
        return Err(QcRefusal::NilCertificate);
    }
    // Counted before any signature is checked: a short certificate costs no verification.
    if qc.signers().len() < set.quorum() {
        return Err(QcRefusal::ShortQuorum {
            signers: qc.signers().len(),
            quorum: set.quorum(),
        });
    }
    for (index, vote) in qc.votes().enumerate() {
        check_signature(set, &vote).map_err(|refusal| QcRefusal::Signer { index, refusal })?;
    }
    Ok(VerifiedQc(qc))
}

/// Verifies that evidence convicts its offender: both votes' signatures check against the set.
/// No protocol rule applies; see the module documentation.
pub fn verify_evidence(
    set: &ValidatorSet,
    evidence: Evidence,
) -> Result<VerifiedEvidence, EvidenceRefusal> {
    match &evidence {
        Evidence::DoubleSign(double) => check_double_sign(set, double)?,
    }
    Ok(VerifiedEvidence(evidence))
}

fn check_double_sign(set: &ValidatorSet, double: &DoubleSign) -> Result<(), EvidenceRefusal> {
    let (first, second) = double.votes();
    for (vote, v) in [first, second].into_iter().enumerate() {
        check_signature(set, v).map_err(|refusal| EvidenceRefusal::Vote { vote, refusal })?;
    }
    Ok(())
}
