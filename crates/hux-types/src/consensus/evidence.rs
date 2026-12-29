//! `Evidence` — proof that a validator misbehaved, checkable with the validator set alone.
//! **G6 · S1** ([ADR-0026](../../../../docs/adr/0026-g6-consensus-foundations.md) §5,
//! [plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D5); causal regression
//! added at **G7 · S2** ([ADR-0027](../../../../docs/adr/0027-g7-economy-and-devnet-foundations.md)
//! §3, §5; [plan](../../../../docs/18-implementation-plan/09-g7-devnet.md) D4, D5).
//!
//! Two kinds, each a misbehaviour that is unambiguous and needs no ledger state to check:
//!
//! - **Double-sign** ([`DoubleSign`]): two valid votes by one validator for the same
//!   `(height, round, phase)` with different `block_id`s, `nil` included. Any node with the
//!   chain spec verifies both signatures under the voter's key for that height, and is done.
//! - **Causal regression** ([`CausalRegression`]): a validator's signed proposal of a block whose
//!   causal stamp does not follow its parent's ([`CausalStamp::check_successor`]). Since G7 the
//!   stamp's rule needs only the two headers, so the evidence carries both. Before G7 a
//!   regressing proposal was only recorded locally (ADR-0026 §5); now anyone holding the
//!   validator set can check it.
//!
//! # Why the parent needs no certificate
//!
//! The offender's `PrePrepare` signs the header's `BlockId`, a hash over the whole header, and
//! the header names its parent by `BlockId`, a hash over the whole parent header. So the parent
//! header in the evidence is the only one the offender's signature can be about: a different one,
//! say with a higher stamp to make an honest proposal look regressive, would need a second
//! preimage of BLAKE3. Nor does it matter whether the parent was ever committed: an honest
//! proposer builds only on its committed tip, whose header it holds, and stamps from it, so a
//! signed proposal whose stamp does not follow the parent it names is misbehaviour whatever that
//! parent is. ADR-0027 §3 first listed the parent's `Commit` certificate too; G7 · S2 found it
//! adds nothing to either argument and dropped it (ADR-0027, amendment of 2026-12-29), which
//! also keeps a piece of evidence small: a 256-signer certificate is about 630 KB.
//!
//! What evidence leads to is the ledger's: from G7 a slash burns the offender's bonds
//! (ADR-0027 §3). The consensus spec's "conflicting commit" condition stays absent: under
//! Tendermint an honest validator may precommit different blocks at the same height in different
//! rounds, after unlocking on a newer proof-of-lock, and punishing that would punish the protocol.
//!
//! # What is checked where
//!
//! The **shape** is checked when evidence is built or decoded, by [`check_double_sign`] and
//! [`check_causal_regression`]: for a double-sign, same voter, suite, height, round and phase,
//! different blocks, the lower `block_id` first; for a causal regression, that the parts chain
//! together and that the stamp truly does not follow. Whether the **signatures** verify is the
//! validator set's step (`hux-consensus`), as for a vote.
//!
//! # Layout — `DoubleSign` new at G6, `CausalRegression` new at G7; pinned by golden vectors in `tests/consensus/`
//!
//! ```text
//! Evidence         = kind: u8 ‖ payload        (0 never a kind)
//!   kind 1 DoubleSign       = first: Vote ‖ second: Vote
//!                             (same voter, suite, height, round, phase; first.block_id < second.block_id)
//!   kind 2 CausalRegression = pre_prepare: Vote ‖ header: BlockHeader ‖ parent: BlockHeader
//! ```
//!
//! Kind 1's bytes are exactly G6's (`kind ‖ first ‖ second`): the kinded codec writes a tuple
//! payload as its elements back to back, so G6's golden vector is unchanged. The two votes of a
//! double-sign are ordered by `block_id`, so one pair of votes has one encoding whichever was
//! seen first, and two nodes that detect the same double-sign gossip the same bytes.

use serde::{Serialize, Serializer, de};

use super::{
    BlockHeader, CausalStamp, MAX_BLOCK_HEADER_LEN, MAX_VOTE_LEN, StampFault, ValidatorId, Vote,
    VotePhase,
    kinded::{element, kinded, kinded_deserialize},
};
use crate::codec::{Codec, CodecError, from_canonical, to_canonical};

/// The largest evidence encoding: the larger of the two kinds' bounds. A causal regression holds
/// a vote and two headers; a double-sign two votes.
pub const MAX_EVIDENCE_LEN: usize = {
    let double_sign = 2 * MAX_VOTE_LEN;
    let regression = MAX_VOTE_LEN + 2 * MAX_BLOCK_HEADER_LEN;
    (if double_sign > regression {
        double_sign
    } else {
        regression
    }) + 16
};

/// Proof of a validator's misbehaviour (consensus spec §5, as ADR-0026 §5 and ADR-0027 §3 amend
/// it).
// The lint wants the double-sign boxed too, as the larger variant once the causal regression
// is boxed. It is left inline: it is the variant G6 built, `Evidence` stays exactly the size it
// was then, and boxing it would only add an allocation to the evidence the network sees most.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// Two votes by one validator for one `(height, round, phase)` and two blocks.
    DoubleSign(DoubleSign),
    /// A validator's proposal of a block whose causal stamp does not follow its parent's.
    ///
    /// Boxed: it holds two block headers, and holding them inline would make every `Evidence`,
    /// and so every `ConsensusMessage` (a vote included), as large as this variant. The
    /// encoding is the same either way.
    CausalRegression(Box<CausalRegression>),
}

/// Where one piece of evidence is kept: one piece per slot, so a validator that keeps
/// misbehaving at one slot is recorded once.
///
/// `tag` separates the kinds: for a double-sign it is the vote phase's code (1 to 3, as
/// `u8::from(VotePhase)`); for a causal regression it is [`Evidence::TAG_CAUSAL_REGRESSION`],
/// outside any phase's range, so a regression and a `PrePrepare` double-sign at the same
/// `(height, round)` by the same validator are two slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvidenceSlot {
    pub height: u64,
    pub round: u32,
    pub tag: u8,
    pub offender: ValidatorId,
}

impl Evidence {
    /// The wire kind of [`Evidence::DoubleSign`].
    pub const KIND_DOUBLE_SIGN: u8 = 1;
    /// The wire kind of [`Evidence::CausalRegression`].
    pub const KIND_CAUSAL_REGRESSION: u8 = 2;
    /// A causal regression's [`EvidenceSlot::tag`]: `0x80 | kind`, above every phase code.
    pub const TAG_CAUSAL_REGRESSION: u8 = 0x80 | Self::KIND_CAUSAL_REGRESSION;

    /// The validator the evidence accuses.
    pub fn offender(&self) -> ValidatorId {
        match self {
            Evidence::DoubleSign(d) => d.voter(),
            Evidence::CausalRegression(c) => c.offender(),
        }
    }

    /// The height the misbehaviour happened at.
    pub fn height(&self) -> u64 {
        match self {
            Evidence::DoubleSign(d) => d.height(),
            Evidence::CausalRegression(c) => c.height(),
        }
    }

    /// The slot this evidence is kept under (see [`EvidenceSlot`]).
    pub fn slot(&self) -> EvidenceSlot {
        match self {
            Evidence::DoubleSign(d) => EvidenceSlot {
                height: d.height(),
                round: d.round(),
                tag: u8::from(d.phase()),
                offender: d.voter(),
            },
            Evidence::CausalRegression(c) => EvidenceSlot {
                height: c.height(),
                round: c.pre_prepare.round,
                tag: Self::TAG_CAUSAL_REGRESSION,
                offender: c.offender(),
            },
        }
    }

    /// Every vote signature the evidence carries, in encoding order: two for a double-sign; the
    /// `PrePrepare`'s for a causal regression. What a node verifies to accept it, and what the
    /// metrics count.
    pub fn signatures(&self) -> Vec<&hux_crypto::signature::Signature> {
        match self {
            Evidence::DoubleSign(d) => vec![&d.first.sig, &d.second.sig],
            Evidence::CausalRegression(c) => vec![&c.pre_prepare.sig],
        }
    }
}

/// Why evidence is malformed. Each is a distinct refusal.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceFault {
    // ── a double-sign ──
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
    // ── a causal regression (G7 · S2) ──
    #[error("a causal regression is shown by a PrePrepare, not a {0:?}")]
    NotPrePrepare(VotePhase),
    #[error("the PrePrepare does not propose this header: another block or height")]
    HeaderNotProposed,
    #[error("the header names another proposer than the PrePrepare's signer")]
    ProposerMismatch,
    #[error("the parent header is not the proposed block's parent: another id or height")]
    WrongParent,
    #[error("the stamp follows the parent's: there is no regression to show")]
    StampFollows,
}

// ── DoubleSign ─────────────────────────────────────────────────────────────────────────────────

/// Two conflicting votes, in canonical order. Fields are private: a value exists only if
/// [`check_double_sign`] accepted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleSign {
    first: Vote,
    second: Vote,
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

// ── CausalRegression ───────────────────────────────────────────────────────────────────────────

/// A validator's proposal of a block whose causal stamp does not follow its parent's (G7 · S2).
/// Fields are private: a value exists only if [`check_causal_regression`] accepted it, whether it
/// was built or decoded, nested or alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(into = "CausalRegressionWire", try_from = "CausalRegressionWire")]
pub struct CausalRegression {
    /// The offender's signed `PrePrepare` for the regressing block.
    pre_prepare: Vote,
    /// The regressing block's header: its id is the `PrePrepare`'s block.
    header: BlockHeader,
    /// The parent's header: its id is `header.parent`, so the offender's signature covers it
    /// through two hashes (see the module documentation).
    parent: BlockHeader,
}

/// Every rule of a causal regression's shape, in the order checked; the first broken one is
/// returned. Shared by [`CausalRegression::new`] and the decoder.
///
/// What it leaves to the validator set: that the `PrePrepare`'s signature verifies under the
/// offender's key for its height. On success, returns the rule the stamp breaks.
pub fn check_causal_regression(
    pre_prepare: &Vote,
    header: &BlockHeader,
    parent: &BlockHeader,
) -> Result<StampFault, EvidenceFault> {
    if pre_prepare.phase != VotePhase::PrePrepare {
        return Err(EvidenceFault::NotPrePrepare(pre_prepare.phase));
    }
    if pre_prepare.block_id != header.id() || pre_prepare.height != header.height {
        return Err(EvidenceFault::HeaderNotProposed);
    }
    // Only a proposer's own block convicts it. A re-proposal (a valid round) carries another
    // validator's block, which a quorum already prevoted, so it is that block's proposer whose
    // stamp is wrong, and the header names them.
    if header.proposer != pre_prepare.voter {
        return Err(EvidenceFault::ProposerMismatch);
    }
    if header.parent != parent.id() || parent.height.checked_add(1) != Some(header.height) {
        return Err(EvidenceFault::WrongParent);
    }
    match CausalStamp::check_successor(&parent.causal_stamp, &header.causal_stamp) {
        Ok(()) => Err(EvidenceFault::StampFollows),
        Err(fault) => Ok(fault),
    }
}

impl CausalRegression {
    /// The evidence that `pre_prepare` proposed `header`, whose stamp does not follow its
    /// parent's, `parent`.
    pub fn new(
        pre_prepare: Vote,
        header: BlockHeader,
        parent: BlockHeader,
    ) -> Result<Self, EvidenceFault> {
        check_causal_regression(&pre_prepare, &header, &parent)?;
        Ok(CausalRegression {
            pre_prepare,
            header,
            parent,
        })
    }

    /// The validator that signed the proposal: the header's proposer.
    pub fn offender(&self) -> ValidatorId {
        self.pre_prepare.voter
    }

    /// The regressing block's height.
    pub fn height(&self) -> u64 {
        self.header.height
    }

    /// Which rule the stamp breaks: there is always one, or the evidence would not exist.
    pub fn fault(&self) -> StampFault {
        CausalStamp::check_successor(&self.parent.causal_stamp, &self.header.causal_stamp)
            .expect_err("a CausalRegression exists only for a stamp that does not follow")
    }

    pub fn pre_prepare(&self) -> &Vote {
        &self.pre_prepare
    }

    pub fn header(&self) -> &BlockHeader {
        &self.header
    }

    pub fn parent(&self) -> &BlockHeader {
        &self.parent
    }
}

/// A causal regression on the wire, in layout order: decoded first, then checked into a
/// [`CausalRegression`].
#[derive(Clone, Serialize, serde::Deserialize)]
struct CausalRegressionWire {
    pre_prepare: Vote,
    header: BlockHeader,
    parent: BlockHeader,
}

impl From<CausalRegression> for CausalRegressionWire {
    fn from(c: CausalRegression) -> Self {
        CausalRegressionWire {
            pre_prepare: c.pre_prepare,
            header: c.header,
            parent: c.parent,
        }
    }
}

impl TryFrom<CausalRegressionWire> for CausalRegression {
    type Error = EvidenceFault;

    fn try_from(w: CausalRegressionWire) -> Result<Self, EvidenceFault> {
        CausalRegression::new(w.pre_prepare, w.header, w.parent)
    }
}

// ── The kinded encoding ────────────────────────────────────────────────────────────────────────

impl Serialize for Evidence {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Evidence::DoubleSign(d) => kinded(s, Self::KIND_DOUBLE_SIGN, &(&d.first, &d.second)),
            Evidence::CausalRegression(c) => kinded(s, Self::KIND_CAUSAL_REGRESSION, c),
        }
    }
}

kinded_deserialize!(Evidence, "evidence", |kind, seq| match kind {
    Evidence::KIND_DOUBLE_SIGN => {
        let (first, second): (Vote, Vote) = element(&mut seq, 1)?;
        check_double_sign(&first, &second).map_err(de::Error::custom)?;
        Ok(Evidence::DoubleSign(DoubleSign { first, second }))
    }
    // Decoding a `CausalRegression` checks its shape (its wire form's `TryFrom`).
    Evidence::KIND_CAUSAL_REGRESSION => Ok(Evidence::CausalRegression(element(&mut seq, 1)?)),
    kind => Err(de::Error::custom(format!("unknown evidence kind {kind}"))),
});

impl Codec for Evidence {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_EVIDENCE_LEN)
    }
}
