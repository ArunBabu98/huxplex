//! Consensus messages on the wire — **G6 · S5**
//! ([plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D7, D10, D11, D24).
//!
//! Two families, each new at G6 and pinned by golden vectors in `tests/consensus/`:
//!
//! - **gossip**, on the `huxplex/consensus` topic: a [`ConsensusMessage`] is a proposal (in its
//!   [`ProposalEnvelope`]), a vote, or evidence;
//! - **the block protocol**, by request and response: a [`BlockRequest`] asks for one block by
//!   id, or for the committed blocks from a height on; a [`BlockResponse`] answers.
//!
//! # Layouts
//!
//! ```text
//! ProposalEnvelope = pre_prepare: Vote ‖ valid_round: Option<u32>
//!                    ‖ proof: Option<QuorumCertificate> ‖ header: BlockHeader
//! ConsensusMessage = kind: u8 ‖ payload      1 = ProposalEnvelope, 2 = Vote, 3 = Evidence
//! BlockRequest     = kind: u8 ‖ payload      1 = BlockId (GetBlock),
//!                                            2 = from: u64 ‖ max: u8 (GetCommitted, 1 ..= 64)
//! BlockResponse    = kind: u8 ‖ payload      1 = Option<Block>,
//!                                            2 = [Block ‖ commit: QuorumCertificate] (≤ 64)
//! ```
//!
//! Kind codes are explicit, never declaration order, so adding a kind later cannot move a byte
//! of these (data-model §1 rules 6 and 8); `0` is never a kind.
//!
//! # What decoding checks, and what it does not
//!
//! Decoding checks **shape**: an envelope's vote is a `PrePrepare`, its header is the block the
//! vote names (same id, same height), and a valid round comes exactly with a proof; a batch
//! request asks for 1 to 64 blocks; a batch response holds at most 64. Whether the leader is the
//! round's, whether a signature or a certificate verifies, and whether a message is within the
//! node's window are the validator set's questions, asked by the pipeline in `hux-consensus`.
//!
//! The envelope carries the block's **header** rather than the block (D7: a 16 MiB block does not
//! fit a gossip envelope), so the pipeline can check the header against the proposal, and a fresh
//! proposal's `header.proposer` against its signer, before any body is fetched.

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess, Visitor},
    ser::SerializeTuple,
};

use super::{
    Block, BlockHeader, BlockId, Evidence, MAX_BLOCK_LEN, MAX_QC_LEN, QuorumCertificate, Vote,
    VotePhase,
};
use crate::codec::{Codec, CodecError, from_canonical, to_canonical};

/// The largest consensus message: a 256-signer proof-of-lock is about 630 KB, and a gossip
/// envelope carries at most 4 MiB.
pub const MAX_CONSENSUS_MESSAGE_LEN: usize = 2 * 1024 * 1024;
/// The most committed blocks one request may ask for, and one response may hold.
pub const MAX_COMMITTED_BATCH: u8 = 64;
/// The largest block request.
pub const MAX_BLOCK_REQUEST_LEN: usize = 64;
/// The largest block response: room for one maximal block and one maximal certificate. A
/// responder sends as many committed blocks as fit.
pub const MAX_BLOCK_RESPONSE_LEN: usize = MAX_BLOCK_LEN + MAX_QC_LEN + 1024;

// ── ProposalEnvelope ──────────────────────────────────────────────────────────────────────────

/// Why the parts of an envelope do not fit together.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeFault {
    #[error("an envelope carries a PrePrepare, not a {0:?}")]
    NotPrePrepare(VotePhase),
    #[error("the header is not the block the PrePrepare names")]
    HeaderMismatch,
    #[error("the header's height is not the PrePrepare's")]
    HeightMismatch,
    #[error("a valid round without its proof-of-lock, or a proof without a valid round")]
    ProofMismatch,
}

/// A proposal as it travels: the round leader's `PrePrepare`, the proof-of-lock exactly when it
/// re-proposes a value from `valid_round`, and the proposed block's header. Fields are private:
/// a value exists only if its parts fit (see [`EnvelopeFault`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "EnvelopeWire", try_from = "EnvelopeWire")]
pub struct ProposalEnvelope {
    pre_prepare: Vote,
    valid_round: Option<u32>,
    proof: Option<QuorumCertificate>,
    header: BlockHeader,
}

#[derive(Clone, Serialize, Deserialize)]
struct EnvelopeWire {
    pre_prepare: Vote,
    valid_round: Option<u32>,
    proof: Option<QuorumCertificate>,
    header: BlockHeader,
}

impl ProposalEnvelope {
    /// Puts a proposal's parts together, refusing parts that do not fit.
    pub fn new(
        pre_prepare: Vote,
        valid_round: Option<u32>,
        proof: Option<QuorumCertificate>,
        header: BlockHeader,
    ) -> Result<Self, EnvelopeFault> {
        if pre_prepare.phase != VotePhase::PrePrepare {
            return Err(EnvelopeFault::NotPrePrepare(pre_prepare.phase));
        }
        if header.id() != pre_prepare.block_id {
            return Err(EnvelopeFault::HeaderMismatch);
        }
        if header.height != pre_prepare.height {
            return Err(EnvelopeFault::HeightMismatch);
        }
        if valid_round.is_some() != proof.is_some() {
            return Err(EnvelopeFault::ProofMismatch);
        }
        Ok(ProposalEnvelope {
            pre_prepare,
            valid_round,
            proof,
            header,
        })
    }

    /// The leader's signed `PrePrepare`.
    pub fn pre_prepare(&self) -> &Vote {
        &self.pre_prepare
    }

    /// Tendermint's `vr`, when the value is re-proposed.
    pub fn valid_round(&self) -> Option<u32> {
        self.valid_round
    }

    /// The proof-of-lock, exactly when [`Self::valid_round`] is given.
    pub fn proof(&self) -> Option<&QuorumCertificate> {
        self.proof.as_ref()
    }

    /// The proposed block's header: its id is the `PrePrepare`'s block.
    pub fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// The parts: `(pre_prepare, valid_round, proof, header)`.
    pub fn into_parts(self) -> (Vote, Option<u32>, Option<QuorumCertificate>, BlockHeader) {
        (self.pre_prepare, self.valid_round, self.proof, self.header)
    }
}

impl From<ProposalEnvelope> for EnvelopeWire {
    fn from(e: ProposalEnvelope) -> Self {
        EnvelopeWire {
            pre_prepare: e.pre_prepare,
            valid_round: e.valid_round,
            proof: e.proof,
            header: e.header,
        }
    }
}

impl TryFrom<EnvelopeWire> for ProposalEnvelope {
    type Error = EnvelopeFault;

    fn try_from(w: EnvelopeWire) -> Result<Self, EnvelopeFault> {
        ProposalEnvelope::new(w.pre_prepare, w.valid_round, w.proof, w.header)
    }
}

// ── Kinded enums ──────────────────────────────────────────────────────────────────────────────

/// Serialises `(kind, payload)` as a two-element tuple, which the canonical codec writes as the
/// kind byte followed by the payload.
fn kinded<S: Serializer, T: Serialize>(s: S, kind: u8, payload: &T) -> Result<S::Ok, S::Error> {
    let mut t = s.serialize_tuple(2)?;
    t.serialize_element(&kind)?;
    t.serialize_element(payload)?;
    t.end()
}

/// Reads the next element of a kinded tuple, or fails as a short one.
fn element<'de, A: SeqAccess<'de>, T: Deserialize<'de>>(
    seq: &mut A,
    at: usize,
) -> Result<T, A::Error> {
    seq.next_element()?
        .ok_or_else(|| de::Error::invalid_length(at, &"a kind and its payload"))
}

/// Implements `Deserialize` for a kinded type: `$body` reads the kind (bound to `$kind`) and
/// decodes the payload with `element(&mut $seq, 1)`, refusing an unknown kind by name.
macro_rules! kinded_deserialize {
    ($ty:ty, $what:literal, |$kind:ident, $seq:ident| $body:expr) => {
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct KindVisitor;

                impl<'de> Visitor<'de> for KindVisitor {
                    type Value = $ty;

                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str(concat!("a ", $what, " kind and its payload"))
                    }

                    fn visit_seq<A: SeqAccess<'de>>(self, mut $seq: A) -> Result<$ty, A::Error> {
                        let $kind: u8 = element(&mut $seq, 0)?;
                        $body
                    }
                }

                d.deserialize_tuple(2, KindVisitor)
            }
        }
    };
}

// ── ConsensusMessage ──────────────────────────────────────────────────────────────────────────

/// What travels on the `huxplex/consensus` gossip topic (D7, D24).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusMessage {
    Proposal(ProposalEnvelope),
    Vote(Vote),
    Evidence(Evidence),
}

impl ConsensusMessage {
    pub const KIND_PROPOSAL: u8 = 1;
    pub const KIND_VOTE: u8 = 2;
    pub const KIND_EVIDENCE: u8 = 3;
}

impl Serialize for ConsensusMessage {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            ConsensusMessage::Proposal(p) => kinded(s, Self::KIND_PROPOSAL, p),
            ConsensusMessage::Vote(v) => kinded(s, Self::KIND_VOTE, v),
            ConsensusMessage::Evidence(e) => kinded(s, Self::KIND_EVIDENCE, e),
        }
    }
}

kinded_deserialize!(
    ConsensusMessage,
    "consensus message",
    |kind, seq| match kind {
        ConsensusMessage::KIND_PROPOSAL => Ok(ConsensusMessage::Proposal(element(&mut seq, 1)?)),
        ConsensusMessage::KIND_VOTE => Ok(ConsensusMessage::Vote(element(&mut seq, 1)?)),
        ConsensusMessage::KIND_EVIDENCE => Ok(ConsensusMessage::Evidence(element(&mut seq, 1)?)),
        kind => Err(de::Error::custom(format!(
            "unknown consensus message kind {kind}"
        ))),
    }
);

impl Codec for ConsensusMessage {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_CONSENSUS_MESSAGE_LEN)
    }
}

// ── The block protocol ────────────────────────────────────────────────────────────────────────

/// A request on `/huxplex/{network}/block/1.0.0` (D11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockRequest {
    /// One block, by id.
    GetBlock(BlockId),
    /// The committed blocks from height `from`, at most `max` (1 to 64) of them, each with its
    /// `Commit` certificate.
    GetCommitted { from: u64, max: u8 },
}

impl BlockRequest {
    pub const KIND_GET_BLOCK: u8 = 1;
    pub const KIND_GET_COMMITTED: u8 = 2;
}

impl Serialize for BlockRequest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            BlockRequest::GetBlock(id) => kinded(s, Self::KIND_GET_BLOCK, id),
            BlockRequest::GetCommitted { from, max } => {
                kinded(s, Self::KIND_GET_COMMITTED, &(*from, *max))
            }
        }
    }
}

kinded_deserialize!(BlockRequest, "block request", |kind, seq| match kind {
    BlockRequest::KIND_GET_BLOCK => Ok(BlockRequest::GetBlock(element(&mut seq, 1)?)),
    BlockRequest::KIND_GET_COMMITTED => {
        let (from, max): (u64, u8) = element(&mut seq, 1)?;
        if max == 0 || max > MAX_COMMITTED_BATCH {
            return Err(de::Error::custom(format!(
                "a batch of {max} blocks; between 1 and {MAX_COMMITTED_BATCH}"
            )));
        }
        Ok(BlockRequest::GetCommitted { from, max })
    }
    kind => Err(de::Error::custom(format!(
        "unknown block request kind {kind}"
    ))),
});

impl Codec for BlockRequest {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_BLOCK_REQUEST_LEN)
    }
}

/// A committed block and the `Commit` certificate that decided it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedBlock {
    pub block: Block,
    pub commit: QuorumCertificate,
}

/// A response on `/huxplex/{network}/block/1.0.0` (D11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockResponse {
    /// The block asked for, or `None` if the responder does not hold it. (Boxed in memory only:
    /// a box encodes as its contents.)
    Block(Option<Box<Block>>),
    /// Committed blocks from the height asked for, in order, at most 64; empty if the responder
    /// has none from there.
    Committed(Vec<CommittedBlock>),
}

impl BlockResponse {
    pub const KIND_BLOCK: u8 = 1;
    pub const KIND_COMMITTED: u8 = 2;
}

impl Serialize for BlockResponse {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            BlockResponse::Block(b) => kinded(s, Self::KIND_BLOCK, b),
            BlockResponse::Committed(c) => kinded(s, Self::KIND_COMMITTED, c),
        }
    }
}

kinded_deserialize!(BlockResponse, "block response", |kind, seq| match kind {
    BlockResponse::KIND_BLOCK => Ok(BlockResponse::Block(element(&mut seq, 1)?)),
    BlockResponse::KIND_COMMITTED => {
        let committed: Vec<CommittedBlock> = element(&mut seq, 1)?;
        if committed.len() > MAX_COMMITTED_BATCH as usize {
            return Err(de::Error::custom(format!(
                "{} committed blocks; at most {MAX_COMMITTED_BATCH}",
                committed.len()
            )));
        }
        Ok(BlockResponse::Committed(committed))
    }
    kind => Err(de::Error::custom(format!(
        "unknown block response kind {kind}"
    ))),
});

impl Codec for BlockResponse {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_BLOCK_RESPONSE_LEN)
    }
}
