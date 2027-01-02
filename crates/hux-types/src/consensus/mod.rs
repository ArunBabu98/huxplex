//! The consensus types — gate **G2b** ([ADR-0022](../../../../docs/adr/0022-g2-split-wire-and-consensus-encoding.md),
//! [data-model spec §3](../../../../docs/15-specifications/01-data-model-and-encoding.md),
//! [plan](../../../../docs/18-implementation-plan/05-g2b-consensus-encoding.md)).
//!
//! Everything here encodes through the one [`crate::codec`] — G2a's, unchanged. ADR-0022 forbids
//! a second encoder, and there is none: these types derive serde, and `to_canonical` /
//! `from_canonical` are the only way in or out.
//!
//! # How the layouts are frozen
//!
//! **Field order in each struct is the byte layout**, and every field has a fixed integer width
//! (data-model open question #1, closed per type here). Each top-level type has a golden
//! encoding in `tests/consensus/`; changing a field's order, width or presence after that is a
//! new object version, not a refactor.
//!
//! # Invariants checked at decode, wherever the type is nested
//!
//! Checks live in `Deserialize`, not only in `Codec::decode`, so they hold for a `Transaction`
//! inside a `Block` exactly as for one decoded alone:
//!
//! - the descriptor carries the role the type is signed under ([`crate::wire::suite`]);
//! - enum tags are explicit codes, `0` never valid ([`LogicProof`], [`VotePhase`]);
//! - a QC's signers are strictly ascending and match its signatures one for one;
//! - maps are sorted with unique keys — postcard writes a `BTreeMap` sorted, and
//!   `from_canonical`'s re-encode check refuses any other order or a duplicate.
//!
//! Semantic validity — balances, nullifier freshness, quorum size, signer membership — is the
//! state transition's (G3) and consensus's (G6), not the encoding's.

pub mod block;
pub mod evidence;
mod kinded;
pub mod message;
pub mod resource;
pub mod transaction;
pub mod validator;
pub mod vote;

pub use block::{Block, BlockHeader, CausalStamp, STAMP_SHARD, StampFault, tx_root};
pub use evidence::{
    CausalRegression, DoubleSign, Evidence, EvidenceFault, EvidenceSlot, MAX_EVIDENCE_LEN,
};
pub use message::{
    BlockRequest, BlockResponse, CommittedBlock, ConsensusMessage, EnvelopeFault,
    MAX_BLOCK_REQUEST_LEN, MAX_BLOCK_RESPONSE_LEN, MAX_COMMITTED_BATCH, MAX_CONSENSUS_MESSAGE_LEN,
    ProposalEnvelope,
};
pub use resource::Resource;
pub use transaction::{LogicProof, OutputsMismatch, Transaction, TxBody, TxWeight};
pub use validator::{
    ChainName, ChainSpec, ChainSpecFault, MAX_CHAIN_NAME_LEN, MAX_CHAIN_SPEC_LEN,
    MAX_REGISTRATION_LEN, MAX_VALIDATORS, MAX_VOTE_KEYS, RegistrationError, RegistrationFault,
    RegistrationTerms, ValidatorRegistration,
};
pub use vote::{QuorumCertificate, Vote, VotePhase};

use serde::{Deserialize, Serialize};

/// A 256-bit digest: BLAKE3-256 or SHAKE-256 per domain (ADR-0010). Encoded as 32 raw bytes, no
/// length prefix.
pub type Hash32 = [u8; 32];
/// Matches the gossip topic's shard id.
pub type ShardId = u16;
/// A fungible quantity. No floats, ever.
pub type Amount = u128;

macro_rules! id32 {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub struct $name(pub Hash32);
    };
}

id32!(
    /// `H(commitment, Codec(Resource))` — what the CommitmentSet holds.
    ResourceCommitment
);
id32!(
    /// `H(nullifier, Codec(Resource) ‖ spender_binding)` — what the NullifierSet holds.
    Nullifier
);
id32!(
    /// `H(txid, Codec(TxBody))` — **witnesses excluded** (G2-T3).
    TxId
);
id32!(
    /// `H(blockid, Codec(BlockHeader))`.
    BlockId
);
id32!(
    /// A validator, as consensus names it: 32 bytes on the wire, frozen at G2b. Derived since G6
    /// as `SHAKE-256(identity_pk)[..32]` ([`ValidatorId::from_identity_key`], ADR-0026 §3).
    ValidatorId
);

impl BlockId {
    /// **`nil`**: the all-zero id, what a `Prepare` or `Commit` vote names when it votes for no
    /// block (ADR-0026 §1, Tendermint's `nil`). Reserved: no block may have this id, and no
    /// `PrePrepare` may propose it. A real header hashes to it with probability 2⁻²⁵⁶; the rule is
    /// stated anyway, so that case is defined rather than assumed away.
    pub const NIL: BlockId = BlockId([0; 32]);

    /// Whether this is [`BlockId::NIL`].
    pub fn is_nil(&self) -> bool {
        *self == BlockId::NIL
    }
}

/// Codec-level size bounds, checked before any decoding work. Sanity bounds against memory
/// exhaustion, **not** policy limits: per-transaction and per-block limits are `TxWeight`
/// governance parameters (data-model §3.4), enforced by the state transition.
pub const MAX_RESOURCE_LEN: usize = 64 * 1024;
pub const MAX_TRANSACTION_LEN: usize = 1024 * 1024;
pub const MAX_BLOCK_HEADER_LEN: usize = 64 * 1024;
pub const MAX_BLOCK_LEN: usize = 32 * 1024 * 1024;
pub const MAX_VOTE_LEN: usize = 16 * 1024;
pub const MAX_QC_LEN: usize = 8 * 1024 * 1024;
