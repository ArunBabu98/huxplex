//! `BlockHeader`, `Block` and `CausalStamp` — data-model spec §3.3, §3.5. **G2b · E5.**
//!
//! # Layout — frozen at G2b
//!
//! ```text
//! CausalStamp = vclock: len ‖ (shard: varint u16 ‖ counter: varint u64)…  (keys strictly ascending)
//!             ‖ hlc: varint u64
//! BlockHeader = suite: (u32 role = QuorumCert, u16 version) ‖ height: varint u64
//!             ‖ shard_id: varint u16 ‖ parent: [u8; 32] ‖ state_root: [u8; 32]
//!             ‖ tx_root: [u8; 32] ‖ causal_stamp ‖ proposer: [u8; 32] ‖ timestamp: varint u64
//! Block       = header ‖ body: len ‖ Transaction… ‖ qc: 0 | 1 ‖ QuorumCertificate
//! ```
//!
//! The header's descriptor is `QuorumCert`: a header is what the `block:{phase}:v1` votes sign
//! (through its `BlockId`). `qc` certifies the **parent** (HotStuff-2 shape, ADR-0004; decision
//! D5) and is absent only at genesis — which is the state transition's to enforce, not the
//! encoding's. The vector clock is keyed by `ShardId`: the spec's `ShardId | NodeId` is
//! unresolved, and a shard key is what a single-shard v1 can populate.

use std::collections::BTreeMap;

use hux_crypto::{hash::domain::HashDomain, suite::AlgoSuite, traits::state_hasher};
use serde::{Deserialize, Serialize};

use super::{
    BlockId, Hash32, MAX_BLOCK_HEADER_LEN, MAX_BLOCK_LEN, QuorumCertificate, ShardId, Transaction,
    ValidatorId,
};
use crate::{
    codec::{Codec, CodecError, from_canonical, to_canonical},
    wire,
};

/// Vector clock plus hybrid logical clock (HRM spec §4). Causal regression is slashable (G6).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalStamp {
    /// Sorted by construction; a decoded unsorted or duplicated key is refused as non-canonical.
    pub vclock: BTreeMap<ShardId, u64>,
    pub hlc: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    #[serde(
        serialize_with = "wire::suite::serialize",
        deserialize_with = "wire::suite::quorum_cert"
    )]
    pub suite: AlgoSuite,
    pub height: u64,
    pub shard_id: ShardId,
    pub parent: BlockId,
    /// Root of the state tree (BLAKE3; G3).
    pub state_root: Hash32,
    /// Merkle root over the body's `TxId`s (G3 defines the tree).
    pub tx_root: Hash32,
    pub causal_stamp: CausalStamp,
    pub proposer: ValidatorId,
    /// HLC physical component — advisory, never trusted by consensus.
    pub timestamp: u64,
}

impl BlockHeader {
    /// `H(blockid, Codec(self))`.
    pub fn id(&self) -> BlockId {
        BlockId(state_hasher().hash(HashDomain::BLOCK_ID, &self.encode()))
    }
}

impl Codec for BlockHeader {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_BLOCK_HEADER_LEN)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub body: Vec<Transaction>,
    /// The parent's certificate; `None` only at genesis.
    pub qc: Option<QuorumCertificate>,
}

impl Block {
    pub fn id(&self) -> BlockId {
        self.header.id()
    }
}

impl Codec for Block {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_BLOCK_LEN)
    }
}
