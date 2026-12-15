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
//!
//! # `tx_root` (G3 · S4, decision D5)
//!
//! ```text
//! tx_root([])  = 0³²
//! leaves       = [ H(txroot:leaf, TxId) for each transaction, in block order ]
//! level(n)     = pair up: H(txroot:node, l ‖ r); an odd last node is PROMOTED unchanged
//! tx_root      = the single node left
//! ```
//!
//! Promotion, not duplication: Bitcoin's duplicated odd node lets `[a, b, c]` and `[a, b, c, c]`
//! share a root (CVE-2012-2459). Leaves and nodes are hashed in different domains, so a leaf can
//! never stand in for a subtree. `TxId` covers each transaction's outputs through
//! `body.created`. Witnesses are deliberately outside the root: finality attests to them, and a
//! header has to stay verifiable after they are pruned.

use std::collections::BTreeMap;

use hux_crypto::{hash::domain::HashDomain, suite::AlgoSuite, traits::state_hasher};
use serde::{Deserialize, Serialize};

use super::{
    BlockId, Hash32, MAX_BLOCK_HEADER_LEN, MAX_BLOCK_LEN, QuorumCertificate, ShardId, Transaction,
    TxId, ValidatorId,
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

    /// The `tx_root` this block's body commits to (decision D5). A valid block's header carries
    /// exactly this; checking that is the ledger's (G3 · S6).
    pub fn compute_tx_root(&self) -> Hash32 {
        let ids: Vec<TxId> = self.body.iter().map(Transaction::id).collect();
        tx_root(&ids)
    }
}

/// The Merkle root over `ids` in order, as defined in this module's docs (decision D5).
pub fn tx_root(ids: &[TxId]) -> Hash32 {
    let hasher = state_hasher();
    let mut level: Vec<Hash32> = ids
        .iter()
        .map(|id| hasher.hash(HashDomain::TX_ROOT_LEAF, &id.0))
        .collect();
    if level.is_empty() {
        return [0; 32];
    }
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [left, right] => {
                    let mut input = [0u8; 64];
                    input[..32].copy_from_slice(left);
                    input[32..].copy_from_slice(right);
                    hasher.hash(HashDomain::TX_ROOT_NODE, &input)
                }
                // The odd one out moves up a level unchanged.
                [odd] => *odd,
                _ => unreachable!("chunks(2) yields one or two"),
            })
            .collect();
    }
    level[0]
}

impl Codec for Block {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_BLOCK_LEN)
    }
}
