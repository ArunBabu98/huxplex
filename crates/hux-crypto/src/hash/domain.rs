//! The hash-domain registry — every domain a protocol hash may be computed in, as code.
//!
//! The signature contexts have [`crate::context`]; hashes have this. Each consensus hash names
//! its domain, so a byte string that happens to be a valid encoding of two types still has
//! unrelated hashes in each role — a `Resource` commitment can never equal a `TxId` (G2b decision
//! D1). A [`HashDomain`] is constructible only here: a caller cannot invent an ad-hoc domain,
//! exactly as it cannot invent a signing context.
//!
//! Adding a domain is an append. Changing a string is a re-hash of all state that used it.

/// A registered hash domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashDomain(&'static str);

impl HashDomain {
    /// `ResourceCommitment = H(Codec(Resource))` — data-model spec §3.1.
    pub const COMMITMENT: HashDomain = HashDomain("huxplex:commitment:v1");
    /// `Nullifier = H(Codec(Resource) ‖ spender_binding)` — data-model spec §3.1.
    pub const NULLIFIER: HashDomain = HashDomain("huxplex:nullifier:v1");
    /// `TxId = H(Codec(TxBody))`, witnesses excluded — data-model spec §3.2.
    pub const TX_ID: HashDomain = HashDomain("huxplex:txid:v1");
    /// `BlockId = H(Codec(BlockHeader))` — data-model spec §3.3.
    pub const BLOCK_ID: HashDomain = HashDomain("huxplex:blockid:v1");

    /// Every registered domain. G2b's tests sweep it, as G1-T2 sweeps the signing contexts.
    pub const ALL: &'static [HashDomain] = &[
        HashDomain::COMMITMENT,
        HashDomain::NULLIFIER,
        HashDomain::TX_ID,
        HashDomain::BLOCK_ID,
    ];

    pub const fn as_str(self) -> &'static str {
        self.0
    }
}
