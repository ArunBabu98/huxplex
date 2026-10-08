//! `Resource` — the unit of HRM state ([ADR-0003](../../../../docs/adr/0003-state-model-hrm.md),
//! data-model spec §3.1), its commitment and its nullifier. **G2b · E3.**
//!
//! # Layout — frozen at G2b
//!
//! ```text
//! Resource = suite: (u32 role = Transaction, u16 version)
//!          ‖ logic_ref: [u8; 32] ‖ label: [u8; 32]
//!          ‖ quantity: varint u128 ‖ data: len ‖ bytes
//!          ‖ nonce: varint u64 ‖ ephemeral: u8 (0 | 1)
//! ```

use hux_crypto::{hash::domain::HashDomain, suite::AlgoSuite, traits::state_hasher};
use serde::{Deserialize, Serialize};

use super::{Amount, Hash32, MAX_RESOURCE_LEN, Nullifier, ResourceCommitment};
use crate::{
    codec::{Codec, CodecError, from_canonical, to_canonical},
    wire,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    /// `(Transaction, version)`: the role of the signatures that consume it (spec §5, `tx:v1`).
    #[serde(
        serialize_with = "wire::suite::serialize",
        deserialize_with = "wire::suite::transaction"
    )]
    pub suite: AlgoSuite,
    /// Hash of the controlling logic (signature logic or a HuxVM program).
    pub logic_ref: Hash32,
    /// Asset / kind discriminator.
    pub label: Hash32,
    /// Fungible amount; 0 for a pure-data resource.
    pub quantity: Amount,
    /// Opaque application datum, itself canonical-encoded by its owner.
    pub data: Vec<u8>,
    /// Uniqueness: two otherwise identical resources differ here, so their commitments do.
    pub nonce: u64,
    /// Consumed within the transaction that creates it, rather than persisted.
    pub ephemeral: bool,
}

impl Resource {
    /// `H(commitment, Codec(self))`, BLAKE3-256 in the commitment domain.
    pub fn commitment(&self) -> ResourceCommitment {
        ResourceCommitment(state_hasher().hash(HashDomain::COMMITMENT, &self.encode()))
    }

    /// `H(nullifier, Codec(self) ‖ spender_binding)`. The binding is fixed-width and last, so the
    /// boundary between the two is unambiguous. What it binds is the state transition's to
    /// define (G3; HRM spec open question) — the encoding of the input is fixed here (D4).
    pub fn nullifier(&self, spender_binding: &Hash32) -> Nullifier {
        let mut input = self.encode();
        input.extend_from_slice(spender_binding);
        Nullifier(state_hasher().hash(HashDomain::NULLIFIER, &input))
    }
}

impl Codec for Resource {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_RESOURCE_LEN)
    }
}
