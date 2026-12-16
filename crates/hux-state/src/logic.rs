//! Resource logic in v1: the **signature-logic** builtin, the eUTXO subset (HRM spec §3;
//! [ADR-0024 §4](../../../../docs/adr/0024-g3-ledger-foundations.md)).
//!
//! A resource under signature logic has
//!
//! ```text
//! logic_ref = SIGNATURE_LOGIC_V1 = H(builtin-logic, "signature")
//! data      = Codec(WirePublicKey)        the owner's key: scheme ‖ len ‖ bytes
//! ```
//!
//! and is consumed by a [`LogicProof::Signature`](hux_types::consensus::LogicProof::Signature)
//! pointing at a witness that verifies under that key, over `Codec(TxBody)`, in
//! `huxplex-{network}:tx:v1`. The key is public from creation: pay-to-public-key, because
//! ML-DSA's security does not rest on hiding it, and a hidden key would need a transaction field
//! the frozen layout does not have.
//!
//! Program logic (HuxVM) is G4's. Until then a program proof is refused (decision D9), and no
//! resource may be created under a logic the ledger cannot evaluate (D8), so every live resource
//! stays spendable.

use std::sync::OnceLock;

use hux_crypto::{
    context::Network, hash::domain::HashDomain, publickey::PublicKey, suite::AlgoSuite,
    traits::state_hasher,
};
use hux_types::{
    codec::{from_canonical, to_canonical},
    consensus::{Amount, Hash32, MAX_RESOURCE_LEN, Resource},
    wire::WirePublicKey,
};

/// `H(builtin-logic, "signature")`: the `logic_ref` of every signature-logic resource.
pub fn signature_logic() -> Hash32 {
    static REF: OnceLock<Hash32> = OnceLock::new();
    *REF.get_or_init(|| state_hasher().hash(HashDomain::BUILTIN_LOGIC, b"signature"))
}

/// The v1 transparent `spender_binding`, `H(spender-binding, network)`: the same for every
/// resource on a network (ADR-0024 §4). A shielded suite replaces it with a secret nullifier key,
/// at the same position in the nullifier's input.
pub fn spender_binding(network: Network) -> Hash32 {
    state_hasher().hash(HashDomain::SPENDER_BINDING, network.as_str().as_bytes())
}

/// The owner key a signature-logic resource's `data` names, or `None` if `data` is not exactly
/// one canonical `WirePublicKey` of a registered scheme at that scheme's key length.
pub fn owner_key(resource: &Resource) -> Option<PublicKey> {
    from_canonical::<WirePublicKey>(&resource.data, MAX_RESOURCE_LEN)
        .ok()
        .map(|wire| wire.0)
}

/// A live, spendable resource under signature logic, owned by `owner`.
pub fn owned_resource(
    suite: AlgoSuite,
    owner: &PublicKey,
    label: Hash32,
    quantity: Amount,
    nonce: u64,
) -> Resource {
    Resource {
        suite,
        logic_ref: signature_logic(),
        label,
        quantity,
        data: to_canonical(&WirePublicKey(owner.clone())),
        nonce,
        ephemeral: false,
    }
}
