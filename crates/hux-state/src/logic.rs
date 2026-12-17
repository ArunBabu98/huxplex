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
//! # Code resources (G4)
//!
//! A deployed HuxVM program is a **code resource** ([ADR-0025 §4]): a resource in one canonical
//! form, under [`code_logic`], whose `data` is the program as deployed.
//!
//! ```text
//! CodeResource(program) = Resource { suite, logic_ref: CODE_LOGIC_V1, label: 0³², quantity: 0,
//!                                    data: program, nonce: 0, ephemeral: false }
//! program id            = ResourceCommitment(CodeResource(program))
//! ```
//!
//! Deploying is creating one ([`code_resource`]); the program's id is its commitment
//! ([`program_id`]), and finding a program is looking up a live resource ([`deployed_program`]).
//! A code resource is never consumable, so a deployed program stays deployed. Nothing about code
//! needs a table, a set or a store format of its own (G4 plan D17).
//!
//! # Resources under a program (G4 · S7)
//!
//! Any `logic_ref` other than the two builtins names a program: a resource under program `id`
//! has `logic_ref = id`, and is consumed by a
//! [`LogicProof::Program`](hux_types::consensus::LogicProof::Program) whose bytes are the
//! program's arguments, when that program, run once for the input, accepts
//! ([`crate::stf::run_programs`]). One may be created only while its program is live, which,
//! code being never consumed, means for good: every live resource stays spendable (D8).
//!
//! [ADR-0025 §4]: ../../../../docs/adr/0025-g4-huxvm-foundations.md

use std::sync::OnceLock;

use hux_crypto::{
    context::Network, hash::domain::HashDomain, publickey::PublicKey, suite::AlgoSuite,
    traits::state_hasher,
};
use hux_types::{
    codec::{from_canonical, to_canonical},
    consensus::{Amount, Hash32, MAX_RESOURCE_LEN, Resource, ResourceCommitment},
    wire::WirePublicKey,
};

use crate::{error::StoreError, stf::StateView};

/// `H(builtin-logic, "signature")`: the `logic_ref` of every signature-logic resource.
pub fn signature_logic() -> Hash32 {
    static REF: OnceLock<Hash32> = OnceLock::new();
    *REF.get_or_init(|| state_hasher().hash(HashDomain::BUILTIN_LOGIC, b"signature"))
}

/// `CODE_LOGIC_V1 = H(builtin-logic, "code")`: the `logic_ref` of every **code resource**, the
/// resource that holds a deployed HuxVM program ([ADR-0025 §4]).
///
/// A program's id is its code resource's commitment, and a resource under that program names
/// the id as its `logic_ref`. A code resource itself is never consumable, so a deployed program
/// stays deployed. See the [module documentation](self).
///
/// [ADR-0025 §4]: ../../../../docs/adr/0025-g4-huxvm-foundations.md
pub fn code_logic() -> Hash32 {
    static REF: OnceLock<Hash32> = OnceLock::new();
    *REF.get_or_init(|| state_hasher().hash(HashDomain::BUILTIN_LOGIC, b"code"))
}

/// The code resource that deploys `program` in `suite`: the one canonical form (see the
/// [module documentation](self)). Its commitment is the program's id.
pub fn code_resource(suite: AlgoSuite, program: Vec<u8>) -> Resource {
    Resource {
        suite,
        logic_ref: code_logic(),
        label: [0; 32],
        quantity: 0,
        data: program,
        nonce: 0,
        ephemeral: false,
    }
}

/// The id `program` has once deployed in `suite`: its code resource's commitment. A resource
/// under the program names this as its `logic_ref`.
pub fn program_id(suite: AlgoSuite, program: &[u8]) -> Hash32 {
    code_resource(suite, program.to_vec()).commitment().0
}

/// Whether `resource` is a code resource: under [`code_logic`]. Such a resource is never
/// consumable (`CodeNotSpendable`).
pub fn is_code(resource: &Resource) -> bool {
    resource.logic_ref == code_logic()
}

/// Whether a code resource is in the canonical form, [`code_resource`]`(resource.suite,
/// resource.data)`: every field but the suite and the program fixed. A non-canonical code
/// resource is refused at deploy (`NonCanonicalCode`), so a program has exactly one id per suite.
pub fn is_canonical_code(resource: &Resource) -> bool {
    is_code(resource)
        && resource.label == [0; 32]
        && resource.quantity == 0
        && resource.nonce == 0
        && !resource.ephemeral
}

/// The program deployed as `id`: the bytes of the live code resource whose commitment is `id`.
/// `None` if no resource is live under that commitment, or if the one that is is not code, so
/// a signature-logic resource's commitment never names a program.
///
/// This is the whole of program lookup (G4 plan D17): code needs no index of its own.
pub fn deployed_program(view: &dyn StateView, id: &Hash32) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(view
        .live_resource(&ResourceCommitment(*id))?
        .filter(is_code)
        .map(|resource| resource.data))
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
