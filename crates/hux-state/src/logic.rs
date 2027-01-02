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
//! # The chain-spec marker (G6 · S1)
//!
//! Genesis may commit a chain spec's id, the hash of the validator set and its key schedule
//! ([ADR-0026], first amendment), as one more resource in one canonical form:
//!
//! ```text
//! ChainSpecMarker(id) = Resource { suite, logic_ref: CHAIN_SPEC_LOGIC_V1, label: id, quantity: 0,
//!                                  data: [], nonce: 0, ephemeral: false }
//! CHAIN_SPEC_LOGIC_V1 = H(builtin-logic, "chain-spec")
//! ```
//!
//! Its commitment enters the genesis `state_root`, so two chain specs give two genesis blocks.
//! It needs no rule of its own to stay put: its `logic_ref` is a builtin hash, never a code
//! resource's commitment, so no program is deployed under it. A transaction output carrying it
//! is `OutputProgramUnavailable`, and an input spending it is `ProgramNotDeployed`. Only
//! [`Ledger::genesis`](crate::ledger::Ledger::genesis) creates one.
//!
//! # Bonds (G7 · S4)
//!
//! A validator's stake is a **bond**: HUX under a third builtin logic ([ADR-0027] §3, plan D3).
//!
//! ```text
//! Bond(validator, quantity, nonce) = Resource { suite, logic_ref: STAKE_LOGIC_V1, label: HUX_LABEL,
//!                                               quantity, data: Codec(ValidatorId), nonce,
//!                                               ephemeral: false }
//! STAKE_LOGIC_V1 = H(builtin-logic, "stake")
//! ```
//!
//! Bonds are created only at genesis: a transaction output under stake logic is `OutputBond`.
//! Genesis holds each validator to exactly one bond of at least `min_bond`, and refuses a bond
//! naming anyone else ([`crate::ledger`]). Its owner cannot spend it: v1's validator set is
//! static, so there is nothing to unbond into, and an unbonding period would be a time lock. The
//! one way a bond is consumed is a **slash**: a transaction whose only input is the bond, whose
//! proof is evidence that the bond's validator misbehaved (`LogicProof::Evidence`), and which
//! creates nothing, so the whole bond burns ([`crate::stf`], checks 3, 6, 10). A slash owes no
//! fee (G7 · S5, owner's decision): it is authorised by its evidence, not paid for, so no price a
//! quorum sets can make a validator unslashable. Its input is then gone, so a second slash of the
//! same bond is `InputNotLive`: a validator is slashed once.
//!
//! # The parameters resource (G7 · S5)
//!
//! A chain may keep its governed parameters ([`Parameters`]) in state, in one resource under a
//! fourth builtin logic ([ADR-0027] §4, plan D6):
//!
//! ```text
//! ParametersResource(p, nonce) = Resource { suite, logic_ref: PARAMETERS_LOGIC_V1,
//!                                           label: PARAMETERS_LABEL, quantity: 1,
//!                                           data: Codec(Parameters), nonce, ephemeral: false }
//! PARAMETERS_LOGIC_V1 = H(builtin-logic, "parameters")
//! PARAMETERS_LABEL    = H(label, "parameters")
//! ```
//!
//! Genesis allocates at most one. It is consumed only by a **parameter change**: a transaction
//! whose only input is it, whose proof is a quorum of validators (`LogicProof::Quorum`), and
//! whose only output is the next parameters resource. Its label is its own and its quantity 1,
//! so check 9 keeps exactly one in existence: no transaction can mint a second, and a change
//! cannot destroy it. A change owes no fee, as a slash owes none. The next block is checked
//! under the new parameters ([`crate::ledger`]).
//!
//! [ADR-0025 §4]: ../../../../docs/adr/0025-g4-huxvm-foundations.md
//! [ADR-0026]: ../../../../docs/adr/0026-g6-consensus-foundations.md
//! [ADR-0027]: ../../../../docs/adr/0027-g7-economy-and-devnet-foundations.md

use std::sync::OnceLock;

use hux_crypto::{
    context::Network, hash::domain::HashDomain, publickey::PublicKey, suite::AlgoSuite,
    traits::state_hasher,
};
use hux_types::{
    codec::{from_canonical, to_canonical},
    consensus::{Amount, Hash32, MAX_RESOURCE_LEN, Resource, ResourceCommitment, ValidatorId},
    wire::WirePublicKey,
};

use crate::{error::StoreError, fee::hux_label, params::Parameters, stf::StateView};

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

/// `CHAIN_SPEC_LOGIC_V1 = H(builtin-logic, "chain-spec")`: the `logic_ref` of the chain-spec
/// marker (see the [module documentation](self)).
pub fn chain_spec_logic() -> Hash32 {
    static REF: OnceLock<Hash32> = OnceLock::new();
    *REF.get_or_init(|| state_hasher().hash(HashDomain::BUILTIN_LOGIC, b"chain-spec"))
}

/// `STAKE_LOGIC_V1 = H(builtin-logic, "stake")`: the `logic_ref` of every bond (see the
/// [module documentation](self#bonds-g7--s4)).
pub fn stake_logic() -> Hash32 {
    static REF: OnceLock<Hash32> = OnceLock::new();
    *REF.get_or_init(|| state_hasher().hash(HashDomain::BUILTIN_LOGIC, b"stake"))
}

/// The bond of `quantity` HUX that `validator` holds, in `suite`: the one form genesis accepts
/// besides its `nonce`, which keeps two bonds of one quantity apart.
pub fn bond(suite: AlgoSuite, validator: ValidatorId, quantity: Amount, nonce: u64) -> Resource {
    Resource {
        suite,
        logic_ref: stake_logic(),
        label: hux_label(),
        quantity,
        data: to_canonical(&validator),
        nonce,
        ephemeral: false,
    }
}

/// Whether `resource` is under [`stake_logic`].
pub fn is_bond(resource: &Resource) -> bool {
    resource.logic_ref == stake_logic()
}

/// The validator a bond names, or `None` if `resource` is not a well-formed bond: under stake
/// logic, holding HUX, not ephemeral, with `data` exactly one canonical `ValidatorId`.
pub fn bond_validator(resource: &Resource) -> Option<ValidatorId> {
    if !is_bond(resource) || resource.label != hux_label() || resource.ephemeral {
        return None;
    }
    from_canonical::<ValidatorId>(&resource.data, MAX_RESOURCE_LEN).ok()
}

/// `PARAMETERS_LOGIC_V1 = H(builtin-logic, "parameters")`: the `logic_ref` of the parameters
/// resource (see the [module documentation](self#the-parameters-resource-g7--s5)).
pub fn parameters_logic() -> Hash32 {
    static REF: OnceLock<Hash32> = OnceLock::new();
    *REF.get_or_init(|| state_hasher().hash(HashDomain::BUILTIN_LOGIC, b"parameters"))
}

/// `PARAMETERS_LABEL = H(label, "parameters")`: the parameters resource's label, its own so that
/// check 9 conserves it.
pub fn parameters_label() -> Hash32 {
    static LABEL: OnceLock<Hash32> = OnceLock::new();
    *LABEL.get_or_init(|| state_hasher().hash(HashDomain::LABEL, b"parameters"))
}

/// The parameters resource holding `parameters`, in `suite`: the one form the ledger accepts
/// besides its `nonce`, which a change raises so that the next resource is always fresh.
pub fn parameters_resource(suite: AlgoSuite, parameters: &Parameters, nonce: u64) -> Resource {
    Resource {
        suite,
        logic_ref: parameters_logic(),
        label: parameters_label(),
        quantity: 1,
        data: to_canonical(parameters),
        nonce,
        ephemeral: false,
    }
}

/// Whether `resource` is under [`parameters_logic`].
pub fn is_parameters(resource: &Resource) -> bool {
    resource.logic_ref == parameters_logic()
}

/// The parameters `resource` holds, or `None` if it is not a well-formed parameters resource:
/// under the parameters logic, with its label, quantity 1, not ephemeral, and `data` exactly one
/// canonical [`Parameters`].
pub fn read_parameters(resource: &Resource) -> Option<Parameters> {
    if !is_parameters(resource)
        || resource.label != parameters_label()
        || resource.quantity != 1
        || resource.ephemeral
    {
        return None;
    }
    from_canonical::<Parameters>(&resource.data, MAX_RESOURCE_LEN).ok()
}

/// The chain-spec marker for the spec whose id is `spec_id`, in `suite` (a `Transaction`-role
/// descriptor, as every resource's): the one canonical form.
pub fn chain_spec_marker(suite: AlgoSuite, spec_id: Hash32) -> Resource {
    Resource {
        suite,
        logic_ref: chain_spec_logic(),
        label: spec_id,
        quantity: 0,
        data: Vec::new(),
        nonce: 0,
        ephemeral: false,
    }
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
