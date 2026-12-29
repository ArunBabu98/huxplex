//! G7 · S5's fixtures: the staked chain of [`super::stake`], keeping its parameters in state, and
//! parameter changes signed by its validators' `Transaction` keys.
//!
//! The genesis parameters are the staked chain's own ([`stake::staked_params`]), so a ledger
//! opened with those and one opened on the governed chain agree until a change.

use std::sync::Arc;

use hux_crypto::signature::Keypair;
use hux_state::{
    builder,
    ledger::{GenesisConfig, Ledger},
    logic::{parameters_resource, spender_binding},
    params::Parameters,
    store::memory::MemoryStore,
};
use hux_types::consensus::{LogicProof, Resource, Transaction, TxBody, TxWeight, ValidatorId};

use super::{NET, stake, suite};

/// The governed values the chain starts with: the staked chain's.
pub fn genesis_parameters() -> Parameters {
    stake::staked_params().governed()
}

/// The parameters resource genesis allocates.
pub fn parameters_at_genesis() -> Resource {
    parameters_resource(suite(), &genesis_parameters(), 0)
}

/// The governed chain's genesis: the staked chain's, its parameters resource last, `extra`
/// allocations before it.
pub fn governed_config(extra: Vec<Resource>) -> GenesisConfig {
    let mut config = stake::staked_config(extra);
    config.allocations.push(parameters_at_genesis());
    config
}

/// A ledger on the governed chain at genesis, under the staked chain's test authority.
pub fn governed_ledger(extra: Vec<Resource>) -> Ledger<MemoryStore> {
    let mut ledger = Ledger::open(MemoryStore::new(), stake::staked_params());
    ledger.set_authority(Arc::new(stake::TestAuthority::staked()));
    ledger.init_genesis(&governed_config(extra)).unwrap();
    ledger
}

/// `genesis_parameters` with `gas_price` set to `price`.
pub fn priced(price: u64) -> Parameters {
    Parameters {
        gas_price: price,
        ..genesis_parameters()
    }
}

/// The change from `current` to `next`, signed by validators `signers` (by index) with their
/// `Transaction` keys, as the builder makes it: signers in ascending order.
pub fn change(current: &Resource, next: &Parameters, signers: &[u8]) -> Transaction {
    let keys: Vec<(ValidatorId, Keypair)> = signers
        .iter()
        .map(|&i| (stake::validator(i), stake::tx_key(i)))
        .collect();
    let refs: Vec<(ValidatorId, &Keypair)> = keys.iter().map(|(id, key)| (*id, key)).collect();
    builder::change_parameters(NET, current, next, &refs).unwrap()
}

/// A change from `current` to `next` with `signers` exactly as given, in that order and with
/// those keys: how a test puts an unsorted, repeated, foreign or forged quorum on the wire,
/// which the builder would not make. Otherwise as [`builder::change_parameters`].
pub fn change_as_given(
    current: &Resource,
    next: &Parameters,
    signers: &[(ValidatorId, Keypair)],
) -> Transaction {
    let renewed = parameters_resource(current.suite, next, current.nonce + 1);
    let mut body = TxBody {
        suite: current.suite,
        consumed: vec![current.commitment()],
        nullifiers: vec![current.nullifier(&spender_binding(NET))],
        created: vec![renewed.commitment()],
        proofs: vec![LogicProof::Quorum {
            signers: signers.iter().map(|(id, _)| *id).collect(),
        }],
        weight: TxWeight::default(),
    };
    let outputs = vec![renewed];
    builder::seal_weight(&mut body, &outputs, signers.len()).unwrap();
    let keys: Vec<&Keypair> = signers.iter().map(|(_, key)| key).collect();
    builder::sign(body, outputs, &keys, NET).unwrap()
}

/// Validator `i` signing with its own `Transaction` key.
pub fn signer(i: u8) -> (ValidatorId, Keypair) {
    (stake::validator(i), stake::tx_key(i))
}
