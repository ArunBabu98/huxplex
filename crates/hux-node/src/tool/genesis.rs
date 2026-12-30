//! A devnet's chain spec and genesis (G7 · S8, plan D9, D14), and the files the nodes read.
//!
//! The devnet's genesis carries the whole v1 economy (ADR-0027), so that what runs on it, the
//! 24-hour soak included, runs on every rule that ships:
//!
//! - **each validator bonded** with [`Recipe::bond`] HUX under the stake logic (ADR-0027 §3), so
//!   a double-sign burns stake;
//! - **the parameters in state** (§4), at the devnet's values but pricing gas at
//!   [`Recipe::gas_price`], so every payment pays a fee and validators can change them by a
//!   quorum;
//! - **load coins**: [`Recipe::coins`] HUX coins of [`Recipe::coin_value`] each, owned by the
//!   load key, which [`super::load`] spends.
//!
//! **The genesis file** is [`GenesisConfig`]'s canonical encoding ([`encode`], [`decode`]):
//! the suite, the allocations, the causal stamp, the timestamp and the chain spec's id, in that
//! order. A node refuses a genesis whose chain-spec id is not its spec's.

use std::sync::Arc;

use hux_consensus::ValidatorSet;
use hux_crypto::{
    context::Network,
    publickey::PublicKey,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_state::{
    fee::hux_label,
    ledger::GenesisConfig,
    logic::{bond, owned_resource, parameters_resource},
    params::{LedgerParams, Parameters},
};
use hux_types::{
    codec::{from_canonical, to_canonical},
    consensus::{CausalStamp, ChainName, ChainSpec, Hash32, Resource, ValidatorRegistration},
    wire,
};
use serde::{Deserialize, Serialize};

use super::ToolError;

/// The most bytes a genesis file may hold: its allocations are bounded by this, not by count.
pub const MAX_GENESIS_LEN: usize = 64 * 1024 * 1024;

/// What a devnet's genesis is made from.
pub struct Recipe {
    pub network: Network,
    pub chain: ChainName,
    /// Heights per vote-key epoch; every registration must name the same.
    pub epoch_heights: u64,
    pub registrations: Vec<ValidatorRegistration>,
    /// HUX each validator bonds; at least the parameters' `min_bond`.
    pub bond: u128,
    /// HUX per unit of the fee model's scalar weight (ADR-0027 §2).
    pub gas_price: u64,
    /// The key that owns the load coins.
    pub load_key: PublicKey,
    pub coins: u64,
    pub coin_value: u128,
    /// The genesis time, in milliseconds since the Unix epoch: the causal stamp's HLC, and the
    /// header's timestamp in seconds.
    pub time_ms: u64,
}

/// The parameters a devnet keeps in state: the devnet's values, pricing gas at `gas_price`.
pub fn parameters(network: Network, gas_price: u64) -> Parameters {
    Parameters {
        gas_price,
        ..LedgerParams::devnet(network).governed()
    }
}

/// The chain spec and genesis `recipe` makes. Refuses registrations a chain spec would refuse,
/// and a bond below the parameters' minimum.
pub fn make(recipe: Recipe) -> Result<(ChainSpec, GenesisConfig), ToolError> {
    let governed = parameters(recipe.network, recipe.gas_price);
    if recipe.bond < governed.min_bond {
        return Err(ToolError::Invalid(format!(
            "a bond of {} HUX is below the minimum, {}",
            recipe.bond, governed.min_bond
        )));
    }
    let spec = ChainSpec::new(
        recipe.network,
        recipe.chain,
        recipe.epoch_heights,
        recipe.registrations,
    )
    .map_err(|e| ToolError::Invalid(format!("the chain spec: {e}")))?;
    let set = Arc::new(
        ValidatorSet::from_spec(spec.clone())
            .map_err(|e| ToolError::Invalid(format!("the validator set: {e}")))?,
    );
    let tx_suite = AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1);
    let mut allocations: Vec<Resource> = set
        .ids()
        .iter()
        .map(|id| bond(tx_suite, *id, recipe.bond, 0))
        .collect();
    allocations.push(parameters_resource(tx_suite, &governed, 0));
    allocations.extend((0..recipe.coins).map(|nonce| {
        owned_resource(
            tx_suite,
            &recipe.load_key,
            hux_label(),
            recipe.coin_value,
            nonce,
        )
    }));
    let genesis = GenesisConfig {
        suite: AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
        allocations,
        causal_stamp: CausalStamp {
            vclock: [(0, 0)].into_iter().collect(),
            hlc: recipe.time_ms,
        },
        timestamp: recipe.time_ms / 1_000,
        chain_spec: Some(spec.id()),
    };
    Ok((spec, genesis))
}

/// [`GenesisConfig`] as the genesis file lays it out.
#[derive(Serialize, Deserialize)]
struct GenesisFile {
    #[serde(
        serialize_with = "wire::suite::serialize",
        deserialize_with = "wire::suite::quorum_cert"
    )]
    suite: AlgoSuite,
    allocations: Vec<Resource>,
    causal_stamp: CausalStamp,
    timestamp: u64,
    chain_spec: Option<Hash32>,
}

/// The genesis file's bytes: `genesis` in its canonical encoding.
pub fn encode(genesis: &GenesisConfig) -> Vec<u8> {
    to_canonical(&GenesisFile {
        suite: genesis.suite,
        allocations: genesis.allocations.clone(),
        causal_stamp: genesis.causal_stamp.clone(),
        timestamp: genesis.timestamp,
        chain_spec: genesis.chain_spec,
    })
}

/// The genesis a genesis file holds; refuses bytes that are not its canonical encoding.
pub fn decode(bytes: &[u8]) -> Result<GenesisConfig, String> {
    let file: GenesisFile = from_canonical(bytes, MAX_GENESIS_LEN).map_err(|e| e.to_string())?;
    Ok(GenesisConfig {
        suite: file.suite,
        allocations: file.allocations,
        causal_stamp: file.causal_stamp,
        timestamp: file.timestamp,
        chain_spec: file.chain_spec,
    })
}
