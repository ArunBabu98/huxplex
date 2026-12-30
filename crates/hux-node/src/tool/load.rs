//! Payments for a running devnet to commit (G7 · S8, plan D9, D19): `hux-node load`.
//!
//! The devnet's genesis gives the load key its coins ([`super::genesis`]). Each payment here
//! spends one of them, whole, to a new coin of the same key, less the fee it owes at the gas
//! price genesis sets, which burns (ADR-0027 §2). The payments are independent of one another,
//! so any subset commits in any order; each coin is spent once, by the payment of the same
//! index, so a second `load` of the same coins is refused by every node as a double spend.

use hux_crypto::{
    context::Network,
    signature::Keypair,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_state::{
    builder,
    fee::hux_label,
    ledger::GenesisConfig,
    logic::{owned_resource, read_parameters},
    params::LedgerParams,
};
use hux_types::consensus::{Resource, Transaction};

use super::ToolError;

/// Added to a load coin's nonce to make the nonce of the coin its payment creates: above every
/// genesis coin's, so no payment creates a coin genesis holds.
pub const PAID_NONCE: u64 = 1 << 32;

/// The genesis coins `key` owns, in allocation order.
pub fn coins(genesis: &GenesisConfig, key: &Keypair) -> Vec<Resource> {
    let suite = AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1);
    genesis
        .allocations
        .iter()
        .filter(|r| {
            **r == owned_resource(suite, key.public_key(), hux_label(), r.quantity, r.nonce)
        })
        .cloned()
        .collect()
}

/// The ledger parameters genesis puts in force: the devnet's, governed by the parameters
/// resource genesis allocates, if any.
pub fn params_at_genesis(genesis: &GenesisConfig, network: Network) -> LedgerParams {
    let base = LedgerParams::devnet(network);
    genesis
        .allocations
        .iter()
        .find_map(read_parameters)
        .map_or(base, |governed| base.governed_by(&governed))
}

/// One payment for each of the first `count` coins of `key`, each paying exactly its own fee.
/// Refuses a `count` above the coins `key` holds.
pub fn payments(
    genesis: &GenesisConfig,
    network: Network,
    key: &Keypair,
    count: usize,
) -> Result<Vec<Transaction>, ToolError> {
    let held = coins(genesis, key);
    if count > held.len() {
        return Err(ToolError::Invalid(format!(
            "{count} payments asked for; the load key holds {} coins",
            held.len()
        )));
    }
    let params = params_at_genesis(genesis, network);
    let suite = AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1);
    held.iter()
        .take(count)
        .map(|coin| {
            builder::paying(&params, |burn| {
                // A coin worth less than its fee cannot pay it; the builder's nearest name for
                // that is the fee overflowing what the coin holds.
                let left = coin
                    .quantity
                    .checked_sub(burn)
                    .ok_or(builder::BuildError::FeeOverflow)?;
                builder::transfer(
                    suite,
                    network,
                    std::slice::from_ref(coin),
                    &[key],
                    vec![owned_resource(
                        suite,
                        key.public_key(),
                        hux_label(),
                        left,
                        coin.nonce + PAID_NONCE,
                    )],
                )
            })
            .map_err(|e| ToolError::Invalid(format!("a payment of coin {}: {e}", coin.nonce)))
        })
        .collect()
}
