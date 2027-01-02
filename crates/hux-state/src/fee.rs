//! HUX, fees and the burn: **G7 · S3**
//! ([ADR-0027 §2](../../../../docs/adr/0027-g7-economy-and-devnet-foundations.md), G7 plan
//! decisions D1 and D2; [fee-model](../../../../docs/06-tokenomics/fee-model.md)).
//!
//! # HUX
//!
//! HUX is a label like any other, [`hux_label`] = `H(label, "HUX")` in its own hash domain. Its
//! supply is created at genesis, as every label's is. What sets it apart is one rule in check 9:
//! **HUX is the only label whose supply may fall**, and it falls only by a burn. There is no mint,
//! so in v1 no supply of anything ever rises.
//!
//! # The fee
//!
//! ```text
//! fee(tx) = gas_price × weight(tx)
//! weight  = bytes×1 + inputs×10 + outputs×5 + wasm_gas×2 + causal_complexity×3
//! ```
//!
//! `weight` is fee-model's scalar, [`WeightCoefficients::scalar`](crate::params::WeightCoefficients::scalar), with the genesis coefficients,
//! over the [`TxWeight`] the body declares, which check 5 has already held equal to the weight
//! the transaction has. `gas_price` is [`LedgerParams::gas_price`]: a governed parameter, set at
//! genesis until S5 moves it into state (D6).
//!
//! # Paying by imbalance
//!
//! `TxBody` has no fee field, and none is added. A transaction pays by consuming more HUX than it
//! creates, and **the whole difference is burned**:
//!
//! ```text
//! burned(tx) = Σ HUX consumed − Σ HUX created      must be ≥ fee(tx)
//! ```
//!
//! So a transaction may burn more than its fee, which is how a builder that cannot know its
//! final length in advance still pays exactly enough ([`crate::builder::paying`]); nothing of the
//! excess goes anywhere. Every other label still balances exactly. At a `gas_price` of 0 the fee
//! is 0, so every chain built before G7 keeps its meaning: none holds HUX, every label balances,
//! and no replay pin moves.
//!
//! A block's burn is the sum of its transactions' ([`crate::store::StateChanges::burned`]), and
//! the node meters it: it is the research instrument the burn exists for (v1 scope §2).

use std::sync::OnceLock;

use hux_crypto::{hash::domain::HashDomain, traits::state_hasher};
use hux_types::consensus::{Hash32, TxWeight};

use crate::params::{LedgerParams, WeightTotals};

/// The name [`hux_label`] hashes.
pub const HUX_NAME: &[u8] = b"HUX";

/// `HUX_LABEL = H(label, "HUX")`: the fee asset's label (ADR-0027 §2, D1).
pub fn hux_label() -> Hash32 {
    static LABEL: OnceLock<Hash32> = OnceLock::new();
    *LABEL.get_or_init(|| state_hasher().hash(HashDomain::LABEL, HUX_NAME))
}

/// `gas_price × weight(weight)`, the least HUX a transaction of this weight must burn; `None`
/// if it overflows `u128`.
///
/// It cannot overflow for a transaction within the limits: check 5 holds its scalar weight to
/// [`crate::params::WeightLimits::scalar`], and a `u64` price times any sane limit fits. The
/// check is kept anyway, so that no configuration can wrap a fee into one that is too small.
pub fn fee(params: &LedgerParams, weight: &TxWeight) -> Option<u128> {
    let scalar = params.coefficients.scalar(&WeightTotals::from(*weight));
    scalar.checked_mul(u128::from(params.gas_price))
}
