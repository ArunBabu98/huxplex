//! Ledger parameters: the network, the `TxWeight` coefficients and the capacity limits
//! (data-model spec §3.4; G3 decision D10; G4 decision D8 for program gas).
//!
//! The coefficients and limits are **governance parameters**, fixed at genesis for v1. Only the
//! *shape* of the weight formula is consensus-fixed:
//!
//! ```text
//! scalar_weight = bytes·c_bytes + inputs·c_inputs + outputs·c_outputs
//!               + wasm_gas·c_wasm_gas + causal_complexity·c_causal
//! ```
//!
//! Every node of a network must run with the same `LedgerParams`, or they compute different
//! validity verdicts. Where they live on-chain is a governance question for later (v1 scope §2,
//! *basic governance parameter voting*). Until then they are part of the genesis configuration.

use hux_crypto::context::Network;
use hux_types::consensus::{MAX_TRANSACTION_LEN, TxWeight};

/// Per-dimension weight coefficients. Data-model §3.4 gives the genesis values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeightCoefficients {
    pub bytes: u64,
    pub inputs: u64,
    pub outputs: u64,
    pub wasm_gas: u64,
    pub causal_complexity: u64,
}

impl WeightCoefficients {
    /// `1, 10, 5, 2, 3` — data-model §3.4.
    pub const GENESIS: WeightCoefficients = WeightCoefficients {
        bytes: 1,
        inputs: 10,
        outputs: 5,
        wasm_gas: 2,
        causal_complexity: 3,
    };

    /// The scalar weight of `w`. Computed in `u128`: a `u64` dimension times a `u64` coefficient
    /// fits, and five such products cannot overflow it.
    pub fn scalar(&self, w: &WeightTotals) -> u128 {
        u128::from(w.bytes) * u128::from(self.bytes)
            + u128::from(w.inputs) * u128::from(self.inputs)
            + u128::from(w.outputs) * u128::from(self.outputs)
            + u128::from(w.wasm_gas) * u128::from(self.wasm_gas)
            + u128::from(w.causal_complexity) * u128::from(self.causal_complexity)
    }
}

/// A weight vector wide enough to sum a block's transactions: [`TxWeight`]'s dimensions in `u64`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WeightTotals {
    pub bytes: u64,
    pub inputs: u64,
    pub outputs: u64,
    pub wasm_gas: u64,
    pub causal_complexity: u64,
}

impl WeightTotals {
    /// `self + w`, or `None` if any dimension overflows `u64`, which no block within its limits
    /// can reach.
    pub fn checked_add(&self, w: &TxWeight) -> Option<WeightTotals> {
        Some(WeightTotals {
            bytes: self.bytes.checked_add(u64::from(w.bytes))?,
            inputs: self.inputs.checked_add(u64::from(w.inputs))?,
            outputs: self.outputs.checked_add(u64::from(w.outputs))?,
            wasm_gas: self.wasm_gas.checked_add(w.wasm_gas)?,
            causal_complexity: self
                .causal_complexity
                .checked_add(u64::from(w.causal_complexity))?,
        })
    }
}

impl From<TxWeight> for WeightTotals {
    fn from(w: TxWeight) -> Self {
        WeightTotals::default()
            .checked_add(&w)
            .expect("one transaction's weight fits in u64 dimensions")
    }
}

/// An upper bound on each weight dimension and on the scalar weight. Applied per transaction and
/// (summed over the body) per block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeightLimits {
    pub bytes: u64,
    pub inputs: u64,
    pub outputs: u64,
    pub wasm_gas: u64,
    pub causal_complexity: u64,
    pub scalar: u128,
}

/// Everything a node needs, beyond the state itself, to decide whether a transaction or a block
/// is valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerParams {
    /// Selects the `tx:v1` signing context and the `spender_binding` (ADR-0024 §4).
    pub network: Network,
    pub coefficients: WeightCoefficients,
    /// HUX per unit of scalar weight: a transaction must burn at least
    /// `gas_price × coefficients.scalar(weight)` HUX (G7 · S3; ADR-0027 §2; [`crate::fee`]).
    /// A governed parameter, fixed at genesis until G7 · S5 moves it into state (plan D6). At 0
    /// the fee is 0, and check 9 is G3's for every label but HUX.
    pub gas_price: u64,
    /// The least HUX a validator's bond may hold (G7 · S4; ADR-0027 §3; plan D3), checked at
    /// genesis. A governed parameter, fixed at genesis until G7 · S5 moves it into state. At 0
    /// a validator need hold no bond, which keeps every chain made before G7 valid; such a
    /// validator cannot be slashed.
    pub min_bond: u128,
    pub tx_limits: WeightLimits,
    pub block_limits: WeightLimits,
}

impl LedgerParams {
    /// The v1 devnet genesis values.
    ///
    /// Per transaction, `bytes` is the codec's own bound, and 256 inputs or outputs keeps one
    /// transaction's signature checks to well under a second. Per block, the limits allow about
    /// sixteen maximal transactions, or some 3,100 one-input, two-output transfers (5,340 B each,
    /// measured: mostly the two 1,312-byte owner keys and the 2,420-byte signature). These are
    /// starting values, to be tuned with the measurements v1 exists to produce (v1 scope §4,
    /// criterion 3). `causal_complexity` is capped at 0, which is all v1 computes (decision D10).
    ///
    /// **Program gas** (G4 · S7, D8, D10) is capped at **1,000,000 per transaction and
    /// 10,000,000 per block**, set from the *worst* time per gas, not the median. Gas measures
    /// time: under [`GasSchedule::V1`](hux_vm::GasSchedule::V1) no workload calibrated (G4 · S5
    /// on the reference machine, S10 on every CI runner) costs more per gas than straight-line
    /// code on the machine it ran on: 1.6 ns on the reference machine (Apple M4), at most 4.2 ns
    /// on the runners (the slowest `x86_64` runner seen, at S10a). So a transaction's programs
    /// take at most about 1.6 ms on the reference machine and 4.2 ms on the slowest runner, and a
    /// block's at most about 16 and 42 ms. That is
    /// well inside what the signature limits above already allow a block to cost: one maximal
    /// signature-logic transaction verifies 256 ML-DSA-44 signatures, about 6 ms on the reference
    /// machine, and a block of maximal ones about 8,000, some 200 ms. Programs therefore never
    /// decide how long a block takes to validate.
    ///
    /// The two gas limits are also the most the scalar limits admit at the genesis coefficient
    /// of 2 per gas (data-model §3.4): `2 × 1,000,000` is the whole per-transaction scalar, and
    /// `2 × 10,000,000` the whole per-block one. So neither limit is looser than the other, and
    /// a transaction that uses any bytes at all is held a little below its gas limit by the
    /// scalar.
    ///
    /// **`gas_price` and `min_bond` are 0** (G7 · S3, S4): no fee and no bond required, so every
    /// chain and replay pin made before G7 means what it did. A chain with an economy sets its
    /// own at genesis (G7 · S8's devnet).
    pub const fn devnet(network: Network) -> LedgerParams {
        LedgerParams {
            network,
            coefficients: WeightCoefficients::GENESIS,
            gas_price: 0,
            min_bond: 0,
            tx_limits: WeightLimits {
                bytes: MAX_TRANSACTION_LEN as u64,
                inputs: 256,
                outputs: 256,
                wasm_gas: 1_000_000,
                causal_complexity: 0,
                scalar: 2_000_000,
            },
            block_limits: WeightLimits {
                bytes: 16 * 1024 * 1024,
                inputs: 8_192,
                outputs: 8_192,
                wasm_gas: 10_000_000,
                causal_complexity: 0,
                scalar: 20_000_000,
            },
        }
    }
}
