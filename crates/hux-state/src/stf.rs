//! The state-transition function's validity predicate, **G3 · S5**
//! ([HRM spec §2](../../../../docs/15-specifications/03-hrm-state-transition.md),
//! [ADR-0024](../../../../docs/adr/0024-g3-ledger-foundations.md), G3 decisions D7–D10).
//!
//! [`validate`] is a **pure function** of the parameters, a read-only [`StateView`] and the
//! transaction: no clock, no randomness, no iteration over an unordered collection (HRM §5).
//! Applying a validated transaction is [`crate::state::PendingState::apply`]'s job.
//!
//! # Order of checks
//!
//! Cheap and structural first, state lookups next, signatures last (transaction-model
//! *validation pipeline*), so a malformed or unbalanced transaction never costs an ML-DSA
//! verification. The order also decides which error a transaction with several faults reports,
//! and that has to be deterministic too, because peers score on it.
//!
//! | # | Check | Error | Source |
//! |---|---|---|---|
//! | 1 | the suite resolves to a signature scheme | [`InvalidTx::UnsupportedSuite`] | HRM §2.2 |
//! | 2 | at least one input | [`InvalidTx::NoInputs`] | D7 |
//! | 3 | one nullifier and one proof per input | `NullifierCount`, `ProofCount` | HRM §2.3 |
//! | 4 | no repeated input, nullifier or output | `DuplicateInput`, `DuplicateNullifier`, `DuplicateOutput` | HRM §2.5, D8 |
//! | 5 | declared weight = computed weight, within limits | `WeightMismatch`, `OverLimit` | HRM §2.8, D10 |
//! | 6 | each input: a signature proof, live, its nullifier, unspent, signature logic, a valid owner key, its witness present | `ProgramLogicUnavailable` … `MissingWitness` | HRM §2.4, §2.6, D9 |
//! | 7 | every witness is used by some input | `UnusedWitness` | D10 (every byte is accounted for) |
//! | 8 | each output: not ephemeral, the transaction's suite, signature logic, a valid owner key, fresh | `OutputEphemeral` … `OutputAlreadySpent` | D8 |
//! | 9 | per label, Σ consumed = Σ created | `Unbalanced`, `BalanceOverflow` | HRM §2.7, ADR-0024 §4 |
//! | 10 | each input's witness verifies under its owner key in `tx:v1` | `BadWitness` | HRM §2.6, §3 |
//!
//! HRM §2.9, causal validity, is a block property in v1: the frozen `TxBody` carries no causal
//! stamp (D10, D11).

use std::collections::{BTreeMap, BTreeSet};

use hux_crypto::{publickey::PublicKey, signaturescheme::SignatureSchemeId, suite::AlgoSuite};
use hux_types::{
    codec::Codec,
    consensus::{
        Hash32, LogicProof, Nullifier, Resource, ResourceCommitment, Transaction, TxWeight,
    },
};

use crate::{
    error::StoreError,
    logic::{owner_key, signature_logic, spender_binding},
    params::{LedgerParams, WeightLimits, WeightTotals},
};

/// Read access to state, committed or pending: all the STF needs.
pub trait StateView {
    /// The live resource committed to by `commitment`, if any.
    fn live_resource(
        &self,
        commitment: &ResourceCommitment,
    ) -> Result<Option<Resource>, StoreError>;

    /// Whether `nullifier` has been spent.
    fn is_spent(&self, nullifier: &Nullifier) -> Result<bool, StoreError>;
}

/// The weight dimension a limit was exceeded in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dimension {
    Bytes,
    Inputs,
    Outputs,
    WasmGas,
    CausalComplexity,
    Scalar,
}

/// Why a transaction is invalid. Indices are positions in `body.consumed` (`input`),
/// `body.created` / `outputs` (`output`) or `witnesses` (`witness`).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidTx {
    #[error("the transaction's suite resolves to no signature scheme")]
    UnsupportedSuite,
    #[error("a transaction must consume at least one resource (D7)")]
    NoInputs,
    #[error("{nullifiers} nullifiers for {inputs} inputs")]
    NullifierCount { inputs: usize, nullifiers: usize },
    #[error("{proofs} proofs for {inputs} inputs")]
    ProofCount { inputs: usize, proofs: usize },
    #[error("input {input} repeats an earlier input")]
    DuplicateInput { input: usize },
    #[error("nullifier {input} repeats an earlier one: a double spend within the transaction")]
    DuplicateNullifier { input: usize },
    #[error("output {output} repeats an earlier output")]
    DuplicateOutput { output: usize },
    #[error("declared weight {declared:?} is not the computed {computed:?}")]
    WeightMismatch {
        declared: TxWeight,
        computed: TxWeight,
    },
    #[error("over the {0:?} limit")]
    OverLimit(Dimension),
    #[error("input {input} carries a program proof; program logic arrives at G4 (D9)")]
    ProgramLogicUnavailable { input: usize },
    #[error("input {input} is not a live resource")]
    InputNotLive { input: usize },
    #[error("nullifier {input} is not the nullifier of input {input}")]
    WrongNullifier { input: usize },
    #[error("input {input} is already spent")]
    AlreadySpent { input: usize },
    #[error("input {input} is under a logic this ledger cannot evaluate")]
    UnknownLogic { input: usize },
    #[error("input {input} names no valid owner key of the transaction's scheme")]
    MalformedOwner { input: usize },
    #[error("input {input}'s proof points at a witness the transaction does not carry")]
    MissingWitness { input: usize },
    #[error("witness {witness} is not used by any input")]
    UnusedWitness { witness: usize },
    #[error("output {output} is ephemeral; intents are outside v1 (D8)")]
    OutputEphemeral { output: usize },
    #[error("output {output}'s suite is not the transaction's")]
    OutputSuiteMismatch { output: usize },
    #[error("output {output} is under a logic this ledger cannot evaluate (D8)")]
    OutputLogicUnavailable { output: usize },
    #[error("output {output} names no valid owner key of the transaction's scheme (D8)")]
    OutputMalformedOwner { output: usize },
    #[error("output {output} is already live (D8)")]
    OutputNotFresh { output: usize },
    #[error("output {output}'s nullifier is already spent: it could never be spent again (D8)")]
    OutputAlreadySpent { output: usize },
    #[error(
        "label {} is unbalanced: {consumed} consumed, {created} created",
        hex(label)
    )]
    Unbalanced {
        label: Hash32,
        consumed: u128,
        created: u128,
    },
    #[error("label {}'s quantities overflow u128", hex(label))]
    BalanceOverflow { label: Hash32 },
    #[error("input {input}'s witness does not verify under its owner key")]
    BadWitness { input: usize },
}

/// A transaction could not be applied: either it is invalid (its fault), or the store failed
/// (the node's fault). Callers MUST keep them apart; see [`StoreError`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StfError {
    #[error("invalid transaction: {0}")]
    Invalid(#[from] InvalidTx),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What validation established, for application: the consumed resources in input order, and
/// the transaction's weight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedTx {
    pub inputs: Vec<Resource>,
    pub weight: TxWeight,
}

/// The weight a transaction actually has (D10): its full encoded length, its input and output
/// counts, no gas (no VM before G4) and no causal complexity (no per-transaction stamp).
pub fn computed_weight(tx: &Transaction) -> Result<TxWeight, InvalidTx> {
    let count = |n: usize, dimension| u32::try_from(n).map_err(|_| InvalidTx::OverLimit(dimension));
    Ok(TxWeight {
        bytes: count(tx.encode().len(), Dimension::Bytes)?,
        inputs: count(tx.body.consumed.len(), Dimension::Inputs)?,
        outputs: count(tx.body.created.len(), Dimension::Outputs)?,
        wasm_gas: 0,
        causal_complexity: 0,
    })
}

/// Whether `totals` (one transaction's weight, or a block's sum) is within `limits`, each
/// dimension and the scalar.
pub fn check_limits(
    params: &LedgerParams,
    limits: &WeightLimits,
    totals: &WeightTotals,
) -> Result<(), InvalidTx> {
    for (value, limit, dimension) in [
        (totals.bytes, limits.bytes, Dimension::Bytes),
        (totals.inputs, limits.inputs, Dimension::Inputs),
        (totals.outputs, limits.outputs, Dimension::Outputs),
        (totals.wasm_gas, limits.wasm_gas, Dimension::WasmGas),
        (
            totals.causal_complexity,
            limits.causal_complexity,
            Dimension::CausalComplexity,
        ),
    ] {
        if value > limit {
            return Err(InvalidTx::OverLimit(dimension));
        }
    }
    if params.coefficients.scalar(totals) > limits.scalar {
        return Err(InvalidTx::OverLimit(Dimension::Scalar));
    }
    Ok(())
}

/// Decides whether `tx` is valid against `view` (HRM §2), in the order this module documents.
pub fn validate(
    params: &LedgerParams,
    view: &dyn StateView,
    tx: &Transaction,
) -> Result<CheckedTx, StfError> {
    let body = &tx.body;
    let binding = spender_binding(params.network);

    // 1. Suite.
    let scheme = body
        .suite
        .signature_scheme()
        .map_err(|_| InvalidTx::UnsupportedSuite)?;

    // 2–3. Shape.
    let inputs = body.consumed.len();
    if inputs == 0 {
        return Err(InvalidTx::NoInputs.into());
    }
    if body.nullifiers.len() != inputs {
        return Err(InvalidTx::NullifierCount {
            inputs,
            nullifiers: body.nullifiers.len(),
        }
        .into());
    }
    if body.proofs.len() != inputs {
        return Err(InvalidTx::ProofCount {
            inputs,
            proofs: body.proofs.len(),
        }
        .into());
    }

    // 4. No repeats.
    if let Some(input) = first_repeat(&body.consumed) {
        return Err(InvalidTx::DuplicateInput { input }.into());
    }
    if let Some(input) = first_repeat(&body.nullifiers) {
        return Err(InvalidTx::DuplicateNullifier { input }.into());
    }
    if let Some(output) = first_repeat(&body.created) {
        return Err(InvalidTx::DuplicateOutput { output }.into());
    }

    // 5. Weight.
    let weight = computed_weight(tx)?;
    if body.weight != weight {
        return Err(InvalidTx::WeightMismatch {
            declared: body.weight,
            computed: weight,
        }
        .into());
    }
    check_limits(params, &params.tx_limits, &WeightTotals::from(weight))?;

    // 6. Inputs.
    let mut consumed = Vec::with_capacity(inputs);
    let mut signers: Vec<(usize, PublicKey)> = Vec::with_capacity(inputs);
    for (input, (commitment, nullifier)) in body.consumed.iter().zip(&body.nullifiers).enumerate() {
        let LogicProof::Signature { witness } = body.proofs[input] else {
            return Err(InvalidTx::ProgramLogicUnavailable { input }.into());
        };
        let resource = view
            .live_resource(commitment)?
            .ok_or(InvalidTx::InputNotLive { input })?;
        if resource.nullifier(&binding) != *nullifier {
            return Err(InvalidTx::WrongNullifier { input }.into());
        }
        if view.is_spent(nullifier)? {
            return Err(InvalidTx::AlreadySpent { input }.into());
        }
        if resource.logic_ref != signature_logic() {
            return Err(InvalidTx::UnknownLogic { input }.into());
        }
        let owner = owner_key(&resource)
            .filter(|key| key.scheme == scheme)
            .ok_or(InvalidTx::MalformedOwner { input })?;
        let witness = usize::from(witness);
        if witness >= tx.witnesses.len() {
            return Err(InvalidTx::MissingWitness { input }.into());
        }
        signers.push((witness, owner));
        consumed.push(resource);
    }

    // 7. Every witness used.
    let used: BTreeSet<usize> = signers.iter().map(|(witness, _)| *witness).collect();
    if let Some(witness) = (0..tx.witnesses.len()).find(|w| !used.contains(w)) {
        return Err(InvalidTx::UnusedWitness { witness }.into());
    }

    // 8. Outputs.
    for (output, resource) in tx.outputs.iter().enumerate() {
        check_new_resource(params, view, body.suite, scheme, resource)
            .map_err(|fault| fault.at(output))?;
    }

    // 9. Balance.
    check_balance(&consumed, &tx.outputs)?;

    // 10. Signatures, each (witness, key) pair once.
    let mut verified: BTreeSet<(usize, Vec<u8>)> = BTreeSet::new();
    for (input, (witness, owner)) in signers.into_iter().enumerate() {
        if verified.contains(&(witness, owner.bytes.clone())) {
            continue;
        }
        if !matches!(tx.verify_witness(witness, &owner, params.network), Ok(true)) {
            return Err(InvalidTx::BadWitness { input }.into());
        }
        verified.insert((witness, owner.bytes));
    }

    Ok(CheckedTx {
        inputs: consumed,
        weight,
    })
}

/// Why a new resource (a transaction output, or a genesis allocation) is refused, before it is
/// given its position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NewResourceFault {
    Ephemeral,
    SuiteMismatch,
    LogicUnavailable,
    MalformedOwner,
    NotFresh,
    AlreadySpent,
}

impl NewResourceFault {
    /// The [`InvalidTx`] for this fault at `output`.
    pub(crate) fn at(self, output: usize) -> StfError {
        StfError::Invalid(match self {
            NewResourceFault::Ephemeral => InvalidTx::OutputEphemeral { output },
            NewResourceFault::SuiteMismatch => InvalidTx::OutputSuiteMismatch { output },
            NewResourceFault::LogicUnavailable => InvalidTx::OutputLogicUnavailable { output },
            NewResourceFault::MalformedOwner => InvalidTx::OutputMalformedOwner { output },
            NewResourceFault::NotFresh => InvalidTx::OutputNotFresh { output },
            NewResourceFault::AlreadySpent => InvalidTx::OutputAlreadySpent { output },
        })
    }
}

/// D8: a new resource is non-ephemeral, in `suite`, under signature logic with an owner key of
/// `scheme`, and fresh: not live, and its nullifier never spent. A store failure is returned as
/// itself, never as a fault.
pub(crate) fn check_new_resource(
    params: &LedgerParams,
    view: &dyn StateView,
    suite: AlgoSuite,
    scheme: SignatureSchemeId,
    resource: &Resource,
) -> Result<(), NewResourceError> {
    use NewResourceFault as F;
    if resource.ephemeral {
        return Err(F::Ephemeral.into());
    }
    if resource.suite != suite {
        return Err(F::SuiteMismatch.into());
    }
    if resource.logic_ref != signature_logic() {
        return Err(F::LogicUnavailable.into());
    }
    if !owner_key(resource).is_some_and(|key| key.scheme == scheme) {
        return Err(F::MalformedOwner.into());
    }
    if view.live_resource(&resource.commitment())?.is_some() {
        return Err(F::NotFresh.into());
    }
    if view.is_spent(&resource.nullifier(&spender_binding(params.network)))? {
        return Err(F::AlreadySpent.into());
    }
    Ok(())
}

/// [`check_new_resource`]'s error: a fault of the resource, or a failure of the store.
#[derive(Debug)]
pub(crate) enum NewResourceError {
    Fault(NewResourceFault),
    Store(StoreError),
}

impl From<NewResourceFault> for NewResourceError {
    fn from(fault: NewResourceFault) -> Self {
        NewResourceError::Fault(fault)
    }
}

impl From<StoreError> for NewResourceError {
    fn from(error: StoreError) -> Self {
        NewResourceError::Store(error)
    }
}

impl NewResourceError {
    /// The [`StfError`] for this error at `output`.
    pub(crate) fn at(self, output: usize) -> StfError {
        match self {
            NewResourceError::Fault(fault) => fault.at(output),
            NewResourceError::Store(error) => StfError::Store(error),
        }
    }
}

/// HRM §2.7, exactly (ADR-0024 §4): per label, consumed and created quantities are equal. A sum
/// that overflows `u128` is refused rather than wrapped.
fn check_balance(consumed: &[Resource], created: &[Resource]) -> Result<(), InvalidTx> {
    let mut totals: BTreeMap<Hash32, (u128, u128)> = BTreeMap::new();
    for (resources, created_side) in [(consumed, false), (created, true)] {
        for resource in resources {
            let entry = totals.entry(resource.label).or_default();
            let side = if created_side {
                &mut entry.1
            } else {
                &mut entry.0
            };
            *side = side
                .checked_add(resource.quantity)
                .ok_or(InvalidTx::BalanceOverflow {
                    label: resource.label,
                })?;
        }
    }
    match totals.into_iter().find(|(_, (c, o))| c != o) {
        Some((label, (consumed, created))) => Err(InvalidTx::Unbalanced {
            label,
            consumed,
            created,
        }),
        None => Ok(()),
    }
}

/// The index of the first element equal to an earlier one.
fn first_repeat<T: Ord>(items: &[T]) -> Option<usize> {
    let mut seen = BTreeSet::new();
    items.iter().position(|item| !seen.insert(item))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
