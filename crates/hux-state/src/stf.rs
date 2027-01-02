//! The state-transition function's validity predicate: **G3 · S5**, extended by **G4 · S6–S7**
//! with program logic
//! ([HRM spec §2](../../../../docs/15-specifications/03-hrm-state-transition.md),
//! [ADR-0024](../../../../docs/adr/0024-g3-ledger-foundations.md), G3 decisions D7–D10;
//! [ADR-0025 §3–§4](../../../../docs/adr/0025-g4-huxvm-foundations.md), G4 decisions D8,
//! D10–D12).
//!
//! [`validate`] is a **pure function** of the parameters, a read-only [`StateView`] and the
//! transaction: no clock, no randomness, no iteration over an unordered collection (HRM §5).
//! Applying a validated transaction is [`crate::state::PendingState::apply`]'s job.
//!
//! # Order of checks
//!
//! Cheap and structural first, state lookups next, signatures and programs last
//! (transaction-model *validation pipeline*), so a malformed or unbalanced transaction never
//! costs an ML-DSA verification or a program run. The order also decides which error a
//! transaction with several faults reports, and that has to be deterministic too, because peers
//! score on it.
//!
//! | # | Check | Error | Source |
//! |---|---|---|---|
//! | 1 | the suite resolves to a signature scheme | [`InvalidTx::UnsupportedSuite`] | HRM §2.2 |
//! | 2 | at least one input | [`InvalidTx::NoInputs`] | D7 |
//! | 3 | one nullifier and one proof per input; a slash (an evidence proof) has exactly one input, no outputs and no witnesses; a parameter change (a quorum proof) exactly one input, one output and one witness per signer | `NullifierCount`, `ProofCount`, `SlashShape`, `QuorumShape` | HRM §2.3; G7 D4, D6 |
//! | 4 | no repeated input, nullifier or output | `DuplicateInput`, `DuplicateNullifier`, `DuplicateOutput` | HRM §2.5, D8 |
//! | 5 | declared weight = computed weight, within limits: `wasm_gas` as declared if the transaction has a program input, else 0 | `WeightMismatch`, `OverLimit` | HRM §2.8, D10; G4 D8 |
//! | 6 | each input: live, its nullifier, unspent, not code; then by its logic: signature (a signature proof, a valid owner key, its witness present), stake (an evidence proof whose offender the bond names), parameters (a quorum proof) or a program (a program proof, the program deployed) | `InputNotLive` … `MissingWitness`, `SlashNotOffender` | HRM §2.4, §2.6; G4 D11; G7 D3, D4, D6 |
//! | 7 | *moved to 13 by G4: a program may use any witness, so use is known only after 11* | | G4 D11 |
//! | 8 | each output: not ephemeral, the transaction's suite, storable, then by logic (signature: a valid owner key; code: canonical, a valid program; stake: never, bonds are genesis's; parameters: only as a parameter change's one output, well formed and safe; a program: deployed), fresh | `OutputEphemeral` … `OutputAlreadySpent`, `OutputBond`, `OutputParameters`, `OutputMalformedParameters`, `ParametersUnsafe` | D8; G4 D4, D8, D11; G7 D3, D6 |
//! | 9 | per label, Σ consumed = Σ created, except HUX, which may fall: by at least the fee, and the whole fall is burned. A slash or a parameter change owes no fee | `Unbalanced`, `BalanceOverflow`, `FeeOverflow`, `Underpaid` | HRM §2.7, ADR-0024 §4; ADR-0027 §2, G7 D2; owner's decision at S5 |
//! | 10 | each signature input's witness verifies under its owner key in `tx:v1`; each slash's evidence convicts its offender under the [`Authority`]; a quorum's signers are strictly ascending, each a validator, at least [`quorum`] of them, and witness `i` verifies under `signers[i]`'s `Transaction` key | `BadWitness`, `BadEvidence`, `QuorumUnsorted`, `QuorumDuplicateSigner`, `QuorumNonValidator`, `QuorumShort`, `QuorumBadSignature` | HRM §2.6, §3; G7 D6, D8 |
//! | 11 | each program input's program accepts, run in input order on the declared `wasm_gas`, which they share | `ProgramRejected`, `ProgramTrapped`, `OutOfGas`, `StackExhausted` | G4 D8, D10, D11 |
//! | 12 | the gas the programs consumed = the declared `wasm_gas` | `GasMismatch` | G4 D8 |
//! | 13 | every witness is used: by a signature proof, by a quorum, or verified by a program | `UnusedWitness` | D10 (every byte is accounted for); G4 D12 |
//!
//! HRM §2.9, causal validity, is a block property in v1: the frozen `TxBody` carries no causal
//! stamp (D10, D11).
//!
//! # Program logic (G4 · S7)
//!
//! A resource under a program names the program's id, its code resource's commitment, as its
//! `logic_ref`; one may be created only while that program is live (check 8,
//! `OutputProgramUnavailable`). Consuming it takes a [`LogicProof::Program`], whose bytes are the
//! program's arguments. Check 11 ([`run_programs`]) runs each such input's program once, from its
//! entry point, against a read-only view of the transaction ([`hux_vm::host::TxView`]), and only
//! an `exit(1)` accepts. A program sees the transaction and nothing else: no state, height or
//! time (G4-T3), so a transaction's validity still depends only on itself and its inputs.
//!
//! **Gas** (D8, D10). `body.weight.wasm_gas` is the transaction's budget, shared by its program
//! inputs in input order: each runs on what the earlier ones left. One that runs past it is
//! `OutOfGas`, and then the transaction is invalid, nothing is charged, and a block including it
//! is invalid. A fee (G7 · S3) is burned only by a valid transaction, so an invalid one still
//! costs its sender nothing on-chain, and the defence remains the bound, the per-transaction gas
//! limit. Once every program has accepted, the gas consumed must **equal** the declared amount
//! (`GasMismatch`), because the recorded weight is signed research data (G3 D10). The builder
//! finds it by a dry run ([`crate::builder::build`]). The gas schedule is [`GAS_SCHEDULE`], a
//! protocol constant; the limits are [`crate::params::LedgerParams`]'.
//!
//! **Witnesses** (D12). A witness is used if a signature proof names it, or if a program
//! verified it successfully with `verify_witness`. Use is therefore known only once the programs
//! have run, which is why check 7 moved to 13.
//!
//! # Code resources (G4 · S6)
//!
//! A transaction deploys a program by creating its code resource
//! ([`crate::logic::code_resource`]). Check 8 accepts one only in the canonical form
//! (`NonCanonicalCode`) and only if its program passes [`hux_vm::validate_program`]
//! (`InvalidProgram`, with the rule it broke). Redeploying a live program is `OutputNotFresh`,
//! like any live resource. Deployment is charged per byte by the weight's `bytes` dimension: the
//! program is in the encoded transaction, every byte of it. A code resource is never an input
//! (`CodeNotSpendable`), whatever its proof.
//!
//! Every new resource, code or not, must also fit [`MAX_RESOURCE_LEN`] encoded
//! (`OutputTooLarge`): that is the bound every store and snapshot decodes a resource under, so a
//! larger one could be created but never read back.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use hux_crypto::{
    context::Network, publickey::PublicKey, signaturescheme::SignatureSchemeId, suite::AlgoSuite,
};
use hux_types::{
    codec::Codec,
    consensus::{
        Evidence, Hash32, LogicProof, MAX_RESOURCE_LEN, Nullifier, Resource, ResourceCommitment,
        Transaction, TxWeight, ValidatorId,
    },
};
use hux_vm::{
    GasSchedule, Interpreter, Loaded, Outcome, Refusal, Trap, host::TxView, validate_program,
};

use crate::{
    authority::{Authority, NoAuthority, quorum},
    error::StoreError,
    fee::{fee, hux_label},
    logic::{
        bond_validator, deployed_program, is_bond, is_canonical_code, is_code, is_parameters,
        owner_key, read_parameters, signature_logic, spender_binding,
    },
    parallel::TxMemo,
    params::{LedgerParams, WeightLimits, WeightTotals},
};

/// The gas schedule programs are charged by: HuxVM's V1, as calibrated in G4 · S5.
///
/// A **protocol constant**, not a governance parameter (ADR-0025 §3): the price of an instruction
/// is part of what a valid transaction is, so changing it is a protocol version change, re-run
/// against the pinned determinism corpus. The gas *limits* are governance parameters, in
/// [`LedgerParams`].
pub const GAS_SCHEDULE: GasSchedule = GasSchedule::V1;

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
    #[error(
        "a slash consumes exactly one resource, its bond, and creates nothing and carries no \
         witness, so the whole bond burns (G7 D4)"
    )]
    SlashShape,
    #[error(
        "a parameter change consumes exactly one resource, the parameters, creates exactly one, \
         the next parameters, and carries one witness per signer (G7 D6)"
    )]
    QuorumShape,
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
    #[error("input {input} is not a live resource")]
    InputNotLive { input: usize },
    #[error("nullifier {input} is not the nullifier of input {input}")]
    WrongNullifier { input: usize },
    #[error("input {input} is already spent")]
    AlreadySpent { input: usize },
    #[error("input {input} is a code resource: a deployed program is never consumed (G4 D4)")]
    CodeNotSpendable { input: usize },
    #[error(
        "input {input}'s proof is not of its logic's kind: a signature proof for a resource under \
         a program, or a program proof for one under signature logic (G4 D11)"
    )]
    ProofKindMismatch { input: usize },
    #[error("input {input} is under a logic that names no deployed program (G4 D11)")]
    ProgramNotDeployed { input: usize },
    #[error("input {input} names no valid owner key of the transaction's scheme")]
    MalformedOwner { input: usize },
    #[error("input {input}'s proof points at a witness the transaction does not carry")]
    MissingWitness { input: usize },
    #[error("input {input} is not a bond of the validator its evidence convicts (G7 D3, D4)")]
    SlashNotOffender { input: usize },
    #[error("output {output} is ephemeral; intents are outside v1 (D8)")]
    OutputEphemeral { output: usize },
    #[error("output {output}'s suite is not the transaction's")]
    OutputSuiteMismatch { output: usize },
    #[error(
        "output {output} encodes to more than {MAX_RESOURCE_LEN} bytes, so no store could read it back"
    )]
    OutputTooLarge { output: usize },
    #[error(
        "output {output} is under a logic that is neither builtin nor a deployed program: nothing \
         could ever spend it (D8; G4 D11)"
    )]
    OutputProgramUnavailable { output: usize },
    #[error("output {output} names no valid owner key of the transaction's scheme (D8)")]
    OutputMalformedOwner { output: usize },
    #[error("output {output} is a bond: bonds are created only at genesis (G7 D3)")]
    OutputBond { output: usize },
    #[error(
        "allocation {output} is not a well-formed bond: HUX, one canonical ValidatorId (G7 D3)"
    )]
    OutputMalformedBond { output: usize },
    #[error(
        "output {output} is under the parameters logic: only a parameter change creates one, and \
         only genesis the first (G7 D6)"
    )]
    OutputParameters { output: usize },
    #[error(
        "output {output} is not a well-formed parameters resource: its label, quantity 1, one \
         canonical Parameters (G7 D6)"
    )]
    OutputMalformedParameters { output: usize },
    #[error(
        "output {output}'s block limit in {dimension:?} is below the per-transaction limit: no \
         later change might fit in a block (G7 · S5)"
    )]
    ParametersUnsafe { output: usize, dimension: Dimension },
    #[error("output {output} is a code resource not in the canonical form (G4 D4)")]
    NonCanonicalCode { output: usize },
    #[error("output {output} deploys an invalid program: {reason} ({})", reason.rule())]
    InvalidProgram { output: usize, reason: Refusal },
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
    #[error("the fee overflows u128: gas_price times the scalar weight (G7 D2)")]
    FeeOverflow,
    #[error("burns {burned} HUX, below its fee of {fee} (G7 D2)")]
    Underpaid { fee: u128, burned: u128 },
    #[error("input {input}'s witness does not verify under its owner key")]
    BadWitness { input: usize },
    #[error(
        "input {input}'s evidence does not convict its offender under the chain's validator set \
         (G7 D8)"
    )]
    BadEvidence { input: usize },
    #[error("quorum signer {signer} is not after the one before it: signers ascend (G7 D6)")]
    QuorumUnsorted { signer: usize },
    #[error("quorum signer {signer} repeats the one before it: each validator signs once (G7 D6)")]
    QuorumDuplicateSigner { signer: usize },
    #[error("quorum signer {signer} is not a validator of the chain (G7 D6)")]
    QuorumNonValidator { signer: usize },
    #[error("{signers} quorum signers, below the {needed} a parameter change needs (G7 D6)")]
    QuorumShort { signers: usize, needed: usize },
    #[error(
        "quorum signer {signer}'s witness does not verify under its registered Transaction key \
         (G7 D6)"
    )]
    QuorumBadSignature { signer: usize },
    #[error("input {input}'s program rejected it, exiting with code {code}")]
    ProgramRejected { input: usize, code: u64 },
    #[error("input {input}'s program trapped: {trap} ({})", trap.name())]
    ProgramTrapped { input: usize, trap: Trap },
    #[error("input {input}'s program ran out of gas: the declared wasm_gas is spent (G4 D10)")]
    OutOfGas { input: usize },
    #[error("input {input}'s program exhausted its stack")]
    StackExhausted { input: usize },
    #[error("declared wasm_gas {declared} is not the {consumed} the programs consumed (G4 D8)")]
    GasMismatch { declared: u64, consumed: u64 },
    #[error("witness {witness} is not used by any input, nor verified by any program")]
    UnusedWitness { witness: usize },
}

impl InvalidTx {
    /// Whether this refusal holds for **every** copy of the transaction, one with the same
    /// [`TxId`](hux_types::consensus::TxId), or might be this copy's alone (G7 · S14, D31).
    ///
    /// A `TxId` covers the body, and through `created` the outputs, but not the witnesses, so
    /// whoever hands a transaction over can change them without changing its id. A refusal
    /// reached by reading a witness, or the transaction's length, which counts them, says nothing
    /// about another copy. Programs read witnesses (`verify_witness`), so how one ended is such a
    /// refusal too, whatever the program did with them. Where the variant alone cannot tell, the
    /// answer is `false`: then a caller asks for another copy, where a wrong `true` would
    /// condemn a transaction that is valid.
    ///
    /// No wildcard: a new refusal has to be placed.
    pub fn holds_for_every_copy(&self) -> bool {
        use InvalidTx as E;
        match self {
            // The body, the outputs it fixes, or the state.
            E::UnsupportedSuite
            | E::NoInputs
            | E::NullifierCount { .. }
            | E::ProofCount { .. }
            | E::DuplicateInput { .. }
            | E::DuplicateNullifier { .. }
            | E::DuplicateOutput { .. }
            | E::InputNotLive { .. }
            | E::WrongNullifier { .. }
            | E::AlreadySpent { .. }
            | E::CodeNotSpendable { .. }
            | E::ProofKindMismatch { .. }
            | E::ProgramNotDeployed { .. }
            | E::MalformedOwner { .. }
            | E::SlashNotOffender { .. }
            | E::OutputEphemeral { .. }
            | E::OutputSuiteMismatch { .. }
            | E::OutputTooLarge { .. }
            | E::OutputProgramUnavailable { .. }
            | E::OutputMalformedOwner { .. }
            | E::OutputBond { .. }
            | E::OutputMalformedBond { .. }
            | E::OutputParameters { .. }
            | E::OutputMalformedParameters { .. }
            | E::ParametersUnsafe { .. }
            | E::NonCanonicalCode { .. }
            | E::InvalidProgram { .. }
            | E::OutputNotFresh { .. }
            | E::OutputAlreadySpent { .. }
            | E::Unbalanced { .. }
            | E::BalanceOverflow { .. }
            | E::FeeOverflow
            | E::Underpaid { .. }
            // The evidence and the quorum's signers are in the body's proofs.
            | E::BadEvidence { .. }
            | E::QuorumUnsorted { .. }
            | E::QuorumDuplicateSigner { .. }
            | E::QuorumNonValidator { .. }
            | E::QuorumShort { .. }
            // Checked only once the computed weight is the declared one, which the body fixes.
            | E::OverLimit(_) => true,
            // Only the length counts witnesses: a declaration wrong in any other dimension is
            // wrong in every copy.
            E::WeightMismatch { declared, computed } => {
                *declared
                    != TxWeight {
                        bytes: declared.bytes,
                        ..*computed
                    }
            }
            // The witnesses: how many, whose, and what a program made of them. The two shapes
            // count them among other things.
            E::SlashShape
            | E::QuorumShape
            | E::MissingWitness { .. }
            | E::BadWitness { .. }
            | E::QuorumBadSignature { .. }
            | E::ProgramRejected { .. }
            | E::ProgramTrapped { .. }
            | E::OutOfGas { .. }
            | E::StackExhausted { .. }
            | E::GasMismatch { .. }
            | E::UnusedWitness { .. } => false,
        }
    }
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

/// What validation established, for application: the consumed resources in input order, the
/// transaction's weight, and the HUX it burns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedTx {
    pub inputs: Vec<Resource>,
    pub weight: TxWeight,
    /// Σ HUX consumed − Σ HUX created: at least the fee, and all of it destroyed (check 9;
    /// [`crate::fee`]). 0 for a transaction that holds no HUX.
    pub burned: u128,
}

/// The weight a transaction actually has, as far as it can be known without running anything
/// (G3 D10, G4 D8): its full encoded length, its input and output counts, and no causal
/// complexity (no per-transaction stamp).
///
/// `wasm_gas` is what the programs will consume, which only running them can tell (check 11). So
/// for a transaction with a program input it is taken **as declared**, and check 12 then holds
/// the declaration to the gas consumed; the limits are checked against it before anything runs.
/// For a transaction without one it is 0, as in G3, so a declaration of anything else is a
/// `WeightMismatch` and is refused before any signature is verified.
pub fn computed_weight(tx: &Transaction) -> Result<TxWeight, InvalidTx> {
    let count = |n: usize, dimension| u32::try_from(n).map_err(|_| InvalidTx::OverLimit(dimension));
    Ok(TxWeight {
        bytes: count(tx.encode().len(), Dimension::Bytes)?,
        inputs: count(tx.body.consumed.len(), Dimension::Inputs)?,
        outputs: count(tx.body.created.len(), Dimension::Outputs)?,
        wasm_gas: if has_program_input(tx) {
            tx.body.weight.wasm_gas
        } else {
            0
        },
        causal_complexity: 0,
    })
}

/// Whether any of `tx`'s proofs is a program proof.
fn has_program_input(tx: &Transaction) -> bool {
    tx.body
        .proofs
        .iter()
        .any(|proof| matches!(proof, LogicProof::Program { .. }))
}

/// Whether `tx` claims to be one of the two transactions that owe no fee: a slash, which carries
/// evidence (`LogicProof` kind 4), or a parameter change, which carries a quorum (kind 5). An
/// owner's decision, G7 · S5: either is authorised by its evidence or its quorum, not paid for,
/// so no price a quorum sets can stop either.
///
/// A *claim* only: whether the evidence convicts or the quorum is met is the rest of
/// validation's. Check 3 holds a transaction that claims it to the one shape each may take (one
/// input; for a slash nothing created and nothing signed, for a change one output and one witness
/// per signer), so a *valid* exempt transaction spends exactly one bond or the parameters. Check
/// 9 waives the fee by this test, and the mempool (G7 · S6) keeps such a transaction outside its
/// caps by it: the one definition, so the two cannot disagree on what is exempt.
pub fn is_fee_exempt(tx: &Transaction) -> bool {
    tx.body
        .proofs
        .iter()
        .any(|proof| matches!(proof, LogicProof::Evidence(_) | LogicProof::Quorum { .. }))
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
///
/// Under [`NoAuthority`], so a slash is refused (`BadEvidence`): see [`validate_under`].
pub fn validate(
    params: &LedgerParams,
    view: &dyn StateView,
    tx: &Transaction,
) -> Result<CheckedTx, StfError> {
    validate_with(params, &NoAuthority, view, tx, None)
}

/// [`validate`] under the chain's `authority`, which checks a slash's evidence (G7 · S4, D8):
/// what a node's mempool calls.
pub fn validate_under(
    params: &LedgerParams,
    authority: &dyn Authority,
    view: &dyn StateView,
    tx: &Transaction,
) -> Result<CheckedTx, StfError> {
    validate_with(params, authority, view, tx, None)
}

/// [`validate`], consulting `memo` for the two expensive checks: each (witness, key) pair's
/// verification (check 10) and the programs' run (check 11). This is parallel validation's
/// *Apply* (G4 D18): the memo was computed ahead, in parallel, by [`crate::parallel`].
///
/// The verdict is exactly [`validate`]'s whatever the memo holds, as long as each result in it
/// is the result of the pure function it memoises on the same arguments. A memo is consulted
/// only at the point the sequential STF would compute the same thing, after every earlier check
/// has passed, so it never changes which error is reported. A result the memo lacks is computed
/// here instead, *inline*, and counted ([`TxMemo::inline`]).
///
/// A slash's evidence is verified under `authority` (check 10) and never memoised: slashes are
/// rare, one per bond for a chain's life, and the parallel phase need not know the validator set.
pub fn validate_with(
    params: &LedgerParams,
    authority: &dyn Authority,
    view: &dyn StateView,
    tx: &Transaction,
    memo: Option<&TxMemo>,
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
    // A slash stands alone: its bond, nothing created, nothing signed. So all of the bond burns,
    // none of it can be paid to anyone, and a slash cannot be bundled with other spends (G7 D4).
    let slashes = body
        .proofs
        .iter()
        .any(|proof| matches!(proof, LogicProof::Evidence(_)));
    if slashes && (inputs != 1 || !body.created.is_empty() || !tx.witnesses.is_empty()) {
        return Err(InvalidTx::SlashShape.into());
    }
    // A parameter change stands alone too: the parameters in, the next parameters out, and the
    // quorum's signatures, witness i being signer i's, and nothing else (G7 D6).
    let quorum_signers = body.proofs.iter().find_map(|proof| match proof {
        LogicProof::Quorum { signers } => Some(signers.as_slice()),
        _ => None,
    });
    if let Some(signers) = quorum_signers
        && (inputs != 1 || body.created.len() != 1 || tx.witnesses.len() != signers.len())
    {
        return Err(InvalidTx::QuorumShape.into());
    }
    // A slash or a parameter change is authorised by its evidence or its quorum, not paid for:
    // it owes no fee, so no price a quorum sets can stop either (owner's decision, G7 · S5).
    // The one definition, which the mempool shares (G7 · S6); here it is exactly
    // `slashes || quorum_signers.is_some()`.
    let exempt = is_fee_exempt(tx);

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

    // 6. Inputs. The resource first, then what may consume it: a code resource is refused
    // whatever its proof, so that verdict never depends on the proof's kind (G4 D11). Then the
    // proof must be of the logic's kind. Every logic but signature logic names a program, so a
    // program proof needs that program deployed; each distinct program is read once.
    let mut consumed = Vec::with_capacity(inputs);
    // (input, witness, owner key) for each signature input, in input order.
    let mut signers: Vec<(usize, usize, PublicKey)> = Vec::with_capacity(inputs);
    let mut programs: BTreeMap<Hash32, Vec<u8>> = BTreeMap::new();
    let mut slashed: Vec<(usize, &Evidence)> = Vec::new();
    for (input, (commitment, nullifier)) in body.consumed.iter().zip(&body.nullifiers).enumerate() {
        let resource = view
            .live_resource(commitment)?
            .ok_or(InvalidTx::InputNotLive { input })?;
        if resource.nullifier(&binding) != *nullifier {
            return Err(InvalidTx::WrongNullifier { input }.into());
        }
        if view.is_spent(nullifier)? {
            return Err(InvalidTx::AlreadySpent { input }.into());
        }
        if is_code(&resource) {
            return Err(InvalidTx::CodeNotSpendable { input }.into());
        }
        let under_signature = resource.logic_ref == signature_logic();
        let under_stake = is_bond(&resource);
        let under_parameters = is_parameters(&resource);
        match &body.proofs[input] {
            LogicProof::Signature { witness } if under_signature => {
                let owner = owner_key(&resource)
                    .filter(|key| key.scheme == scheme)
                    .ok_or(InvalidTx::MalformedOwner { input })?;
                let witness = usize::from(*witness);
                if witness >= tx.witnesses.len() {
                    return Err(InvalidTx::MissingWitness { input }.into());
                }
                signers.push((input, witness, owner));
            }
            // A bond is consumed only by evidence against the validator it names, checked here
            // by the offender the evidence claims; its signatures are check 10's.
            LogicProof::Evidence(evidence) if under_stake => {
                if bond_validator(&resource) != Some(evidence.offender()) {
                    return Err(InvalidTx::SlashNotOffender { input }.into());
                }
                slashed.push((input, evidence.as_ref()));
            }
            // The parameters are consumed only by a quorum, whose signatures are check 10's. The
            // shape (check 3) made this the only input.
            LogicProof::Quorum { .. } if under_parameters => {}
            LogicProof::Program { .. } if !under_signature && !under_stake && !under_parameters => {
                if let Entry::Vacant(entry) = programs.entry(resource.logic_ref) {
                    let program = deployed_program(view, &resource.logic_ref)?
                        .ok_or(InvalidTx::ProgramNotDeployed { input })?;
                    entry.insert(program);
                }
            }
            _ => return Err(InvalidTx::ProofKindMismatch { input }.into()),
        }
        consumed.push(resource);
    }

    // 7. Moved to 13 (G4 D11).

    // 8. Outputs. A parameter change's one output must be the next parameters.
    let creation = if quorum_signers.is_some() {
        Creation::ParameterChange
    } else {
        Creation::Transaction
    };
    for (output, resource) in tx.outputs.iter().enumerate() {
        check_new_resource(params, view, body.suite, scheme, resource, creation)
            .map_err(|fault| fault.at(output))?;
    }

    // 9. Balance, and the fee: HUX may fall, by at least the fee, which a slash or a parameter
    // change does not owe.
    let burned = check_balance(params, &weight, &consumed, &tx.outputs, exempt)?;

    // 10. Signatures, each (witness, key) pair once.
    let mut verified: BTreeSet<(usize, Vec<u8>)> = BTreeSet::new();
    let mut used: BTreeSet<usize> = BTreeSet::new();
    for (input, witness, owner) in signers {
        used.insert(witness);
        if verified.contains(&(witness, owner.bytes.clone())) {
            continue;
        }
        let valid = match memo.and_then(|memo| memo.signature(witness, &owner.bytes)) {
            Some(valid) => valid,
            None => {
                memo.inspect(|memo| memo.count_inline());
                let start = std::time::Instant::now();
                let valid = matches!(tx.verify_witness(witness, &owner, params.network), Ok(true));
                memo.inspect(|memo| memo.count_verification(start.elapsed()));
                valid
            }
        };
        if !valid {
            return Err(InvalidTx::BadWitness { input }.into());
        }
        verified.insert((witness, owner.bytes));
    }
    for (input, evidence) in slashed {
        if authority.verify_evidence(evidence).is_err() {
            return Err(InvalidTx::BadEvidence { input }.into());
        }
    }
    if let Some(signers) = quorum_signers {
        check_quorum(params.network, authority, tx, signers)?;
        used.extend(0..signers.len());
    }

    // 11. Programs, in input order, sharing the declared gas.
    let run = match memo.and_then(TxMemo::programs) {
        Some(result) => result.clone()?,
        None => {
            if !programs.is_empty() {
                memo.inspect(|memo| memo.count_inline());
            }
            run_programs(
                params.network,
                tx,
                &consumed,
                &programs,
                body.weight.wasm_gas,
            )?
        }
    };

    // 12. Gas equality. Without a program input, check 5 already held the declaration to 0.
    if run.gas != body.weight.wasm_gas {
        return Err(InvalidTx::GasMismatch {
            declared: body.weight.wasm_gas,
            consumed: run.gas,
        }
        .into());
    }

    // 13. Every witness used: by a signature proof or a quorum (10), or verified by a program
    // (11).
    used.extend(run.verified_witnesses);
    if let Some(witness) = (0..tx.witnesses.len()).find(|w| !used.contains(w)) {
        return Err(InvalidTx::UnusedWitness { witness }.into());
    }

    Ok(CheckedTx {
        inputs: consumed,
        weight,
        burned,
    })
}

/// What a transaction's programs did, all of them having accepted: check 11's result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgramRun {
    /// The gas they consumed in all: each run's instantiation, instructions and host calls.
    pub gas: u64,
    /// The witnesses they verified successfully with `verify_witness`, which count as used
    /// (G4 D12).
    pub verified_witnesses: BTreeSet<usize>,
}

/// Check 11: runs the program of each of `tx`'s program inputs, in input order, on `budget`,
/// which they share; every one must accept (G4 D8, D10, D11).
///
/// A **pure function** of its arguments. It reads no state: `inputs` are the consumed
/// resources, resolved, `inputs[i]` opening `tx.body.consumed[i]`, and `programs` maps each
/// program id to the program as deployed. That is what lets G4 · S8 compute it for a whole block
/// in parallel and apply the results in order, and what lets the builder dry-run it
/// ([`crate::builder::build`]).
///
/// Each input's program runs from its entry point with the gas the earlier ones left, and is
/// charged its instantiation every time, even when it was loaded for an earlier input (D13).
/// The first that does not accept decides the error, at its input: `ProgramRejected` with its
/// exit code, `ProgramTrapped` with its trap, `OutOfGas` or `StackExhausted`. A program input
/// whose program is not in `programs` is `ProgramNotDeployed`.
///
/// Building the transaction's view costs no gas, so it is done once, linear in the transaction,
/// and shared by every input ([`TxView::for_input`]), whatever the number of program inputs.
///
/// A deployed program that does not validate cannot be the transaction's fault: it was
/// validated when it was deployed, under the same rules. So it is reported as
/// [`StoreError::Corrupt`], never as a verdict, as is a caller that passes the wrong number of
/// inputs ([`StoreError::Inconsistent`]).
pub fn run_programs<P: AsRef<[u8]>>(
    network: Network,
    tx: &Transaction,
    inputs: &[Resource],
    programs: &BTreeMap<Hash32, P>,
    budget: u64,
) -> Result<ProgramRun, StfError> {
    let interpreter = Interpreter::new(GAS_SCHEDULE);
    let mut loaded: BTreeMap<Hash32, Loaded> = BTreeMap::new();
    let mut shared: Option<TxView<'_>> = None;
    let mut run = ProgramRun::default();
    for (input, proof) in tx.body.proofs.iter().enumerate() {
        if !matches!(proof, LogicProof::Program { .. }) {
            continue;
        }
        let view = match &shared {
            Some(view) => view.for_input(input),
            None => TxView::new(tx, inputs, input, network),
        }
        .map_err(|error| StoreError::Inconsistent(format!("a program input's view: {error}")))?;
        let id = inputs[input].logic_ref;
        let program = match loaded.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let bytes = programs
                    .get(&id)
                    .ok_or(InvalidTx::ProgramNotDeployed { input })?;
                let program = interpreter.load(bytes.as_ref()).map_err(|refusal| {
                    StoreError::Corrupt(format!(
                        "deployed program {} does not validate: {refusal}",
                        hex(&id)
                    ))
                })?;
                entry.insert(program)
            }
        };
        // Every run's gas is at most what it was given, so `used ≤ budget` throughout.
        let execution = program.run(&view, budget - run.gas);
        shared.get_or_insert(view);
        run.gas += match execution.outcome {
            Outcome::Accepted { gas } => gas,
            Outcome::Rejected { code, .. } => {
                return Err(InvalidTx::ProgramRejected { input, code }.into());
            }
            Outcome::Trapped { trap } => {
                return Err(InvalidTx::ProgramTrapped { input, trap }.into());
            }
            Outcome::OutOfGas => return Err(InvalidTx::OutOfGas { input }.into()),
            Outcome::StackExhausted => return Err(InvalidTx::StackExhausted { input }.into()),
        };
        run.verified_witnesses.extend(
            execution
                .verified_witnesses
                .iter()
                .map(|&witness| witness as usize),
        );
    }
    Ok(run)
}

/// Check 10 for a parameter change (G7 D6): `signers` strictly ascending, each a validator of
/// `authority`, at least [`quorum`] of the validators, and witness `i` verifying under
/// `signers[i]`'s registered `Transaction` key over the body, in `tx:v1` on `network`.
///
/// The cheap checks come first, so a list that could never be a quorum costs no verification:
/// order, then membership, then the count, then the signatures. A quorum's signatures are not
/// memoised by parallel validation: a change is rare, and the parallel phase need not know the
/// validator set (as for evidence).
fn check_quorum(
    network: Network,
    authority: &dyn Authority,
    tx: &Transaction,
    signers: &[ValidatorId],
) -> Result<(), InvalidTx> {
    for (signer, pair) in signers.windows(2).enumerate() {
        if pair[1] == pair[0] {
            return Err(InvalidTx::QuorumDuplicateSigner { signer: signer + 1 });
        }
        if pair[1] < pair[0] {
            return Err(InvalidTx::QuorumUnsorted { signer: signer + 1 });
        }
    }
    let mut keys = Vec::with_capacity(signers.len());
    for (signer, validator) in signers.iter().enumerate() {
        keys.push(
            authority
                .transaction_key(validator)
                .ok_or(InvalidTx::QuorumNonValidator { signer })?,
        );
    }
    let needed = quorum(authority.validators().len());
    if signers.len() < needed {
        return Err(InvalidTx::QuorumShort {
            signers: signers.len(),
            needed,
        });
    }
    for (signer, key) in keys.into_iter().enumerate() {
        if !matches!(tx.verify_witness(signer, key, network), Ok(true)) {
            return Err(InvalidTx::QuorumBadSignature { signer });
        }
    }
    Ok(())
}

/// What a new resource is being created by, which decides the builtin logics it may be under
/// (check 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Creation {
    /// A genesis allocation: a bond or the first parameters resource may be created.
    Genesis,
    /// A parameter change's output: it must be the next parameters resource.
    ParameterChange,
    /// Any other transaction's output: neither a bond nor parameters.
    Transaction,
}

/// Why a new resource (a transaction output, or a genesis allocation) is refused, before it is
/// given its position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NewResourceFault {
    Ephemeral,
    SuiteMismatch,
    TooLarge,
    ProgramUnavailable,
    MalformedOwner,
    Bond,
    MalformedBond,
    Parameters,
    MalformedParameters,
    UnsafeParameters(Dimension),
    NonCanonicalCode,
    InvalidProgram(Refusal),
    NotFresh,
    AlreadySpent,
}

impl NewResourceFault {
    /// The [`InvalidTx`] for this fault at `output`.
    pub(crate) fn at(self, output: usize) -> StfError {
        StfError::Invalid(match self {
            NewResourceFault::Ephemeral => InvalidTx::OutputEphemeral { output },
            NewResourceFault::SuiteMismatch => InvalidTx::OutputSuiteMismatch { output },
            NewResourceFault::TooLarge => InvalidTx::OutputTooLarge { output },
            NewResourceFault::ProgramUnavailable => InvalidTx::OutputProgramUnavailable { output },
            NewResourceFault::MalformedOwner => InvalidTx::OutputMalformedOwner { output },
            NewResourceFault::Bond => InvalidTx::OutputBond { output },
            NewResourceFault::MalformedBond => InvalidTx::OutputMalformedBond { output },
            NewResourceFault::Parameters => InvalidTx::OutputParameters { output },
            NewResourceFault::MalformedParameters => {
                InvalidTx::OutputMalformedParameters { output }
            }
            NewResourceFault::UnsafeParameters(dimension) => {
                InvalidTx::ParametersUnsafe { output, dimension }
            }
            NewResourceFault::NonCanonicalCode => InvalidTx::NonCanonicalCode { output },
            NewResourceFault::InvalidProgram(reason) => {
                InvalidTx::InvalidProgram { output, reason }
            }
            NewResourceFault::NotFresh => InvalidTx::OutputNotFresh { output },
            NewResourceFault::AlreadySpent => InvalidTx::OutputAlreadySpent { output },
        })
    }
}

/// D8: a new resource is non-ephemeral, in `suite`, storable (its encoding fits
/// [`MAX_RESOURCE_LEN`]), under a logic the ledger evaluates, and fresh: not live, and its
/// nullifier never spent. A store failure is returned as itself, never as a fault.
///
/// The logics are, in the order they are told apart:
///
/// - signature logic, with an owner key of `scheme`;
/// - code (G4 D4), canonical and holding a valid program; the cheap form check comes before the
///   program's linear validation;
/// - stake (G7 D3): only at genesis, and then a well-formed bond
///   ([`crate::logic::bond_validator`]); outside genesis, never (`OutputBond`);
/// - parameters (G7 D6): only at genesis or as a parameter change's output, and then a
///   well-formed parameters resource ([`crate::logic::read_parameters`]) whose block limits are
///   safe ([`crate::params::Parameters::unsafe_dimension`]); otherwise never
///   (`OutputParameters`). A parameter change's output under any other logic is
///   `OutputMalformedParameters`: the change must renew the parameters, not destroy them;
/// - any other `logic_ref`, which names a program: it must be **live now**, a code resource in
///   `view` (G4 D8, D11). Every live resource then stays spendable, because a code resource is
///   never consumed. `view` is the state before this transaction, so a program deployed by the
///   same transaction is not yet live for its own outputs, nor one allocated at genesis for the
///   genesis's other allocations. A later transaction, in the same block or after, may use it.
pub(crate) fn check_new_resource(
    params: &LedgerParams,
    view: &dyn StateView,
    suite: AlgoSuite,
    scheme: SignatureSchemeId,
    resource: &Resource,
    creation: Creation,
) -> Result<(), NewResourceError> {
    use NewResourceFault as F;
    if creation == Creation::ParameterChange && !is_parameters(resource) {
        return Err(F::MalformedParameters.into());
    }
    if resource.ephemeral {
        return Err(F::Ephemeral.into());
    }
    if resource.suite != suite {
        return Err(F::SuiteMismatch.into());
    }
    if resource.encode().len() > MAX_RESOURCE_LEN {
        return Err(F::TooLarge.into());
    }
    if resource.logic_ref == signature_logic() {
        if !owner_key(resource).is_some_and(|key| key.scheme == scheme) {
            return Err(F::MalformedOwner.into());
        }
    } else if is_code(resource) {
        if !is_canonical_code(resource) {
            return Err(F::NonCanonicalCode.into());
        }
        validate_program(&resource.data).map_err(F::InvalidProgram)?;
    } else if is_bond(resource) {
        if creation != Creation::Genesis {
            return Err(F::Bond.into());
        }
        if bond_validator(resource).is_none() {
            return Err(F::MalformedBond.into());
        }
    } else if is_parameters(resource) {
        if creation == Creation::Transaction {
            return Err(F::Parameters.into());
        }
        let parameters = read_parameters(resource).ok_or(F::MalformedParameters)?;
        if let Some(dimension) = parameters.unsafe_dimension(params) {
            return Err(F::UnsafeParameters(dimension).into());
        }
    } else if deployed_program(view, &resource.logic_ref)?.is_none() {
        return Err(F::ProgramUnavailable.into());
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

/// Check 9 (HRM §2.7; ADR-0024 §4, ADR-0027 §2), every sum in `u128`, refused rather than
/// wrapped on overflow: every label balances, except HUX, which may fall by at least the fee. Returns the
/// HUX burned: Σ consumed − Σ created of HUX, 0 when the transaction holds none.
///
/// Every label is summed first, and the first unbalanced one in label order is reported, so the
/// verdict does not depend on input or output order. A label is unbalanced when its two sums
/// differ, except that HUX consuming more than it creates is a burn, not a fault: HUX *rising*
/// is a mint, and as unbalanced as any other label's. Only once every label is balanced is the
/// burn held to the fee (`Underpaid`), unless the transaction is `exempt`, a slash or a parameter
/// change (G7 · S5), whose burn may be anything, a slash's being its whole bond.
fn check_balance(
    params: &LedgerParams,
    weight: &TxWeight,
    consumed: &[Resource],
    created: &[Resource],
    exempt: bool,
) -> Result<u128, InvalidTx> {
    let hux = hux_label();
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
    let burns = |label: &Hash32, consumed: u128, created: u128| *label == hux && consumed > created;
    if let Some((label, (consumed, created))) = totals
        .iter()
        .find(|(label, (c, o))| c != o && !burns(label, *c, *o))
    {
        return Err(InvalidTx::Unbalanced {
            label: *label,
            consumed: *consumed,
            created: *created,
        });
    }
    let burned = totals.get(&hux).map_or(0, |(c, o)| c - o);
    if exempt {
        return Ok(burned);
    }
    let due = fee(params, weight).ok_or(InvalidTx::FeeOverflow)?;
    if burned < due {
        return Err(InvalidTx::Underpaid { fee: due, burned });
    }
    Ok(burned)
}

/// The index of the first element equal to an earlier one.
fn first_repeat<T: Ord>(items: &[T]) -> Option<usize> {
    let mut seen = BTreeSet::new();
    items.iter().position(|item| !seen.insert(item))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
