//! Building valid transactions: wallets, tests and, later, the devnet tools.
//!
//! The one subtle step is the weight (decision D10). `body.weight.bytes` must equal the
//! transaction's full encoded length, and that length includes the varint that encodes
//! `weight.bytes` itself, and the witnesses, which sign the body that contains it. Two facts
//! break the cycle:
//!
//! 1. A scheme's signatures have a **fixed length**, so placeholder witnesses of that length
//!    encode to exactly the length the real ones will.
//! 2. The encoded length is non-decreasing in `weight.bytes` and grows by at most a byte per
//!    varint-width step, so iterating `bytes ← len(encode(tx))` reaches a fixed point within a
//!    few rounds.
//!
//! [`seal_weight`] iterates on placeholders, and [`sign`] then replaces them with real witnesses.
//! [`transfer`] does both, for signature logic.
//!
//! # Program gas: the dry run (G4 · S7, D8)
//!
//! A transaction with program inputs must also declare, in `weight.wasm_gas`, exactly the gas
//! its programs will consume, and only running them tells. [`build`] finds it by a **dry run**:
//! it seals and signs the transaction with a guess, runs the programs exactly as the ledger will
//! ([`crate::stf::run_programs`]), and repeats with what they consumed until the guess is
//! right. The programs see the body, through its id and through `verify_witness`, whose price
//! grows with the body's length, so the gas can depend on the declaration itself. Usually it does
//! not, and two rounds suffice; a program that reacts to its own declaration may never settle.
//! [`build`] stops after [`MAX_DRY_RUNS`] rounds and says so ([`BuildError::GasDiverged`]): the
//! program's author owns that problem (D8).
//!
//! # Paying the fee (G7 · S3, D2)
//!
//! Under a non-zero `gas_price`, a transaction must burn at least `gas_price × weight`, and its
//! weight counts its own bytes, which depend on how much it burns: a smaller change output is a
//! shorter varint. [`paying`] breaks this cycle the same way: it builds with a burn of 0, then
//! with the fee that transaction would owe, and stops at the first transaction that burns at
//! least its own fee. A burn above the fee is valid (and all of it is destroyed), so the burn
//! only ever rises, and with the usual shape (a larger burn never lengthens the transaction) the
//! second build already pays. [`paying`] stops after [`MAX_FEE_ROUNDS`] builds and says so
//! ([`BuildError::FeeDiverged`]).
//!
//! A dry run gives each program the transaction limit to run on. The ledger gives it what the
//! declaration leaves, which is exactly what it consumed in the dry run. A run's charges do not
//! depend on its budget, only whether it can pay them, so it ends the same way, with the same gas.

use hux_crypto::{
    context::Network,
    error::CryptoError,
    signature::{Keypair, Signature},
    suite::{AlgoSuite, SuiteError},
    traits,
};
use std::collections::BTreeMap;

use hux_types::{
    codec::Codec,
    consensus::{
        Evidence, Hash32, LogicProof, OutputsMismatch, Resource, Transaction, TxBody, TxWeight,
        ValidatorId,
    },
};
use hux_vm::{Refusal, validate_program};

use crate::{
    fee::fee,
    logic::{parameters_resource, program_id, spender_binding},
    params::{LedgerParams, Parameters},
    stf::{StfError, run_programs},
};

/// How many dry runs [`build`] makes before it gives up on a declaration that does not settle.
pub const MAX_DRY_RUNS: usize = 16;

/// How many builds [`paying`] makes before it gives up on a burn that does not cover its fee.
pub const MAX_FEE_ROUNDS: usize = 16;

/// Why a transaction could not be built.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error(transparent)]
    Suite(#[from] SuiteError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Outputs(#[from] OutputsMismatch),
    #[error("{0} witnesses cannot be indexed by a u16")]
    TooManyWitnesses(usize),
    #[error("the weight did not reach a fixed point")]
    WeightDiverged,
    #[error("input {input}'s program is not the one its resource names")]
    WrongProgram { input: usize },
    #[error("input {input}'s program is invalid: {reason}")]
    InvalidProgram { input: usize, reason: Refusal },
    #[error("the dry run refused the transaction: {0}")]
    DryRun(StfError),
    #[error("the programs' gas did not settle in {MAX_DRY_RUNS} dry runs (G4 D8)")]
    GasDiverged,
    #[error("the fee overflows u128 (G7 D2)")]
    FeeOverflow,
    #[error("the burn did not cover the fee in {MAX_FEE_ROUNDS} builds (G7 D2)")]
    FeeDiverged,
    #[error("the parameters resource's nonce cannot be raised past u64::MAX (G7 D6)")]
    NonceExhausted,
}

/// How one input of a transaction [`build`] makes is unlocked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unlock<'a> {
    /// Signature logic: witness `witness`, made by `signers[witness]`, signs for the input.
    Signature { witness: u16 },
    /// Program logic: `program` is the program the input's resource names, as deployed, and
    /// `args` are its arguments, the input's [`LogicProof::Program`] bytes.
    Program { program: &'a [u8], args: Vec<u8> },
}

/// One input of a transaction [`build`] makes: the resource consumed, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spend<'a> {
    /// The resource consumed.
    pub resource: Resource,
    /// How it is unlocked.
    pub unlock: Unlock<'a>,
}

/// An unsigned body consuming `inputs` and creating `outputs`, with **one witness per input**,
/// `proofs[i] = Signature { witness: i }`. Its weight is zero until [`seal_weight`].
pub fn body(
    suite: AlgoSuite,
    network: Network,
    inputs: &[Resource],
    outputs: &[Resource],
) -> Result<TxBody, BuildError> {
    let binding = spender_binding(network);
    let proofs = (0..inputs.len())
        .map(|i| {
            u16::try_from(i)
                .map(|witness| LogicProof::Signature { witness })
                .map_err(|_| BuildError::TooManyWitnesses(inputs.len()))
        })
        .collect::<Result<_, _>>()?;
    Ok(TxBody {
        suite,
        consumed: inputs.iter().map(Resource::commitment).collect(),
        nullifiers: inputs.iter().map(|r| r.nullifier(&binding)).collect(),
        created: outputs.iter().map(Resource::commitment).collect(),
        proofs,
        weight: TxWeight::default(),
    })
}

/// Sets `body.weight` to the weight the signed transaction will have, given `outputs` and
/// `witnesses` signatures of the suite's scheme (D10).
///
/// `body.weight.wasm_gas` is kept as it is: it is the caller's declaration of the programs' gas,
/// 0 for a transaction without program inputs ([`build`] finds it by a dry run).
pub fn seal_weight(
    body: &mut TxBody,
    outputs: &[Resource],
    witnesses: usize,
) -> Result<(), BuildError> {
    let scheme = body.suite.signature_scheme()?;
    let placeholder = Signature {
        scheme,
        bytes: vec![0; traits::verifier(scheme)?.sizes().signature],
    };
    let count = |n: usize| u32::try_from(n).map_err(|_| BuildError::WeightDiverged);
    let mut tx = Transaction {
        body: body.clone(),
        witnesses: vec![placeholder; witnesses],
        outputs: outputs.to_vec(),
    };
    tx.body.weight = TxWeight {
        bytes: 0,
        inputs: count(tx.body.consumed.len())?,
        outputs: count(tx.body.created.len())?,
        wasm_gas: body.weight.wasm_gas,
        causal_complexity: 0,
    };
    // A varint grows by one byte per 7 bits, so 5 rounds cover every u32; 8 is margin.
    for _ in 0..8 {
        let len = count(tx.encode().len())?;
        if len == tx.body.weight.bytes {
            body.weight = tx.body.weight;
            return Ok(());
        }
        tx.body.weight.bytes = len;
    }
    Err(BuildError::WeightDiverged)
}

/// Signs `body` with `signers[i]` as witness `i`, over `Codec(body)` in `huxplex-{network}:tx:v1`.
pub fn sign(
    body: TxBody,
    outputs: Vec<Resource>,
    signers: &[&Keypair],
    network: Network,
) -> Result<Transaction, BuildError> {
    let mut tx = Transaction::new(body, outputs)?;
    tx.witnesses = signers
        .iter()
        .map(|keypair| tx.body.witness(keypair, network))
        .collect::<Result<_, _>>()?;
    Ok(tx)
}

/// A complete, valid-shaped transfer: `inputs[i]` is signed for by `owners[i]`, and the weight
/// is sealed. Whether it is *valid* (live inputs, balance, fresh outputs) is the ledger's call.
pub fn transfer(
    suite: AlgoSuite,
    network: Network,
    inputs: &[Resource],
    owners: &[&Keypair],
    outputs: Vec<Resource>,
) -> Result<Transaction, BuildError> {
    let mut body = body(suite, network, inputs, &outputs)?;
    seal_weight(&mut body, &outputs, owners.len())?;
    sign(body, outputs, owners, network)
}

/// A complete transaction consuming `spends` and creating `outputs`, with `signers[i]` making
/// witness `i`, its weight sealed and, if it has program inputs, its gas found by a dry run (see
/// the [module documentation](self)).
///
/// Refused before anything runs if a program is not the one its input's resource names
/// ([`BuildError::WrongProgram`]) or is invalid ([`BuildError::InvalidProgram`]); refused with
/// the ledger's own verdict if a program does not accept in the dry run
/// ([`BuildError::DryRun`]). Whether the transaction is *valid* (live inputs, balance, fresh
/// outputs, deployed programs) is still the ledger's call, against its state.
pub fn build(
    params: &LedgerParams,
    suite: AlgoSuite,
    spends: &[Spend<'_>],
    outputs: Vec<Resource>,
    signers: &[&Keypair],
) -> Result<Transaction, BuildError> {
    let binding = spender_binding(params.network);
    let inputs: Vec<Resource> = spends.iter().map(|s| s.resource.clone()).collect();
    let mut programs: BTreeMap<Hash32, Vec<u8>> = BTreeMap::new();
    let mut proofs = Vec::with_capacity(spends.len());
    for (input, spend) in spends.iter().enumerate() {
        proofs.push(match &spend.unlock {
            Unlock::Signature { witness } => LogicProof::Signature { witness: *witness },
            Unlock::Program { program, args } => {
                if program_id(suite, program) != spend.resource.logic_ref {
                    return Err(BuildError::WrongProgram { input });
                }
                validate_program(program)
                    .map_err(|reason| BuildError::InvalidProgram { input, reason })?;
                programs.insert(spend.resource.logic_ref, program.to_vec());
                LogicProof::Program {
                    bytes: args.clone(),
                }
            }
        });
    }
    let mut body = TxBody {
        suite,
        consumed: inputs.iter().map(Resource::commitment).collect(),
        nullifiers: inputs.iter().map(|r| r.nullifier(&binding)).collect(),
        created: outputs.iter().map(Resource::commitment).collect(),
        proofs,
        weight: TxWeight::default(),
    };
    for _ in 0..MAX_DRY_RUNS {
        seal_weight(&mut body, &outputs, signers.len())?;
        let tx = sign(body.clone(), outputs.clone(), signers, params.network)?;
        if programs.is_empty() {
            return Ok(tx);
        }
        let run = run_programs(
            params.network,
            &tx,
            &inputs,
            &programs,
            params.tx_limits.wasm_gas,
        )
        .map_err(BuildError::DryRun)?;
        if run.gas == tx.body.weight.wasm_gas {
            return Ok(tx);
        }
        body.weight.wasm_gas = run.gas;
    }
    Err(BuildError::GasDiverged)
}

/// A transaction that burns at least its own fee under `params` (see the
/// [module documentation](self#paying-the-fee-g7--s3-d2)).
///
/// `build(burn)` must return the transaction the caller wants, burning `burn` HUX: typically by
/// taking `burn` off a HUX change output. It is called with 0 first, then with the fee the last
/// transaction owed, and so on, the burn never falling; the first transaction whose burn covers
/// its fee is returned. `build` decides what a burn it cannot afford means, and returns its own
/// error, which is passed on.
///
/// Only the burn's arithmetic is checked here. Whether the transaction is valid, its burn
/// included, is still the ledger's call (check 9).
pub fn paying(
    params: &LedgerParams,
    mut build: impl FnMut(u128) -> Result<Transaction, BuildError>,
) -> Result<Transaction, BuildError> {
    let mut burn = 0;
    for _ in 0..MAX_FEE_ROUNDS {
        let tx = build(burn)?;
        let due = fee(params, &tx.body.weight).ok_or(BuildError::FeeOverflow)?;
        if burn >= due {
            return Ok(tx);
        }
        burn = due;
    }
    Err(BuildError::FeeDiverged)
}

/// The slash that burns `bond` on `evidence` (G7 · S4; ADR-0027 §3): the bond its only input, the
/// evidence its proof, nothing created and nothing signed, its weight sealed. Anyone may build and
/// submit it, and it is the same transaction whoever does, so the network's copies are one.
///
/// Whether it is *valid* (the bond live and the evidence's offender's, the evidence convicting
/// under the chain's validator set) is the ledger's call. A slash owes no fee (G7 · S5).
pub fn slash(
    network: Network,
    bond: &Resource,
    evidence: Evidence,
) -> Result<Transaction, BuildError> {
    let mut body = TxBody {
        suite: bond.suite,
        consumed: vec![bond.commitment()],
        nullifiers: vec![bond.nullifier(&spender_binding(network))],
        created: Vec::new(),
        proofs: vec![LogicProof::Evidence(Box::new(evidence))],
        weight: TxWeight::default(),
    };
    seal_weight(&mut body, &[], 0)?;
    Ok(Transaction {
        body,
        witnesses: Vec::new(),
        outputs: Vec::new(),
    })
}

/// The parameter change that replaces `current`, the live parameters resource, with one holding
/// `next` (G7 · S5; ADR-0027 §4), signed by each validator in `signers` with its registered
/// `Transaction` key: the parameters its only input, a quorum its proof, the next parameters its
/// only output, one witness per signer, its weight sealed. It owes no fee.
///
/// The signers are put in ascending `ValidatorId` order, as the ledger requires, each witness
/// beside its signer's id. The next resource's nonce is `current`'s plus one, so it is always
/// fresh, even when `next` restores values the chain held before. Whether it is *valid* (enough
/// validators, each key its registration's, `next` safe) is the ledger's call.
pub fn change_parameters(
    network: Network,
    current: &Resource,
    next: &Parameters,
    signers: &[(ValidatorId, &Keypair)],
) -> Result<Transaction, BuildError> {
    let mut signers = signers.to_vec();
    signers.sort_by_key(|(id, _)| *id);
    let nonce = current
        .nonce
        .checked_add(1)
        .ok_or(BuildError::NonceExhausted)?;
    let renewed = parameters_resource(current.suite, next, nonce);
    let mut body = TxBody {
        suite: current.suite,
        consumed: vec![current.commitment()],
        nullifiers: vec![current.nullifier(&spender_binding(network))],
        created: vec![renewed.commitment()],
        proofs: vec![LogicProof::Quorum {
            signers: signers.iter().map(|(id, _)| *id).collect(),
        }],
        weight: TxWeight::default(),
    };
    let outputs = vec![renewed];
    seal_weight(&mut body, &outputs, signers.len())?;
    let keys: Vec<&Keypair> = signers.iter().map(|(_, keypair)| *keypair).collect();
    sign(body, outputs, &keys, network)
}
