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
    consensus::{Hash32, LogicProof, OutputsMismatch, Resource, Transaction, TxBody, TxWeight},
};
use hux_vm::{Refusal, validate_program};

use crate::{
    logic::{program_id, spender_binding},
    params::LedgerParams,
    stf::{StfError, run_programs},
};

/// How many dry runs [`build`] makes before it gives up on a declaration that does not settle.
pub const MAX_DRY_RUNS: usize = 16;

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
