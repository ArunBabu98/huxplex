//! Building valid signature-logic transactions: wallets, tests and, later, the devnet tools.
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

use hux_crypto::{
    context::Network,
    error::CryptoError,
    signature::{Keypair, Signature},
    suite::{AlgoSuite, SuiteError},
    traits,
};
use hux_types::{
    codec::Codec,
    consensus::{LogicProof, OutputsMismatch, Resource, Transaction, TxBody, TxWeight},
};

use crate::logic::spender_binding;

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
        wasm_gas: 0,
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
