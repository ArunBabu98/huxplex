//! `Transaction` — data-model spec §3.2, §3.4. **G2b · E4**, and the home of **G2-T3**.
//!
//! # Witness exclusion
//!
//! A transaction is `body ‖ witnesses`. [`TxId`] hashes the **body alone**, and each witness
//! signs the body alone, so signatures can be pruned after finality without changing a
//! transaction's identity — the answer to PQ signature bloat (risk #2).
//!
//! That only holds if no signature is *inside* the body. Signature logic's proof **is** a
//! signature, so [`LogicProof::Signature`] carries only an index into `witnesses` (decision D3);
//! a signature in `proofs` would put one back inside `TxId` by another door.
//!
//! # Layout — frozen at G2b
//!
//! ```text
//! TxBody      = suite: (u32 role = Transaction, u16 version)
//!             ‖ consumed: len ‖ [u8; 32]…   ‖ nullifiers: len ‖ [u8; 32]…
//!             ‖ created:  len ‖ [u8; 32]…   ‖ proofs: len ‖ LogicProof…
//!             ‖ weight: TxWeight
//! TxWeight    = bytes: u32 ‖ inputs: u32 ‖ outputs: u32 ‖ wasm_gas: u64 ‖ causal_complexity: u32
//!               (all varints)
//! LogicProof  = kind: u8 ‖ witness: varint u16 ‖ program: len ‖ bytes
//!               kind 1 = Signature (program empty), kind 2 = Program (witness 0); 0 never
//! Transaction = body: TxBody ‖ witnesses: len ‖ (scheme: u16 ‖ len ‖ sig)…
//! ```

use hux_crypto::{
    context::{self, Network, Purpose},
    error::{CryptoError, CryptoResult},
    hash::domain::HashDomain,
    publickey::PublicKey,
    signature::{Keypair, Signature},
    suite::AlgoSuite,
    traits::state_hasher,
};
use serde::{Deserialize, Serialize};

use super::{MAX_TRANSACTION_LEN, Nullifier, ResourceCommitment, TxId};
use crate::{
    codec::{Codec, CodecError, from_canonical, to_canonical},
    wire,
};

/// Multi-dimensional capacity (data-model §3.4). The coefficients are governance parameters; the
/// shape and widths are fixed here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxWeight {
    pub bytes: u32,
    pub inputs: u32,
    pub outputs: u32,
    pub wasm_gas: u64,
    pub causal_complexity: u32,
}

/// How a consumed resource's logic is satisfied (HRM spec §3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "LogicProofWire", try_from = "LogicProofWire")]
pub enum LogicProof {
    /// Signature logic: satisfied by `witnesses[witness]`. An index, never the signature itself.
    Signature { witness: u16 },
    /// Program logic: a HuxVM witness (G4).
    Program { bytes: Vec<u8> },
}

/// The explicit-tag form: kind codes are part of the layout, so reordering the enum cannot
/// change a byte (data-model §1 rules 6 and 8).
#[derive(Clone, Serialize, Deserialize)]
struct LogicProofWire {
    kind: u8,
    witness: u16,
    program: Vec<u8>,
}

impl From<LogicProof> for LogicProofWire {
    fn from(proof: LogicProof) -> Self {
        match proof {
            LogicProof::Signature { witness } => LogicProofWire {
                kind: 1,
                witness,
                program: Vec::new(),
            },
            LogicProof::Program { bytes } => LogicProofWire {
                kind: 2,
                witness: 0,
                program: bytes,
            },
        }
    }
}

impl TryFrom<LogicProofWire> for LogicProof {
    type Error = String;

    fn try_from(w: LogicProofWire) -> Result<Self, String> {
        // The unused field must be empty, or one proof would have many encodings.
        match (w.kind, w.witness, w.program.is_empty()) {
            (1, witness, true) => Ok(LogicProof::Signature { witness }),
            (2, 0, _) => Ok(LogicProof::Program { bytes: w.program }),
            (1 | 2, ..) => Err("logic proof carries a field its kind does not use".into()),
            (kind, ..) => Err(format!("unknown logic proof kind {kind}")),
        }
    }
}

/// Everything in a transaction but its signatures: what [`TxId`] hashes and what every witness
/// signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxBody {
    #[serde(
        serialize_with = "wire::suite::serialize",
        deserialize_with = "wire::suite::transaction"
    )]
    pub suite: AlgoSuite,
    /// Inputs, by commitment.
    pub consumed: Vec<ResourceCommitment>,
    /// One per consumed resource, in the same order.
    pub nullifiers: Vec<Nullifier>,
    /// Outputs, by commitment.
    pub created: Vec<ResourceCommitment>,
    /// One per consumed resource, in the same order.
    pub proofs: Vec<LogicProof>,
    pub weight: TxWeight,
}

impl TxBody {
    /// `H(txid, Codec(self))`.
    pub fn id(&self) -> TxId {
        TxId(state_hasher().hash(HashDomain::TX_ID, &to_canonical(self)))
    }

    /// The bytes every witness signs: the canonical body.
    pub fn signing_bytes(&self) -> Vec<u8> {
        to_canonical(self)
    }

    /// A witness over this body by `keypair`, under `huxplex-{network}:tx:v1`.
    pub fn witness(&self, keypair: &Keypair, network: Network) -> CryptoResult<Signature> {
        self.check_scheme(keypair.public_key())?;
        keypair.sign(
            &self.signing_bytes(),
            Some(&context::context(network, Purpose::Transaction)),
        )
    }

    fn check_scheme(&self, key: &PublicKey) -> CryptoResult<()> {
        let scheme = self.suite.signature_scheme()?;
        if key.scheme != scheme {
            return Err(CryptoError::SchemeMismatch {
                expected: scheme,
                actual: key.scheme,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub body: TxBody,
    /// ML-DSA-44 under `tx:v1` in suite v1. Prunable after finality; outside [`TxId`].
    #[serde(with = "wire::signatures")]
    pub witnesses: Vec<Signature>,
}

impl Transaction {
    /// The transaction's identity — its body's. Unchanged by any change to `witnesses` (G2-T3).
    pub fn id(&self) -> TxId {
        self.body.id()
    }

    /// Whether `witnesses[index]` is `key`'s signature over the body on `network`. Which key a
    /// resource's logic designates is the state transition's question (G3).
    pub fn verify_witness(
        &self,
        index: usize,
        key: &PublicKey,
        network: Network,
    ) -> CryptoResult<bool> {
        self.body.check_scheme(key)?;
        // A witness that is not there is not a valid signature.
        let Some(witness) = self.witnesses.get(index) else {
            return Ok(false);
        };
        key.verify(
            &self.body.signing_bytes(),
            witness,
            Some(&context::context(network, Purpose::Transaction)),
        )
    }
}

impl Codec for Transaction {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_TRANSACTION_LEN)
    }
}
