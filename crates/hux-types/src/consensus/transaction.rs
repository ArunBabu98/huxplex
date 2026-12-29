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
//!               kind 1 = Signature (program empty), kind 2 = Program (witness 0); 0 never;
//!               kind 3 reserved for proof-verified logic and refused (ADR-0025 §5);
//!               kind 4 = Evidence (witness 0, program = Codec(Evidence)), G7 · S4;
//!               kind 5 = Quorum (witness 0, program = Codec([ValidatorId])), G7 · S5
//! Transaction = body: TxBody ‖ witnesses: len ‖ (scheme: u16 ‖ len ‖ sig)…
//!             ‖ outputs: len ‖ Resource…                       (G3 · S1, ADR-0024 §1)
//! ```
//!
//! # Output disclosure (G3, [ADR-0024](../../../../docs/adr/0024-g3-ledger-foundations.md) §1)
//!
//! The body names what a transaction creates by **commitment**, the shape a shielded mode needs.
//! But the ledger needs the resources themselves, to check balance and to record what a later
//! transaction may spend. `outputs` discloses them: `outputs[i]` MUST open `body.created[i]`,
//! and this is checked **at decode**, so a `Transaction` whose outputs do not open its
//! commitments cannot exist, nested in a block or not.
//!
//! `outputs` sits outside [`TxId`] and outside the signed bytes, and that costs nothing: by
//! collision resistance, each commitment has exactly one opening, so the body already fixes
//! `outputs` uniquely. Unlike witnesses, outputs are **not prunable**: they are the data the next
//! state is computed from.
//!
//! # Evidence as a proof (G7 · S4, [ADR-0027](../../../../docs/adr/0027-g7-economy-and-devnet-foundations.md) §3)
//!
//! A slash consumes a validator's bond, and what satisfies the bond's logic is evidence of that
//! validator's misbehaviour: [`LogicProof::Evidence`], kind 4. It reuses the frozen layout, its
//! `program` field carrying the evidence's canonical encoding and its `witness` 0, so no byte of
//! any existing encoding moves. It is decoded to the typed [`Evidence`], so evidence that would
//! not decode on its own (an unknown kind, a non-canonical encoding, one over
//! [`super::MAX_EVIDENCE_LEN`], a shape its checks refuse) makes the transaction undecodable.
//!
//! The evidence's signatures are therefore inside the body, and so inside [`TxId`], which the
//! witness rule above keeps a transaction's *own* signatures out of. That is deliberate: they are
//! not the transaction's authorisation, which a slash does not need (anyone may submit one), but
//! the proof itself, which must stay with the transaction for as long as its bond's burn is
//! checked. Pruning witnesses leaves them in place.
//!
//! # A quorum as a proof (G7 · S5, [ADR-0027](../../../../docs/adr/0027-g7-economy-and-devnet-foundations.md) §4)
//!
//! The chain's parameters change when ⌊2n/3⌋ + 1 validators sign the change with their
//! registered `Transaction` keys. What satisfies the parameters resource's logic is therefore a
//! quorum: [`LogicProof::Quorum`], kind 5, on the same frozen layout, its `witness` 0 and its
//! `program` the canonical encoding of the signers' ids. The signatures themselves stay where
//! every signature is, in `witnesses`, outside the body and [`TxId`]: witness `i` is `signers[i]`'s.
//! So, unlike evidence, a quorum puts no signature inside the body; it names who signed, which
//! the signatures cover. The decoder bounds the list at [`MAX_VALIDATORS`] and leaves its order to
//! the state transition, which refuses an unsorted list or a repeated signer by name.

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

use super::{
    Evidence, MAX_TRANSACTION_LEN, MAX_VALIDATORS, Nullifier, Resource, ResourceCommitment, TxId,
    ValidatorId,
};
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
    /// Stake logic (G7 · S4): evidence that the bond's validator misbehaved, which burns the bond
    /// (ADR-0027 §3). Boxed: evidence is far larger than either other proof.
    Evidence(Box<Evidence>),
    /// Parameters logic (G7 · S5): the validators who signed a parameter change, witness `i`
    /// being `signers[i]`'s signature with its registered `Transaction` key (ADR-0027 §4). At
    /// most [`MAX_VALIDATORS`]; order and repeats are the state transition's to judge.
    Quorum { signers: Vec<ValidatorId> },
}

impl LogicProof {
    /// The wire kind of [`LogicProof::Signature`].
    pub const KIND_SIGNATURE: u8 = 1;
    /// The wire kind of [`LogicProof::Program`].
    pub const KIND_PROGRAM: u8 = 2;
    /// **Reserved** for proof-verified logic ([ADR-0025 §5]): a resource whose logic accepts a
    /// succinct proof that a given program, run off-chain, accepted. The codec refuses this kind,
    /// in v1 and until a later ADR defines it. The reservation only ensures that nothing else
    /// takes the number, so the chain can later verify computation instead of recomputing it.
    ///
    /// [ADR-0025 §5]: ../../../../docs/adr/0025-g4-huxvm-foundations.md
    pub const KIND_RESERVED_PROOF_VERIFIED: u8 = 3;
    /// The wire kind of [`LogicProof::Evidence`] (G7 · S4, ADR-0027 §3).
    pub const KIND_EVIDENCE: u8 = 4;
    /// The wire kind of [`LogicProof::Quorum`] (G7 · S5, ADR-0027 §4).
    pub const KIND_QUORUM: u8 = 5;
}

/// The longest encoding of a quorum's signers: a length varint (3 bytes cover any count below
/// 2²¹) and [`MAX_VALIDATORS`] ids of 32 bytes. A longer `program` cannot be one, and the bound
/// is also the count's: one id more needs 32 bytes more, past the varint's slack, so a list of
/// more than [`MAX_VALIDATORS`] never fits.
const MAX_QUORUM_LEN: usize = 3 + MAX_VALIDATORS * 32;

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
                kind: LogicProof::KIND_SIGNATURE,
                witness,
                program: Vec::new(),
            },
            LogicProof::Program { bytes } => LogicProofWire {
                kind: LogicProof::KIND_PROGRAM,
                witness: 0,
                program: bytes,
            },
            LogicProof::Evidence(evidence) => LogicProofWire {
                kind: LogicProof::KIND_EVIDENCE,
                witness: 0,
                program: evidence.encode(),
            },
            LogicProof::Quorum { signers } => LogicProofWire {
                kind: LogicProof::KIND_QUORUM,
                witness: 0,
                program: to_canonical(&signers),
            },
        }
    }
}

impl TryFrom<LogicProofWire> for LogicProof {
    type Error = String;

    fn try_from(w: LogicProofWire) -> Result<Self, String> {
        // The unused field must be empty, or one proof would have many encodings.
        match (w.kind, w.witness, w.program.is_empty()) {
            (LogicProof::KIND_SIGNATURE, witness, true) => Ok(LogicProof::Signature { witness }),
            (LogicProof::KIND_PROGRAM, 0, _) => Ok(LogicProof::Program { bytes: w.program }),
            // Evidence decodes only as `Evidence::decode` would decode it alone: canonical,
            // within its bound, every shape check passed. So its bytes here are canonical too.
            (LogicProof::KIND_EVIDENCE, 0, _) => Evidence::decode(&w.program)
                .map(|evidence| LogicProof::Evidence(Box::new(evidence)))
                .map_err(|e| format!("logic proof kind 4 carries no valid evidence: {e}")),
            // A list of ids, canonical and entire, of at most a full validator set. The bound is
            // on the bytes, checked before decoding, so a hostile length never allocates; it
            // bounds the count too (see `MAX_QUORUM_LEN`).
            (LogicProof::KIND_QUORUM, 0, _) => {
                from_canonical::<Vec<ValidatorId>>(&w.program, MAX_QUORUM_LEN)
                    .map(|signers| LogicProof::Quorum { signers })
                    .map_err(|e| format!("logic proof kind 5 carries no list of signers: {e}"))
            }
            (
                LogicProof::KIND_SIGNATURE
                | LogicProof::KIND_PROGRAM
                | LogicProof::KIND_EVIDENCE
                | LogicProof::KIND_QUORUM,
                ..,
            ) => Err("logic proof carries a field its kind does not use".into()),
            // Refused whatever its fields hold: no encoding of kind 3 means anything yet.
            (LogicProof::KIND_RESERVED_PROOF_VERIFIED, ..) => {
                Err("logic proof kind 3 is reserved for proof-verified logic (ADR-0025 §5)".into())
            }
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

/// A transaction: its body, the signatures over it, and the resources it creates.
///
/// Serialized field by field. Deserialized through a private wire form that refuses outputs
/// that do not open `body.created` (D1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "TransactionWire")]
pub struct Transaction {
    pub body: TxBody,
    /// ML-DSA-44 under `tx:v1` in suite v1. Prunable after finality; outside [`TxId`].
    #[serde(with = "wire::signatures")]
    pub witnesses: Vec<Signature>,
    /// The created resources, `outputs[i]` opening `body.created[i]`. Outside [`TxId`]; **not**
    /// prunable (ADR-0024 §1).
    pub outputs: Vec<Resource>,
}

/// Outputs that do not open the body's created commitments (ADR-0024 §1): the wrong count, or
/// an output whose commitment is not the one at its position.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct OutputsMismatch(String);

/// The decode-side form of [`Transaction`]: the same fields in the same order, so the layout is
/// one layout. [`TryFrom`] adds the one check serde cannot express.
#[derive(Deserialize)]
struct TransactionWire {
    body: TxBody,
    #[serde(with = "wire::signatures")]
    witnesses: Vec<Signature>,
    outputs: Vec<Resource>,
}

impl TryFrom<TransactionWire> for Transaction {
    type Error = OutputsMismatch;

    fn try_from(w: TransactionWire) -> Result<Self, OutputsMismatch> {
        let tx = Transaction {
            body: w.body,
            witnesses: w.witnesses,
            outputs: w.outputs,
        };
        tx.check_outputs()?;
        Ok(tx)
    }
}

impl Transaction {
    /// A transaction over `body` with no witnesses yet, disclosing `outputs`.
    ///
    /// Refuses outputs that do not open `body.created`, so a value built here decodes again.
    pub fn new(body: TxBody, outputs: Vec<Resource>) -> Result<Self, OutputsMismatch> {
        let tx = Transaction {
            body,
            witnesses: Vec::new(),
            outputs,
        };
        tx.check_outputs()?;
        Ok(tx)
    }

    /// The transaction's identity — its body's. Unchanged by any change to `witnesses` or
    /// `outputs` (G2-T3; outputs are fixed by the body in any decodable transaction).
    pub fn id(&self) -> TxId {
        self.body.id()
    }

    /// ADR-0024 §1: one output per created commitment, in order, each opening its commitment.
    fn check_outputs(&self) -> Result<(), OutputsMismatch> {
        let created = &self.body.created;
        if self.outputs.len() != created.len() {
            return Err(OutputsMismatch(format!(
                "{} outputs disclosed for {} created commitments",
                self.outputs.len(),
                created.len()
            )));
        }
        if let Some(i) = self
            .outputs
            .iter()
            .zip(created)
            .position(|(output, commitment)| output.commitment() != *commitment)
        {
            return Err(OutputsMismatch(format!(
                "output {i} does not open created commitment {i}"
            )));
        }
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The refusal of kind 3 names the reservation. Through `Transaction::decode` the reason is
    /// lost (the codec reports a malformed encoding), so it is checked here, on the wire form.
    /// `tests/consensus_encoding.rs` checks that every kind-3 encoding fails to decode.
    #[test]
    fn kind_3_is_refused_as_reserved_whatever_its_fields() {
        for (witness, program) in [(0, vec![]), (0, vec![0xAA]), (7, vec![])] {
            let wire = LogicProofWire {
                kind: LogicProof::KIND_RESERVED_PROOF_VERIFIED,
                witness,
                program,
            };
            let error = LogicProof::try_from(wire).expect_err("kind 3 decoded");
            assert!(
                error.contains("reserved for proof-verified logic"),
                "the refusal does not name the reservation: {error}"
            );
        }
    }

    /// Kind 4 takes witness 0 only, refused for it before its program is read: one proof, one
    /// encoding, whatever `Transaction::decode`'s re-encode check would also catch (G7 · S4).
    #[test]
    fn kind_4_with_a_witness_is_refused_for_the_field_not_the_evidence() {
        for witness in [1, 7, u16::MAX] {
            let wire = LogicProofWire {
                kind: LogicProof::KIND_EVIDENCE,
                witness,
                program: vec![0xAA; 8],
            };
            let error = LogicProof::try_from(wire).expect_err("kind 4 with a witness decoded");
            assert!(
                error.contains("a field its kind does not use"),
                "refused for the wrong reason: {error}"
            );
        }
        let garbage = LogicProofWire {
            kind: LogicProof::KIND_EVIDENCE,
            witness: 0,
            program: vec![0xAA; 8],
        };
        let error = LogicProof::try_from(garbage).expect_err("garbage evidence decoded");
        assert!(error.contains("no valid evidence"), "{error}");
    }

    /// The named kinds are the frozen layout's numbers.
    #[test]
    fn the_kind_codes_are_the_frozen_ones() {
        assert_eq!(LogicProof::KIND_SIGNATURE, 1);
        assert_eq!(LogicProof::KIND_PROGRAM, 2);
        assert_eq!(LogicProof::KIND_RESERVED_PROOF_VERIFIED, 3);
        assert_eq!(LogicProof::KIND_EVIDENCE, 4);
        assert_eq!(LogicProof::KIND_QUORUM, 5);
    }

    /// Kind 5 takes witness 0 and a canonical list of at most [`MAX_VALIDATORS`] ids (G7 · S5).
    #[test]
    fn kind_5_is_a_bounded_canonical_list_of_signers() {
        let wire = |witness: u16, program: Vec<u8>| LogicProofWire {
            kind: LogicProof::KIND_QUORUM,
            witness,
            program,
        };
        let ids =
            |n: usize| -> Vec<ValidatorId> { (0..n).map(|i| ValidatorId([i as u8; 32])).collect() };
        for n in [0, 1, 3, MAX_VALIDATORS] {
            let proof = LogicProof::try_from(wire(0, to_canonical(&ids(n)))).unwrap();
            assert_eq!(proof, LogicProof::Quorum { signers: ids(n) });
            // And back: one encoding.
            assert_eq!(LogicProofWire::from(proof).program, to_canonical(&ids(n)));
        }
        // One id more than a full set: past the byte bound, so refused before decoding.
        let over = to_canonical(&ids(MAX_VALIDATORS + 1));
        assert!(over.len() > MAX_QUORUM_LEN);
        let error = LogicProof::try_from(wire(0, over)).expect_err("a quorum above a full set");
        assert!(error.contains("no list of signers"), "{error}");
        let error = LogicProof::try_from(wire(1, to_canonical(&ids(3)))).unwrap_err();
        assert!(error.contains("a field its kind does not use"), "{error}");
        let mut trailing = to_canonical(&ids(3));
        trailing.push(0);
        assert!(
            LogicProof::try_from(wire(0, trailing)).is_err(),
            "trailing byte"
        );
        let mut short = to_canonical(&ids(3));
        short.pop();
        assert!(LogicProof::try_from(wire(0, short)).is_err(), "truncated");
    }
}
