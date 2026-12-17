//! [`TxView`]: the read-only view of one transaction that a program runs against (plan D9).
//!
//! A program sees the transaction it is validating, and nothing else: no state, no block, no
//! clock (ADR-0025 §4, G4-T3). The view is built once per input from the transaction and its
//! resolved inputs, and is immutable while the program runs, so a run is a pure function of
//! the program, the view and the budget. That is what lets D18 run programs in parallel.

use hux_crypto::context::Network;
use hux_types::consensus::{LogicProof, Resource, Transaction};

use super::{field, object};

/// One resource's fields, laid out as the host interface returns them.
#[derive(Clone, Debug)]
struct Fields<'a> {
    logic_ref: &'a [u8; 32],
    label: &'a [u8; 32],
    /// The quantity, 16 bytes little-endian.
    quantity: [u8; 16],
    data: &'a [u8],
    /// The nonce, 8 bytes little-endian.
    nonce: [u8; 8],
    /// The commitment the body names for this resource.
    commitment: &'a [u8; 32],
}

impl<'a> Fields<'a> {
    fn of(resource: &'a Resource, commitment: &'a [u8; 32]) -> Fields<'a> {
        Fields {
            logic_ref: &resource.logic_ref,
            label: &resource.label,
            quantity: resource.quantity.to_le_bytes(),
            data: &resource.data,
            nonce: resource.nonce.to_le_bytes(),
            commitment,
        }
    }

    fn get(&self, field: u64) -> Option<&[u8]> {
        Some(match field {
            field::LOGIC_REF => self.logic_ref,
            field::LABEL => self.label,
            field::QUANTITY => &self.quantity,
            field::DATA => self.data,
            field::NONCE => &self.nonce,
            field::COMMITMENT => self.commitment,
            _ => return None,
        })
    }
}

/// Why a view could not be built: the caller (the ledger) passed something inconsistent. These
/// are programming errors in the caller, never a program's fault.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ViewError {
    /// `inputs` does not hold one resource per consumed commitment.
    #[error("{inputs} resolved inputs for {consumed} consumed commitments")]
    InputCount {
        /// Resources given.
        inputs: usize,
        /// Commitments the body consumes.
        consumed: usize,
    },
    /// The input index is past the last input.
    #[error("input {index} does not exist: the transaction has {inputs}")]
    NoSuchInput {
        /// The index given.
        index: usize,
        /// The number of inputs.
        inputs: usize,
    },
    /// The input's proof is not a program proof, so it has no program to run.
    #[error("input {index}'s proof is not a program proof")]
    NotAProgramProof {
        /// The index given.
        index: usize,
    },
}

/// What a program sees: one transaction, from the point of view of one of its inputs.
#[derive(Clone, Debug)]
pub struct TxView<'a> {
    tx: &'a Transaction,
    network: Network,
    input_index: usize,
    /// This input's program proof: the program's arguments.
    args: &'a [u8],
    tx_id: [u8; 32],
    /// The length of the body's canonical encoding, which `verify_witness` signs over.
    body_len: u64,
    inputs: Vec<Fields<'a>>,
    outputs: Vec<Fields<'a>>,
}

impl<'a> TxView<'a> {
    /// The view of `tx` for input `input_index`, on `network`. `inputs` are the consumed
    /// resources, resolved by the ledger, `inputs[i]` opening `tx.body.consumed[i]`; that is the
    /// caller's to guarantee (checked in debug builds). `tx`'s outputs already open
    /// `tx.body.created`, which `Transaction` guarantees.
    ///
    /// Linear in the transaction's size: it encodes the body once, for the id.
    pub fn new(
        tx: &'a Transaction,
        inputs: &'a [Resource],
        input_index: usize,
        network: Network,
    ) -> Result<TxView<'a>, ViewError> {
        let consumed = &tx.body.consumed;
        if inputs.len() != consumed.len() {
            return Err(ViewError::InputCount {
                inputs: inputs.len(),
                consumed: consumed.len(),
            });
        }
        let Some(proof) = tx
            .body
            .proofs
            .get(input_index)
            .filter(|_| input_index < inputs.len())
        else {
            return Err(ViewError::NoSuchInput {
                index: input_index,
                inputs: inputs.len(),
            });
        };
        let LogicProof::Program { bytes: args } = proof else {
            return Err(ViewError::NotAProgramProof { index: input_index });
        };
        debug_assert!(
            inputs
                .iter()
                .zip(consumed)
                .all(|(r, c)| r.commitment() == *c),
            "an input does not open its consumed commitment"
        );
        Ok(TxView {
            tx,
            network,
            input_index,
            args,
            tx_id: tx.id().0,
            body_len: tx.body.signing_bytes().len() as u64,
            inputs: inputs
                .iter()
                .zip(consumed)
                .map(|(r, c)| Fields::of(r, &c.0))
                .collect(),
            outputs: tx
                .outputs
                .iter()
                .zip(&tx.body.created)
                .map(|(r, c)| Fields::of(r, &c.0))
                .collect(),
        })
    }

    /// The transaction.
    pub fn transaction(&self) -> &'a Transaction {
        self.tx
    }

    /// The network its witnesses sign for.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The input this view is for.
    pub fn input_index(&self) -> usize {
        self.input_index
    }

    /// The length of the signed body, which prices `verify_witness`.
    pub(crate) fn body_len(&self) -> u64 {
        self.body_len
    }

    /// How many items `object` has, or `None` if there is no such object.
    pub(crate) fn count(&self, object: u64) -> Option<u64> {
        match object {
            object::INPUTS => Some(self.inputs.len() as u64),
            object::OUTPUTS => Some(self.outputs.len() as u64),
            object::ARGS | object::TX_ID => Some(1),
            _ => None,
        }
    }

    /// A field of an item, checked in the interface's order: the object, then the index, then
    /// the field.
    pub(crate) fn field(&self, object: u64, index: u64, field: u64) -> Result<&[u8], Missing> {
        let count = self.count(object).ok_or(Missing::Object)?;
        if index >= count {
            return Err(Missing::Item);
        }
        let resources = match object {
            object::INPUTS => &self.inputs,
            object::OUTPUTS => &self.outputs,
            // The one-item objects have one field, their bytes.
            object::ARGS if field == field::BYTES => return Ok(self.args),
            object::TX_ID if field == field::BYTES => return Ok(&self.tx_id),
            _ => return Err(Missing::Field),
        };
        // index < count = resources.len(), so it fits a usize.
        resources[index as usize].get(field).ok_or(Missing::Field)
    }
}

/// Which part of a field's address named nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Missing {
    Object,
    Item,
    Field,
}
