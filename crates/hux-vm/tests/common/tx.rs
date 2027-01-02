//! A transaction to run programs against: two program-controlled inputs, one output, and two
//! witnesses, built once per test binary (ML-DSA key generation and signing are slow).
//!
//! | | resource | proof (the program's arguments) |
//! |---|---|---|
//! | input 0 | label [`HUX`], quantity 1,000, data = program-hash of [`PREIMAGE`] (a hash lock's) | [`PREIMAGE`] |
//! | input 1 | label [`HUX`], quantity 5, data = `Codec(WirePublicKey)` of key 1 (an owner's) | `"second"` |
//! | output 0 | label [`HUX`], quantity 1,005, data `"out"` | |
//!
//! Witness 0 is key 1's signature over the body, witness 1 key 2's, both on [`NETWORK`].

use std::sync::OnceLock;

use hux_crypto::{
    context::Network,
    hash::domain::HashDomain,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
    traits::state_hasher,
};
use hux_types::{
    codec::to_canonical,
    consensus::{Hash32, LogicProof, Nullifier, Resource, Transaction, TxBody, TxWeight},
    wire::WirePublicKey,
};
use hux_vm::host::TxView;

/// The network the fixture's witnesses sign for.
pub const NETWORK: Network = Network::Testnet;
/// The fixture's one label. A test label, named before G7 gave HUX a label of its own: not the
/// fee asset (`hux_state::fee::hux_label`), which this crate, below the ledger, never sees.
pub const HUX: Hash32 = [0xA1; 32];
/// A stand-in for a deployed program's id, the inputs' `logic_ref`.
pub const PROGRAM: Hash32 = [0xC0; 32];
/// Input 0's arguments: a hash lock's preimage.
pub const PREIMAGE: &[u8] = b"open sesame, but post-quantum";

/// The suite every fixture resource and body uses.
pub fn suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1)
}

/// An ML-DSA-44 keypair from a one-byte seed.
pub fn key(seed: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [seed; 32]).expect("a keypair")
}

/// `Codec(WirePublicKey)` of `key`'s public key: how resources carry keys.
pub fn encoded_key(key: &Keypair) -> Vec<u8> {
    to_canonical(&WirePublicKey(key.public_key().clone()))
}

/// The program-hash of `bytes`: what the `hash` host function computes.
pub fn program_hash(bytes: &[u8]) -> [u8; 32] {
    state_hasher().hash(HashDomain::PROGRAM_HASH, bytes)
}

/// A resource under [`PROGRAM`], labelled [`HUX`].
pub fn resource(quantity: u128, data: Vec<u8>, nonce: u64) -> Resource {
    Resource {
        suite: suite(),
        logic_ref: PROGRAM,
        label: HUX,
        quantity,
        data,
        nonce,
        ephemeral: false,
    }
}

/// The fixture transaction and its resolved inputs.
pub struct Fixture {
    /// The transaction.
    pub tx: Transaction,
    /// Its consumed resources, in order.
    pub inputs: Vec<Resource>,
    /// The keys behind witnesses 0 and 1.
    pub keys: [Keypair; 2],
}

/// A transaction consuming `inputs` with program proofs `args`, creating `outputs`, signed by
/// `signers`, in order.
pub fn transaction(
    inputs: &[Resource],
    args: &[&[u8]],
    outputs: Vec<Resource>,
    signers: &[&Keypair],
) -> Transaction {
    let body = TxBody {
        suite: suite(),
        consumed: inputs.iter().map(Resource::commitment).collect(),
        nullifiers: (0..inputs.len())
            .map(|i| Nullifier([i as u8 + 1; 32]))
            .collect(),
        created: outputs.iter().map(Resource::commitment).collect(),
        proofs: args
            .iter()
            .map(|a| LogicProof::Program { bytes: a.to_vec() })
            .collect(),
        weight: TxWeight::default(),
    };
    let mut tx = Transaction::new(body, outputs).expect("outputs open their commitments");
    tx.witnesses = signers
        .iter()
        .map(|k| tx.body.witness(k, NETWORK).expect("a witness"))
        .collect();
    tx
}

/// The fixture (see the [module documentation](self)).
pub fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let keys = [key(1), key(2)];
        let inputs = vec![
            resource(1_000, program_hash(PREIMAGE).to_vec(), 7),
            resource(5, encoded_key(&keys[0]), 8),
        ];
        let outputs = vec![resource(1_005, b"out".to_vec(), 9)];
        let tx = transaction(
            &inputs,
            &[PREIMAGE, b"second"],
            outputs,
            &[&keys[0], &keys[1]],
        );
        Fixture { tx, inputs, keys }
    })
}

/// The fixture's view for input `index` (0 or 1).
pub fn view(index: usize) -> &'static TxView<'static> {
    static VIEWS: OnceLock<[TxView<'static>; 2]> = OnceLock::new();
    let views = VIEWS.get_or_init(|| {
        let f = fixture();
        [0, 1].map(|i| TxView::new(&f.tx, &f.inputs, i, NETWORK).expect("a view"))
    });
    &views[index]
}
