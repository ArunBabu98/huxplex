//! Shared fixtures for the `hux-state` integration tests: keys, a genesis, and helpers that build
//! and commit transactions. Each test file uses a subset, hence the `allow`.
#![allow(dead_code)]

use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_state::{
    builder,
    logic::owned_resource,
    params::LedgerParams,
    smt::reference_root,
    state::PendingState,
    stf::StfError,
    store::{StateStore, memory::MemoryStore},
};
use hux_types::consensus::{Hash32, Resource, Transaction};

/// The network every fixture signs for.
pub const NET: Network = Network::Testnet;
/// Two labels, so balance is checked per label and not in aggregate.
pub const HUX: Hash32 = [0xA1; 32];
pub const GOLD: Hash32 = [0xB2; 32];

pub fn params() -> LedgerParams {
    LedgerParams::devnet(NET)
}

pub fn suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1)
}

/// An ML-DSA-44 keypair from a one-byte seed.
pub fn key(seed: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [seed; 32]).unwrap()
}

/// A signature-logic resource owned by `owner`.
pub fn owned(owner: &Keypair, label: Hash32, quantity: u128, nonce: u64) -> Resource {
    owned_resource(suite(), owner.public_key(), label, quantity, nonce)
}

/// A sealed, signed transfer.
pub fn transfer(inputs: &[Resource], owners: &[&Keypair], outputs: Vec<Resource>) -> Transaction {
    builder::transfer(suite(), NET, inputs, owners, outputs).unwrap()
}

/// Applies `txs` in order into one overlay and commits it: a block, minus the header (S6).
pub fn commit_block(store: &mut MemoryStore, txs: &[Transaction]) -> Result<(), StfError> {
    let mut pending = PendingState::open(&*store)?;
    for tx in txs {
        pending.apply(&params(), tx)?;
    }
    let changes = pending.into_changes()?;
    store.commit(changes)?;
    Ok(())
}

/// A store holding exactly `resources`, allocated at genesis.
pub fn genesis(resources: &[Resource]) -> MemoryStore {
    let mut store = MemoryStore::new();
    let mut pending = PendingState::open(&store).unwrap();
    pending.allocate(&params(), resources).unwrap();
    let changes = pending.into_changes().unwrap();
    store.commit(changes).unwrap();
    store
}

/// The stored roots are the reference roots of the stored sets, and every live resource is
/// stored under its own commitment.
pub fn assert_roots_match_sets(store: &MemoryStore) {
    let roots = store.roots().unwrap();
    let live: Vec<[u8; 32]> = store.live_resources().keys().map(|c| c.0).collect();
    let spent: Vec<[u8; 32]> = store.spent_nullifiers().iter().map(|n| n.0).collect();
    assert_eq!(
        roots.commitments.digest(),
        reference_root(&live),
        "CommitmentSet root"
    );
    assert_eq!(
        roots.nullifiers.digest(),
        reference_root(&spent),
        "NullifierSet root"
    );
    for (commitment, resource) in store.live_resources() {
        assert_eq!(resource.commitment(), *commitment);
    }
}

/// Alice and Bob, and a genesis with four resources: `a` and `a2` (100 HUX each) and `g` (7 GOLD)
/// for Alice, `b` (50 HUX) for Bob.
pub struct World {
    pub alice: Keypair,
    pub bob: Keypair,
    pub a: Resource,
    pub a2: Resource,
    pub g: Resource,
    pub b: Resource,
    pub store: MemoryStore,
}

impl World {
    pub fn new() -> Self {
        let alice = key(1);
        let bob = key(2);
        let a = owned(&alice, HUX, 100, 1);
        let a2 = owned(&alice, HUX, 100, 5);
        let g = owned(&alice, GOLD, 7, 3);
        let b = owned(&bob, HUX, 50, 2);
        let store = genesis(&[a.clone(), a2.clone(), g.clone(), b.clone()]);
        World {
            alice,
            bob,
            a,
            a2,
            g,
            b,
            store,
        }
    }
}
