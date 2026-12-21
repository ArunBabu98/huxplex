//! **G6 · S1** — the chain-spec marker: genesis commits the validator set
//! ([ADR-0026](../../../docs/adr/0026-g6-consensus-foundations.md), first amendment).
//!
//! | Property | Test |
//! |---|---|
//! | a chain spec moves genesis; the same spec gives the same genesis | `the_chain_spec_names_the_chain` |
//! | without one, nothing is added (the G3 and G4 pins hold; see `tests/ledger.rs`) | `no_chain_spec_adds_nothing` |
//! | the marker is live after genesis, in its canonical form | `the_marker_is_live_after_genesis` |
//! | no allocation, output or input can be a marker | `an_allocation_cannot_carry_a_marker`, `no_transaction_creates_or_spends_a_marker` |

mod common;

use common::*;
use hux_crypto::suite::{SigRole, SuiteVersion};
use hux_state::{
    ledger::{BlockError, InvalidBlock, Ledger},
    logic::{chain_spec_logic, chain_spec_marker},
    stf::{InvalidTx, StfError},
    store::{StateStore, memory::MemoryStore},
};
use hux_types::consensus::{BlockId, Hash32, LogicProof, Resource};

const SPEC: Hash32 = [0x5C; 32];

fn marker(spec_id: Hash32) -> Resource {
    chain_spec_marker(suite(), spec_id)
}

/// The genesis of the world's four resources with `chain_spec`.
fn genesis_with(w: &World, chain_spec: Option<Hash32>) -> Ledger<MemoryStore> {
    let mut ledger = Ledger::open(MemoryStore::new(), params());
    let mut config = config(vec![w.a.clone(), w.a2.clone(), w.g.clone(), w.b.clone()]);
    config.chain_spec = chain_spec;
    ledger.init_genesis(&config).unwrap();
    ledger
}

fn genesis_id(ledger: &Ledger<MemoryStore>) -> BlockId {
    ledger.tip().unwrap().unwrap().id()
}

#[test]
fn the_chain_spec_names_the_chain() {
    let w = World::new();
    let none = genesis_id(&genesis_with(&w, None));
    let one = genesis_id(&genesis_with(&w, Some(SPEC)));
    let other = genesis_id(&genesis_with(&w, Some([0x5D; 32])));
    assert_ne!(none, one, "a chain spec moves genesis");
    assert_ne!(one, other, "another chain spec, another genesis");
    assert_eq!(
        one,
        genesis_id(&genesis_with(&w, Some(SPEC))),
        "one spec, one genesis"
    );
}

#[test]
fn no_chain_spec_adds_nothing() {
    // Without a spec, genesis is exactly the allocations: the same store as G3's fixture world,
    // whose chain is pinned in tests/ledger.rs.
    let w = World::new();
    let ledger = genesis_with(&w, None);
    assert_eq!(ledger.store().roots().unwrap(), w.store.roots().unwrap());
    assert_eq!(ledger.store().live_resources().len(), 4);
}

#[test]
fn the_marker_is_live_after_genesis() {
    let w = World::new();
    let ledger = genesis_with(&w, Some(SPEC));
    let m = marker(SPEC);
    assert_eq!(
        ledger.store().resource(&m.commitment()).unwrap(),
        Some(m.clone())
    );
    assert_eq!(ledger.store().live_resources().len(), 5);
    // Its canonical form: a Transaction-role descriptor in the chain's suite version, the
    // builtin logic, the spec id as label, and nothing else.
    assert_eq!(
        (
            m.suite.role,
            m.suite.version,
            m.logic_ref,
            m.label,
            m.quantity,
            m.data.len(),
            m.nonce,
            m.ephemeral
        ),
        (
            SigRole::Transaction,
            SuiteVersion::V1,
            chain_spec_logic(),
            SPEC,
            0,
            0,
            0,
            false
        )
    );
    assert_roots_match_sets(ledger.store());
}

#[test]
fn an_allocation_cannot_carry_a_marker() {
    // Only `chain_spec` adds a marker; an allocation shaped like one is refused by D8, as an
    // output under logic with no program behind it.
    let mut ledger = Ledger::open(MemoryStore::new(), params());
    assert_eq!(
        ledger
            .init_genesis(&config(vec![marker(SPEC)]))
            .unwrap_err(),
        BlockError::Invalid(InvalidBlock::Allocation(
            InvalidTx::OutputProgramUnavailable { output: 0 }
        ))
    );
}

#[test]
fn no_transaction_creates_or_spends_a_marker() {
    let w = World::new();
    let ledger = genesis_with(&w, Some(SPEC));
    let mut store = ledger.into_store();

    // Created: Alice pays herself and adds a marker for another spec. Refused at the output.
    let tx = transfer(
        &[w.a.clone()],
        &[&w.alice],
        vec![owned(&w.alice, HUX, 100, 90), marker([0x5D; 32])],
    );
    assert_eq!(
        commit_block(&mut store, &[tx]).unwrap_err(),
        StfError::Invalid(InvalidTx::OutputProgramUnavailable { output: 1 })
    );

    // Spent, by a program proof: no program is deployed under the builtin hash.
    let tx = assemble(&[marker(SPEC)], vec![program_proof(vec![])], vec![], &[], 0);
    assert_eq!(
        commit_block(&mut store, &[tx]).unwrap_err(),
        StfError::Invalid(InvalidTx::ProgramNotDeployed { input: 0 })
    );
    // Spent, by a signature: the marker is not under signature logic.
    let tx = assemble(
        &[marker(SPEC)],
        vec![LogicProof::Signature { witness: 0 }],
        vec![],
        &[&w.alice],
        0,
    );
    assert_eq!(
        commit_block(&mut store, &[tx]).unwrap_err(),
        StfError::Invalid(InvalidTx::ProofKindMismatch { input: 0 })
    );
    assert!(
        store
            .resource(&marker(SPEC).commitment())
            .unwrap()
            .is_some(),
        "still live"
    );
}
