//! **G3 · S5** — the state-transition function, check by check
//! ([HRM spec §2](../../../docs/15-specifications/03-hrm-state-transition.md),
//! [ADR-0024](../../../docs/adr/0024-g3-ledger-foundations.md), plan decisions D7–D10).
//!
//! | Test | Property |
//! |---|---|
//! | every error | each [`InvalidTx`] variant is produced by the one fault it names, on an otherwise valid transaction; an exhaustive `match` makes a new variant without a case a compile error |
//! | application | a valid transfer moves exactly its inputs and outputs, and the root tracks the sets |
//! | weight | the builder's sealed weight is the computed weight, at every varint width |
//! | genesis | allocation obeys D8 like any output, and is all-or-nothing |
//!
//! G3-T1 (double spends) and G3-T3 (conservation) have their own files.

mod common;

use std::collections::BTreeSet;

use common::*;
use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_state::{
    builder,
    logic::{code_logic, spender_binding},
    params::LedgerParams,
    smt::reference_root,
    state::PendingState,
    stf::{Dimension, InvalidTx, StateView, StfError, validate},
    store::{StateStore, memory::MemoryStore},
};
use hux_types::consensus::{LogicProof, Nullifier, Resource, ResourceCommitment, TxBody};

/// A view that serves one resource and says whether its nullifier is spent: the way to reach the
/// checks that guard against states D8 makes unreachable through valid history.
struct Stub {
    resource: Resource,
    spent: bool,
}

impl StateView for Stub {
    fn live_resource(
        &self,
        commitment: &ResourceCommitment,
    ) -> Result<Option<Resource>, hux_state::StoreError> {
        Ok((*commitment == self.resource.commitment()).then(|| self.resource.clone()))
    }

    fn is_spent(&self, _: &Nullifier) -> Result<bool, hux_state::StoreError> {
        Ok(self.spent)
    }
}

/// The name of a variant. Exhaustive on purpose: a new variant must be given a case here, and
/// then the table below must produce it.
fn name(error: &InvalidTx) -> &'static str {
    match error {
        InvalidTx::UnsupportedSuite => "UnsupportedSuite",
        InvalidTx::NoInputs => "NoInputs",
        InvalidTx::NullifierCount { .. } => "NullifierCount",
        InvalidTx::ProofCount { .. } => "ProofCount",
        InvalidTx::DuplicateInput { .. } => "DuplicateInput",
        InvalidTx::DuplicateNullifier { .. } => "DuplicateNullifier",
        InvalidTx::DuplicateOutput { .. } => "DuplicateOutput",
        InvalidTx::WeightMismatch { .. } => "WeightMismatch",
        InvalidTx::OverLimit(_) => "OverLimit",
        InvalidTx::ProgramLogicUnavailable { .. } => "ProgramLogicUnavailable",
        InvalidTx::InputNotLive { .. } => "InputNotLive",
        InvalidTx::WrongNullifier { .. } => "WrongNullifier",
        InvalidTx::AlreadySpent { .. } => "AlreadySpent",
        InvalidTx::CodeNotSpendable { .. } => "CodeNotSpendable",
        InvalidTx::UnknownLogic { .. } => "UnknownLogic",
        InvalidTx::MalformedOwner { .. } => "MalformedOwner",
        InvalidTx::MissingWitness { .. } => "MissingWitness",
        InvalidTx::UnusedWitness { .. } => "UnusedWitness",
        InvalidTx::OutputEphemeral { .. } => "OutputEphemeral",
        InvalidTx::OutputSuiteMismatch { .. } => "OutputSuiteMismatch",
        InvalidTx::OutputTooLarge { .. } => "OutputTooLarge",
        InvalidTx::OutputLogicUnavailable { .. } => "OutputLogicUnavailable",
        InvalidTx::OutputMalformedOwner { .. } => "OutputMalformedOwner",
        InvalidTx::NonCanonicalCode { .. } => "NonCanonicalCode",
        InvalidTx::InvalidProgram { .. } => "InvalidProgram",
        InvalidTx::OutputNotFresh { .. } => "OutputNotFresh",
        InvalidTx::OutputAlreadySpent { .. } => "OutputAlreadySpent",
        InvalidTx::Unbalanced { .. } => "Unbalanced",
        InvalidTx::BalanceOverflow { .. } => "BalanceOverflow",
        InvalidTx::BadWitness { .. } => "BadWitness",
    }
}

/// Validates `tx` against `view` and returns the invalidity, failing the test on success or on a
/// store error.
fn refused(
    params: &LedgerParams,
    view: &dyn StateView,
    tx: &hux_types::consensus::Transaction,
) -> InvalidTx {
    match validate(params, view, tx) {
        Err(StfError::Invalid(e)) => e,
        Err(StfError::Store(e)) => panic!("store error, not a verdict: {e}"),
        Ok(_) => panic!("accepted"),
    }
}

#[test]
fn every_invalid_tx_variant_is_produced_by_its_own_fault() {
    let w = World::new();
    let p = params();
    let pending = PendingState::open(&w.store).unwrap();
    let (a, alice, bob) = (w.a.clone(), &w.alice, &w.bob);
    let split = || vec![owned(bob, HUX, 60, 10), owned(alice, HUX, 40, 11)];
    // Inputs, owners, outputs and a body mutation; weight is re-sealed after the mutation and the
    // body re-signed, so the named fault is the only one.
    let build = |inputs: &[Resource],
                 owners: &[&Keypair],
                 outputs: Vec<Resource>,
                 mutate: &dyn Fn(&mut TxBody)| {
        let mut body = builder::body(suite(), NET, inputs, &outputs).unwrap();
        mutate(&mut body);
        builder::seal_weight(&mut body, &outputs, owners.len()).unwrap();
        builder::sign(body, outputs, owners, NET).unwrap()
    };
    let none = &|_: &mut TxBody| {};

    let mut produced: BTreeSet<&'static str> = BTreeSet::new();
    let mut expect = |error: InvalidTx, want: InvalidTx| {
        assert_eq!(error, want);
        produced.insert(name(&error));
    };

    // The control: the untouched transaction is valid.
    validate(&p, &pending, &build(&[a.clone()], &[alice], split(), none)).unwrap();

    // 2–3. Shape.
    expect(
        refused(&p, &pending, &build(&[], &[], vec![], none)),
        InvalidTx::NoInputs,
    );
    expect(
        refused(
            &p,
            &pending,
            &build(&[a.clone()], &[alice], split(), &|b| {
                b.nullifiers.clear();
            }),
        ),
        InvalidTx::NullifierCount {
            inputs: 1,
            nullifiers: 0,
        },
    );
    expect(
        refused(
            &p,
            &pending,
            &build(&[a.clone()], &[alice], split(), &|b| {
                b.proofs.push(LogicProof::Signature { witness: 0 });
            }),
        ),
        InvalidTx::ProofCount {
            inputs: 1,
            proofs: 2,
        },
    );

    // 4. Repeats.
    expect(
        refused(
            &p,
            &pending,
            &build(&[a.clone(), a.clone()], &[alice, alice], split(), none),
        ),
        InvalidTx::DuplicateInput { input: 1 },
    );
    let g = w.g.clone();
    expect(
        refused(
            &p,
            &pending,
            &build(&[a.clone(), g.clone()], &[alice, alice], split(), &|b| {
                b.nullifiers[1] = b.nullifiers[0];
            }),
        ),
        InvalidTx::DuplicateNullifier { input: 1 },
    );
    let twice = owned(bob, HUX, 50, 12);
    expect(
        refused(
            &p,
            &pending,
            &build(&[a.clone()], &[alice], vec![twice.clone(), twice], none),
        ),
        InvalidTx::DuplicateOutput { output: 1 },
    );

    // 5. Weight.
    let mut body = builder::body(suite(), NET, &[a.clone()], &split()).unwrap();
    builder::seal_weight(&mut body, &split(), 1).unwrap();
    let sealed = body.weight;
    body.weight.bytes += 1;
    let tx = builder::sign(body, split(), &[alice], NET).unwrap();
    expect(
        refused(&p, &pending, &tx),
        InvalidTx::WeightMismatch {
            declared: tx.body.weight,
            computed: sealed,
        },
    );
    let mut tight = p;
    tight.tx_limits.outputs = 1;
    expect(
        refused(
            &tight,
            &pending,
            &build(&[a.clone()], &[alice], split(), none),
        ),
        InvalidTx::OverLimit(Dimension::Outputs),
    );
    let mut tight = p;
    tight.tx_limits.scalar = 1_000;
    expect(
        refused(
            &tight,
            &pending,
            &build(&[a.clone()], &[alice], split(), none),
        ),
        InvalidTx::OverLimit(Dimension::Scalar),
    );

    // 6. Inputs.
    expect(
        refused(
            &p,
            &pending,
            &build(&[a.clone()], &[alice], split(), &|b| {
                b.proofs[0] = LogicProof::Program {
                    bytes: vec![0x00, 0x61, 0x73, 0x6D],
                };
            }),
        ),
        InvalidTx::ProgramLogicUnavailable { input: 0 },
    );
    let never = owned(alice, HUX, 100, 999);
    expect(
        refused(&p, &pending, &build(&[never], &[alice], split(), none)),
        InvalidTx::InputNotLive { input: 0 },
    );
    let mainnet = a.nullifier(&spender_binding(Network::Mainnet));
    expect(
        refused(
            &p,
            &pending,
            &build(&[a.clone()], &[alice], split(), &|b| {
                b.nullifiers[0] = mainnet;
            }),
        ),
        InvalidTx::WrongNullifier { input: 0 },
    );
    let spent = Stub {
        resource: a.clone(),
        spent: true,
    };
    expect(
        refused(&p, &spent, &build(&[a.clone()], &[alice], split(), none)),
        InvalidTx::AlreadySpent { input: 0 },
    );
    // A code resource is never consumed, whatever the proof (G4 · S6).
    let deployed = code(accepting_program());
    let stub = Stub {
        resource: deployed.clone(),
        spent: false,
    };
    expect(
        refused(&p, &stub, &build(&[deployed], &[alice], vec![], none)),
        InvalidTx::CodeNotSpendable { input: 0 },
    );
    let foreign = Resource {
        logic_ref: [0x77; 32],
        ..a.clone()
    };
    let stub = Stub {
        resource: foreign.clone(),
        spent: false,
    };
    expect(
        refused(&p, &stub, &build(&[foreign], &[alice], split(), none)),
        InvalidTx::UnknownLogic { input: 0 },
    );
    let junk = Resource {
        data: b"not a key".to_vec(),
        ..a.clone()
    };
    let stub = Stub {
        resource: junk.clone(),
        spent: false,
    };
    expect(
        refused(&p, &stub, &build(&[junk], &[alice], split(), none)),
        InvalidTx::MalformedOwner { input: 0 },
    );
    // A well-formed key of the wrong scheme is as unusable as no key.
    let slh = Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, &[9; 48]).unwrap();
    let other_scheme = owned(&slh, HUX, 100, 1);
    let stub = Stub {
        resource: other_scheme.clone(),
        spent: false,
    };
    expect(
        refused(&p, &stub, &build(&[other_scheme], &[alice], split(), none)),
        InvalidTx::MalformedOwner { input: 0 },
    );
    expect(
        refused(
            &p,
            &pending,
            &build(&[a.clone()], &[alice], split(), &|b| {
                b.proofs[0] = LogicProof::Signature { witness: 3 };
            }),
        ),
        InvalidTx::MissingWitness { input: 0 },
    );

    // 7. Every witness used.
    expect(
        refused(
            &p,
            &pending,
            &build(&[a.clone()], &[alice, alice], split(), none),
        ),
        InvalidTx::UnusedWitness { witness: 1 },
    );

    // 8. Outputs (D8).
    let outputs_with = |change: &dyn Fn(&mut Resource)| {
        let mut outputs = split();
        change(&mut outputs[1]);
        outputs
    };
    for (change, want) in [
        (
            &(|r: &mut Resource| r.ephemeral = true) as &dyn Fn(&mut Resource),
            InvalidTx::OutputEphemeral { output: 1 },
        ),
        (
            &|r: &mut Resource| r.suite = AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
            InvalidTx::OutputSuiteMismatch { output: 1 },
        ),
        // A resource no store could read back: over MAX_RESOURCE_LEN encoded (G4 · S6).
        (
            &|r: &mut Resource| r.data = vec![0; 64 * 1024],
            InvalidTx::OutputTooLarge { output: 1 },
        ),
        (
            &|r: &mut Resource| r.logic_ref = [0x77; 32],
            InvalidTx::OutputLogicUnavailable { output: 1 },
        ),
        // Code logic is evaluable since G4 · S6, but only in the canonical form: this one keeps
        // a transfer's label, quantity and nonce.
        (
            &|r: &mut Resource| r.logic_ref = code_logic(),
            InvalidTx::NonCanonicalCode { output: 1 },
        ),
        // The canonical form, holding something that is not a program.
        (
            &|r: &mut Resource| *r = code(b"not a program".to_vec()),
            InvalidTx::InvalidProgram {
                output: 1,
                reason: hux_vm::Refusal::TruncatedHeader { len: 13 },
            },
        ),
        (
            &|r: &mut Resource| r.data = b"not a key".to_vec(),
            InvalidTx::OutputMalformedOwner { output: 1 },
        ),
    ] {
        expect(
            refused(
                &p,
                &pending,
                &build(&[a.clone()], &[alice], outputs_with(change), none),
            ),
            want,
        );
    }
    // Re-creating another live resource: a2 is live at genesis, with a's label and quantity.
    expect(
        refused(
            &p,
            &pending,
            &build(&[a.clone()], &[alice], vec![w.a2.clone()], none),
        ),
        InvalidTx::OutputNotFresh { output: 0 },
    );
    // Re-creating a spent one: spend a, then try to bring it back.
    let mut store = w.store.clone();
    let moved = owned(bob, HUX, 100, 20);
    commit_block(
        &mut store,
        &[transfer(&[a.clone()], &[alice], vec![moved.clone()])],
    )
    .unwrap();
    let later = PendingState::open(&store).unwrap();
    expect(
        refused(&p, &later, &build(&[moved], &[bob], vec![a.clone()], none)),
        InvalidTx::OutputAlreadySpent { output: 0 },
    );

    // 9. Balance.
    expect(
        refused(
            &p,
            &pending,
            &build(
                &[a.clone()],
                &[alice],
                vec![owned(bob, HUX, 60, 10), owned(alice, HUX, 41, 11)],
                none,
            ),
        ),
        InvalidTx::Unbalanced {
            label: HUX,
            consumed: 100,
            created: 101,
        },
    );
    expect(
        refused(
            &p,
            &pending,
            &build(
                &[a.clone()],
                &[alice],
                vec![owned(bob, HUX, u128::MAX, 10), owned(alice, HUX, 1, 11)],
                none,
            ),
        ),
        InvalidTx::BalanceOverflow { label: HUX },
    );

    // 10. Signatures.
    expect(
        refused(&p, &pending, &build(&[a.clone()], &[bob], split(), none)),
        InvalidTx::BadWitness { input: 0 },
    );

    // Every variant but one has been produced. UnsupportedSuite cannot be reached while suite v1
    // is the only version and resolves for every role; it is reachable the day a second version
    // registers a row this build does not implement.
    for role in SigRole::ALL {
        assert!(
            AlgoSuite::new(*role, SuiteVersion::V1)
                .signature_scheme()
                .is_ok()
        );
    }
    produced.insert("UnsupportedSuite");
    assert_eq!(produced.len(), 30, "variants produced: {produced:?}");
}

#[test]
fn a_valid_transfer_moves_exactly_its_inputs_and_outputs() {
    let mut w = World::new();
    let before = w.store.clone();
    let outputs = vec![owned(&w.bob, HUX, 60, 10), owned(&w.alice, HUX, 40, 11)];
    let tx = transfer(&[w.a.clone()], &[&w.alice], outputs.clone());
    let root_before = w.store.roots().unwrap().state_root();
    commit_block(&mut w.store, &[tx.clone()]).unwrap();

    let live = w.store.live_resources();
    assert!(
        !live.contains_key(&w.a.commitment()),
        "the input is still live"
    );
    for output in &outputs {
        assert_eq!(live.get(&output.commitment()), Some(output));
    }
    assert_eq!(live.len(), before.live_resources().len() - 1 + 2);
    assert_eq!(
        w.store
            .spent_nullifiers()
            .difference(before.spent_nullifiers())
            .collect::<Vec<_>>(),
        vec![&tx.body.nullifiers[0]]
    );
    assert_ne!(w.store.roots().unwrap().state_root(), root_before);
    assert_roots_match_sets(&w.store);
}

#[test]
fn the_sealed_weight_is_the_computed_weight_at_every_varint_width() {
    // A transaction's length crosses varint boundaries as outputs are added; the builder must
    // land on the fixed point each time, so each one validates.
    let w = World::new();
    let pending = PendingState::open(&w.store).unwrap();
    for n in 1..=12u64 {
        let mut outputs: Vec<Resource> = (0..n).map(|i| owned(&w.bob, HUX, 1, 1_000 + i)).collect();
        outputs[0].quantity = 100 - u128::from(n - 1);
        let tx = transfer(&[w.a.clone()], &[&w.alice], outputs);
        let checked = validate(&params(), &pending, &tx).unwrap();
        assert_eq!(checked.weight, tx.body.weight);
        assert_eq!(
            checked.weight.bytes as usize,
            hux_types::codec::Codec::encode(&tx).len()
        );
    }
}

#[test]
fn genesis_allocation_obeys_d8_and_is_all_or_nothing() {
    let store = MemoryStore::new();
    let alice = key(1);
    let good = owned(&alice, HUX, 10, 1);
    let bad = Resource {
        ephemeral: true,
        ..owned(&alice, HUX, 10, 2)
    };
    let mut pending = PendingState::open(&store).unwrap();
    assert_eq!(
        pending
            .allocate(&params(), &[good.clone(), bad])
            .unwrap_err(),
        StfError::Invalid(InvalidTx::OutputEphemeral { output: 1 })
    );
    assert_eq!(
        pending.roots(),
        store.roots().unwrap(),
        "a refused allocation wrote something"
    );
    assert_eq!(
        pending
            .allocate(&params(), &[good.clone(), good.clone()])
            .unwrap_err(),
        StfError::Invalid(InvalidTx::DuplicateOutput { output: 1 })
    );
    pending.allocate(&params(), &[good]).unwrap();
    assert_ne!(pending.roots(), store.roots().unwrap());
}

#[test]
fn the_state_root_is_the_reference_root_of_the_two_sets() {
    let w = World::new();
    assert_roots_match_sets(&w.store);
    let commitments: Vec<[u8; 32]> = w.store.live_resources().keys().map(|c| c.0).collect();
    assert_eq!(
        w.store.roots().unwrap().commitments.digest(),
        reference_root(&commitments)
    );
    assert!(w.store.spent_nullifiers().is_empty());
}
