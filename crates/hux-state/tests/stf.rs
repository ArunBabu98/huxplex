//! **G3 · S5**, extended by **G4 · S6–S7** — the state-transition function, check by check
//! ([HRM spec §2](../../../docs/15-specifications/03-hrm-state-transition.md),
//! [ADR-0024](../../../docs/adr/0024-g3-ledger-foundations.md), G3 plan decisions D7–D10;
//! [ADR-0025](../../../docs/adr/0025-g4-huxvm-foundations.md), G4 plan decisions D8, D10–D12).
//!
//! | Test | Property |
//! |---|---|
//! | every error | each [`InvalidTx`] variant is produced by the one fault it names, on an otherwise valid transaction; an exhaustive `match` makes a new variant without a case a compile error. Program logic's variants (G4 · S7) on a state with programs deployed and resources under them; the fee's (G7 · S3) under a price; slashes' (S4) on a staked chain; parameter changes' (S5) on a chain keeping its parameters in state |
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
    logic::{bond, code_logic, parameters_resource, spender_binding},
    params::{LedgerParams, WeightCoefficients, WeightLimits, WeightTotals},
    smt::reference_root,
    state::PendingState,
    stf::{Dimension, InvalidTx, StateView, StfError, validate, validate_under},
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
        InvalidTx::SlashShape => "SlashShape",
        InvalidTx::DuplicateInput { .. } => "DuplicateInput",
        InvalidTx::DuplicateNullifier { .. } => "DuplicateNullifier",
        InvalidTx::DuplicateOutput { .. } => "DuplicateOutput",
        InvalidTx::WeightMismatch { .. } => "WeightMismatch",
        InvalidTx::OverLimit(_) => "OverLimit",
        InvalidTx::InputNotLive { .. } => "InputNotLive",
        InvalidTx::WrongNullifier { .. } => "WrongNullifier",
        InvalidTx::AlreadySpent { .. } => "AlreadySpent",
        InvalidTx::CodeNotSpendable { .. } => "CodeNotSpendable",
        InvalidTx::ProofKindMismatch { .. } => "ProofKindMismatch",
        InvalidTx::ProgramNotDeployed { .. } => "ProgramNotDeployed",
        InvalidTx::MalformedOwner { .. } => "MalformedOwner",
        InvalidTx::MissingWitness { .. } => "MissingWitness",
        InvalidTx::SlashNotOffender { .. } => "SlashNotOffender",
        InvalidTx::OutputEphemeral { .. } => "OutputEphemeral",
        InvalidTx::OutputSuiteMismatch { .. } => "OutputSuiteMismatch",
        InvalidTx::OutputTooLarge { .. } => "OutputTooLarge",
        InvalidTx::OutputProgramUnavailable { .. } => "OutputProgramUnavailable",
        InvalidTx::OutputMalformedOwner { .. } => "OutputMalformedOwner",
        InvalidTx::OutputBond { .. } => "OutputBond",
        InvalidTx::OutputMalformedBond { .. } => "OutputMalformedBond",
        InvalidTx::NonCanonicalCode { .. } => "NonCanonicalCode",
        InvalidTx::InvalidProgram { .. } => "InvalidProgram",
        InvalidTx::OutputNotFresh { .. } => "OutputNotFresh",
        InvalidTx::OutputAlreadySpent { .. } => "OutputAlreadySpent",
        InvalidTx::Unbalanced { .. } => "Unbalanced",
        InvalidTx::BalanceOverflow { .. } => "BalanceOverflow",
        InvalidTx::FeeOverflow => "FeeOverflow",
        InvalidTx::Underpaid { .. } => "Underpaid",
        InvalidTx::BadWitness { .. } => "BadWitness",
        InvalidTx::BadEvidence { .. } => "BadEvidence",
        InvalidTx::ProgramRejected { .. } => "ProgramRejected",
        InvalidTx::ProgramTrapped { .. } => "ProgramTrapped",
        InvalidTx::OutOfGas { .. } => "OutOfGas",
        InvalidTx::StackExhausted { .. } => "StackExhausted",
        InvalidTx::GasMismatch { .. } => "GasMismatch",
        InvalidTx::QuorumShape => "QuorumShape",
        InvalidTx::OutputParameters { .. } => "OutputParameters",
        InvalidTx::OutputMalformedParameters { .. } => "OutputMalformedParameters",
        InvalidTx::ParametersUnsafe { .. } => "ParametersUnsafe",
        InvalidTx::QuorumUnsorted { .. } => "QuorumUnsorted",
        InvalidTx::QuorumDuplicateSigner { .. } => "QuorumDuplicateSigner",
        InvalidTx::QuorumNonValidator { .. } => "QuorumNonValidator",
        InvalidTx::QuorumShort { .. } => "QuorumShort",
        InvalidTx::QuorumBadSignature { .. } => "QuorumBadSignature",
        InvalidTx::UnusedWitness { .. } => "UnusedWitness",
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

    // 6. Inputs. A program proof on a signature-logic resource is the wrong kind (G4 · S7; until
    // then, G3's `ProgramLogicUnavailable`). The witness stays, so the fault is the kind alone.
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
        InvalidTx::ProofKindMismatch { input: 0 },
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
    // A live resource under a logic that names no deployed program: unreachable through valid
    // history (D8), so served by a stub. Every logic but the builtins names a program, so it is
    // `ProgramNotDeployed` to a program proof (G4 · S7; until then, G3's `UnknownLogic`).
    let foreign = Resource {
        logic_ref: [0x77; 32],
        ..a.clone()
    };
    let stub = Stub {
        resource: foreign.clone(),
        spent: false,
    };
    expect(
        refused(
            &p,
            &stub,
            &assemble(&[foreign], vec![program_proof(vec![])], split(), &[], 0),
        ),
        InvalidTx::ProgramNotDeployed { input: 0 },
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

    // 13 (G3's 7). Every witness used.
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
        // A logic that is no builtin names a program, and none is deployed under it (G4 · S7;
        // until then, G3's `OutputLogicUnavailable`).
        (
            &|r: &mut Resource| r.logic_ref = [0x77; 32],
            InvalidTx::OutputProgramUnavailable { output: 1 },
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
    // 9, the fee (G7 · S3, D2). `HUX` here is a test label, not the fee asset, so under a price
    // the control transaction burns nothing and owes the price times its scalar weight. G7-E1
    // (`tests/fee.rs`) covers burning the fee asset itself.
    let priced = LedgerParams { gas_price: 3, ..p };
    let control = build(&[a.clone()], &[alice], split(), none);
    let due = 3 * p
        .coefficients
        .scalar(&WeightTotals::from(control.body.weight));
    expect(
        refused(&priced, &pending, &control),
        InvalidTx::Underpaid {
            fee: due,
            burned: 0,
        },
    );
    // A fee past u128: only parameters far outside any sane limit reach it, and they must not
    // wrap it into a small one.
    let absurd = LedgerParams {
        gas_price: u64::MAX,
        coefficients: WeightCoefficients {
            bytes: u64::MAX,
            ..p.coefficients
        },
        tx_limits: WeightLimits {
            scalar: u128::MAX,
            ..p.tx_limits
        },
        ..p
    };
    expect(refused(&absurd, &pending, &control), InvalidTx::FeeOverflow);

    // 10. Signatures.
    expect(
        refused(&p, &pending, &build(&[a.clone()], &[bob], split(), none)),
        InvalidTx::BadWitness { input: 0 },
    );

    // 6, 11, 12 with programs (G4 · S7): on a state where every test program is deployed and a
    // resource is locked under each, so only the named fault differs from a valid spend.
    let pw = ProgramWorld::new();
    let programs = PendingState::open(&pw.w.store).unwrap();
    let to_bob = |quantity| vec![owned(&pw.w.bob, HUX, quantity, 70)];
    // Far more than any of these programs uses before it ends, yet within the limits: the full
    // per-transaction gas limit would itself be over the scalar limit, with the bytes added.
    let plenty = p.tx_limits.wasm_gas / 2;
    let alone = |resource: &Resource, quantity, gas| {
        assemble(
            std::slice::from_ref(resource),
            vec![program_proof(vec![])],
            to_bob(quantity),
            &[],
            gas,
        )
    };
    // The control: the anyone-may-spend resource, its gas found by a dry run, is valid.
    let honest = common::build(
        &[by_program(&pw.open, &pw.p.accept, vec![])],
        to_bob(20),
        &[],
    );
    validate(&p, &programs, &honest).unwrap();
    // 6. A signature proof on a resource under a program.
    expect(
        refused(
            &p,
            &programs,
            &assemble(
                &[pw.signed.clone()],
                vec![LogicProof::Signature { witness: 0 }],
                to_bob(30),
                &[&pw.w.alice],
                0,
            ),
        ),
        InvalidTx::ProofKindMismatch { input: 0 },
    );
    // 11. Each way a program can fail to accept, with plenty of gas, so gas is never the fault.
    expect(
        refused(&p, &programs, &alone(&pw.rejecting, 10, plenty)),
        InvalidTx::ProgramRejected { input: 0, code: 7 },
    );
    expect(
        refused(&p, &programs, &alone(&pw.trapping, 10, plenty)),
        InvalidTx::ProgramTrapped {
            input: 0,
            trap: hux_vm::Trap::UnknownHostFunction {
                pc: hux_vm::profile::CODE_BASE + 4,
                id: 0x100,
            },
        },
    );
    expect(
        refused(&p, &programs, &alone(&pw.spinning, 10, plenty)),
        InvalidTx::OutOfGas { input: 0 },
    );
    expect(
        refused(&p, &programs, &alone(&pw.recursing, 10, plenty)),
        InvalidTx::StackExhausted { input: 0 },
    );
    // 12. One more gas declared than consumed.
    let gas = honest.body.weight.wasm_gas;
    expect(
        refused(&p, &programs, &alone(&pw.open, 20, gas + 1)),
        InvalidTx::GasMismatch {
            declared: gas + 1,
            consumed: gas,
        },
    );

    // G7 · S4: slashes and bonds, on the staked chain under its test authority. The control is a
    // valid slash: validator 0's bond, burned on validator 0's double-sign.
    let alice_coin = owned(alice, HUX, 100, 1);
    let staked = stake::staked_ledger(vec![alice_coin.clone()]);
    let sp = stake::staked_params();
    let view = PendingState::open(staked.store()).unwrap();
    let under = |tx: &hux_types::consensus::Transaction| -> InvalidTx {
        match validate_under(&sp, staked.authority(), &view, tx) {
            Err(StfError::Invalid(e)) => e,
            other => panic!("not a verdict of invalidity: {other:?}"),
        }
    };
    let slash = |bond: &Resource, evidence| builder::slash(NET, bond, evidence).unwrap();
    validate_under(
        &sp,
        staked.authority(),
        &view,
        &slash(&stake::bond_of(0), stake::double_sign(0, 3)),
    )
    .unwrap();
    // 3. A slash carrying a witness: it must stand alone, so nothing can be paid from the bond.
    let mut signed = slash(&stake::bond_of(0), stake::double_sign(0, 3));
    signed.witnesses.push(signed_witness(alice));
    expect(under(&signed), InvalidTx::SlashShape);
    // 6. Validator 0's evidence against validator 1's bond.
    expect(
        under(&slash(&stake::bond_of(1), stake::double_sign(0, 3))),
        InvalidTx::SlashNotOffender { input: 0 },
    );
    // 8. A transfer creating a bond: bonds are genesis's.
    expect(
        under(&transfer(
            std::slice::from_ref(&alice_coin),
            &[alice],
            vec![bond(suite(), stake::validator(0), 100, 77)],
        )),
        InvalidTx::OutputBond { output: 0 },
    );
    // 8, at genesis: a bond that is not HUX is not a bond.
    let malformed = Resource {
        label: GOLD,
        ..stake::bond_of(0)
    };
    let empty = MemoryStore::new();
    let mut fresh = PendingState::open(&empty).unwrap();
    match fresh.allocate(&sp, &[malformed]) {
        Err(StfError::Invalid(e)) => expect(e, InvalidTx::OutputMalformedBond { output: 0 }),
        other => panic!("a malformed bond allocated: {other:?}"),
    }
    // 10. Validator 0's "double-sign" signed with validator 1's key: well formed, unconvicting.
    expect(
        under(&slash(&stake::bond_of(0), stake::double_sign_by(1, 0, 3))),
        InvalidTx::BadEvidence { input: 0 },
    );

    // G7 · S5: parameter changes, on the governed chain (the staked chain with its parameters in
    // state). The control is a valid change, by validators 0, 1 and 2: three of four, a quorum.
    let governed = governance::governed_ledger(vec![alice_coin.clone()]);
    let gview = PendingState::open(governed.store()).unwrap();
    let gunder = |tx: &hux_types::consensus::Transaction| -> InvalidTx {
        match validate_under(&sp, governed.authority(), &gview, tx) {
            Err(StfError::Invalid(e)) => e,
            other => panic!("not a verdict of invalidity: {other:?}"),
        }
    };
    let current = governance::parameters_at_genesis();
    let next = governance::priced(2);
    validate_under(
        &sp,
        governed.authority(),
        &gview,
        &governance::change(&current, &next, &[0, 1, 2]),
    )
    .unwrap();
    // 3. A change carrying a witness no signer made: it must stand alone, one witness a signer.
    let mut padded = governance::change(&current, &next, &[0, 1, 2]);
    padded.witnesses.push(signed_witness(alice));
    expect(gunder(&padded), InvalidTx::QuorumShape);
    // 8. A transfer creating a parameters resource: only a change renews them.
    expect(
        gunder(&transfer(
            std::slice::from_ref(&alice_coin),
            &[alice],
            vec![parameters_resource(suite(), &next, 9)],
        )),
        InvalidTx::OutputParameters { output: 0 },
    );
    // 8, at genesis: parameters of quantity 2 are not the parameters.
    let doubled = Resource {
        quantity: 2,
        ..governance::parameters_at_genesis()
    };
    let mut fresh = PendingState::open(&empty).unwrap();
    match fresh.allocate(&sp, &[doubled]) {
        Err(StfError::Invalid(e)) => expect(e, InvalidTx::OutputMalformedParameters { output: 0 }),
        other => panic!("malformed parameters allocated: {other:?}"),
    }
    // 8. Block limits one byte below a transaction's: governance could be shut out.
    let mut cramped = governance::genesis_parameters();
    cramped.block_limits.bytes = sp.tx_limits.bytes - 1;
    expect(
        gunder(&governance::change(&current, &cramped, &[0, 1, 2])),
        InvalidTx::ParametersUnsafe {
            output: 0,
            dimension: Dimension::Bytes,
        },
    );
    // 10. Signers out of order; one twice; one who is no validator; too few; a forged signature.
    use governance::{change_as_given, signer};
    expect(
        gunder(&change_as_given(
            &current,
            &next,
            &[signer(1), signer(0), signer(2)],
        )),
        InvalidTx::QuorumUnsorted { signer: 1 },
    );
    expect(
        gunder(&change_as_given(
            &current,
            &next,
            &[signer(0), signer(0), signer(1), signer(2)],
        )),
        InvalidTx::QuorumDuplicateSigner { signer: 1 },
    );
    let outsider = (
        hux_types::consensus::ValidatorId([0xEE; 32]),
        stake::tx_key(9),
    );
    expect(
        gunder(&change_as_given(
            &current,
            &next,
            &[signer(0), signer(1), signer(2), outsider],
        )),
        InvalidTx::QuorumNonValidator { signer: 3 },
    );
    expect(
        gunder(&governance::change(&current, &next, &[0, 1])),
        InvalidTx::QuorumShort {
            signers: 2,
            needed: 3,
        },
    );
    let forged = (stake::validator(2), stake::tx_key(3));
    expect(
        gunder(&change_as_given(
            &current,
            &next,
            &[signer(0), signer(1), forged],
        )),
        InvalidTx::QuorumBadSignature { signer: 2 },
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

    // 51 since G7 · S5 added the nine above (42 at G7 · S4, which added five; 37 at G7 · S3,
    // which added `FeeOverflow` and `Underpaid`; 35 at G4 · S7).
    assert_eq!(produced.len(), 51, "variants produced: {produced:?}");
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
        pending.roots().unwrap(),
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
    assert_ne!(pending.roots().unwrap(), store.roots().unwrap());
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

/// A real ML-DSA signature by `keypair` over arbitrary bytes: a witness of the right shape that
/// nothing asked for.
fn signed_witness(keypair: &Keypair) -> hux_crypto::signature::Signature {
    keypair.sign(b"not a body", None).unwrap()
}
