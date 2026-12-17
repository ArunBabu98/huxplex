//! **G4 · S6** — code resources: deploying a program, and finding it again
//! ([plan](../../../docs/18-implementation-plan/07-g4-huxvm-execution.md), decisions D4, D11,
//! D17; [ADR-0025 §4](../../../docs/adr/0025-g4-huxvm-foundations.md)).
//!
//! | Test | Property |
//! |---|---|
//! | deploy | a transaction creating a canonical code resource deploys its program: live, named by its commitment, found by `deployed_program`, the sets and the audit consistent |
//! | redeploy | the same program again is `OutputNotFresh`; twice in one transaction, `DuplicateOutput`; a different program is a different id |
//! | canonical form | each field off the canonical form is `NonCanonicalCode`, ephemeral first as for any output |
//! | validity | a program `validate_program` refuses is `InvalidProgram`, with the very refusal |
//! | size | the largest program whose code resource fits `MAX_RESOURCE_LEN` deploys; one instruction more is `OutputTooLarge`, though the program alone is valid |
//! | never consumed | a deployed code resource as an input is `CodeNotSpendable`, under a signature proof or a program proof |
//! | lookup | `deployed_program` finds deployed programs only: not signature resources, not unknown ids |
//! | charged per byte | a deploy's weight grows by exactly the bytes its program grows by |
//! | genesis | genesis may deploy, under the same rules |
//! | **D17** | on both stores, a snapshot of a state with programs restores, the restored node finds and runs them, and the chain goes on |

mod common;

use common::*;
use hux_state::{
    builder,
    logic::{deployed_program, program_id},
    snapshot::Snapshot,
    state::PendingState,
    stf::{InvalidTx, StateView, StfError, computed_weight, validate},
    store::{StateStore, memory::MemoryStore, redb::RedbStore},
};
use hux_types::{
    codec::Codec,
    consensus::{LogicProof, MAX_RESOURCE_LEN, Resource, Transaction},
};
use hux_vm::{GasSchedule, Interpreter, Outcome, Vm, host::TxView, validate_program};

/// A transfer of `a` (100 HUX) to Bob that also creates `extra`: the way every test here
/// deploys. Code resources carry no quantity, so the transfer stays balanced.
fn deploy(w: &World, extra: Vec<Resource>) -> Transaction {
    let mut outputs = vec![owned(&w.bob, HUX, 100, 30)];
    outputs.extend(extra);
    transfer(&[w.a.clone()], &[&w.alice], outputs)
}

/// The verdict on `tx` against `view`: `Ok` if valid, the invalidity otherwise.
fn verdict(view: &dyn StateView, tx: &Transaction) -> Result<(), InvalidTx> {
    match validate(&params(), view, tx) {
        Ok(_) => Ok(()),
        Err(StfError::Invalid(error)) => Err(error),
        Err(StfError::Store(error)) => panic!("store error, not a verdict: {error}"),
    }
}

#[test]
fn deploying_creates_a_code_resource_named_by_its_commitment() {
    let mut w = World::new();
    let program = accepting_program();
    let resource = code(program.clone());
    let id = program_id(suite(), &program);
    assert_eq!(
        id,
        resource.commitment().0,
        "a program's id is its commitment"
    );

    // Before: nothing deployed under that id.
    assert_eq!(
        deployed_program(&PendingState::open(&w.store).unwrap(), &id).unwrap(),
        None
    );
    let tx = deploy(&w, vec![resource.clone()]);
    commit_block(&mut w.store, &[tx]).unwrap();

    let view = PendingState::open(&w.store).unwrap();
    assert_eq!(deployed_program(&view, &id).unwrap(), Some(program));
    assert_eq!(
        w.store.live_resources().get(&resource.commitment()),
        Some(&resource)
    );
    assert_roots_match_sets(&w.store);
}

#[test]
fn a_program_is_deployed_once() {
    let mut w = World::new();
    let program = accepting_program();
    let tx = deploy(&w, vec![code(program.clone())]);
    commit_block(&mut w.store, &[tx]).unwrap();
    let view = PendingState::open(&w.store).unwrap();

    // The same program again, by anyone: its commitment is live.
    let again = transfer(
        &[w.b.clone()],
        &[&w.bob],
        vec![owned(&w.bob, HUX, 50, 31), code(program.clone())],
    );
    assert_eq!(
        verdict(&view, &again),
        Err(InvalidTx::OutputNotFresh { output: 1 })
    );
    // Twice in one transaction.
    let twice = transfer(
        &[w.b.clone()],
        &[&w.bob],
        vec![code(program_of(5, 1)), code(program_of(5, 1))],
    );
    assert_eq!(
        verdict(&view, &twice),
        Err(InvalidTx::DuplicateOutput { output: 1 })
    );
    // A different program is a different id, and deploys.
    let other = program_of(5, 2);
    assert_ne!(program_id(suite(), &other), program_id(suite(), &program));
    let fresh = transfer(
        &[w.b.clone()],
        &[&w.bob],
        vec![owned(&w.bob, HUX, 50, 31), code(other)],
    );
    assert_eq!(verdict(&view, &fresh), Ok(()));
}

#[test]
fn only_the_canonical_form_deploys() {
    let w = World::new();
    let view = PendingState::open(&w.store).unwrap();
    let canonical = code(accepting_program());
    assert_eq!(verdict(&view, &deploy(&w, vec![canonical.clone()])), Ok(()));
    let off = |change: &dyn Fn(&mut Resource)| {
        let mut resource = canonical.clone();
        change(&mut resource);
        resource
    };
    for (name, resource, want) in [
        (
            "label",
            off(&|r| r.label = HUX),
            InvalidTx::NonCanonicalCode { output: 1 },
        ),
        (
            "quantity",
            off(&|r| r.quantity = 1),
            InvalidTx::NonCanonicalCode { output: 1 },
        ),
        (
            "nonce",
            off(&|r| r.nonce = 1),
            InvalidTx::NonCanonicalCode { output: 1 },
        ),
        // Every output's first rule, before its logic is looked at.
        (
            "ephemeral",
            off(&|r| r.ephemeral = true),
            InvalidTx::OutputEphemeral { output: 1 },
        ),
    ] {
        assert_eq!(
            verdict(&view, &deploy(&w, vec![resource])),
            Err(want),
            "{name}"
        );
    }
}

#[test]
fn an_invalid_program_is_refused_with_its_rule() {
    let w = World::new();
    let view = PendingState::open(&w.store).unwrap();
    let fence_i = 0x0000_100F;
    for (name, program) in [
        (
            "not a container",
            b"not a program at all, just bytes".to_vec(),
        ),
        ("fence.i", program_with(&[fence_i, LI_A7_EXIT, ECALL], &[])),
        ("no code", program_with(&[], &[])),
        (
            "no stack",
            hux_vm::container::encode(0, &ECALL.to_le_bytes(), &[], 0, 0),
        ),
    ] {
        let reason = validate_program(&program).expect_err(name);
        let got = verdict(&view, &deploy(&w, vec![code(program)]));
        assert_eq!(
            got,
            Err(InvalidTx::InvalidProgram {
                output: 1,
                reason: reason.clone()
            }),
            "{name}"
        );
        // The error names the rule, as validate_program does.
        assert!(
            got.unwrap_err().to_string().contains(reason.rule()),
            "{name}"
        );
    }
}

#[test]
fn a_code_resource_must_fit_a_resource() {
    let w = World::new();
    let view = PendingState::open(&w.store).unwrap();
    // The largest program, in whole instructions, whose canonical code resource encodes within
    // MAX_RESOURCE_LEN.
    let fits = |words| code(program_of(words, 0)).encode().len() <= MAX_RESOURCE_LEN;
    let largest = (1..20_000).rev().find(|&words| fits(words)).unwrap();
    let at_limit = program_of(largest, 0);
    let over = program_of(largest + 1, 0);
    // Both are valid programs: the bound is the resource's, which bites first.
    validate_program(&at_limit).unwrap();
    validate_program(&over).unwrap();
    assert_eq!(verdict(&view, &deploy(&w, vec![code(at_limit)])), Ok(()));
    assert_eq!(
        verdict(&view, &deploy(&w, vec![code(over)])),
        Err(InvalidTx::OutputTooLarge { output: 1 })
    );
}

/// A transaction spending `input` (a code resource) with Alice's witness, under `proof`.
fn spend_code(w: &World, input: &Resource, proof: LogicProof) -> Transaction {
    let outputs = vec![];
    let mut body = builder::body(suite(), NET, std::slice::from_ref(input), &outputs).unwrap();
    body.proofs[0] = proof;
    builder::seal_weight(&mut body, &outputs, 1).unwrap();
    builder::sign(body, outputs, &[&w.alice], NET).unwrap()
}

#[test]
fn a_deployed_program_is_never_consumed() {
    let mut w = World::new();
    let deployed = code(accepting_program());
    let tx = deploy(&w, vec![deployed.clone()]);
    commit_block(&mut w.store, &[tx]).unwrap();
    let view = PendingState::open(&w.store).unwrap();
    for proof in [
        LogicProof::Signature { witness: 0 },
        LogicProof::Program { bytes: vec![1, 2] },
    ] {
        assert_eq!(
            verdict(&view, &spend_code(&w, &deployed, proof.clone())),
            Err(InvalidTx::CodeNotSpendable { input: 0 }),
            "{proof:?}"
        );
    }
}

#[test]
fn lookup_finds_deployed_programs_only() {
    let mut w = World::new();
    let program = accepting_program();
    let tx = deploy(&w, vec![code(program.clone())]);
    commit_block(&mut w.store, &[tx]).unwrap();
    let view = PendingState::open(&w.store).unwrap();
    assert_eq!(
        deployed_program(&view, &program_id(suite(), &program)).unwrap(),
        Some(program)
    );
    // A live signature resource's commitment names no program.
    assert!(w.store.live_resources().contains_key(&w.b.commitment()));
    assert_eq!(deployed_program(&view, &w.b.commitment().0).unwrap(), None);
    // Nor does an id nothing was deployed under.
    assert_eq!(deployed_program(&view, &[0x5A; 32]).unwrap(), None);
}

#[test]
fn deploying_is_charged_per_byte() {
    let w = World::new();
    // Two programs 4,000 bytes apart, whose lengths encode in the same number of varint bytes.
    let (small, large) = (program_of(1_000, 0), program_of(2_000, 0));
    assert_eq!(large.len() - small.len(), 4_000);
    let weight = |program: Vec<u8>| computed_weight(&deploy(&w, vec![code(program)])).unwrap();
    let (small, large) = (weight(small), weight(large));
    assert_eq!(large.bytes - small.bytes, 4_000);
    let p = params();
    let scalar = |weight: hux_types::consensus::TxWeight| p.coefficients.scalar(&weight.into());
    assert_eq!(
        scalar(large) - scalar(small),
        4_000 * u128::from(p.coefficients.bytes)
    );
}

#[test]
fn genesis_may_deploy_under_the_same_rules() {
    let program = accepting_program();
    let store = genesis(&[code(program.clone())]);
    let view = PendingState::open(&store).unwrap();
    assert_eq!(
        deployed_program(&view, &program_id(suite(), &program)).unwrap(),
        Some(program)
    );
    let mut pending = PendingState::open(&store).unwrap();
    let invalid = code(b"not a program".to_vec());
    assert!(matches!(
        pending.allocate(&params(), &[invalid]),
        Err(StfError::Invalid(InvalidTx::InvalidProgram {
            output: 0,
            ..
        }))
    ));
}

// ── D17: snapshots carry programs ───────────────────────────────────────────────────────────

/// Runs the program deployed as `id` in `store`'s state, as input 0 of a transaction with a
/// program proof, and returns its outcome.
fn run_deployed(store: &(impl StateStore + ?Sized), id: &[u8; 32]) -> Outcome {
    let view = PendingState::open(store).unwrap();
    let program = deployed_program(&view, id).unwrap().expect("deployed");
    // Any transaction will do: the program reads nothing.
    let input = owned(&key(9), HUX, 1, 99);
    let mut body = builder::body(suite(), NET, std::slice::from_ref(&input), &[]).unwrap();
    body.proofs[0] = LogicProof::Program { bytes: vec![] };
    let tx = Transaction::new(body, vec![]).unwrap();
    let inputs = [input];
    let tx_view = TxView::new(&tx, &inputs, 0, NET).unwrap();
    Interpreter::new(GasSchedule::V1)
        .run(&program, &tx_view, 1_000_000)
        .expect("a deployed program is valid")
        .outcome
}

fn snapshot_with_programs_restores_and_runs<S: StateStore>(make: impl Fn() -> S) {
    let w = World::new();
    let mut ledger = ledger_on(make(), &w);
    let program = accepting_program();
    let id = program_id(suite(), &program);
    extend(&mut ledger, vec![deploy(&w, vec![code(program.clone())])]);

    // Through the snapshot's encoding, into a fresh store.
    let snapshot = Snapshot::decode(&ledger.snapshot().unwrap().encode()).unwrap();
    let mut store = make();
    snapshot
        .restore(&mut store, &ledger.tip().unwrap().unwrap().id())
        .unwrap();
    assert_eq!(store.roots().unwrap(), ledger.store().roots().unwrap());
    assert!(matches!(
        run_deployed(&store, &id),
        Outcome::Accepted { .. }
    ));
    assert!(matches!(
        run_deployed(ledger.store(), &id),
        Outcome::Accepted { .. }
    ));

    // The restored node goes on: the program is still deployed, so redeploying is refused, and
    // the next block applies on both nodes to the same root.
    let mut restored = hux_state::ledger::Ledger::open(store, params());
    let again = transfer(
        &[w.b.clone()],
        &[&w.bob],
        vec![owned(&w.bob, HUX, 50, 31), code(program)],
    );
    assert_eq!(
        verdict(&PendingState::open(restored.store()).unwrap(), &again),
        Err(InvalidTx::OutputNotFresh { output: 1 })
    );
    let next = extend(
        &mut ledger,
        vec![transfer(
            &[w.b.clone()],
            &[&w.bob],
            vec![owned(&w.bob, HUX, 50, 31), code(program_of(8, 3))],
        )],
    );
    restored.apply_block(&next).unwrap();
    assert_eq!(
        restored.store().roots().unwrap(),
        ledger.store().roots().unwrap()
    );
}

#[test]
fn d17_a_snapshot_with_programs_restores_and_runs_them_in_memory() {
    snapshot_with_programs_restores_and_runs(MemoryStore::new);
}

#[test]
fn d17_a_snapshot_with_programs_restores_and_runs_them_on_disk() {
    let dirs = std::cell::RefCell::new(Vec::new());
    snapshot_with_programs_restores_and_runs(|| {
        let dir = TempDir::new("code-snapshot");
        let store = RedbStore::open(dir.path().join("ledger.redb")).unwrap();
        dirs.borrow_mut().push(dir);
        store
    });
}
