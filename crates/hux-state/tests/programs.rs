//! **G4 · S7** — program logic in the state-transition function
//! ([plan](../../../docs/18-implementation-plan/07-g4-huxvm-execution.md), decisions D8,
//! D10–D13; [ADR-0025 §3–§4](../../../docs/adr/0025-g4-huxvm-foundations.md)).
//!
//! | Test | Property |
//! |---|---|
//! | spend | a resource under a program is created while its program is live, and spent when the program accepts; the witness it verified is used by nothing else |
//! | created only under a live program | an undeployed id, a live resource that is not code, the same transaction's own deploy and genesis's own deploy are `OutputProgramUnavailable`; a later transaction of the same block may use the program |
//! | shared budget | the programs run in input order on the declared gas: the total is the sum of each run alone; one short is `OutOfGas` at the input that runs out; one over is `GasMismatch` |
//! | instantiation every run (D13) | two inputs under one program cost twice one |
//! | witness use (D12) | a witness a program verified is used; one it failed to verify is not, even when it then accepts; a witness may serve a signature input and a program at once |
//! | weight and limits | no program input, no gas (`WeightMismatch`); a declaration over the transaction limit is refused before anything runs; the block limit sums the declarations |
//! | **G4-T2 at the ledger** (D10) | a block holding a transaction whose program runs out of gas is invalid, the same way every time, and the state is untouched |
//! | the builder's dry run | finds the exact gas, which the ledger accepts; refuses a wrong or invalid program before running anything; reports a program's refusal as the ledger's verdict; and stops, saying so, when the gas does not settle |
//! | a corrupt program | a deployed program that does not validate is the store's fault, never a verdict |

mod common;

use std::collections::BTreeMap;

use common::*;
use hux_crypto::signature::Keypair;
use hux_state::{
    StoreError,
    builder::{self, BuildError, Spend, Unlock},
    ledger::{BlockError, InvalidBlock, Ledger},
    logic::{code_resource, program_id},
    params::LedgerParams,
    state::PendingState,
    stf::{Dimension, InvalidTx, StateView, StfError, run_programs, validate},
    store::memory::MemoryStore,
};
use hux_types::consensus::{
    LogicProof, Nullifier, Resource, ResourceCommitment, Transaction, TxWeight,
};
use hux_vm::{GasSchedule, Interpreter, Outcome, Vm, host::TxView};

/// The verdict on `tx` against `view` under `params`: `Ok` if valid, the invalidity otherwise.
fn verdict_under(
    params: &LedgerParams,
    view: &dyn StateView,
    tx: &Transaction,
) -> Result<(), InvalidTx> {
    match validate(params, view, tx) {
        Ok(_) => Ok(()),
        Err(StfError::Invalid(error)) => Err(error),
        Err(StfError::Store(error)) => panic!("store error, not a verdict: {error}"),
    }
}

/// [`verdict_under`] the fixtures' parameters.
fn verdict(view: &dyn StateView, tx: &Transaction) -> Result<(), InvalidTx> {
    verdict_under(&params(), view, tx)
}

/// A view serving a fixed set of resources, none spent: the way to reach states valid history
/// never produces.
struct MapView(BTreeMap<ResourceCommitment, Resource>);

impl MapView {
    fn of(resources: &[Resource]) -> Self {
        MapView(
            resources
                .iter()
                .map(|r| (r.commitment(), r.clone()))
                .collect(),
        )
    }
}

impl StateView for MapView {
    fn live_resource(
        &self,
        commitment: &ResourceCommitment,
    ) -> Result<Option<Resource>, StoreError> {
        Ok(self.0.get(commitment).cloned())
    }

    fn is_spent(&self, _: &Nullifier) -> Result<bool, StoreError> {
        Ok(false)
    }
}

#[test]
fn a_resource_under_a_program_is_spent_when_its_program_accepts() {
    let mut pw = ProgramWorld::new();
    // Every program is deployed and every locked resource is live, under its program's id.
    for resource in [&pw.signed, &pw.open, &pw.rejecting, &pw.attested] {
        assert!(
            pw.w.store
                .live_resources()
                .contains_key(&resource.commitment())
        );
    }
    assert_eq!(pw.signed.logic_ref, program_id(suite(), &pw.p.sig_lock));

    // Alice's signature, which only the program checks, opens the sig-locked resource…
    let spend = |signer: &Keypair| {
        build(
            &[by_program(&pw.signed, &pw.p.sig_lock, witness_arg(0))],
            vec![owned(&pw.w.bob, HUX, 30, 80)],
            &[signer],
        )
    };
    let alice = spend(&pw.w.alice);
    assert!(alice.body.weight.wasm_gas > 0);
    // …Bob's does not: the program exits with `verify_witness`'s 0. The builder's dry run
    // already says so.
    assert_eq!(
        builder::build(
            &params(),
            suite(),
            &[by_program(&pw.signed, &pw.p.sig_lock, witness_arg(0))],
            vec![owned(&pw.w.bob, HUX, 30, 80)],
            &[&pw.w.bob],
        )
        .unwrap_err()
        .to_string(),
        BuildError::DryRun(StfError::Invalid(InvalidTx::ProgramRejected {
            input: 0,
            code: 0
        }))
        .to_string()
    );
    commit_block(&mut pw.w.store, &[alice]).unwrap();
    assert!(
        !pw.w
            .store
            .live_resources()
            .contains_key(&pw.signed.commitment())
    );
    assert_roots_match_sets(&pw.w.store);
}

#[test]
fn a_resource_may_be_created_only_under_a_live_program() {
    let pw = ProgramWorld::new();
    let view = PendingState::open(&pw.w.store).unwrap();
    let alice = &pw.w.alice;
    // Spends Alice's `a` (100 HUX) into `outputs`, which must carry 100 HUX.
    let creating = |outputs: Vec<Resource>| transfer(&[pw.w.a.clone()], &[alice], outputs);

    // Under a deployed program: fine.
    let fine = locked(&pw.p.accept, alice, HUX, 100, 90);
    verdict(&view, &creating(vec![fine])).unwrap();
    // Under an id nothing is deployed as: a program that accepts, distinct from every deployed
    // one.
    let fresh = program_of(4, 0xF5);
    let undeployed = locked(&fresh, alice, HUX, 100, 90);
    assert_eq!(
        verdict(&view, &creating(vec![undeployed.clone()])),
        Err(InvalidTx::OutputProgramUnavailable { output: 0 })
    );
    // Under the commitment of a live resource that is not code: no program at all.
    let not_code = Resource {
        logic_ref: pw.w.b.commitment().0,
        ..fine_owned(alice)
    };
    assert_eq!(
        verdict(&view, &creating(vec![not_code])),
        Err(InvalidTx::OutputProgramUnavailable { output: 0 })
    );
    // Deploying and locking in one transaction: the program is not yet live for its own
    // transaction's outputs.
    assert_eq!(
        verdict(
            &view,
            &creating(vec![code(fresh.clone()), undeployed.clone()])
        ),
        Err(InvalidTx::OutputProgramUnavailable { output: 1 })
    );
    // In one block, one transaction after another: deploy, lock, spend. Each sees the state the
    // ones before it left, as the sequential STF defines (D1).
    let mut block = PendingState::open(&pw.w.store).unwrap();
    let held = owned(alice, HUX, 100, 91);
    block
        .apply(
            &params(),
            &creating(vec![code(fresh.clone()), held.clone()]),
        )
        .unwrap();
    block
        .apply(
            &params(),
            &transfer(&[held], &[alice], vec![undeployed.clone()]),
        )
        .unwrap();
    let spend = build(
        &[by_program(&undeployed, &fresh, vec![])],
        vec![owned(&pw.w.bob, HUX, 100, 92)],
        &[],
    );
    block.apply(&params(), &spend).unwrap();

    // Genesis deploying and locking at once: allocations are checked against the empty state.
    let empty = MemoryStore::new();
    let mut genesis = PendingState::open(&empty).unwrap();
    assert_eq!(
        genesis
            .allocate(
                &params(),
                &[
                    code(pw.p.accept.clone()),
                    locked(&pw.p.accept, alice, HUX, 1, 1)
                ]
            )
            .unwrap_err(),
        StfError::Invalid(InvalidTx::OutputProgramUnavailable { output: 1 })
    );
}

/// A signature-logic resource of Alice's with `a`'s label and quantity, as a base to vary.
fn fine_owned(alice: &Keypair) -> Resource {
    owned(alice, HUX, 100, 94)
}

/// The gas `tx`'s input `input` consumes when its program runs alone, with plenty to spend,
/// computed directly by `hux-vm`: the check on `run_programs`' accounting.
fn alone(tx: &Transaction, inputs: &[Resource], input: usize, program: &[u8]) -> u64 {
    let view = TxView::new(tx, inputs, input, NET).unwrap();
    match Interpreter::new(GasSchedule::V1)
        .run(program, &view, 1 << 40)
        .unwrap()
        .outcome
    {
        Outcome::Accepted { gas } => gas,
        other => panic!("input {input} did not accept: {other:?}"),
    }
}

#[test]
fn programs_share_the_declared_gas_in_input_order() {
    let pw = ProgramWorld::new();
    let view = PendingState::open(&pw.w.store).unwrap();
    let inputs = [pw.open.clone(), pw.signed.clone()];
    let outputs = || vec![owned(&pw.w.bob, HUX, 50, 100)];
    let proofs = || vec![program_proof(vec![]), program_proof(witness_arg(0))];
    let honest = build(
        &[
            by_program(&pw.open, &pw.p.accept, vec![]),
            by_program(&pw.signed, &pw.p.sig_lock, witness_arg(0)),
        ],
        outputs(),
        &[&pw.w.alice],
    );
    verdict(&view, &honest).unwrap();
    let first = alone(&honest, &inputs, 0, &pw.p.accept);
    let second = alone(&honest, &inputs, 1, &pw.p.sig_lock);
    let total = honest.body.weight.wasm_gas;
    assert_eq!(total, first + second, "the total is each run's gas, summed");
    // `sig_lock` verifies an ML-DSA signature: most of the gas is that.
    assert!(second > GasSchedule::V1.verify_base, "{second}");

    let declaring = |gas| assemble(&inputs, proofs(), outputs(), &[&pw.w.alice], gas);
    // A declaration one short: the second program runs out of what the first left.
    assert_eq!(
        verdict(&view, &declaring(total - 1)),
        Err(InvalidTx::OutOfGas { input: 1 })
    );
    // One short of the first's own: the first runs out, and the second never runs.
    assert_eq!(
        verdict(&view, &declaring(first - 1)),
        Err(InvalidTx::OutOfGas { input: 0 })
    );
    // Enough for the first exactly: the second has nothing left.
    assert_eq!(
        verdict(&view, &declaring(first)),
        Err(InvalidTx::OutOfGas { input: 1 })
    );
    // One over: every program accepts, and the declaration is not what they consumed.
    assert_eq!(
        verdict(&view, &declaring(total + 1)),
        Err(InvalidTx::GasMismatch {
            declared: total + 1,
            consumed: total
        })
    );
    // Exactly: valid, however it was assembled.
    verdict(&view, &declaring(total)).unwrap();
}

#[test]
fn instantiation_is_charged_on_every_run() {
    let mut pw = ProgramWorld::new();
    let alice = &pw.w.alice;
    // A second resource under `accept`, from Alice's `a`.
    let second = locked(&pw.p.accept, alice, HUX, 100, 110);
    commit_block(
        &mut pw.w.store,
        &[transfer(&[pw.w.a.clone()], &[alice], vec![second.clone()])],
    )
    .unwrap();
    let view = PendingState::open(&pw.w.store).unwrap();
    let one = build(
        &[by_program(&pw.open, &pw.p.accept, vec![])],
        vec![owned(&pw.w.bob, HUX, 20, 111)],
        &[],
    );
    let two = build(
        &[
            by_program(&pw.open, &pw.p.accept, vec![]),
            by_program(&second, &pw.p.accept, vec![]),
        ],
        vec![owned(&pw.w.bob, HUX, 120, 111)],
        &[],
    );
    verdict(&view, &one).unwrap();
    verdict(&view, &two).unwrap();
    // `accept` reads nothing, so its gas is the same on any transaction: twice for two runs,
    // although the node loaded the program once (D13).
    assert_eq!(two.body.weight.wasm_gas, 2 * one.body.weight.wasm_gas);
    let loaded = Interpreter::new(GasSchedule::V1)
        .load(&pw.p.accept)
        .unwrap();
    assert!(one.body.weight.wasm_gas > loaded.instantiation());
}

#[test]
fn a_witness_is_used_if_a_program_verified_it() {
    let pw = ProgramWorld::new();
    let view = PendingState::open(&pw.w.store).unwrap();
    let (alice, bob) = (&pw.w.alice, &pw.w.bob);
    let attest = |signer: &Keypair| {
        build(
            &[by_program(&pw.attested, &pw.p.attest, witness_arg(0))],
            vec![owned(bob, HUX, 10, 120)],
            &[signer],
        )
    };
    // Verified: the witness is used, though no signature proof names it.
    verdict(&view, &attest(alice)).unwrap();
    // Not verified (Bob's signature, Alice's key): `attest` accepts anyway, and the witness is
    // used by nothing. Only check 13 refuses it.
    assert_eq!(
        verdict(&view, &attest(bob)),
        Err(InvalidTx::UnusedWitness { witness: 0 })
    );
    // One witness, for a signature input and a program at once.
    let shared = build(
        &[
            by_signature(&pw.w.a, 0),
            by_program(&pw.attested, &pw.p.attest, witness_arg(0)),
        ],
        vec![owned(bob, HUX, 110, 121)],
        &[alice],
    );
    verdict(&view, &shared).unwrap();
    assert_eq!(shared.witnesses.len(), 1);
    // A witness each: the signature input's, and one only the program checks.
    let both = |second: &Keypair| {
        assemble(
            &[pw.w.a.clone(), pw.signed.clone()],
            vec![
                LogicProof::Signature { witness: 0 },
                program_proof(witness_arg(1)),
            ],
            vec![owned(bob, HUX, 130, 122)],
            &[alice, second],
            params().tx_limits.wasm_gas / 4,
        )
    };
    // With Bob as the second witness, `sig_lock` rejects: the program, not check 13, decides.
    assert_eq!(
        verdict(&view, &both(bob)),
        Err(InvalidTx::ProgramRejected { input: 1, code: 0 })
    );
    let both = build(
        &[
            by_signature(&pw.w.a, 0),
            by_program(&pw.signed, &pw.p.sig_lock, witness_arg(1)),
        ],
        vec![owned(bob, HUX, 130, 122)],
        &[alice, alice],
    );
    verdict(&view, &both).unwrap();
}

#[test]
fn gas_is_weighed_and_limited_before_anything_runs() {
    let pw = ProgramWorld::new();
    let view = PendingState::open(&pw.w.store).unwrap();
    let alice = &pw.w.alice;

    // No program input: the computed gas is 0, so any other declaration is a weight mismatch,
    // refused before any signature is verified, as in G3.
    let transfer_of_a = |gas| {
        assemble(
            &[pw.w.a.clone()],
            vec![LogicProof::Signature { witness: 0 }],
            vec![owned(&pw.w.bob, HUX, 100, 130)],
            &[alice],
            gas,
        )
    };
    verdict(&view, &transfer_of_a(0)).unwrap();
    let declared = transfer_of_a(1);
    assert_eq!(
        verdict(&view, &declared),
        Err(InvalidTx::WeightMismatch {
            declared: declared.body.weight,
            computed: TxWeight {
                wasm_gas: 0,
                ..declared.body.weight
            },
        })
    );

    // Over the transaction's gas limit: refused at check 5, so the spinning program never runs
    // (it would be `OutOfGas` at check 11).
    let mut tight = params();
    tight.tx_limits.wasm_gas = 50_000;
    let spin = |gas| {
        assemble(
            &[pw.spinning.clone()],
            vec![program_proof(vec![])],
            vec![owned(&pw.w.bob, HUX, 10, 131)],
            &[],
            gas,
        )
    };
    assert_eq!(
        verdict_under(&tight, &view, &spin(50_001)),
        Err(InvalidTx::OverLimit(Dimension::WasmGas))
    );
    assert_eq!(
        verdict_under(&tight, &view, &spin(50_000)),
        Err(InvalidTx::OutOfGas { input: 0 })
    );
    // The devnet limits: the transaction limit, and the block limit at ten of them.
    let devnet = params();
    assert_eq!(devnet.tx_limits.wasm_gas, 1_000_000);
    assert_eq!(devnet.block_limits.wasm_gas, 10_000_000);
    // Each admits no more gas than the scalar limit does at the genesis coefficient.
    for limits in [devnet.tx_limits, devnet.block_limits] {
        assert_eq!(
            u128::from(limits.wasm_gas) * u128::from(devnet.coefficients.wasm_gas),
            limits.scalar
        );
    }
}

/// A ledger whose genesis gives Alice 100 HUX and deploys `accept` and `spin` (genesis may
/// deploy, G4 · S6), and whose first block locks the 100 HUX under them: 40 and 40 under
/// `accept`, 20 under `spin`.
struct Chain {
    ledger: Ledger<MemoryStore>,
    open: [Resource; 2],
    stuck: Resource,
    accept: Vec<u8>,
}

impl Chain {
    fn new() -> Self {
        let alice = key(1);
        let (accept, spin) = (exiting(1), spinning());
        let a = owned(&alice, HUX, 100, 1);
        let mut ledger = Ledger::open(MemoryStore::new(), params());
        ledger
            .init_genesis(&config(vec![
                a.clone(),
                code(accept.clone()),
                code(spin.clone()),
            ]))
            .unwrap();
        let open = [
            locked(&accept, &alice, HUX, 40, 2),
            locked(&accept, &alice, HUX, 40, 3),
        ];
        let stuck = locked(&spin, &alice, HUX, 20, 4);
        let mut outputs = open.to_vec();
        outputs.push(stuck.clone());
        extend(&mut ledger, vec![transfer(&[a], &[&alice], outputs)]);
        Chain {
            ledger,
            open,
            stuck,
            accept,
        }
    }

    /// Spends `open[i]` to Bob, its gas found by a dry run.
    fn spend_open(&self, i: usize) -> Transaction {
        build(
            &[by_program(&self.open[i], &self.accept, vec![])],
            vec![owned(&key(2), HUX, 40, 10 + i as u64)],
            &[],
        )
    }
}

#[test]
fn the_block_limit_sums_the_declared_gas() {
    let chain = Chain::new();
    let txs = vec![chain.spend_open(0), chain.spend_open(1)];
    let each = txs[0].body.weight.wasm_gas;
    assert_eq!(txs[1].body.weight.wasm_gas, each);
    let tip = chain.ledger.tip().unwrap().unwrap();
    let block = chain.ledger.propose(txs, proposal(&tip)).unwrap();
    // Room for one of them, not both.
    let mut tight = params();
    tight.block_limits.wasm_gas = 2 * each - 1;
    let mut tight_ledger = Ledger::open(chain.ledger.store().clone(), tight);
    assert_eq!(
        tight_ledger.apply_block(&block).unwrap_err(),
        BlockError::Invalid(InvalidBlock::OverLimit(Dimension::WasmGas))
    );
    // With room for both, the same block is valid.
    tight.block_limits.wasm_gas = 2 * each;
    let mut roomy = Ledger::open(chain.ledger.store().clone(), tight);
    roomy.apply_block(&block).unwrap();
}

#[test]
fn g4_t2_a_block_with_an_out_of_gas_transaction_is_invalid_and_changes_nothing() {
    let chain = Chain::new();
    let tip = chain.ledger.tip().unwrap().unwrap();
    let good = chain
        .ledger
        .propose(vec![chain.spend_open(0)], proposal(&tip))
        .unwrap();
    // The spinning program on as much gas as a transaction may declare with its bytes: it spins
    // to the end of it.
    let budget = params().tx_limits.wasm_gas - 10_000;
    let spinning = assemble(
        std::slice::from_ref(&chain.stuck),
        vec![program_proof(vec![])],
        vec![owned(&key(2), HUX, 20, 20)],
        &[],
        budget,
    );
    let mut bad = good.clone();
    bad.body.push(spinning);
    bad.header.tx_root = bad.compute_tx_root();

    let before = chain.ledger.store().clone();
    let mut ledger = Ledger::open(chain.ledger.store().clone(), params());
    let want = BlockError::Invalid(InvalidBlock::Transaction {
        index: 1,
        error: InvalidTx::OutOfGas { input: 0 },
    });
    // The same verdict every time: the program halts at the budget, at the same point.
    for _ in 0..3 {
        assert_eq!(ledger.apply_block(&bad).unwrap_err(), want);
    }
    assert_eq!(ledger.store(), &before, "a refused block changed the state");
    assert_eq!(ledger.tip().unwrap().unwrap(), tip);
    // The block without it is valid, and still applies.
    ledger.apply_block(&good).unwrap();
}

#[test]
fn the_builder_finds_the_gas_by_a_dry_run() {
    let pw = ProgramWorld::new();
    let view = PendingState::open(&pw.w.store).unwrap();
    let alice = &pw.w.alice;

    // The gas of a program that verifies a signature grows with the body it signs: the dry run
    // follows it, and every result is exactly right.
    let mut last = 0;
    for extra in [0usize, 4, 16] {
        let mut outputs = vec![owned(&pw.w.bob, HUX, 30 - extra as u128, 140)];
        outputs.extend((0..extra).map(|n| owned(&pw.w.bob, HUX, 1, 141 + n as u64)));
        let tx = build(
            &[by_program(&pw.signed, &pw.p.sig_lock, witness_arg(0))],
            outputs,
            &[alice],
        );
        verdict(&view, &tx).unwrap();
        let gas = tx.body.weight.wasm_gas;
        assert!(
            gas > last,
            "{extra} more outputs: {gas} gas, not more than {last}"
        );
        last = gas;
    }

    // Refused before anything runs: a program other than the one the resource names…
    let wrong = builder::build(
        &params(),
        suite(),
        &[by_program(&pw.signed, &pw.p.accept, witness_arg(0))],
        vec![owned(&pw.w.bob, HUX, 30, 150)],
        &[alice],
    );
    assert!(matches!(wrong, Err(BuildError::WrongProgram { input: 0 })));
    // …and a program that is not valid, under an id that names exactly it.
    let junk = b"not a program".to_vec();
    let under_junk = locked(&junk, alice, HUX, 1, 151);
    let invalid = builder::build(
        &params(),
        suite(),
        &[Spend {
            resource: under_junk,
            unlock: Unlock::Program {
                program: &junk,
                args: vec![],
            },
        }],
        vec![],
        &[],
    );
    assert!(
        matches!(invalid, Err(BuildError::InvalidProgram { input: 0, .. })),
        "{invalid:?}"
    );
    // A program that does not accept: the dry run reports the ledger's own verdict.
    let rejected = builder::build(
        &params(),
        suite(),
        &[by_program(&pw.rejecting, &pw.p.reject, vec![])],
        vec![owned(&pw.w.bob, HUX, 10, 152)],
        &[],
    );
    assert!(
        matches!(
            rejected,
            Err(BuildError::DryRun(StfError::Invalid(
                InvalidTx::ProgramRejected { input: 0, code: 7 }
            )))
        ),
        "{rejected:?}"
    );
}

/// D8: a program whose gas depends on its own declaration may never settle. `id_parity` costs
/// more when the first byte of the transaction id, which covers the declaration, is odd, so the
/// dry run either settles or flips between two values for ever. Each case is deterministic (a
/// transaction id excludes the witnesses), and the outputs' nonces make 64 different cases:
/// both endings occur, a settled one is valid, and the unsettled one is reported, never returned.
#[test]
fn the_dry_run_stops_and_says_so_when_the_gas_does_not_settle() {
    let program = id_parity();
    let alice = key(1);
    let input = locked(&program, &alice, HUX, 5, 1);
    let id = program_id(suite(), &program);
    let (mut settled, mut diverged) = (0, 0);
    for nonce in 0..64 {
        let outputs = vec![owned(&key(2), HUX, 5, 1_000 + nonce)];
        match builder::build(
            &params(),
            suite(),
            &[by_program(&input, &program, vec![])],
            outputs,
            &[],
        ) {
            Ok(tx) => {
                settled += 1;
                let gas = tx.body.weight.wasm_gas;
                let run = run_programs(
                    NET,
                    &tx,
                    std::slice::from_ref(&input),
                    &BTreeMap::from([(id, program.clone())]),
                    gas,
                )
                .unwrap();
                assert_eq!(
                    run.gas, gas,
                    "nonce {nonce}: a settled declaration is exact"
                );
            }
            Err(BuildError::GasDiverged) => diverged += 1,
            Err(other) => panic!("nonce {nonce}: {other}"),
        }
    }
    eprintln!("id_parity: {settled} settled, {diverged} diverged");
    assert!(
        settled > 0 && diverged > 0,
        "{settled} settled, {diverged} diverged"
    );
}

#[test]
fn a_deployed_program_that_does_not_validate_is_the_stores_fault() {
    // A code resource holding something that is not a program, which no valid history deploys,
    // and a resource under it.
    let junk = code_resource(suite(), b"not a program".to_vec());
    let alice = key(1);
    let under = Resource {
        logic_ref: junk.commitment().0,
        ..owned(&alice, HUX, 5, 1)
    };
    let view = MapView::of(&[junk, under.clone()]);
    let tx = assemble(
        &[under],
        vec![program_proof(vec![])],
        vec![owned(&alice, HUX, 5, 2)],
        &[],
        1_000,
    );
    assert!(
        matches!(
            validate(&params(), &view, &tx),
            Err(StfError::Store(StoreError::Corrupt(_)))
        ),
        "a corrupt program must stop the node, not judge the transaction"
    );
}

/// `run_programs` reads no state: given the same transaction, inputs and programs, it gives the
/// same result, and a program missing from the map is `ProgramNotDeployed`, whatever any store
/// holds. This is what lets G4 · S8 compute it in parallel.
#[test]
fn running_programs_is_a_function_of_the_transaction_and_its_inputs() {
    let pw = ProgramWorld::new();
    let tx = build(
        &[
            by_program(&pw.open, &pw.p.accept, vec![]),
            by_program(&pw.attested, &pw.p.attest, witness_arg(0)),
        ],
        vec![owned(&pw.w.bob, HUX, 30, 160)],
        &[&pw.w.alice],
    );
    let inputs = [pw.open.clone(), pw.attested.clone()];
    let programs = BTreeMap::from([
        (pw.open.logic_ref, pw.p.accept.clone()),
        (pw.attested.logic_ref, pw.p.attest.clone()),
    ]);
    let gas = tx.body.weight.wasm_gas;
    let once = run_programs(NET, &tx, &inputs, &programs, gas).unwrap();
    for _ in 0..3 {
        assert_eq!(
            run_programs(NET, &tx, &inputs, &programs, gas).unwrap(),
            once
        );
    }
    assert_eq!(once.gas, gas);
    assert_eq!(once.verified_witnesses.into_iter().collect::<Vec<_>>(), [0]);
    let mut missing = programs.clone();
    missing.remove(&pw.attested.logic_ref);
    assert_eq!(
        run_programs(NET, &tx, &inputs, &missing, gas).unwrap_err(),
        StfError::Invalid(InvalidTx::ProgramNotDeployed { input: 1 })
    );
    // A caller that passes the wrong inputs is told so, as a node fault.
    assert!(matches!(
        run_programs(NET, &tx, &inputs[..1], &programs, gas),
        Err(StfError::Store(StoreError::Inconsistent(_)))
    ));
}
