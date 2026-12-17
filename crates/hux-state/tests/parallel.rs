//! **G4 · S8** — parallel validation, held to the sequential STF
//! ([plan](../../../docs/18-implementation-plan/07-g4-huxvm-execution.md), decisions D1, D18;
//! [ADR-0025 §1](../../../docs/adr/0025-g4-huxvm-foundations.md)).
//!
//! | Test | Property |
//! |---|---|
//! | **G4-T4** | for seeded random blocks, parallel validation gives exactly the sequential result, the same changes and root or the same first error at the same index, at 1, 2, 4 and 8 workers and at the machine's parallelism, 15 times over; every check Apply needed was answered by the memo; a proposal is the same block either way |
//! | **G4-T5** | on a block at the weight limits, mostly ML-DSA-signed transfers with program spends, parallel validation is at least as fast as sequential; the speedup and worker count are printed |
//! | bounded work | a transaction declaring 2⁶²gas on a program that never halts is refused at once, by parallel validation and by a proposal: no job runs it |
//! | node setting | the worker cap changes the threads, never the result |
//!
//! G4-T4's blocks hold, at random positions, everything D18 has to get right:
//! - spends chained inside the block (an output spent by a later transaction);
//! - a program deployed, locked under and spent in the same block;
//! - double spends across transactions;
//! - two signature inputs of one key whose second witness is someone else's: a memo keyed
//!   without the witness index would accept it;
//! - a program that rejects;
//! - declarations of gas one short, one over, and far over the limit;
//! - a spend of an output a later transaction creates, which resolves but is not yet live;
//! - an input that exists nowhere;
//! - a wrong `state_root`.

mod common;

use std::{collections::BTreeMap, time::Instant};

use common::*;
use hux_crypto::signature::Keypair;
use hux_state::{
    builder::{self, Spend, Unlock},
    ledger::{BlockError, InvalidBlock, Ledger, Proposal},
    logic::{is_code, owner_key, program_id, signature_logic},
    parallel::{TxMemo, compute, default_workers, resolve},
    params::WeightTotals,
    state::PendingState,
    stf::{InvalidTx, StfError},
    store::memory::MemoryStore,
};
use hux_types::consensus::{Block, Hash32, Resource, Transaction};

/// SplitMix64, as `hux-vm`'s suites use: reproducible on every architecture.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A budget no failing program here declares more than, and well within every limit.
const PLENTY: u64 = 100_000;

/// The chain every G4-T4 block builds on: four owners, each with signature resources, and
/// resources under `sig_lock`, `accept`, `reject` and `spin`, all deployed at genesis.
struct Base {
    ledger: Ledger<MemoryStore>,
    owners: Vec<Keypair>,
    /// Every deployed program, by id: the base's four, and any a test deploys.
    programs: BTreeMap<Hash32, Vec<u8>>,
    accept: Vec<u8>,
    sig_lock: Vec<u8>,
    reject: Vec<u8>,
    spin: Vec<u8>,
}

impl Base {
    fn new() -> Self {
        let owners: Vec<Keypair> = (1..=4).map(key).collect();
        let (accept, sig_lock, reject, spin) = (exiting(1), sig_lock(), exiting(7), spinning());
        let programs: BTreeMap<Hash32, Vec<u8>> = [&accept, &sig_lock, &reject, &spin]
            .into_iter()
            .map(|p| (program_id(suite(), p), p.clone()))
            .collect();
        let mut allocations: Vec<Resource> = programs.values().map(|p| code(p.clone())).collect();
        for (o, owner) in owners.iter().enumerate() {
            for n in 0..10 {
                allocations.push(owned(owner, HUX, 100, (o * 100 + n) as u64));
            }
        }
        let mut ledger = Ledger::open(MemoryStore::new(), params());
        ledger.init_genesis(&config(allocations.clone())).unwrap();
        // Block 1: each owner locks three of its resources, under `sig_lock`, `accept` and,
        // for the first owner only, `reject` and `spin`.
        let mut txs = Vec::new();
        for (o, owner) in owners.iter().enumerate() {
            let mut unders = vec![&sig_lock, &accept];
            if o == 0 {
                unders.extend([&reject, &spin]);
            }
            for (n, under) in unders.into_iter().enumerate() {
                let input = allocations[4 + o * 10 + n].clone();
                let locked = locked(under, owner, HUX, 100, 5_000 + (o * 10 + n) as u64);
                txs.push(transfer(&[input], &[owner], vec![locked]));
            }
        }
        extend(&mut ledger, txs);
        Base {
            ledger,
            owners,
            programs,
            accept,
            sig_lock,
            reject,
            spin,
        }
    }

    /// The live resources a transaction may spend: not code, and not under `reject` or `spin`.
    fn spendable(&self) -> Vec<Resource> {
        let (reject, spin) = (
            program_id(suite(), &self.reject),
            program_id(suite(), &self.spin),
        );
        self.ledger
            .store()
            .live_resources()
            .values()
            .filter(|r| !is_code(r) && r.logic_ref != reject && r.logic_ref != spin)
            .cloned()
            .collect()
    }

    /// The live resource under `program`.
    fn under(&self, program: &[u8]) -> Resource {
        let id = program_id(suite(), program);
        self.ledger
            .store()
            .live_resources()
            .values()
            .find(|r| r.logic_ref == id)
            .unwrap()
            .clone()
    }

    fn owner_of(&self, resource: &Resource) -> usize {
        let key = owner_key(resource).expect("every test resource names an owner key");
        self.owners
            .iter()
            .position(|o| *o.public_key() == key)
            .unwrap()
    }

    /// A valid spend of `inputs` into `outputs`, its gas found by a dry run.
    fn spend(&self, inputs: &[Resource], outputs: Vec<Resource>) -> Transaction {
        spend_with(self, &self.programs, inputs, outputs)
    }
}

/// `tx` re-declaring `gas`, re-sealed and re-signed by `signers`: the same spend, the wrong gas.
fn with_gas(tx: &Transaction, signers: &[&Keypair], gas: u64) -> Transaction {
    let mut body = tx.body.clone();
    body.weight.wasm_gas = gas;
    builder::seal_weight(&mut body, &tx.outputs, signers.len()).unwrap();
    builder::sign(body, tx.outputs.clone(), signers, NET).unwrap()
}

/// One G4-T4 case: a block's transactions, generated against a model of the live set.
struct Case {
    txs: Vec<Transaction>,
    /// A wrong `state_root` is declared.
    wrong_root: bool,
    /// Some transaction spends an output an earlier one in the block created.
    chained: bool,
    /// Some transaction spends a resource under a program deployed earlier in the block.
    deployed_and_used: bool,
}

/// Generates case `n`: 2–8 transactions, honest ones chained through a model of what is live.
/// Every odd case also holds one fault, at a random position, its kind cycling through the nine
/// so that each occurs; transactions after it are generated as usual and computed by the
/// parallel phase, though the block never reaches them.
fn generate(base: &Base, rng: &mut Rng, n: u64) -> Case {
    let mut live = base.spendable();
    let mut spent: Vec<Resource> = Vec::new();
    let mut created_here: Vec<Hash32> = Vec::new();
    let mut deployed_here: Vec<Hash32> = Vec::new();
    let mut programs = base.programs.clone();
    let mut nonce = 100_000 + n * 1_000;
    let mut fresh = || {
        nonce += 1;
        nonce
    };
    let mut case = Case {
        txs: Vec::new(),
        wrong_root: false,
        chained: false,
        deployed_and_used: false,
    };
    let len = 2 + rng.below(7);
    let fault_at = (n % 2 == 1).then(|| rng.below(len));
    for position in 0..len {
        if Some(position) == fault_at {
            let fault = (n / 2 % 9) as usize;
            let owner = &base.owners[rng.below(base.owners.len())];
            match fault {
                // Double spend: something already spent in this block.
                0 if !spent.is_empty() => {
                    let input = spent[rng.below(spent.len())].clone();
                    let out = owned(owner, HUX, input.quantity, fresh());
                    case.txs
                        .push(spend_with(base, &programs, &[input], vec![out]));
                }
                // Two inputs of one key, the second witness by another key.
                1 => {
                    let o = rng.below(base.owners.len());
                    let mine: Vec<Resource> = live
                        .iter()
                        .filter(|r| r.logic_ref == signature_logic() && base.owner_of(r) == o)
                        .take(2)
                        .cloned()
                        .collect();
                    if mine.len() == 2 {
                        let other = &base.owners[(o + 1) % base.owners.len()];
                        let total = mine[0].quantity + mine[1].quantity;
                        let tx = builder::build(
                            &params(),
                            suite(),
                            &[
                                Spend {
                                    resource: mine[0].clone(),
                                    unlock: Unlock::Signature { witness: 0 },
                                },
                                Spend {
                                    resource: mine[1].clone(),
                                    unlock: Unlock::Signature { witness: 1 },
                                },
                            ],
                            vec![owned(owner, HUX, total, fresh())],
                            &[&base.owners[o], other],
                        )
                        .unwrap();
                        case.txs.push(tx);
                    }
                }
                // A program that rejects.
                2 => {
                    let input = base.under(&base.reject);
                    case.txs.push(assemble(
                        &[input],
                        vec![program_proof(vec![])],
                        vec![owned(owner, HUX, 100, fresh())],
                        &[],
                        PLENTY,
                    ));
                }
                // Gas one short, or one over, on an honest program spend.
                3 | 4 => {
                    let lock = program_id(suite(), &base.sig_lock);
                    if let Some(input) = live.iter().find(|r| r.logic_ref == lock).cloned() {
                        let signer = &base.owners[base.owner_of(&input)];
                        let honest = spend_with(
                            base,
                            &programs,
                            std::slice::from_ref(&input),
                            vec![owned(owner, HUX, input.quantity, fresh())],
                        );
                        let gas = honest.body.weight.wasm_gas;
                        let gas = if fault == 3 { gas - 1 } else { gas + 1 };
                        case.txs.push(with_gas(&honest, &[signer], gas));
                    }
                }
                // A program that never halts, on gas within the limit, or far beyond it.
                5 | 6 => {
                    let gas = if fault == 5 { PLENTY } else { 1 << 62 };
                    case.txs.push(assemble(
                        &[base.under(&base.spin)],
                        vec![program_proof(vec![])],
                        vec![owned(owner, HUX, 100, fresh())],
                        &[],
                        gas,
                    ));
                }
                // A spend of an output a later transaction of the block creates.
                7 => {
                    let i = rng.below(live.len());
                    let input = live.remove(i);
                    let holder = &base.owners[base.owner_of(&input)];
                    let ahead = owned(holder, HUX, input.quantity, fresh());
                    let early = transfer(
                        std::slice::from_ref(&ahead),
                        &[holder],
                        vec![owned(owner, HUX, input.quantity, fresh())],
                    );
                    let creator = spend_with(base, &programs, &[input.clone()], vec![ahead]);
                    case.txs.push(early);
                    case.txs.push(creator);
                    spent.push(input);
                }
                // An input that exists nowhere.
                _ => {
                    let ghost = owned(owner, HUX, 100, fresh());
                    case.txs.push(transfer(
                        &[ghost],
                        &[owner],
                        vec![owned(owner, HUX, 100, fresh())],
                    ));
                }
            }
            continue;
        }

        // Honest: a transfer of 1–2 inputs, or a deploy that also moves one input.
        if live.is_empty() {
            break;
        }
        let deploy = rng.below(3) == 0 && deployed_here.len() < 2;
        let take = if deploy {
            1
        } else {
            1 + rng.below(2).min(live.len() - 1)
        };
        let mut inputs = Vec::new();
        for _ in 0..take {
            inputs.push(live.remove(rng.below(live.len())));
        }
        if inputs
            .iter()
            .any(|r| created_here.contains(&r.commitment().0))
        {
            case.chained = true;
        }
        if inputs.iter().any(|r| deployed_here.contains(&r.logic_ref)) {
            case.deployed_and_used = true;
        }
        let total: u128 = inputs.iter().map(|r| r.quantity).sum();
        let mut outputs = Vec::new();
        if deploy {
            let program = program_of(4, (n * 8 + position as u64) as u8);
            let id = program_id(suite(), &program);
            programs.insert(id, program.clone());
            outputs.push(code(program));
            outputs.push(owned(owner_for(base, &inputs[0]), HUX, total, fresh()));
            deployed_here.push(id);
        } else {
            let parts = 1 + rng.below(2).min(total as usize - 1);
            let mut left = total;
            for part in (1..=parts).rev() {
                let share = if part == 1 { left } else { 1 + left / 2 };
                left -= share;
                let holder = &base.owners[rng.below(base.owners.len())];
                let resource = owned(holder, HUX, share, fresh());
                // A third each under signature logic, `sig_lock`, and `accept` or a program
                // this block deployed.
                let logic_ref = match rng.below(3) {
                    0 => resource.logic_ref,
                    1 => program_id(suite(), &base.sig_lock),
                    _ if !deployed_here.is_empty() => deployed_here[rng.below(deployed_here.len())],
                    _ => program_id(suite(), &base.accept),
                };
                outputs.push(Resource {
                    logic_ref,
                    ..resource
                });
            }
        }
        let tx = spend_with(base, &programs, &inputs, outputs.clone());
        for output in outputs.into_iter().filter(|o| !is_code(o)) {
            created_here.push(output.commitment().0);
            live.push(output);
        }
        spent.extend(inputs);
        case.txs.push(tx);
    }
    case.wrong_root = fault_at.is_none() && rng.below(8) == 0;
    case
}

/// The owner of `resource`.
fn owner_for<'a>(base: &'a Base, resource: &Resource) -> &'a Keypair {
    &base.owners[base.owner_of(resource)]
}

/// [`Base::spend`] with `programs` as the program table: the base's, and this block's deploys.
fn spend_with(
    base: &Base,
    programs: &BTreeMap<Hash32, Vec<u8>>,
    inputs: &[Resource],
    outputs: Vec<Resource>,
) -> Transaction {
    let lock = program_id(suite(), &base.sig_lock);
    let mut signing: Vec<usize> = Vec::new();
    let mut witness = |owner: usize| {
        signing.iter().position(|&s| s == owner).unwrap_or_else(|| {
            signing.push(owner);
            signing.len() - 1
        })
    };
    let spends: Vec<Spend<'_>> = inputs
        .iter()
        .map(|input| {
            let owner = base.owner_of(input);
            if input.logic_ref == signature_logic() {
                by_signature(input, witness(owner) as u16)
            } else if input.logic_ref == lock {
                by_program(input, &base.sig_lock, witness_arg(witness(owner) as u64))
            } else {
                by_program(input, &programs[&input.logic_ref], vec![])
            }
        })
        .collect();
    let signers: Vec<&Keypair> = signing.iter().map(|&o| &base.owners[o]).collect();
    build(&spends, outputs, &signers)
}

/// The block `case` makes on `ledger`'s tip under `proposal`: its header from an empty
/// proposal, its body and `tx_root`, and the `state_root` sequential application reaches if
/// every transaction is valid (and, with `wrong_root`, one bit off it). One proposal for every
/// block: its QC's ML-DSA signature is randomized, so two calls would make two headers.
fn block_of(ledger: &Ledger<MemoryStore>, case: &Case, proposal: &Proposal) -> Block {
    let mut block = ledger.propose(vec![], proposal.clone()).unwrap();
    block.body = case.txs.clone();
    block.header.tx_root = block.compute_tx_root();
    let mut pending = PendingState::open(ledger.store()).unwrap();
    if case
        .txs
        .iter()
        .all(|tx| pending.apply(&params(), tx).is_ok())
    {
        block.header.state_root = pending.state_root().unwrap();
        if case.wrong_root {
            block.header.state_root[0] ^= 1;
        }
    }
    block
}

/// The variant of a block's verdict, for the tally.
fn verdict_name(result: &Result<hux_state::store::StateChanges, BlockError>) -> String {
    match result {
        Ok(_) => "valid".into(),
        Err(BlockError::Invalid(InvalidBlock::Transaction { error, .. })) => format!("{error:?}")
            .split([' ', '{', '('])
            .next()
            .unwrap()
            .to_string(),
        Err(other) => format!("{other:?}")
            .split([' ', '{', '('])
            .nth(1)
            .unwrap_or("?")
            .to_string(),
    }
}

/// **G4-T4 — parallel ≡ sequential.** Seeded blocks, each checked sequentially once (the
/// oracle), then in parallel at every worker count, 15 times over. Equality is of the whole
/// result: the changes, block included, or the error and the index it names.
#[test]
fn g4_t4_parallel_validation_is_sequential_validation() {
    let base = Base::new();
    let mut rng = Rng(0x0067_4734_0000_0001);
    let cases: Vec<Case> = (0..48).map(|n| generate(&base, &mut rng, n)).collect();
    let tip = base.ledger.tip().unwrap().unwrap();
    let proposal = proposal(&tip);
    let blocks: Vec<Block> = cases
        .iter()
        .map(|c| block_of(&base.ledger, c, &proposal))
        .collect();
    let oracles: Vec<_> = blocks
        .iter()
        .map(|b| base.ledger.check_block_sequential(b))
        .collect();

    let mut workers = vec![1, 2, 4, 8, default_workers()];
    workers.dedup();
    for round in 0..15 {
        for (n, (block, oracle)) in blocks.iter().zip(&oracles).enumerate() {
            for &w in &workers {
                let (result, validation) = base.ledger.check_block_on(block, w);
                assert_eq!(&result, oracle, "case {n}, {w} workers, round {round}");
                assert_eq!(validation.workers, w);
                assert_eq!(
                    validation.inline, 0,
                    "case {n}, {w} workers, round {round}: a check the memo should have answered"
                );
            }
        }
    }

    // A proposal is validated in parallel too: it must equal sequential application of the same
    // transactions, the same block or the same first error. (A proposal checks no header, so
    // it is held to its transactions alone, not to `check_block`'s verdict on the header.)
    for (n, case) in cases.iter().enumerate() {
        let mut pending = PendingState::open(base.ledger.store()).unwrap();
        let sequential = case.txs.iter().enumerate().find_map(|(index, tx)| {
            pending.apply(&params(), tx).err().map(|error| match error {
                StfError::Invalid(error) => {
                    BlockError::Invalid(InvalidBlock::Transaction { index, error })
                }
                StfError::Store(error) => BlockError::Store(error),
            })
        });
        match (
            base.ledger.propose(case.txs.clone(), proposal.clone()),
            sequential,
        ) {
            (Ok(block), None) => {
                assert_eq!(
                    block.header.state_root,
                    pending.state_root().unwrap(),
                    "case {n}"
                );
                if !case.wrong_root {
                    assert_eq!(block, blocks[n], "case {n}");
                }
            }
            (Err(error), Some(want)) => assert_eq!(error, want, "case {n}"),
            (got, want) => panic!("case {n}: proposal {got:?}, sequential {want:?}"),
        }
    }

    // Not vacuous: every shape occurred, and every fault was the one reported somewhere.
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    for oracle in &oracles {
        *tally.entry(verdict_name(oracle)).or_default() += 1;
    }
    let valid_with = |f: fn(&Case) -> bool| {
        cases
            .iter()
            .zip(&oracles)
            .filter(|(c, o)| o.is_ok() && f(c))
            .count()
    };
    let (chained, deployed) = (
        valid_with(|c| c.chained),
        valid_with(|c| c.deployed_and_used),
    );
    eprintln!(
        "G4-T4: {} blocks × {:?} workers × 15 rounds; outcomes {tally:?}; valid with chained spends \
         {chained}, with a program deployed and used {deployed}",
        blocks.len(),
        workers
    );
    for want in [
        "valid",
        "InputNotLive",
        "BadWitness",
        "ProgramRejected",
        "OutOfGas",
        "GasMismatch",
        "OverLimit",
        "StateRootMismatch",
    ] {
        assert!(tally.contains_key(want), "no case ended {want}: {tally:?}");
    }
    assert!(tally["valid"] >= 10, "{tally:?}");
    assert!(
        chained >= 5 && deployed >= 1,
        "{chained} chained, {deployed} deployed and used"
    );
}

/// Bounded work: nothing computes a program for a transaction that fails check 5. A spinning
/// program declared at 2⁶² gas would otherwise run for years; refused, it costs nothing.
#[test]
fn a_transaction_over_the_gas_limit_is_never_run() {
    let base = Base::new();
    let spinning = assemble(
        &[base.under(&base.spin)],
        vec![program_proof(vec![])],
        vec![owned(&base.owners[0], HUX, 100, 900)],
        &[],
        1 << 62,
    );
    let tip = base.ledger.tip().unwrap().unwrap();
    let start = Instant::now();
    assert_eq!(
        base.ledger
            .propose(vec![spinning.clone()], proposal(&tip))
            .unwrap_err(),
        BlockError::Invalid(InvalidBlock::Transaction {
            index: 0,
            error: InvalidTx::OverLimit(hux_state::stf::Dimension::WasmGas),
        })
    );
    let mut block = base.ledger.propose(vec![], proposal(&tip)).unwrap();
    block.body = vec![spinning];
    block.header.tx_root = block.compute_tx_root();
    for workers in [1, 4] {
        let (result, _) = base.ledger.check_block_on(&block, workers);
        assert_eq!(
            result.unwrap_err(),
            BlockError::Invalid(InvalidBlock::OverLimit(hux_state::stf::Dimension::WasmGas))
        );
    }
    assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
}

#[test]
fn the_worker_cap_changes_the_threads_never_the_result() {
    let mut base = Base::new();
    let inputs = base.spendable();
    let tx = base.spend(&inputs[..2], vec![owned(&base.owners[1], HUX, 200, 901)]);
    let tip = base.ledger.tip().unwrap().unwrap();
    let block = base.ledger.propose(vec![tx], proposal(&tip)).unwrap();
    let oracle = base.ledger.check_block_sequential(&block).unwrap();
    for cap in [Some(1), Some(3), None] {
        base.ledger.set_max_workers(cap);
        let workers = base.ledger.workers();
        assert!(workers >= 1 && workers <= cap.unwrap_or(usize::MAX));
        assert_eq!(base.ledger.check_block(&block).unwrap(), oracle);
    }
    base.ledger.set_max_workers(Some(0));
    assert_eq!(base.ledger.workers(), 1, "a cap of 0 means one worker");
}

/// The inline count measures, it does not guess. Apply given an empty memo computes every check
/// itself and counts each one: here two (witness, key) pairs (two inputs of one owner share a
/// witness, so share one check) and one program run. Given the memo Compute made, it computes
/// none. The state reached is the same either way, and the same as with no memo at all.
#[test]
fn apply_counts_every_check_the_memo_did_not_answer() {
    let base = Base::new();
    let base = &base;
    let signed_by = |owner: usize| {
        base.spendable()
            .into_iter()
            .filter(move |r| r.logic_ref == signature_logic() && base.owner_of(r) == owner)
    };
    let mut inputs: Vec<Resource> = signed_by(0).take(2).collect();
    inputs.extend(signed_by(1).take(1));
    inputs.push(base.under(&base.sig_lock));
    let tx = base.spend(&inputs, vec![owned(&base.owners[2], HUX, 400, 902)]);
    let store = base.ledger.store();

    let mut without = PendingState::open(store).unwrap();
    without.apply(&params(), &tx).unwrap();

    let empty = TxMemo::empty(0);
    let mut inline = PendingState::open(store).unwrap();
    inline.apply_with(&params(), &tx, Some(&empty)).unwrap();
    assert_eq!(
        empty.inline(),
        3,
        "two signature pairs and one program run, each computed by Apply"
    );
    assert_eq!(inline.state_root().unwrap(), without.state_root().unwrap());

    let resolved = resolve(
        &PendingState::open(store).unwrap(),
        std::slice::from_ref(&tx),
    )
    .unwrap();
    let memo = compute(&params(), &tx, &resolved[0], 0);
    let mut memoised = PendingState::open(store).unwrap();
    memoised.apply_with(&params(), &tx, Some(&memo)).unwrap();
    assert_eq!(memo.inline(), 0, "Compute answered every check");
    assert_eq!(
        memoised.state_root().unwrap(),
        without.state_root().unwrap()
    );
}

/// **G4-T5 — measured speedup, reported, and ≥ 1.0×.** A block at the weight limits: one-input,
/// two-output ML-DSA transfers, every tenth a spend through `sig_lock` (a program that verifies
/// an ML-DSA witness). Each validation is timed three times, best kept, sequential and parallel
/// interleaved. Full-size in release (G4 · S10's gate runs it so); a sixteenth in debug, where
/// building the block alone would take minutes.
#[test]
fn g4_t5_parallel_validation_is_at_least_as_fast() {
    let scale: u128 = if cfg!(debug_assertions) { 16 } else { 1 };
    let owners: Vec<Keypair> = (0..32).map(|i| key(100 + i)).collect();
    let lock = sig_lock();
    let limits = params().block_limits;
    // Enough of everything: one resource per possible transfer, and program inputs to lock.
    let budget = 4_000 / scale as usize;
    let mut allocations = vec![code(lock.clone())];
    allocations.extend((0..budget).map(|i| owned(&owners[i % 32], HUX, 10, i as u64)));
    let funds: Vec<Resource> = (0..32)
        .map(|o| owned(&owners[o], GOLD, 1_000_000, 50_000 + o as u64))
        .collect();
    allocations.extend(funds.iter().cloned());
    let mut ledger = Ledger::open(MemoryStore::new(), params());
    ledger.init_genesis(&config(allocations.clone())).unwrap();
    // Block 1: each owner locks 16 GOLD resources under `sig_lock`.
    let locked_for = |o: usize| -> Vec<Resource> {
        (0..16)
            .map(|k| {
                locked(
                    &lock,
                    &owners[o],
                    GOLD,
                    if k == 15 { 1_000_000 - 15 } else { 1 },
                    60_000 + (o * 16 + k) as u64,
                )
            })
            .collect()
    };
    let lock_txs: Vec<Transaction> = (0..32)
        .map(|o| transfer(&[funds[o].clone()], &[&owners[o]], locked_for(o)))
        .collect();
    extend(&mut ledger, lock_txs);
    let mut program_inputs: Vec<Resource> =
        (0..32).flat_map(|o| locked_for(o)[..15].to_vec()).collect();

    // Fill one block to its scalar limit (a sixteenth in debug).
    let cap = limits.scalar / scale;
    let coefficients = params().coefficients;
    let (mut txs, mut totals, mut programs) = (Vec::new(), WeightTotals::default(), 0);
    for i in 0..budget {
        let tx = if i % 10 == 9 && !program_inputs.is_empty() {
            let input = program_inputs.pop().unwrap();
            let o = owners
                .iter()
                .position(|k| Some(k.public_key().clone()) == owner_key(&input))
                .unwrap();
            programs += 1;
            build(
                &[by_program(&input, &lock, witness_arg(0))],
                vec![owned(
                    &owners[(o + 1) % 32],
                    GOLD,
                    input.quantity,
                    70_000 + i as u64,
                )],
                &[&owners[o]],
            )
        } else {
            let input = allocations[1 + i].clone();
            let o = i % 32;
            transfer(
                &[input],
                &[&owners[o]],
                vec![
                    owned(&owners[(o + 1) % 32], HUX, 6, 80_000 + 2 * i as u64),
                    owned(&owners[o], HUX, 4, 80_001 + 2 * i as u64),
                ],
            )
        };
        let next = totals.checked_add(&tx.body.weight).unwrap();
        if coefficients.scalar(&next) > cap
            || next.wasm_gas > limits.wasm_gas
            || next.bytes > limits.bytes
            || next.inputs > limits.inputs
        {
            break;
        }
        totals = next;
        txs.push(tx);
    }
    let tip = ledger.tip().unwrap().unwrap();
    let block = ledger.propose(txs, proposal(&tip)).unwrap();

    let workers = ledger.workers();
    let time = |f: &dyn Fn()| {
        let start = Instant::now();
        f();
        start.elapsed()
    };
    let (mut sequential, mut parallel) = (std::time::Duration::MAX, std::time::Duration::MAX);
    let oracle = ledger.check_block_sequential(&block).unwrap();
    for _ in 0..3 {
        sequential = sequential.min(time(&|| {
            ledger.check_block_sequential(&block).unwrap();
        }));
        parallel = parallel.min(time(&|| {
            assert_eq!(ledger.check_block(&block).unwrap(), oracle);
        }));
    }
    let speedup = sequential.as_secs_f64() / parallel.as_secs_f64();
    // Where the parallel run's time goes: resolve, apply, trees and diff run on one thread,
    // compute on all. Apply is each transaction's remaining checks and table updates; trees is
    // the sparse Merkle sets catching up, one batch per set (S9a), when the state root is asked
    // for; diff is the exact changes to commit. These one-thread phases bound the speedup, and
    // are reported so the bound is visible, not guessed.
    let phase = |f: &mut dyn FnMut()| {
        let start = Instant::now();
        f();
        start.elapsed()
    };
    let base_state = PendingState::open(ledger.store()).unwrap();
    let mut resolved = Vec::new();
    let resolve = phase(&mut || {
        resolved = hux_state::parallel::resolve(&base_state, &block.body).unwrap();
    });
    let mut memos = Vec::new();
    let compute = phase(&mut || {
        memos = hux_state::parallel::compute_all(&params(), &block.body, &resolved, workers);
    });
    let mut pending = PendingState::open(ledger.store()).unwrap();
    let apply = phase(&mut || {
        for (tx, memo) in block.body.iter().zip(&memos) {
            pending.apply_with(&params(), tx, Some(memo)).unwrap();
        }
    });
    let mut root = [0; 32];
    let trees = phase(&mut || root = pending.state_root().unwrap());
    assert_eq!(root, block.header.state_root);
    let mut pending = Some(pending);
    let diff = phase(&mut || drop(pending.take().unwrap().into_changes().unwrap()));
    assert_eq!(memos.iter().map(|m| m.inline()).sum::<usize>(), 0);
    eprintln!(
        "G4-T5: {} transactions ({programs} program spends; scalar {} of {} limit{}), {workers} \
         workers on {}: sequential {sequential:.2?}, parallel {parallel:.2?}, speedup {speedup:.2}× \
         (parallel phases: resolve {resolve:.2?}, compute {compute:.2?}, apply {apply:.2?}, trees \
         {trees:.2?}, diff {diff:.2?})",
        block.body.len(),
        coefficients.scalar(&totals),
        limits.scalar,
        if scale > 1 {
            ", debug: a sixteenth"
        } else {
            ""
        },
        std::env::consts::ARCH,
    );
    assert!(programs > 0);
    assert!(
        speedup >= 1.0,
        "parallel validation was slower: {speedup:.2}×"
    );
}
