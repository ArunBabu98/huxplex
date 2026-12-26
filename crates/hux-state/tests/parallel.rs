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

use common::{blocks::*, *};
use hux_crypto::signature::Keypair;
use hux_state::{
    ledger::{BlockError, InvalidBlock, Ledger},
    logic::{owner_key, signature_logic},
    parallel::{TxMemo, compute, default_workers, resolve},
    params::WeightTotals,
    state::PendingState,
    stf::{InvalidTx, StfError},
    store::memory::MemoryStore,
};
use hux_types::consensus::{Block, Resource, Transaction};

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

/// G6 · S9 (plan D31): every witness verification a check makes is counted and timed, by
/// Compute or inline, through `check_block_on` and `apply_block_on` alike, and a refused block
/// reports the verifications Compute made for transactions Apply never reached. A program that
/// verifies a signature inside HuxVM is a program run, not a witness verification.
#[test]
fn validation_counts_and_times_every_witness_verification() {
    let mut base = Base::new();
    let signed_by = |base: &Base, owner: usize| -> Vec<Resource> {
        base.spendable()
            .into_iter()
            .filter(|r| r.logic_ref == signature_logic() && base.owner_of(r) == owner)
            .collect()
    };
    // Two inputs of owner 0 share a witness, one of owner 1 has its own, and one is under
    // `sig_lock`: two witness verifications.
    let mut inputs: Vec<Resource> = signed_by(&base, 0).into_iter().take(2).collect();
    inputs.extend(signed_by(&base, 1).into_iter().take(1));
    inputs.push(base.under(&base.sig_lock));
    let tx = base.spend(&inputs, vec![owned(&base.owners[2], HUX, 400, 903)]);

    let empty = TxMemo::empty(0);
    let mut inline = PendingState::open(base.ledger.store()).unwrap();
    inline.apply_with(&params(), &tx, Some(&empty)).unwrap();
    assert_eq!(empty.verified(), 2, "inline, by Apply");
    let resolved = resolve(
        &PendingState::open(base.ledger.store()).unwrap(),
        std::slice::from_ref(&tx),
    )
    .unwrap();
    let memo = compute(&params(), &tx, &resolved[0], 0);
    assert_eq!(memo.verified(), 2, "by Compute");
    assert!(memo.verify_time() > std::time::Duration::ZERO);

    let tip = base.ledger.tip().unwrap().unwrap();
    let block = base.ledger.propose(vec![tx], proposal(&tip)).unwrap();
    for workers in [1, 4] {
        let (result, validation) = base.ledger.check_block_on(&block, workers);
        result.unwrap();
        assert_eq!(validation.signatures, 2, "{workers} workers");
        assert!(validation.verify_time > std::time::Duration::ZERO);
    }
    let (applied, validation) = base.ledger.apply_block_on(&block, 2);
    applied.unwrap();
    assert_eq!(
        validation.signatures, 2,
        "applying checks again, and counts again"
    );
    assert_eq!(base.ledger.tip().unwrap().unwrap().id(), block.id());

    // Refused at its first transaction, a witness by the wrong key: Compute verified both.
    let good = base.spend(
        &signed_by(&base, 3)[..1],
        vec![owned(&base.owners[3], HUX, 100, 904)],
    );
    let victim = signed_by(&base, 2)[..1].to_vec();
    let spend = base.spend(&victim, vec![owned(&base.owners[2], HUX, 100, 905)]);
    let forged = hux_state::builder::sign(
        spend.body.clone(),
        spend.outputs.clone(),
        &[&base.owners[1]],
        NET,
    )
    .unwrap();
    let tip = base.ledger.tip().unwrap().unwrap();
    let mut refused = base.ledger.propose(vec![good], proposal(&tip)).unwrap();
    refused.body.insert(0, forged);
    refused.header.tx_root = refused.compute_tx_root();
    let (result, validation) = base.ledger.check_block_on(&refused, 2);
    assert!(
        matches!(result, Err(BlockError::Invalid(_))),
        "the forged witness refuses the block: {result:?}"
    );
    assert_eq!(
        validation.signatures, 2,
        "the later transaction's verification is reported"
    );
}

/// **G4-T5 — measured speedup, reported, and ≥ 1.0× in release.** A block at the weight limits:
/// one-input, two-output ML-DSA transfers, every tenth a spend through `sig_lock` (a program that
/// verifies an ML-DSA witness). Each validation is timed three times, best kept, sequential and
/// parallel interleaved. Full-size in release, where `scripts/g4-gate.sh` runs it on every
/// architecture of the matrix (G4 · S10) and the speedup is **asserted**; a sixteenth in debug,
/// where building the block alone would take minutes, and the speedup is **reported only**.
///
/// Why not assert in debug: since G6 · S4 (plan D23) ML-DSA is optimised in test builds, so a
/// debug run measures little parallelisable work (a sixteenth of the block, cheap signatures)
/// against the parallel path's fixed phases, and a 2-core runner measured 0.89×. Before that, the
/// debug margin (~3×) came mostly from unoptimised signature checks. Release measures the real
/// thing (1.54–1.57× on arm64 at the change).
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
    if !cfg!(debug_assertions) {
        assert!(
            speedup >= 1.0,
            "parallel validation was slower: {speedup:.2}×"
        );
    }
}
