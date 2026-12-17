//! The parallel validation target (G4 · S10): blocks in orders nobody wrote, checked in parallel
//! and sequentially.
//!
//! Parallel validation (plan D18) must give exactly the sequential result: the same changes and
//! `state_root`, or the same first error at the same index. G4-T4 checks that on 48 seeded
//! blocks. This target checks it on blocks the fuzzer assembles from the same transactions, so
//! that every combination of their shapes can meet: chained spends cut apart or reordered (a
//! forward reference), a transaction repeated (a double spend), a deploy and its use swapped,
//! faults and honest spends interleaved.
//!
//! Signing is slow and randomized, so nothing is signed while fuzzing. The world (G4-T4's chain,
//! and the transactions of its 48 cases, signed once) is built on the first input and reused.
//!
//! # The input
//!
//! `[flags] [case, item]*`:
//!
//! - `flags`: bit 0 declares a wrong `state_root`, and the rest pick the worker count, 1 to 8;
//! - each pair names a G4-T4 case (modulo 48) and either the whole case in order (`0xFF`) or
//!   one of its transactions (modulo its length).
//!
//! The body is cut at [`MAX_TXS`] transactions. Even cases hold no fault, so a seed of one even
//! case, whole, is a valid block: the fuzzer starts on the path where everything is applied.

use std::sync::OnceLock;

use hux_state::{
    ledger::{BlockError, InvalidBlock, Proposal},
    state::PendingState,
    stf::StfError,
};
use hux_types::consensus::Transaction;

use crate::{
    canary,
    state_fixtures::{
        blocks::{Base, Case, Rng, block_of, generate},
        params, proposal,
    },
};

/// The most transactions a fuzzed block holds: each costs signature verifications, three
/// validations an input, and a fuzz run is worth more inputs than larger blocks.
pub const MAX_TXS: usize = 16;

/// G4-T4's chain, its cases' transactions and one proposal: built once.
struct World {
    base: Base,
    cases: Vec<Vec<Transaction>>,
    proposal: Proposal,
}

fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        let base = Base::new();
        // G4-T4's seed, so the pool is G4-T4's own blocks.
        let mut rng = Rng(0x0067_4734_0000_0001);
        let cases = (0..48).map(|n| generate(&base, &mut rng, n).txs).collect();
        let tip = base.ledger.tip().unwrap().unwrap();
        // One proposal for every block: its QC's signature is randomized.
        let proposal = proposal(&tip);
        World {
            base,
            cases,
            proposal,
        }
    })
}

/// **`parallel_block`**: the block `data` describes (see the [module docs](self)), validated by
/// [`hux_state::ledger::Ledger::check_block_on`] and by `check_block_sequential`, and proposed.
///
/// # Panics
///
/// (A panic is the finding.) If either validation panics; if their results differ; if the
/// parallel run used other than the workers asked for, or computed inline a check its memo
/// should have answered; or if a proposal of the same transactions differs from their sequential
/// application. With the `canary` feature, when a block is valid.
pub fn block(data: &[u8]) {
    let Some((&flags, items)) = data.split_first() else {
        return;
    };
    let world = world();
    let mut txs = Vec::new();
    for &[case, item] in items.as_chunks::<2>().0 {
        let case = &world.cases[usize::from(case) % world.cases.len()];
        if case.is_empty() {
            continue;
        }
        match item {
            0xFF => txs.extend(case.iter().cloned()),
            at => txs.push(case[usize::from(at) % case.len()].clone()),
        }
    }
    txs.truncate(MAX_TXS);
    if txs.is_empty() {
        return;
    }
    let workers = 1 + usize::from(flags >> 1) % 8;
    let case = Case {
        txs,
        wrong_root: flags & 1 == 1,
        chained: false,
        deployed_and_used: false,
    };
    let ledger = &world.base.ledger;
    let block = block_of(ledger, &case, &world.proposal);

    let oracle = ledger.check_block_sequential(&block);
    let (result, validation) = ledger.check_block_on(&block, workers);
    assert_eq!(
        result, oracle,
        "{workers} workers: parallel and sequential differ"
    );
    assert_eq!(validation.workers, workers);
    assert_eq!(
        validation.inline, 0,
        "{workers} workers: Apply computed a check the memo should have answered"
    );

    // A proposal is held to sequential application of its own transactions (it checks no
    // header), as G4-T4 holds it.
    let mut pending = PendingState::open(ledger.store()).unwrap();
    let sequential = case.txs.iter().enumerate().find_map(|(index, tx)| {
        pending.apply(&params(), tx).err().map(|error| match error {
            StfError::Invalid(error) => {
                BlockError::Invalid(InvalidBlock::Transaction { index, error })
            }
            StfError::Store(error) => BlockError::Store(error),
        })
    });
    match (
        ledger.propose(case.txs.clone(), world.proposal.clone()),
        sequential,
    ) {
        (Ok(proposed), None) => {
            assert_eq!(proposed.header.state_root, pending.state_root().unwrap());
            if !case.wrong_root {
                assert_eq!(
                    proposed, block,
                    "a proposal is not the block applied sequentially"
                );
            }
        }
        (Err(error), Some(want)) => assert_eq!(error, want, "a proposal's first error"),
        (got, want) => panic!("proposal {got:?}, sequential application {want:?}"),
    }

    if oracle.is_ok() {
        canary("parallel_block:valid");
    }
}
