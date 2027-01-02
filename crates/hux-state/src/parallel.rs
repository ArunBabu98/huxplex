//! **Parallel validation**, G4 · S8: resolve, compute, apply
//! ([ADR-0025 §1](../../../../docs/adr/0025-g4-huxvm-foundations.md), G4 plan D1, D18).
//!
//! A block is valid iff applying its transactions one by one, in order, through the STF succeeds.
//! That sequential application is the **only definition**. This module makes it faster without
//! changing it, in three phases:
//!
//! 1. **Resolve** ([`resolve`], sequential, cheap). Map every commitment the block creates to its
//!    output, and resolve every consumed commitment, and every program a program input names, to
//!    its content: from that map, or from the state the block builds on. Liveness is not checked
//!    here; this only finds content. A commitment found nowhere stays unresolved.
//! 2. **Compute** ([`compute`], parallel, pure). One job per transaction: verify each (witness,
//!    key) pair its signature inputs name, and run its programs ([`run_programs`]) on its
//!    declared gas. A job reads only the transaction and resolved content, and writes only its
//!    own result, a [`TxMemo`], placed by the transaction's position. No job touches state.
//! 3. **Apply** (sequential). The STF in block order, unchanged except that checks 10 and 11
//!    consult the transaction's memo first ([`crate::stf::validate_with`]).
//!
//! # Why this is exact
//!
//! A commitment is the hash of a resource, and a program's id is the commitment of its code
//! resource, so a commitment names one content wherever it is found. The block's outputs are
//! keyed by the commitments their transactions create, which a decoded transaction guarantees
//! they open, and the base state is read through the same store Apply reads. Compute evaluates
//! pure functions of (transaction, content). Apply consults a result only at the point the
//! sequential STF would compute it, and only once every earlier check has passed, which
//! establishes that the inputs and programs are live with exactly that content. So the memo
//! holds the values the sequential STF would compute, and Apply **is** the sequential STF: no
//! conflict to detect, nothing to abort. [`crate::ledger::Ledger::check_block_sequential`] stays
//! as the oracle, and G4-T4 holds this module to it.
//!
//! # Bounded work
//!
//! A job does nothing for a transaction that fails check 5, its weight and the per-transaction
//! limits: Apply refuses that transaction before it could use a result. So every job is bounded
//! by the per-transaction limits, gas included, even where nothing checks the block's limits
//! first (a proposal). Otherwise a transaction declaring 2⁶⁴ gas on a program that never halts
//! would stall the validator before Apply refused it. The waste in a block is the jobs of the
//! transactions after its first invalid one, bounded by the block limits.
//!
//! # Placement is checked, not trusted
//!
//! Each memo carries the position it was computed for, and the ledger only gives transaction
//! `i` the memo placed at `i` that says `i`. Anything else is treated as absent: its checks are
//! computed inline and counted ([`Validation::inline`]). A placement bug can therefore cost time,
//! never a verdict, and G4-T4 checks the count is zero.
//!
//! # Threads
//!
//! Workers run under [`std::thread::scope`], with no new dependency, each taking the next
//! transaction from a shared counter. The worker count is a node setting, never consensus: one
//! worker and sixty-four give the same result. A worker that panics is a node bug, re-raised as a
//! panic, never turned into a verdict.

use std::{
    cell::Cell,
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use hux_types::consensus::{Hash32, LogicProof, Resource, ResourceCommitment, Transaction};

use crate::{
    error::StoreError,
    logic::{is_code, owner_key, signature_logic},
    params::{LedgerParams, WeightTotals},
    stf::{ProgramRun, StateView, StfError, check_limits, computed_weight, run_programs},
};

/// What Compute established for one transaction: the results of its expensive checks, for
/// Apply to consult instead of computing them (G4 D18).
#[derive(Debug)]
pub struct TxMemo {
    /// The position in the block this memo was computed for.
    position: usize,
    /// Whether `witnesses[w]` verifies under the key with these bytes, for every (witness, key)
    /// pair the transaction's resolved signature inputs name.
    signatures: BTreeMap<(usize, Vec<u8>), bool>,
    /// The programs' run, if every input and every program it needs resolved.
    programs: Option<Result<ProgramRun, StfError>>,
    /// How many of Apply's expensive checks this memo could not answer, so were computed inline.
    inline: Cell<usize>,
    /// Witness verifications made for this transaction, by Compute or inline, and the time they
    /// took (G6 · S9, plan D31: measured, never consensus).
    verified: Cell<usize>,
    verify_time: Cell<Duration>,
}

impl TxMemo {
    /// A memo with no results, for the transaction at `position`: every check is computed
    /// inline, and counted.
    pub fn empty(position: usize) -> TxMemo {
        TxMemo {
            position,
            signatures: BTreeMap::new(),
            programs: None,
            inline: Cell::new(0),
            verified: Cell::new(0),
            verify_time: Cell::new(Duration::ZERO),
        }
    }

    /// The position in the block this memo was computed for.
    pub fn position(&self) -> usize {
        self.position
    }

    /// Whether witness `witness` verifies under the key `key`, if computed.
    pub(crate) fn signature(&self, witness: usize, key: &[u8]) -> Option<bool> {
        self.signatures.get(&(witness, key.to_vec())).copied()
    }

    /// The programs' run, if computed.
    pub(crate) fn programs(&self) -> Option<&Result<ProgramRun, StfError>> {
        self.programs.as_ref()
    }

    /// Records one check this memo could not answer.
    pub(crate) fn count_inline(&self) {
        self.inline.set(self.inline.get() + 1);
    }

    /// How many checks were computed inline because this memo could not answer them.
    pub fn inline(&self) -> usize {
        self.inline.get()
    }

    /// Records one witness verification and the time it took.
    pub(crate) fn count_verification(&self, took: Duration) {
        self.verified.set(self.verified.get() + 1);
        self.verify_time.set(self.verify_time.get() + took);
    }

    /// Witness verifications made for this transaction, by Compute or inline.
    pub fn verified(&self) -> usize {
        self.verified.get()
    }

    /// The time those verifications took.
    pub fn verify_time(&self) -> Duration {
        self.verify_time.get()
    }
}

/// How a block was validated in parallel: not consensus, for measurement and for the tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Validation {
    /// The workers Compute ran on.
    pub workers: usize,
    /// The expensive checks Apply had to compute itself, because no memo answered them: a
    /// signature verification or a programs' run. Zero when every transaction Apply reached
    /// resolved and was placed correctly, which is every transaction of a block that is valid up
    /// to its first fault.
    pub inline: usize,
    /// The witness verifications this check made, by Compute and inline: one per distinct
    /// (witness, key) pair of every transaction computed (G6 · S9, plan D31).
    pub signatures: usize,
    /// Their time, summed over the workers: CPU time spent verifying, not wall time.
    pub verify_time: Duration,
    /// The whole check's wall time, from the call to its verdict: what validating the block
    /// cost here on `workers` threads, the commit that may follow left out (G7 · S9, plan D11).
    /// A meter, measured with the system clock; nothing decided reads it.
    pub time: Duration,
}

/// One transaction's resolved content (phase 1).
#[derive(Clone, Debug, Default)]
pub struct Resolved {
    /// Each consumed commitment's content, if found.
    inputs: Vec<Option<Resource>>,
    /// Every program a program input names, by id, if every one resolved to code and every input
    /// resolved. Shared between transactions naming the same program.
    programs: Option<BTreeMap<Hash32, Arc<[u8]>>>,
}

/// **Resolve** (phase 1): the content each transaction of `txs` consumes and runs, from the
/// block's own outputs or from `base`, the state the block builds on. Sequential, and reads the
/// store once per distinct commitment; a store error is returned as itself.
///
/// The first transaction to create a commitment provides its content, as in sequential
/// application (a second creation is refused there, and is the same content anyway).
pub fn resolve(base: &dyn StateView, txs: &[Transaction]) -> Result<Vec<Resolved>, StoreError> {
    let mut created: BTreeMap<ResourceCommitment, &Resource> = BTreeMap::new();
    for tx in txs {
        for (commitment, output) in tx.body.created.iter().zip(&tx.outputs) {
            created.entry(*commitment).or_insert(output);
        }
    }
    let mut found: BTreeMap<ResourceCommitment, Option<Resource>> = BTreeMap::new();
    let mut lookup = |commitment: &ResourceCommitment| -> Result<Option<Resource>, StoreError> {
        if let Some(output) = created.get(commitment) {
            return Ok(Some((*output).clone()));
        }
        if let Some(resource) = found.get(commitment) {
            return Ok(resource.clone());
        }
        let resource = base.live_resource(commitment)?;
        found.insert(*commitment, resource.clone());
        Ok(resource)
    };
    let mut programs: BTreeMap<Hash32, Option<Arc<[u8]>>> = BTreeMap::new();
    let mut resolved = Vec::with_capacity(txs.len());
    for tx in txs {
        let inputs = tx
            .body
            .consumed
            .iter()
            .map(&mut lookup)
            .collect::<Result<Vec<_>, _>>()?;
        let mut needed: Option<BTreeMap<Hash32, Arc<[u8]>>> = Some(BTreeMap::new());
        for (input, proof) in inputs.iter().zip(&tx.body.proofs) {
            if !matches!(proof, LogicProof::Program { .. }) {
                continue;
            }
            let Some(input) = input else {
                needed = None;
                break;
            };
            let id = input.logic_ref;
            let program = match programs.get(&id) {
                Some(program) => program.clone(),
                None => {
                    let program = lookup(&ResourceCommitment(id))?
                        .filter(is_code)
                        .map(|code| Arc::<[u8]>::from(code.data));
                    programs.insert(id, program.clone());
                    program
                }
            };
            match (program, needed.as_mut()) {
                (Some(program), Some(needed)) => {
                    needed.insert(id, program);
                }
                _ => {
                    needed = None;
                    break;
                }
            }
        }
        let all_inputs = inputs.iter().all(Option::is_some);
        resolved.push(Resolved {
            inputs,
            programs: needed.filter(|_| all_inputs),
        });
    }
    Ok(resolved)
}

/// **Compute** (phase 2) for the transaction at `position`: a pure function of the parameters,
/// the transaction and its resolved content.
///
/// Nothing is computed for a transaction that fails check 5 (its suite, shape, declared weight
/// or the per-transaction limits): Apply refuses it before it could use a result, and this keeps
/// every job within the per-transaction limits. Otherwise: each (witness, key) pair a resolved
/// signature input names, as check 6 would accept it, is verified once; and if everything
/// resolved, the programs run on the declared gas, exactly as check 11 runs them.
pub fn compute(
    params: &LedgerParams,
    tx: &Transaction,
    resolved: &Resolved,
    position: usize,
) -> TxMemo {
    let mut memo = TxMemo::empty(position);
    let body = &tx.body;
    let Ok(scheme) = body.suite.signature_scheme() else {
        return memo;
    };
    let inputs = body.consumed.len();
    if body.nullifiers.len() != inputs || body.proofs.len() != inputs {
        return memo;
    }
    match computed_weight(tx) {
        Ok(weight)
            if weight == body.weight
                && check_limits(params, &params.tx_limits, &WeightTotals::from(weight)).is_ok() => {
        }
        _ => return memo,
    }

    for (resource, proof) in resolved.inputs.iter().zip(&body.proofs) {
        let (Some(resource), LogicProof::Signature { witness }) = (resource, proof) else {
            continue;
        };
        let witness = usize::from(*witness);
        if resource.logic_ref != signature_logic() || witness >= tx.witnesses.len() {
            continue;
        }
        let Some(owner) = owner_key(resource).filter(|key| key.scheme == scheme) else {
            continue;
        };
        // One verification per distinct (witness, key) pair: two inputs of one owner signed by
        // the same witness share it, exactly as they share one check in the sequential path.
        let key = (witness, owner.bytes.clone());
        if !memo.signatures.contains_key(&key) {
            let start = Instant::now();
            let valid = matches!(tx.verify_witness(witness, &owner, params.network), Ok(true));
            memo.count_verification(start.elapsed());
            memo.signatures.insert(key, valid);
        }
    }

    if let Some(programs) = &resolved.programs {
        let inputs: Vec<Resource> = resolved.inputs.iter().flatten().cloned().collect();
        memo.programs = Some(run_programs(
            params.network,
            tx,
            &inputs,
            programs,
            body.weight.wasm_gas,
        ));
    }
    memo
}

/// **Compute** (phase 2) for every transaction of a block, on `workers` threads: the memo of
/// `txs[i]` at position `i`. `resolved` is [`resolve`]'s result for `txs`.
///
/// Workers take the next transaction from a shared counter, so a slow one does not hold up the
/// others, and each result is written to its transaction's position, whatever order the jobs end
/// in. One worker computes on the calling thread. A panic in a worker is re-raised here.
pub fn compute_all(
    params: &LedgerParams,
    txs: &[Transaction],
    resolved: &[Resolved],
    workers: usize,
) -> Vec<TxMemo> {
    assert_eq!(txs.len(), resolved.len(), "one resolution per transaction");
    let workers = workers.clamp(1, txs.len().max(1));
    if workers == 1 {
        return txs
            .iter()
            .zip(resolved)
            .enumerate()
            .map(|(position, (tx, resolved))| compute(params, tx, resolved, position))
            .collect();
    }
    let next = AtomicUsize::new(0);
    // One worker's loop: take the next untaken position until none is left, and keep each
    // result with the position it belongs to.
    let work = || {
        let mut done = Vec::new();
        loop {
            let position = next.fetch_add(1, Ordering::Relaxed);
            let Some(tx) = txs.get(position) else {
                break;
            };
            done.push((position, compute(params, tx, &resolved[position], position)));
        }
        done
    };
    let mut slots: Vec<Option<TxMemo>> = (0..txs.len()).map(|_| None).collect();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (1..workers).map(|_| scope.spawn(work)).collect();
        let mut finished = vec![work()];
        for handle in handles {
            match handle.join() {
                Ok(done) => finished.push(done),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        for (position, memo) in finished.into_iter().flatten() {
            slots[position] = Some(memo);
        }
    });
    slots
        .into_iter()
        .map(|memo| memo.expect("every position was taken by exactly one worker"))
        .collect()
}

/// The workers a node uses by default: the machine's available parallelism, or 1 if it cannot
/// tell.
pub fn default_workers() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}
