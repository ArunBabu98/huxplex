//! G4-T4's world (G4 · S8), shared: the chain every seeded block builds on, the generator of
//! those blocks, and how a block is assembled and its verdict named. `tests/parallel.rs` checks
//! parallel validation against sequential on these blocks; the `parallel_block` fuzz target
//! (G4 · S10) assembles blocks from the same transactions in orders nobody wrote.

use std::collections::BTreeMap;

use hux_crypto::signature::Keypair;
use hux_state::{
    builder::{self, Spend, Unlock},
    ledger::{BlockError, InvalidBlock, Ledger, Proposal},
    logic::{is_code, owner_key, program_id, signature_logic},
    state::PendingState,
    store::memory::MemoryStore,
};
use hux_types::consensus::{Block, Hash32, Resource, Transaction};

use super::*;

/// SplitMix64, as `hux-vm`'s suites use: reproducible on every architecture.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A budget no failing program here declares more than, and well within every limit.
pub const PLENTY: u64 = 100_000;

/// The chain every G4-T4 block builds on: four owners, each with signature resources, and
/// resources under `sig_lock`, `accept`, `reject` and `spin`, all deployed at genesis.
pub struct Base {
    pub ledger: Ledger<MemoryStore>,
    pub owners: Vec<Keypair>,
    /// Every deployed program, by id: the base's four, and any a test deploys.
    pub programs: BTreeMap<Hash32, Vec<u8>>,
    pub accept: Vec<u8>,
    pub sig_lock: Vec<u8>,
    pub reject: Vec<u8>,
    pub spin: Vec<u8>,
}

impl Base {
    pub fn new() -> Self {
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
    pub fn spendable(&self) -> Vec<Resource> {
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
    pub fn under(&self, program: &[u8]) -> Resource {
        let id = program_id(suite(), program);
        self.ledger
            .store()
            .live_resources()
            .values()
            .find(|r| r.logic_ref == id)
            .unwrap()
            .clone()
    }

    pub fn owner_of(&self, resource: &Resource) -> usize {
        let key = owner_key(resource).expect("every test resource names an owner key");
        self.owners
            .iter()
            .position(|o| *o.public_key() == key)
            .unwrap()
    }

    /// A valid spend of `inputs` into `outputs`, its gas found by a dry run.
    pub fn spend(&self, inputs: &[Resource], outputs: Vec<Resource>) -> Transaction {
        spend_with(self, &self.programs, inputs, outputs)
    }
}

/// `tx` re-declaring `gas`, re-sealed and re-signed by `signers`: the same spend, the wrong gas.
pub fn with_gas(tx: &Transaction, signers: &[&Keypair], gas: u64) -> Transaction {
    let mut body = tx.body.clone();
    body.weight.wasm_gas = gas;
    builder::seal_weight(&mut body, &tx.outputs, signers.len()).unwrap();
    builder::sign(body, tx.outputs.clone(), signers, NET).unwrap()
}

/// One G4-T4 case: a block's transactions, generated against a model of the live set.
pub struct Case {
    pub txs: Vec<Transaction>,
    /// A wrong `state_root` is declared.
    pub wrong_root: bool,
    /// Some transaction spends an output an earlier one in the block created.
    pub chained: bool,
    /// Some transaction spends a resource under a program deployed earlier in the block.
    pub deployed_and_used: bool,
}

/// Generates case `n`: 2–8 transactions, honest ones chained through a model of what is live.
/// Every odd case also holds one fault, at a random position, its kind cycling through the nine
/// so that each occurs; transactions after it are generated as usual and computed by the
/// parallel phase, though the block never reaches them.
pub fn generate(base: &Base, rng: &mut Rng, n: u64) -> Case {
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
pub fn owner_for<'a>(base: &'a Base, resource: &Resource) -> &'a Keypair {
    &base.owners[base.owner_of(resource)]
}

/// [`Base::spend`] with `programs` as the program table: the base's, and this block's deploys.
pub fn spend_with(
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
pub fn block_of(ledger: &Ledger<MemoryStore>, case: &Case, proposal: &Proposal) -> Block {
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
pub fn verdict_name(result: &Result<hux_state::store::StateChanges, BlockError>) -> String {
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
