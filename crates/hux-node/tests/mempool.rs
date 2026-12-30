//! **G6 · S6** — the mempool ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D12, D25), against a real ledger with real signed transactions.
//!
//! | The plan's "done when" | Test |
//! |---|---|
//! | accepted | `a_valid_transaction_is_admitted` |
//! | deduplicated | `a_transaction_is_held_once` |
//! | capped | `the_caps_refuse_the_newest` |
//! | first seen wins | `a_conflicting_transaction_is_refused`, `an_output_created_twice_is_a_conflict` |
//! | checked against the tip | `an_invalid_or_chained_transaction_is_refused` |
//! | offered first-in first-out within the block limits | `selection_is_fifo_within_the_block_limits` |
//! | re-checked after commit; a spent input evicts its transaction | `a_commit_evicts_what_it_spent_and_what_it_included` |
//! | judged under the parameters in force, which a committed change replaces (G7 · S5, D6) | `the_pool_follows_the_parameters_in_force` |
//! | filled to the block limits in force, not the configuration's (G7 · S5) | `selection_fills_to_the_governed_block_limits` |
//! | a slash and a parameter change held outside the caps, neither refused as full nor taking a payment's room, offered first; at most one per bond and one change (G7 · S6, D17) | `slashes_and_changes_skip_the_caps_and_are_offered_first` |
//! | claiming exemption without earning it buys a refusal, not room (G7 · S6, D17) | `a_claimed_exemption_buys_a_refusal_not_room` |
//! | a refusal costs a gossiped transaction's author only when it is always the author's fault: bytes that are no transaction, a signature it carries that does not verify (G7 · S11, D23) | `d23_a_refusal_costs_the_author_only_when_it_is_always_theirs` |

use std::{collections::BTreeMap, sync::Arc};

use hux_crypto::{
    context::Network,
    publickey::PublicKey,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_network::peers::Offence;
use hux_node::{Caps, Claim, Eviction, Mempool, Refusal, transaction_offence};
use hux_state::{
    authority::Authority,
    builder,
    ledger::{GenesisConfig, Ledger, Proposal},
    logic::{bond, owned_resource, parameters_resource},
    params::{LedgerParams, Parameters},
    stf::{InvalidTx, StfError, computed_weight},
    store::{StateStore, memory::MemoryStore},
};
use hux_types::{
    codec::Codec,
    consensus::{
        Block, BlockHeader, BlockId, CausalStamp, DoubleSign, Evidence, Hash32, QuorumCertificate,
        Resource, Transaction, ValidatorId, Vote, VotePhase,
    },
};

const NET: Network = Network::Testnet;
/// A test label, named before G7 gave HUX a label of its own: not the fee asset
/// (`hux_state::fee::hux_label`), so it is held to exact balance like any other label.
const HUX: Hash32 = [0xA1; 32];

fn suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1)
}

fn key(seed: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [seed; 32]).unwrap()
}

fn owned(owner: &Keypair, quantity: u128, nonce: u64) -> Resource {
    owned_resource(suite(), owner.public_key(), HUX, quantity, nonce)
}

/// Owner `o`'s `i`-th genesis resource: 10 HUX.
fn coin(o: u8, i: u64) -> Resource {
    owned(&key(o), 10, u64::from(o) * 100 + i)
}

fn params() -> LedgerParams {
    LedgerParams::devnet(NET)
}

/// A ledger at a genesis giving owners 1 to 3 four coins each.
fn ledger() -> Ledger<MemoryStore> {
    ledger_with(params())
}

/// [`ledger`], under `params`.
fn ledger_with(params: LedgerParams) -> Ledger<MemoryStore> {
    let mut ledger = Ledger::open(MemoryStore::new(), params);
    ledger.init_genesis(&genesis(vec![])).unwrap();
    ledger
}

/// The genesis giving owners 1 to 3 four coins each, `extra` allocations after them.
fn genesis(extra: Vec<Resource>) -> GenesisConfig {
    let allocations = (1..=3u8)
        .flat_map(|o| (0..4).map(move |i| coin(o, i)))
        .chain(extra)
        .collect();
    GenesisConfig {
        suite: AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
        allocations,
        causal_stamp: CausalStamp {
            vclock: BTreeMap::from([(0, 0)]),
            hlc: 1_800_000_000_000,
        },
        timestamp: 1_800_000_000,
        chain_spec: None,
    }
}

/// `from` spends `input` to `to`, as one output with `nonce`.
fn pay(input: &Resource, from: u8, to: u8, nonce: u64) -> Transaction {
    builder::transfer(
        suite(),
        NET,
        std::slice::from_ref(input),
        &[&key(from)],
        vec![owned(&key(to), 10, nonce)],
    )
    .unwrap()
}

/// `from` spends `input` into `parts` outputs: a larger transaction.
fn split(input: &Resource, from: u8, parts: u64, nonce: u64) -> Transaction {
    let outputs = (0..parts)
        .map(|k| {
            owned(
                &key(from),
                10 / parts as u128 + u128::from(k < 10 % parts),
                nonce + k,
            )
        })
        .collect();
    builder::transfer(
        suite(),
        NET,
        std::slice::from_ref(input),
        &[&key(from)],
        outputs,
    )
    .unwrap()
}

/// Proposes and applies a block of `txs` on the tip (its certificate one signer: the ledger
/// checks only that it names the tip).
fn commit(ledger: &mut Ledger<MemoryStore>, txs: Vec<Transaction>) -> Block {
    let tip: BlockHeader = ledger.tip().unwrap().unwrap();
    let vote = Vote::sign(
        &key(200),
        AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
        NET,
        tip.height,
        0,
        VotePhase::Commit,
        tip.id(),
        ValidatorId([200; 32]),
    )
    .unwrap();
    let mut causal_stamp = tip.causal_stamp.clone();
    *causal_stamp.vclock.entry(0).or_default() += 1;
    causal_stamp.hlc += 1_000;
    let block = ledger
        .propose(
            txs,
            Proposal {
                qc: QuorumCertificate::from_votes(&[vote]).unwrap(),
                proposer: ValidatorId([7; 32]),
                causal_stamp,
                timestamp: tip.timestamp + 1,
            },
        )
        .unwrap();
    ledger.apply_block(&block).unwrap();
    block
}

fn pool() -> Mempool {
    Mempool::new(Caps::DEVNET)
}

#[test]
fn a_valid_transaction_is_admitted() {
    let ledger = ledger();
    let mut pool = pool();
    let tx = pay(&coin(1, 0), 1, 2, 9_000);
    let bytes = tx.encode();
    assert_eq!(pool.admit(&ledger, &bytes).unwrap(), tx.id());
    assert!(pool.contains(&tx.id()));
    assert_eq!((pool.len(), pool.bytes()), (1, bytes.len()));
    assert!(matches!(
        pool.admit(&ledger, &[1, 2, 3]),
        Err(Refusal::Undecodable(_))
    ));
}

#[test]
fn a_transaction_is_held_once() {
    let ledger = ledger();
    let mut pool = pool();
    let bytes = pay(&coin(1, 0), 1, 2, 9_000).encode();
    pool.admit(&ledger, &bytes).unwrap();
    assert!(matches!(
        pool.admit(&ledger, &bytes),
        Err(Refusal::Duplicate)
    ));
    assert_eq!(pool.len(), 1);
}

#[test]
fn the_caps_refuse_the_newest() {
    let ledger = ledger();
    let mut pool = Mempool::new(Caps {
        transactions: 2,
        bytes: usize::MAX,
    });
    let txs: Vec<Transaction> = (0..3).map(|i| pay(&coin(1, i), 1, 2, 9_000 + i)).collect();
    pool.admit(&ledger, &txs[0].encode()).unwrap();
    pool.admit(&ledger, &txs[1].encode()).unwrap();
    assert!(matches!(
        pool.admit(&ledger, &txs[2].encode()),
        Err(Refusal::Full {
            transactions: 2,
            ..
        })
    ));
    // Nothing was evicted to make room: the first two are still there, in order.
    assert_eq!(
        pool.ids().copied().collect::<Vec<_>>(),
        vec![txs[0].id(), txs[1].id()]
    );
    // By bytes: room for one transaction's encoding, not two.
    let one = txs[0].encode().len();
    let mut small = Mempool::new(Caps {
        transactions: 100,
        bytes: one + one / 2,
    });
    small.admit(&ledger, &txs[0].encode()).unwrap();
    assert!(matches!(
        small.admit(&ledger, &txs[1].encode()),
        Err(Refusal::Full { .. })
    ));
}

#[test]
fn a_conflicting_transaction_is_refused() {
    let ledger = ledger();
    let mut pool = pool();
    let first = pay(&coin(1, 0), 1, 2, 9_000);
    pool.admit(&ledger, &first.encode()).unwrap();
    // The same coin, to someone else: valid against the tip on its own, but not with the first.
    let second = pay(&coin(1, 0), 1, 3, 9_001);
    let Err(Refusal::Conflict { what, by }) = pool.admit(&ledger, &second.encode()) else {
        panic!("a double spend was admitted");
    };
    assert_eq!(what, Claim::Nullifier(second.body.nullifiers[0]));
    assert_eq!(by, first.id());
}

#[test]
fn an_output_created_twice_is_a_conflict() {
    let ledger = ledger();
    let mut pool = pool();
    let first = pay(&coin(1, 0), 1, 2, 9_000);
    pool.admit(&ledger, &first.encode()).unwrap();
    // Another coin, creating the very same resource: both cannot be in one block.
    let twin = builder::transfer(
        suite(),
        NET,
        &[coin(3, 0)],
        &[&key(3)],
        vec![owned(&key(2), 10, 9_000)],
    )
    .unwrap();
    assert!(matches!(
        pool.admit(&ledger, &twin.encode()),
        Err(Refusal::Conflict {
            what: Claim::Created(_),
            ..
        })
    ));
}

#[test]
fn an_invalid_or_chained_transaction_is_refused() {
    let ledger = ledger();
    let mut pool = pool();
    // A coin that was never allocated.
    let ghost = pay(&owned(&key(1), 10, 77_777), 1, 2, 9_000);
    assert!(matches!(
        pool.admit(&ledger, &ghost.encode()),
        Err(Refusal::Invalid(StfError::Invalid(
            InvalidTx::InputNotLive { input: 0 }
        )))
    ));
    // Spending a pooled transaction's output: not live at the tip, so no chains in v1.
    let first = pay(&coin(1, 0), 1, 2, 9_000);
    pool.admit(&ledger, &first.encode()).unwrap();
    let chained = pay(&owned(&key(2), 10, 9_000), 2, 3, 9_001);
    assert!(matches!(
        pool.admit(&ledger, &chained.encode()),
        Err(Refusal::Invalid(_))
    ));
    assert_eq!(pool.len(), 1, "a refused transaction claims nothing");
}

#[test]
fn selection_is_fifo_within_the_block_limits() {
    let small_a = pay(&coin(1, 0), 1, 2, 9_000);
    let big = split(&coin(2, 0), 2, 5, 9_100);
    let small_b = pay(&coin(3, 0), 3, 1, 9_200);
    // Block limits with room for the two small transactions, not for the big one as well.
    let w = |tx: &Transaction| u64::from(computed_weight(tx).unwrap().bytes);
    // The pool fills to its ledger's block limits (G7 · S5: it keeps no parameters of its own),
    // so the tight limits are the chain's.
    let mut tight = params();
    tight.block_limits.bytes = w(&small_a) + w(&small_b) + w(&big) / 2;
    assert!(w(&big) > w(&small_b));
    let cramped = ledger_with(tight);
    let mut pool = pool();
    for tx in [&small_a, &big, &small_b] {
        pool.admit(&cramped, &tx.encode()).unwrap();
    }
    // First in, first out; the big one does not fit after the first, so it is skipped, and the
    // third still goes in.
    let chosen: Vec<_> = pool
        .select(&cramped)
        .unwrap()
        .iter()
        .map(Transaction::id)
        .collect();
    assert_eq!(chosen, vec![small_a.id(), small_b.id()]);
    // With the devnet limits, all three, in arrival order, and the ledger accepts them together.
    let ledger = ledger();
    let mut roomy = pool_with(&ledger, &[&small_a, &big, &small_b]);
    let all = roomy.select(&ledger).unwrap();
    assert_eq!(
        all.iter().map(Transaction::id).collect::<Vec<_>>(),
        vec![small_a.id(), big.id(), small_b.id()]
    );
    let mut ledger = ledger;
    let block = commit(&mut ledger, all);
    let recheck = roomy.committed(&ledger, &block).unwrap();
    assert_eq!(recheck.evicted.len(), 3);
    assert!(roomy.is_empty());
    assert_eq!(roomy.bytes(), 0);
}

fn pool_with(ledger: &Ledger<MemoryStore>, txs: &[&Transaction]) -> Mempool {
    let mut pool = pool();
    for tx in txs {
        pool.admit(ledger, &tx.encode()).unwrap();
    }
    pool
}

#[test]
fn a_commit_evicts_what_it_spent_and_what_it_included() {
    let mut ledger = ledger();
    let mut pool = pool();
    let kept = pay(&coin(1, 0), 1, 2, 9_000);
    let included = pay(&coin(1, 1), 1, 2, 9_001);
    let spent = pay(&coin(2, 0), 2, 3, 9_002);
    for tx in [&kept, &included, &spent] {
        pool.admit(&ledger, &tx.encode()).unwrap();
    }
    // While `spent` is pooled, another transaction creating its output conflicts.
    let waiting = builder::transfer(
        suite(),
        NET,
        &[coin(3, 1)],
        &[&key(3)],
        vec![owned(&key(3), 10, 9_002)],
    )
    .unwrap();
    assert!(matches!(
        pool.admit(&ledger, &waiting.encode()),
        Err(Refusal::Conflict { .. })
    ));
    // A block from elsewhere: it includes `included`, and spends `spent`'s coin another way.
    let rival = pay(&coin(2, 0), 2, 1, 9_500);
    let block = commit(&mut ledger, vec![included.clone(), rival]);
    let recheck = pool.committed(&ledger, &block).unwrap();
    let reasons: BTreeMap<_, _> = recheck
        .evicted
        .iter()
        .map(|(id, why)| (*id, matches!(why, Eviction::Included)))
        .collect();
    assert_eq!(reasons.get(&included.id()), Some(&true), "included");
    assert_eq!(
        reasons.get(&spent.id()),
        Some(&false),
        "its input was spent"
    );
    assert!(!reasons.contains_key(&kept.id()));
    assert_eq!(pool.ids().copied().collect::<Vec<_>>(), vec![kept.id()]);
    assert_eq!(pool.bytes(), kept.encode().len());
    // `spent`'s claims are released: the waiting transaction is admitted now.
    pool.admit(&ledger, &waiting.encode()).unwrap();
    assert_eq!(pool.len(), 2);
}

/// A chain of one validator, `ValidatorId([100; 32])`, signing quorums with `key(100)`: the
/// least authority under which a parameter change can pass (a quorum of one is one).
///
/// It convicts a double-sign naming its validator whose two votes `key(100)` signed, and nothing
/// else: the least of what the real authority checks, which is tested in `hux-state`'s and this
/// crate's engine tests. Here it decides only which slashes the pool sees as valid.
struct OneValidator {
    ids: [ValidatorId; 1],
    key: PublicKey,
}

impl OneValidator {
    fn new() -> Self {
        OneValidator {
            ids: [ValidatorId([100; 32])],
            key: key(100).public_key().clone(),
        }
    }
}

impl Authority for OneValidator {
    fn chain_spec(&self) -> Option<Hash32> {
        None
    }

    fn validators(&self) -> &[ValidatorId] {
        &self.ids
    }

    fn verify_evidence(&self, evidence: &Evidence) -> Result<(), String> {
        let Evidence::DoubleSign(double) = evidence else {
            return Err("only a double-sign convicts here".into());
        };
        let (first, second) = double.votes();
        let signed = |vote: &Vote| matches!(vote.verify(&self.key, NET), Ok(true));
        if evidence.offender() == self.ids[0] && signed(first) && signed(second) {
            Ok(())
        } else {
            Err("the votes are not the validator's".into())
        }
    }

    fn transaction_key(&self, validator: &ValidatorId) -> Option<&PublicKey> {
        (*validator == self.ids[0]).then_some(&self.key)
    }
}

#[test]
fn the_pool_follows_the_parameters_in_force() {
    // The chain keeps its parameters in state, at the devnet's price 0; its one validator
    // raises the price to 1, under which every zero-fee transfer here is underpaid.
    let current = parameters_resource(suite(), &params().governed(), 0);
    let mut ledger = Ledger::open(MemoryStore::new(), params());
    ledger.set_authority(Arc::new(OneValidator::new()));
    ledger
        .init_genesis(&genesis(vec![current.clone()]))
        .unwrap();
    let raised = Parameters {
        gas_price: 1,
        ..params().governed()
    };
    let change = builder::change_parameters(
        NET,
        &current,
        &raised,
        &[(ValidatorId([100; 32]), &key(100))],
    )
    .unwrap();

    // Pooled under price 0, and valid there.
    let mut pool = pool();
    let free = pay(&coin(1, 0), 1, 2, 9_000);
    pool.admit(&ledger, &free.encode()).unwrap();
    // The change commits: from the next block the price is 1, so the pool, which fills the next
    // proposal, evicts what no longer pays.
    let block = commit(&mut ledger, vec![change]);
    assert_eq!(ledger.parameters().unwrap().gas_price, 1);
    let recheck = pool.committed(&ledger, &block).unwrap();
    assert!(
        matches!(
            recheck.evicted.as_slice(),
            [(id, Eviction::Invalid(StfError::Invalid(InvalidTx::Underpaid { .. })))] if *id == free.id()
        ),
        "{:?}",
        recheck.evicted
    );
    assert!(pool.is_empty());
    // A pool opened afresh, as an engine's is on a restart, judges under the ledger's
    // parameters too: it has none of its own to be stale.
    let mut fresh = Mempool::new(Caps::DEVNET);
    let later = pay(&coin(1, 1), 1, 2, 9_001);
    assert!(matches!(
        fresh.admit(&ledger, &later.encode()),
        Err(Refusal::Invalid(StfError::Invalid(
            InvalidTx::Underpaid { .. }
        )))
    ));
}

#[test]
fn selection_fills_to_the_governed_block_limits() {
    // A chain whose parameters, from genesis, allow 256 inputs a block: one transaction's
    // limit, the least that is safe. The configuration allows 8,192.
    let mut governed = params().governed();
    governed.block_limits.inputs = params().tx_limits.inputs;
    let extra: Vec<Resource> = (0..300).map(|i| owned(&key(1), 1, 1_000 + i)).collect();
    let mut allocations = extra.clone();
    allocations.push(parameters_resource(suite(), &governed, 0));
    let mut ledger = Ledger::open(MemoryStore::new(), params());
    ledger.init_genesis(&genesis(allocations)).unwrap();
    assert_eq!(ledger.parameters().unwrap().block_limits.inputs, 256);
    // Two gatherings of owner 1's coins, 200 inputs and 100: together over the limit.
    let owner = key(1);
    let gather = |coins: &[Resource], nonce: u64| {
        let owners = vec![&owner; coins.len()];
        builder::transfer(
            suite(),
            NET,
            coins,
            &owners,
            vec![owned(&key(1), coins.len() as u128, nonce)],
        )
        .unwrap()
    };
    let first = gather(&extra[..200], 9_000);
    let second = gather(&extra[200..], 9_001);
    let mut pool = pool();
    pool.admit(&ledger, &first.encode()).unwrap();
    pool.admit(&ledger, &second.encode()).unwrap();
    let chosen: Vec<_> = pool
        .select(&ledger)
        .unwrap()
        .iter()
        .map(Transaction::id)
        .collect();
    assert_eq!(chosen, vec![first.id()], "300 inputs do not fit 256");
}

// ─── Slashes and parameter changes (G7 · S6, D17) ────────────────────────────────────────────

/// The validator of [`OneValidator`]'s chain.
const VALIDATOR: ValidatorId = ValidatorId([100; 32]);

/// `voter`'s double-sign at `height`, signed by `key(signer)`: two `Prepare` votes for two
/// blocks, the second's block named by `which`.
fn double_sign(signer: u8, voter: ValidatorId, height: u64, which: u8) -> Evidence {
    let vote = |block: u8| {
        Vote::sign(
            &key(signer),
            AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
            NET,
            height,
            0,
            VotePhase::Prepare,
            BlockId([block; 32]),
            voter,
        )
        .unwrap()
    };
    Evidence::DoubleSign(DoubleSign::new(vote(0xA0), vote(which)).unwrap())
}

/// A ledger under [`OneValidator`], its genesis the usual coins, `VALIDATOR`'s bond of 1,000
/// and the parameters at the devnet's values. Returns the bond and the parameters resource too.
fn economy() -> (Ledger<MemoryStore>, Resource, Resource) {
    let staked = bond(suite(), VALIDATOR, 1_000, 0);
    let current = parameters_resource(suite(), &params().governed(), 0);
    let mut ledger = Ledger::open(MemoryStore::new(), params());
    ledger.set_authority(Arc::new(OneValidator::new()));
    ledger
        .init_genesis(&genesis(vec![staked.clone(), current.clone()]))
        .unwrap();
    (ledger, staked, current)
}

/// A parameter change of `current` to the devnet's values with `min_bond` set, signed by
/// `key(signer)` as `VALIDATOR`.
fn change(current: &Resource, min_bond: u128, signer: u8) -> Transaction {
    let next = Parameters {
        min_bond,
        ..params().governed()
    };
    builder::change_parameters(NET, current, &next, &[(VALIDATOR, &key(signer))]).unwrap()
}

#[test]
fn slashes_and_changes_skip_the_caps_and_are_offered_first() {
    let (mut ledger, staked, current) = economy();
    let payment = pay(&coin(1, 0), 1, 2, 9_000);
    // Room for that one payment, by count and by bytes: then the pool is full.
    let mut pool = Mempool::new(Caps {
        transactions: 1,
        bytes: payment.encode().len(),
    });
    pool.admit(&ledger, &payment.encode()).unwrap();
    let crowd = pay(&coin(2, 0), 2, 3, 9_001);
    assert!(matches!(
        pool.admit(&ledger, &crowd.encode()),
        Err(Refusal::Full { .. })
    ));

    // A slash and a change are admitted all the same, past both caps: the payment already holds
    // every byte the pool allows.
    let slash = builder::slash(NET, &staked, double_sign(100, VALIDATOR, 5, 0xB0)).unwrap();
    let changed = change(&current, 7, 100);
    assert_eq!(pool.admit(&ledger, &slash.encode()).unwrap(), slash.id());
    assert_eq!(
        pool.admit(&ledger, &changed.encode()).unwrap(),
        changed.id()
    );
    assert_eq!(pool.len(), 3);
    assert_eq!(
        pool.bytes(),
        payment.encode().len() + slash.encode().len() + changed.encode().len(),
        "every byte held is counted"
    );
    // They took no payment's room, and freed none: the caps still count the one payment.
    assert!(matches!(
        pool.admit(&ledger, &crowd.encode()),
        Err(Refusal::Full {
            transactions: 1,
            ..
        })
    ));

    // Bounded by the claims: one slash per bond, one change at a time. Other evidence against
    // the same validator, or another change, is a conflict.
    let again = builder::slash(NET, &staked, double_sign(100, VALIDATOR, 6, 0xC0)).unwrap();
    assert!(matches!(
        pool.admit(&ledger, &again.encode()),
        Err(Refusal::Conflict { by, .. }) if by == slash.id()
    ));
    assert!(matches!(
        pool.admit(&ledger, &change(&current, 8, 100).encode()),
        Err(Refusal::Conflict { by, .. }) if by == changed.id()
    ));

    // Offered first, in arrival order, though the payment arrived before both.
    let chosen = pool.select(&ledger).unwrap();
    assert_eq!(
        chosen.iter().map(Transaction::id).collect::<Vec<_>>(),
        vec![slash.id(), changed.id(), payment.id()]
    );
    // The ledger accepts them together, and the pool lets all three go, with their room.
    let block = commit(&mut ledger, chosen);
    let recheck = pool.committed(&ledger, &block).unwrap();
    assert_eq!(recheck.evicted.len(), 3);
    assert!(pool.is_empty());
    assert_eq!(pool.bytes(), 0);
    assert_eq!(ledger.parameters().unwrap().min_bond, 7);
    assert!(
        ledger
            .store()
            .resource(&staked.commitment())
            .unwrap()
            .is_none()
    );
    pool.admit(&ledger, &crowd.encode()).unwrap();
}

#[test]
fn a_claimed_exemption_buys_a_refusal_not_room() {
    let (ledger, staked, current) = economy();
    let payment = pay(&coin(1, 0), 1, 2, 9_000);
    let mut pool = Mempool::new(Caps {
        transactions: 1,
        bytes: usize::MAX,
    });
    pool.admit(&ledger, &payment.encode()).unwrap();

    // Each claim passes the caps, and the STF refuses it. Evidence naming the validator, its
    // votes signed by another key: a forgery.
    let forged = builder::slash(NET, &staked, double_sign(101, VALIDATOR, 5, 0xB0)).unwrap();
    assert!(matches!(
        pool.admit(&ledger, &forged.encode()),
        Err(Refusal::Invalid(StfError::Invalid(
            InvalidTx::BadEvidence { input: 0 }
        )))
    ));
    // Genuine evidence against someone else, spending the validator's bond.
    let stranger = ValidatorId([101; 32]);
    let misdirected = builder::slash(NET, &staked, double_sign(101, stranger, 5, 0xB0)).unwrap();
    assert!(matches!(
        pool.admit(&ledger, &misdirected.encode()),
        Err(Refusal::Invalid(StfError::Invalid(
            InvalidTx::SlashNotOffender { input: 0 }
        )))
    ));
    // A change signed with a key the validator never registered.
    let unsigned = change(&current, 7, 101);
    assert!(matches!(
        pool.admit(&ledger, &unsigned.encode()),
        Err(Refusal::Invalid(StfError::Invalid(
            InvalidTx::QuorumBadSignature { .. }
        )))
    ));
    // Neither is held, nor claims anything: the genuine ones are admitted after them.
    assert_eq!(pool.ids().copied().collect::<Vec<_>>(), vec![payment.id()]);
    let slash = builder::slash(NET, &staked, double_sign(100, VALIDATOR, 5, 0xB0)).unwrap();
    pool.admit(&ledger, &slash.encode()).unwrap();
    pool.admit(&ledger, &change(&current, 7, 100).encode())
        .unwrap();
    assert_eq!(pool.len(), 3);
}

/// G7 D23: the refusals a transaction from gossip can meet, made for real by the pool, and the
/// offence each costs its envelope's author. Undecodable bytes and a signature the transaction
/// carries that does not verify (a witness, a slash's evidence, a change's quorum) are always
/// the author's fault; everything else may be an honest author's on another tip, or an honest
/// relay's copy, and costs no one.
#[test]
fn d23_a_refusal_costs_the_author_only_when_it_is_always_theirs() {
    let (ledger, staked, current) = economy();
    let mut pool = Mempool::new(Caps {
        transactions: 2,
        bytes: usize::MAX,
    });
    let first = pay(&coin(1, 0), 1, 2, 9_000);
    pool.admit(&ledger, &first.encode()).unwrap();
    let cases: Vec<(Vec<u8>, Option<Offence>, &str)> = vec![
        // Always the author's: no honest node publishes these.
        (vec![1, 2, 3], Some(Offence::Malformed), "not a canonical"),
        (
            // Coin 2/0 is live everywhere; key 3 is not its owner's.
            pay(&coin(2, 0), 3, 2, 9_002).encode(),
            Some(Offence::InvalidSignature),
            "witness does not verify",
        ),
        (
            builder::slash(NET, &staked, double_sign(101, VALIDATOR, 5, 0xB0))
                .unwrap()
                .encode(),
            Some(Offence::InvalidSignature),
            "evidence does not convict",
        ),
        (
            change(&current, 7, 101).encode(),
            Some(Offence::InvalidSignature),
            "quorum signer",
        ),
        // Possibly an honest author's, or an honest relay's: withheld at no one's cost.
        (first.encode(), None, "already in the pool"),
        (
            pay(&coin(1, 0), 1, 3, 9_004).encode(),
            None,
            "already claimed",
        ),
        (
            // A coin genesis never made: perhaps one the author's tip has and this one not yet.
            pay(&coin(1, 50), 1, 2, 9_005).encode(),
            None,
            "not a live resource",
        ),
    ];
    let check = |pool: &mut Mempool, bytes: Vec<u8>, offence, why: &str| {
        let refusal = pool.admit(&ledger, &bytes).expect_err("refused");
        assert!(refusal.to_string().contains(why), "{why}: {refusal}");
        assert_eq!(transaction_offence(&refusal), offence, "{refusal}");
    };
    for (bytes, offence, why) in cases {
        check(&mut pool, bytes, offence, why);
    }
    // Full: checked last, as a full pool refuses a payment before verifying anything.
    pool.admit(&ledger, &pay(&coin(1, 1), 1, 2, 9_001).encode())
        .unwrap();
    check(
        &mut pool,
        pay(&coin(2, 1), 2, 3, 9_003).encode(),
        None,
        "the pool is full",
    );
}
