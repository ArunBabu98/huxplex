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

use std::collections::BTreeMap;

use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_node::{Caps, Claim, Eviction, Mempool, Refusal};
use hux_state::{
    builder,
    ledger::{GenesisConfig, Ledger, Proposal},
    logic::owned_resource,
    params::LedgerParams,
    stf::{InvalidTx, StfError, computed_weight},
    store::memory::MemoryStore,
};
use hux_types::{
    codec::Codec,
    consensus::{
        Block, BlockHeader, CausalStamp, Hash32, QuorumCertificate, Resource, Transaction,
        ValidatorId, Vote, VotePhase,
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
    let mut ledger = Ledger::open(MemoryStore::new(), params());
    let allocations = (1..=3u8)
        .flat_map(|o| (0..4).map(move |i| coin(o, i)))
        .collect();
    ledger
        .init_genesis(&GenesisConfig {
            suite: AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
            allocations,
            causal_stamp: CausalStamp {
                vclock: BTreeMap::from([(0, 0)]),
                hlc: 1_800_000_000_000,
            },
            timestamp: 1_800_000_000,
            chain_spec: None,
        })
        .unwrap();
    ledger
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
    Mempool::new(params(), Caps::DEVNET)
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
    let mut pool = Mempool::new(
        params(),
        Caps {
            transactions: 2,
            bytes: usize::MAX,
        },
    );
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
    let mut small = Mempool::new(
        params(),
        Caps {
            transactions: 100,
            bytes: one + one / 2,
        },
    );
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
    let ledger = ledger();
    let small_a = pay(&coin(1, 0), 1, 2, 9_000);
    let big = split(&coin(2, 0), 2, 5, 9_100);
    let small_b = pay(&coin(3, 0), 3, 1, 9_200);
    // Block limits with room for the two small transactions, not for the big one as well.
    let w = |tx: &Transaction| u64::from(computed_weight(tx).unwrap().bytes);
    let mut tight = params();
    tight.block_limits.bytes = w(&small_a) + w(&small_b) + w(&big) / 2;
    assert!(w(&big) > w(&small_b));
    let mut pool = Mempool::new(tight, Caps::DEVNET);
    for tx in [&small_a, &big, &small_b] {
        pool.admit(&ledger, &tx.encode()).unwrap();
    }
    // First in, first out; the big one does not fit after the first, so it is skipped, and the
    // third still goes in.
    let chosen: Vec<_> = pool.select().iter().map(Transaction::id).collect();
    assert_eq!(chosen, vec![small_a.id(), small_b.id()]);
    // With the devnet limits, all three, in arrival order, and the ledger accepts them together.
    let mut roomy = pool_with(&ledger, &[&small_a, &big, &small_b]);
    let all = roomy.select();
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
