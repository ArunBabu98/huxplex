//! **G6 · S8** — the gate's live tests ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D16, D27): the faults G6 must survive, injected into real validators on localhost QUIC.
//!
//! | Gate test | The fault | What must hold | Test |
//! |---|---|---|---|
//! | G6-T1 | one validator of four two-faced: block to one half, `nil` to the other; two blocks as leader | agreement; the chain moves; every honest node keeps evidence naming it, and only it, and records no invalid proposal (D34) | `g6_t1_a_two_faced_validator_cannot_split_the_chain` |
//! | G7 · S6 | G6-T1's two-faced validator, on a chain bonded at genesis whose parameters price gas at 1 | payments pay and burn their fees; the adversary's bond burns; the three honest validators, a quorum, raise the price to 2, in force on every node from the next block; then a payment at the old price is refused everywhere and payments at the new one commit; every ledger agrees, each payment paid the price in force at its height, and the burn is the bond and the fees, exactly; **G7 · S9**: `/metrics`, read over HTTP from every node, serves that burn, the one slash and the one change, and the live resources and spent nullifiers its ledger and its own report hold | `g7_s6_the_live_cluster_pays_fees_slashes_and_changes_a_parameter` |
//! | G6-T2 | a 2 \| 2 partition | no tip moves while it lasts; after it heals the chain goes on and agrees | `g6_t2_a_partition_stalls_the_chain_and_healing_resumes_it` |
//! | G6-T3 | the leader crashes after signing its proposal, before anyone receives it, and restarts from its files | the others decide the block it signed; its signer holds one `PrePrepare` there | `g6_t3_a_leader_restarted_after_signing_proposes_the_same_block` |
//! | G6-T4 | votes whose signatures do not hold: relabelled, moved, signed for another network or with another epoch's key | each is refused by name; the injectors pay for each, and a fourth offence bans | `g6_t4_forged_votes_are_refused_and_their_senders_banned` |
//! | G7-E2 (G7 · S4) | G6-T1's two-faced validator, on a chain bonded at genesis | its evidence becomes a slash, committed once: its whole bond burns on every honest ledger, no honest bond does, and the chain goes on | `g7_e2_a_two_faced_validator_loses_its_bond` |
//! | G7 · S7 | one validator of four signs through a signer served on a socket (plan D18), which stops for a while and then serves again | the node never faults: it counts the requests nobody answered and skips those votes; the chain goes on; served again, the same log signs again, and every ledger agrees | `g7_s7_a_validator_whose_signer_stops_loses_votes_not_its_node` |
//! | G6-T5 | none: four validators with transactions, and an observing peer (S9, D31) | each validator's per-height block figures sum to a recount over its own ledger; what it published is what the observer recounts of it; every verification site is timed. Each validator's table and OpenMetrics text are printed | `g6_t5_the_cost_of_post_quantum_signatures_is_measured_and_recounted` |
//!
//! Tests wait on conditions, never on fixed sleeps, except where the property itself is about
//! time passing: G6-T2's "no tip moves for 5 s". Deadlines are generous, for slow runners.
//! G6-T5's tables print with `--nocapture`.

mod common;

use std::{collections::BTreeSet, future::Future, sync::Arc, time::Duration};

use common::{
    BOND, Chain, FAST, FEE_COIN, NET, TempDir,
    adversary::{Adversary, Injector},
    live::{
        Custody, Wire, addresses, assert_agree, briefs, disk_parts, highest, lowest_tip,
        memory_parts, reach, start, until,
    },
    memory_ledger,
    observer::{KEY, Observer, SIG, Tally},
    pay_fee, payment, priced,
};
use hux_crypto::{
    context::Network,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_network::{peer::PeerId, peers::PeerState};
use hux_node::{HeightCost, Parts, Refusal, Site, Timeouts, Validator, http};
use hux_signer::{LocalSigner, RemoteSigner, VoteSigner};
use hux_state::{
    builder,
    fee::fee,
    logic::signature_logic,
    stf::{InvalidTx, StfError},
    store::{StateStore, memory::MemoryStore},
};
use hux_types::{
    codec::Codec,
    consensus::{Block, BlockId, Evidence, LogicProof, Transaction, ValidatorId, Vote, VotePhase},
};

type Node = Validator<MemoryStore, LocalSigner>;

/// Waits, at most `deadline`, until `check` answers `true`; `what` names the condition.
async fn eventually<F, Fut>(deadline: Duration, what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let end = tokio::time::Instant::now() + deadline;
    while !check().await {
        assert!(tokio::time::Instant::now() < end, "never {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Starts validators `which` of `chain` on memory stores, each dialling those started before
/// it, their datagrams through `wire`.
async fn honest(
    chain: &Chain,
    which: &[usize],
    dirs: &[TempDir],
    timeouts: impl Fn(usize) -> Timeouts,
    wire: &Arc<Wire>,
) -> Vec<Node> {
    let mut nodes: Vec<Node> = Vec::new();
    for &i in which {
        let bootstrap = addresses(&nodes.iter().collect::<Vec<_>>());
        let parts = memory_parts(chain, i, dirs[i].path());
        nodes.push(start(chain, i, parts, bootstrap, timeouts(i), Some(wire.clone())).await);
    }
    nodes
}

/// Stops every node, asserting none faulted, and asserts their ledgers agree up to the lowest
/// tip among them, which must be at least `height`.
async fn stop_and_agree<S: StateStore + Send + 'static>(
    nodes: Vec<Validator<S, LocalSigner>>,
    height: u64,
) {
    let mut ledgers = Vec::new();
    for node in nodes {
        ledgers.push(node.stop().await.expect("no node faulted").ledger);
    }
    let refs: Vec<_> = ledgers.iter().collect();
    let tip = lowest_tip(&refs);
    assert!(tip >= height, "a node stopped at {tip}, below {height}");
    assert_agree(&refs, tip);
}

fn ports(nodes: &[&Node]) -> Vec<u16> {
    nodes.iter().map(|n| n.listen_addr().port()).collect()
}

fn tips(nodes: &[Node]) -> Vec<u64> {
    nodes
        .iter()
        .map(|n| n.status().borrow().tip.height)
        .collect()
}

// ─── G6-T1 ───────────────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6_t1_a_two_faced_validator_cannot_split_the_chain() {
    const ADVERSARY: usize = 3;
    let chain = Arc::new(Chain::new(4, "devnet-g6-t1"));
    let dirs: Vec<TempDir> = (0..4).map(|i| TempDir::new(&format!("t1-{i}"))).collect();
    let wire = Wire::new();
    let nodes = honest(&chain, &[0, 1, 2], &dirs, |_| FAST, &wire).await;
    // Face 0 reaches validator 0, face 1 validators 1 and 2: each half sees a different vote.
    let halves = [addresses(&[&nodes[0]]), addresses(&[&nodes[1], &nodes[2]])];
    let adversary = Adversary::start(
        chain.clone(),
        ADVERSARY,
        halves,
        wire.clone(),
        nodes[0].peer_id(),
    )
    .await;

    // It must have proposed twice at one height at least once: its turn comes every 4 heights,
    // once it has synced.
    eventually(
        Duration::from_secs(120),
        "an equivocating proposal",
        || async {
            adversary
                .stats
                .equivocations
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0
        },
    )
    .await;
    let target = highest(&nodes.iter().collect::<Vec<_>>()) + 4;
    for node in &nodes {
        reach(node, target, Duration::from_secs(120)).await;
    }

    // Every honest node keeps evidence against the adversary, and against no one else: of its
    // double votes, not only of its two proposals.
    let double_vote = |evidence: &[Evidence]| {
        // A `match` since G7 · S2 added causal regression, which is not a double vote.
        evidence.iter().any(|e| {
            matches!(e, Evidence::DoubleSign(double) if double.phase() != VotePhase::PrePrepare)
        })
    };
    for node in &nodes {
        eventually(
            Duration::from_secs(30),
            "evidence of a double vote",
            || async { double_vote(&node.evidence().await.unwrap()) },
        )
        .await;
        let offenders: BTreeSet<_> = node
            .evidence()
            .await
            .unwrap()
            .iter()
            .map(Evidence::offender)
            .collect();
        assert_eq!(
            offenders,
            BTreeSet::from([adversary.id]),
            "evidence names the adversary and only it"
        );
        // Its two blocks are valid: equivocation is evidence, never an invalid proposal (D34).
        assert_eq!(
            node.invalid_proposals().await.unwrap(),
            Vec::new(),
            "a valid block is never recorded as an invalid proposal"
        );
    }
    assert!(
        adversary
            .stats
            .double_votes
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0
    );
    adversary.stop().await;
    stop_and_agree(nodes, target).await;
}

// ─── G7-E2 (G7 · S4) ─────────────────────────────────────────────────────────────────────────

/// The HUX `node`'s committed blocks burned, from its OpenMetrics text (`hux_burned_total`).
async fn burned(node: &Node) -> u128 {
    let text = node.metrics().await.unwrap().text;
    text.lines()
        .find_map(|line| line.strip_prefix("hux_burned_total "))
        .map(|value| value.trim().parse().unwrap())
        .unwrap_or(0)
}

/// The value of the sample `name` (no labels) in OpenMetrics `text`, if there is one.
fn sample(text: &str, name: &str) -> Option<u128> {
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .map(|value| value.trim().parse().unwrap())
}

/// `GET /metrics` from `node`, over HTTP on a loopback port, as the launcher and an operator
/// read it (G7 · S9): the routes served for the one request, then stopped.
async fn scrape(node: &Node) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let routes = tokio::spawn(http::serve(listener, node.client()));
    let (code, text) =
        tokio::task::spawn_blocking(move || http::request(address, "GET", "/metrics", &[]))
            .await
            .unwrap()
            .unwrap();
    routes.abort();
    assert_eq!(code, 200, "{text}");
    text
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g7_e2_a_two_faced_validator_loses_its_bond() {
    // G6-T1's adversary on a chain bonded at genesis: its double votes become evidence, the
    // evidence a slash, and the slash burns its bond, the whole of it, on every honest ledger.
    // The devnet's gas price is 0, so the bond is all a block here burns.
    const ADVERSARY: usize = 3;
    let chain = Arc::new(Chain::bonded(4, "devnet-g7-e2"));
    let dirs: Vec<TempDir> = (0..4).map(|i| TempDir::new(&format!("e2-{i}"))).collect();
    let wire = Wire::new();
    let nodes = honest(&chain, &[0, 1, 2], &dirs, |_| FAST, &wire).await;
    let halves = [addresses(&[&nodes[0]]), addresses(&[&nodes[1], &nodes[2]])];
    let adversary = Adversary::start(
        chain.clone(),
        ADVERSARY,
        halves,
        wire.clone(),
        nodes[0].peer_id(),
    )
    .await;

    for node in &nodes {
        eventually(Duration::from_secs(120), "the bond burned", || async {
            burned(node).await == BOND
        })
        .await;
    }
    // The chain goes on past the slash; nothing more burns.
    let target = highest(&nodes.iter().collect::<Vec<_>>()) + 2;
    for node in &nodes {
        reach(node, target, Duration::from_secs(60)).await;
        assert_eq!(burned(node).await, BOND, "burned once");
        let offenders: BTreeSet<_> = node
            .evidence()
            .await
            .unwrap()
            .iter()
            .map(Evidence::offender)
            .collect();
        assert_eq!(offenders, BTreeSet::from([adversary.id]));
    }
    let built: usize = nodes.iter().map(|n| n.status().borrow().slashes).sum();
    assert!(built >= 1, "an honest node built the slash");
    adversary.stop().await;

    // On every ledger: the adversary's bond gone by one committed slash, the others' bonds live.
    let bond = |i: usize| chain.bond(i).unwrap().commitment();
    let mut ledgers = Vec::new();
    for node in nodes {
        ledgers.push(node.stop().await.expect("no node faulted").ledger);
    }
    let refs: Vec<_> = ledgers.iter().collect();
    let tip = lowest_tip(&refs);
    assert_agree(&refs, tip);
    for ledger in &ledgers {
        assert!(ledger.store().resource(&bond(ADVERSARY)).unwrap().is_none());
        for honest in 0..3 {
            assert!(ledger.store().resource(&bond(honest)).unwrap().is_some());
        }
        let slashes: Vec<_> = (1..=tip)
            .flat_map(|h| ledger.store().block(h).unwrap().unwrap().body)
            .filter(|tx| tx.body.consumed == [bond(ADVERSARY)])
            .collect();
        assert_eq!(slashes.len(), 1, "one slash committed");
    }
}

// ─── G7 · S6: the economy, live ──────────────────────────────────────────────────────────────

/// What a fee-paying payment ([`pay_fee`]) burns: its one fee coin's HUX less its one output's.
fn burn_of(tx: &Transaction) -> u128 {
    FEE_COIN - tx.outputs[0].quantity
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g7_s6_the_live_cluster_pays_fees_slashes_and_changes_a_parameter() {
    // G7-E2's adversary, on a chain that also prices gas at 1 from genesis: the economy's three
    // rules (a fee, a slash, a parameter change) on real validators over localhost QUIC.
    const ADVERSARY: usize = 3;
    let chain = Arc::new(Chain::economy(4, "devnet-g7-s6", 1));
    let dirs: Vec<TempDir> = (0..4).map(|i| TempDir::new(&format!("s6-{i}"))).collect();
    let wire = Wire::new();
    let nodes = honest(&chain, &[0, 1, 2], &dirs, |_| FAST, &wire).await;
    let halves = [addresses(&[&nodes[0]]), addresses(&[&nodes[1], &nodes[2]])];
    let adversary = Adversary::start(
        chain.clone(),
        ADVERSARY,
        halves,
        wire.clone(),
        nodes[0].peer_id(),
    )
    .await;

    // 1. Fees at price 1: owners 1 to 4 each pay a fee coin on, through the honest nodes in
    //    turn. Every one burns, and nothing but the fees and the adversary's bond burns.
    let before: Vec<Transaction> = (1..=4).map(|o| pay_fee(o, 0, 1)).collect();
    assert!(
        before.iter().all(|tx| burn_of(tx) > 0),
        "a price above 0 burns"
    );
    for (k, tx) in before.iter().enumerate() {
        let admitted = nodes[k % 3].submit(tx.encode()).await.unwrap();
        assert_eq!(admitted.unwrap(), tx.id());
    }
    let paid_before: u128 = before.iter().map(burn_of).sum();
    for node in &nodes {
        eventually(
            Duration::from_secs(120),
            "the bond and the fees burned",
            || async { burned(node).await == BOND + paid_before },
        )
        .await;
    }

    // 2. The three honest validators, a quorum of four, sign a change raising the price to 2
    //    with their registered Transaction keys. Submitted to one node, it reaches the others'
    //    pools by gossip, and is in force on each from the block after the one including it.
    let keys: Vec<_> = (0..3)
        .map(|i| (chain.keys[i].id, chain.keys[i].tx_key()))
        .collect();
    let signers: Vec<(ValidatorId, _)> = keys.iter().map(|(id, key)| (*id, key)).collect();
    let current = chain.parameters().expect("an economy chain is governed");
    let change = builder::change_parameters(NET, current, &priced(2), &signers).unwrap();
    let admitted = nodes[1].submit(change.encode()).await.unwrap();
    assert_eq!(admitted.unwrap(), change.id());
    for node in &nodes {
        eventually(Duration::from_secs(60), "the price raised", || async {
            node.parameters().await.unwrap().gas_price == 2
        })
        .await;
    }

    // 3. Under price 2: a payment paying price 1's fee is refused by every node, by name; four
    //    paying price 2's are admitted and commit.
    let stale = pay_fee(5, 0, 1);
    for node in &nodes {
        let refused = node.submit(stale.encode()).await.unwrap();
        assert!(
            matches!(
                refused,
                Err(Refusal::Invalid(StfError::Invalid(
                    InvalidTx::Underpaid { .. }
                )))
            ),
            "{refused:?}"
        );
    }
    let after: Vec<Transaction> = (5..=8).map(|o| pay_fee(o, 1, 2)).collect();
    for (k, tx) in after.iter().enumerate() {
        let admitted = nodes[k % 3].submit(tx.encode()).await.unwrap();
        assert_eq!(admitted.unwrap(), tx.id());
    }
    let paid_after: u128 = after.iter().map(burn_of).sum();
    assert!(
        after.iter().map(burn_of).min() > before.iter().map(burn_of).max(),
        "the same shape of payment burns more at the higher price"
    );
    for node in &nodes {
        eventually(Duration::from_secs(60), "the later fees burned", || async {
            burned(node).await == BOND + paid_before + paid_after
        })
        .await;
    }
    adversary.stop().await;

    // 4. `/metrics` over HTTP (G7 · S9), with the node's own report taken just after: nothing is
    //    left to commit but empty blocks, so the state both describe is the one each ledger
    //    holds when stopped, below.
    let mut scraped = Vec::new();
    for node in &nodes {
        let text = scrape(node).await;
        let report = node.metrics().await.unwrap();
        scraped.push((text, report));
    }

    // 5. On every ledger, recounted from its blocks: one slash of the adversary's bond and none
    //    of an honest one; the one change, the price it set in force; every payment committed
    //    once, each having paid at least the fee at the price in force at its height, 1 up to
    //    and including the change's block, 2 after it (G7-E4).
    let bond = |i: usize| chain.bond(i).unwrap().commitment();
    let mut ledgers = Vec::new();
    for node in nodes {
        ledgers.push(node.stop().await.expect("no node faulted").ledger);
    }
    let refs: Vec<_> = ledgers.iter().collect();
    let tip = lowest_tip(&refs);
    assert_agree(&refs, tip);
    let payments: BTreeSet<_> = before.iter().chain(&after).map(Transaction::id).collect();
    for ledger in &ledgers {
        assert!(ledger.store().resource(&bond(ADVERSARY)).unwrap().is_none());
        for honest in 0..3 {
            assert!(ledger.store().resource(&bond(honest)).unwrap().is_some());
        }
        assert_eq!(ledger.parameters().unwrap().gas_price, 2);
        let committed: Vec<(u64, Transaction)> = (1..=tip)
            .flat_map(|h| {
                let body = ledger.store().block(h).unwrap().unwrap().body;
                body.into_iter().map(move |tx| (h, tx))
            })
            .collect();
        let slashes = committed
            .iter()
            .filter(|(_, tx)| matches!(tx.body.proofs.as_slice(), [LogicProof::Evidence(_)]));
        assert_eq!(slashes.count(), 1, "one slash committed");
        let changes: Vec<u64> = committed
            .iter()
            .filter(|(_, tx)| tx.id() == change.id())
            .map(|(h, _)| *h)
            .collect();
        let [changed_at] = changes[..] else {
            panic!("the change committed {} times", changes.len());
        };
        let mut seen = BTreeSet::new();
        for (height, tx) in committed
            .iter()
            .filter(|(_, tx)| payments.contains(&tx.id()))
        {
            assert!(seen.insert(tx.id()), "a payment committed twice");
            let price = if *height <= changed_at { 1 } else { 2 };
            let due = fee(
                &common::params().governed_by(&priced(price)),
                &tx.body.weight,
            )
            .unwrap();
            assert!(
                burn_of(tx) >= due,
                "at height {height}, under price {price}"
            );
        }
        assert_eq!(seen, payments, "every payment committed");
        assert!(!committed.iter().any(|(_, tx)| tx.id() == stale.id()));
    }

    // 6. What each node served over HTTP is what its ledger holds: the burn, the one slash and
    //    the one change; the live resources and spent nullifiers, which its own report's
    //    latest sample also gives; its block checks, on the ledger's workers. The ledgers are in
    //    memory here, so no disk size is served (a redb ledger's is checked in
    //    `tests/metrics.rs` and, across processes, in `tests/devnet.rs`).
    for (ledger, (text, report)) in ledgers.iter().zip(&scraped) {
        let sizes = ledger.store().sizes().unwrap();
        assert_eq!(
            sample(text, "hux_burned_total"),
            Some(BOND + paid_before + paid_after)
        );
        assert_eq!(sample(text, "hux_slashes_total"), Some(1), "{text}");
        assert_eq!(sample(text, "hux_parameter_changes_total"), Some(1));
        assert_eq!(
            sample(text, "hux_state_resources"),
            Some(u128::from(sizes.resources))
        );
        assert_eq!(
            sample(text, "hux_state_nullifiers"),
            Some(u128::from(sizes.spent))
        );
        assert_eq!(sample(text, "hux_state_disk_bytes"), None);
        let latest = report.heights.iter().rev().find_map(|r| r.state).unwrap();
        assert_eq!(
            (latest.resources, latest.spent),
            (sizes.resources, sizes.spent),
            "the report's latest sample"
        );
        assert!(sample(text, "hux_block_checks_total").unwrap() > 0);
        assert_eq!(
            sample(text, "hux_block_check_workers"),
            Some(ledger.workers() as u128)
        );
        assert!(text.ends_with("# EOF\n"));
    }
}

// ─── G7 · S7: a signer that stops, live ──────────────────────────────────────────────────────

/// The heights in `heights` at which `signer` holds a vote. A signer keeps only the last two
/// heights it signed (consensus spec §8), so this sees its newest votes, not its history.
fn signed_heights(signer: &LocalSigner, heights: std::ops::RangeInclusive<u64>) -> Vec<u64> {
    heights
        .filter(|&h| !signer.signed_at(h).unwrap().is_empty())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g7_s7_a_validator_whose_signer_stops_loses_votes_not_its_node() {
    // Validators 0 to 2 sign from logs of their own; validator 3 through a socket, its signer
    // on a thread of the test (as in a process of its own). The three are a quorum of four, so
    // the chain need not wait for 3: what this shows is that 3 survives its signer's absence,
    // and signs again from the same log once it is back.
    const REMOTE: usize = 3;
    let chain = Chain::new(4, "devnet-g7-s7");
    let dirs: Vec<TempDir> = (0..4).map(|i| TempDir::new(&format!("s7-{i}"))).collect();
    let wire = Wire::new();
    let nodes = honest(&chain, &[0, 1, 2], &dirs, |_| FAST, &wire).await;
    let custody_dir = dirs[REMOTE].path().join("s");
    let custody = Custody::start(&custody_dir, chain.signer(REMOTE, dirs[REMOTE].path()));
    let client = RemoteSigner::connect(
        custody.socket(),
        NET,
        chain.keys[REMOTE].id,
        hux_signer::client::DEFAULT_TIMEOUT,
    )
    .unwrap();
    let parts = Parts {
        ledger: memory_ledger(),
        signer: client,
        store: chain.memory_store(),
    };
    let bootstrap = addresses(&nodes.iter().collect::<Vec<_>>());
    let remote = start(&chain, REMOTE, parts, bootstrap, FAST, Some(wire.clone())).await;

    // 1. Served: the remote validator follows the chain and signs through the socket.
    reach(&remote, 4, Duration::from_secs(60)).await;
    let signer = custody.stop();
    // A validator votes at most one height above its tip.
    let stopped_at = remote.status().borrow().tip.height;
    assert!(
        !signed_heights(&signer, 1..=stopped_at + 1).is_empty(),
        "validator 3 never signed through its socket"
    );

    // 2. Not served: the chain goes on without its votes (the three are a quorum). The node
    //    asks, is not answered, counts it, and does not fault.
    for node in &nodes {
        reach(node, stopped_at + 5, Duration::from_secs(60)).await;
    }
    until(
        &remote,
        Duration::from_secs(30),
        "a request unanswered",
        |s| s.signer_unreachable > 0,
    )
    .await;

    // 3. Served again, from the same log: the client finds it on its next request, and the
    //    validator signs again at heights decided after the restart.
    let custody = Custody::start(&custody_dir, signer);
    let restarted_at = highest(&nodes.iter().collect::<Vec<_>>());
    let target = restarted_at + 5;
    reach(&remote, target, Duration::from_secs(120)).await;
    for node in &nodes {
        reach(node, target, Duration::from_secs(60)).await;
    }
    let status = remote.status().borrow().clone();
    assert_eq!(status.unsigned, 0, "the signer refused nothing: {status:?}");

    // Validator 3 stops first, so its log's newest votes (the last two heights it signed) are
    // read where it stood, and the three cannot go on deciding heights above them with it.
    // A node that faulted would say so here, as its stop's error.
    let parts = remote.stop().await.expect("validator 3 faulted");
    let mut ledgers = vec![parts.ledger];
    let signer = custody.stop();
    let last = lowest_tip(&[&ledgers[0]]) + 1;
    let after = signed_heights(&signer, restarted_at + 1..=last);
    assert!(
        !after.is_empty(),
        "validator 3 never signed again after its signer came back (heights {}..={last}); \
         stopped at {stopped_at}; its newest votes at {:?}; its last status: {status:#?}",
        restarted_at + 1,
        signed_heights(&signer, 1..=last),
    );
    for node in nodes {
        ledgers.push(node.stop().await.unwrap().ledger);
    }
    let refs: Vec<_> = ledgers.iter().collect();
    let tip = lowest_tip(&refs);
    assert!(tip >= target);
    assert_agree(&refs, tip);
}

// ─── G6-T2 ───────────────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6_t2_a_partition_stalls_the_chain_and_healing_resumes_it() {
    let chain = Chain::new(4, "devnet-g6-t2");
    let dirs: Vec<TempDir> = (0..4).map(|i| TempDir::new(&format!("t2-{i}"))).collect();
    let wire = Wire::new();
    let nodes = honest(&chain, &[0, 1, 2, 3], &dirs, |_| FAST, &wire).await;
    for node in &nodes {
        reach(node, 5, Duration::from_secs(60)).await;
    }

    // Two against two: neither side holds a quorum of three.
    wire.partition(
        &ports(&[&nodes[0], &nodes[1]]),
        &ports(&[&nodes[2], &nodes[3]]),
    );
    // A decision whose votes were already delivered may still land: let it.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = tips(&nodes);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(tips(&nodes), before, "a tip moved without a quorum");

    wire.heal();
    let target = before.iter().max().unwrap() + 5;
    for node in &nodes {
        reach(node, target, Duration::from_secs(120)).await;
    }
    stop_and_agree(nodes, target).await;
}

// ─── G6-T3 ───────────────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6_t3_a_leader_restarted_after_signing_proposes_the_same_block() {
    // The height whose round-0 leader crashes, and that leader: `leader(h, 0)` is `ids[h % 4]`.
    const HEIGHT: u64 = 6;
    const LEADER: usize = (HEIGHT % 4) as usize;
    let chain = Chain::new(4, "devnet-g6-t3");
    assert_eq!(chain.set.leader(HEIGHT, 0), chain.keys[LEADER].id);
    let dirs: Vec<TempDir> = (0..4).map(|i| TempDir::new(&format!("t3-{i}"))).collect();
    let wire = Wire::new();
    // The leader waits a second before each height, time to mute it once it reaches the height
    // before; the others never time out its proposal, so round 0 waits for its restart.
    let leader_timeouts = Timeouts {
        commit: Duration::from_secs(1),
        ..FAST
    };
    let patient = Timeouts {
        propose: Duration::from_secs(600),
        ..FAST
    };
    let others: Vec<usize> = (0..4).filter(|&i| i != LEADER).collect();
    let nodes = honest(&chain, &others, &dirs, |_| patient, &wire).await;
    let bootstrap = addresses(&nodes.iter().collect::<Vec<_>>());
    let parts = disk_parts(&chain, LEADER, dirs[LEADER].path());
    let leader = start(
        &chain,
        LEADER,
        parts,
        bootstrap.clone(),
        leader_timeouts,
        Some(wire.clone()),
    )
    .await;

    // At the height before, it goes silent: it still hears, but nothing it sends arrives.
    reach(&leader, HEIGHT - 1, Duration::from_secs(60)).await;
    let port = leader.listen_addr().port();
    wire.mute(port, true);
    let mut status = leader.status();
    let signed = tokio::time::timeout(
        Duration::from_secs(30),
        status.wait_for(|s| s.proposed.is_some_and(|(h, _, _)| h == HEIGHT)),
    )
    .await
    .expect("the leader signs its proposal")
    .unwrap()
    .proposed
    .unwrap();
    assert_eq!(signed.1, 0, "proposed in round 0");
    let block = signed.2;
    for node in &nodes {
        assert!(
            node.status().borrow().tip.height < HEIGHT,
            "decided without the proposal"
        );
    }

    // The crash: its task is dropped mid-flight, its files kept. It restarts on them and is
    // given a transaction a fresh block would include.
    leader.abort().await;
    wire.mute(port, false);
    let parts = disk_parts(&chain, LEADER, dirs[LEADER].path());
    let leader = start(&chain, LEADER, parts, bootstrap, leader_timeouts, None).await;
    let tx = payment(0);
    leader.submit(tx.encode()).await.unwrap().unwrap();

    for node in &nodes {
        reach(node, HEIGHT, Duration::from_secs(90)).await;
    }
    let parts = leader.stop().await.expect("the leader did not fault");
    let at_height = parts.signer.signed_at(HEIGHT).unwrap();
    let pre_prepares: Vec<_> = at_height
        .iter()
        .filter(|v| v.phase == VotePhase::PrePrepare)
        .collect();
    assert_eq!(pre_prepares.len(), 1, "one PrePrepare at the height");
    assert_eq!(pre_prepares[0].block_id, block);

    let mut ledgers = Vec::new();
    for node in nodes {
        ledgers.push(node.stop().await.expect("no node faulted").ledger);
    }
    for ledger in &ledgers {
        let decided = ledger.store().block(HEIGHT).unwrap().unwrap();
        assert_eq!(decided.id(), block, "the block signed before the crash");
        assert!(
            decided.body.iter().all(|t| t.id() != tx.id()),
            "not a block built after the restart"
        );
    }
    let refs: Vec<_> = ledgers.iter().collect();
    assert_agree(&refs, lowest_tip(&refs));
}

// ─── G6-T4 ───────────────────────────────────────────────────────────────────────────────────

/// The forgeries of G6-T4, each claiming validator 0's vote for a block no one proposed, at
/// `height`, each in its own slot so that none is a duplicate of another.
fn forgeries(chain: &Chain, height: u64) -> [Vote; 6] {
    let suite = AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1);
    let voter = chain.keys[0].id;
    let key = chain.keys[0].vote_key(0);
    let block = BlockId([0x77; 32]);
    let sign = |key: &_, network, height, round, phase| {
        Vote::sign(key, suite, network, height, round, phase, block, voter).unwrap()
    };
    let net = common::NET;
    // A genuine Prepare relabelled to Commit.
    let mut relabelled = sign(&key, net, height, 0, VotePhase::Prepare);
    relabelled.phase = VotePhase::Commit;
    // A genuine vote moved to another round.
    let mut moved_round = sign(&key, net, height, 0, VotePhase::Prepare);
    moved_round.round = 1;
    // A genuine vote moved to another height.
    let mut moved_height = sign(&key, net, height + 1, 2, VotePhase::Prepare);
    moved_height.height = height;
    // Signed with the real key, for mainnet.
    let mainnet = sign(&key, Network::Mainnet, height, 3, VotePhase::Prepare);
    // Signed with the real key of another epoch.
    let other_epoch = sign(
        &chain.keys[0].vote_key(1),
        net,
        height,
        4,
        VotePhase::Prepare,
    );
    // The fourth offence: another relabelling.
    let mut fourth = sign(&key, net, height, 5, VotePhase::Prepare);
    fourth.phase = VotePhase::Commit;
    [
        relabelled,
        moved_round,
        moved_height,
        mainnet,
        other_epoch,
        fourth,
    ]
}

/// The height every forgery should claim: the one validator 0 has just started, so that each
/// node's window, `current − 1 ..= current + 1`, holds it for the whole `timeout_commit`.
/// The height after the next tip validator 0 commits: one no message has been signed at yet.
/// Waits at most a minute, and a chain that does not move fails with every validator's round
/// ([`briefs`]), not a hang (the CI matrix waited 15 minutes here once, then failed elsewhere
/// with nothing to read; later it failed here with validator 0's side alone, which could not
/// say where the others were).
async fn fresh_height(nodes: &[Node]) -> u64 {
    let node = &nodes[0];
    let now = node.status().borrow().tip.height;
    let mut status = node.status();
    let moved = tokio::time::timeout(
        Duration::from_secs(60),
        status.wait_for(|s| s.tip.height > now),
    )
    .await;
    match moved {
        Ok(Ok(status)) => status.tip.height + 1,
        _ => panic!(
            "the chain did not move past {now} in 60 s; by validator:{}",
            briefs(&nodes.iter().collect::<Vec<_>>())
        ),
    }
}

async fn bad_signatures(node: &Node) -> u64 {
    node.status()
        .borrow()
        .refused_by
        .get("bad_signature")
        .copied()
        .unwrap_or(0)
}

async fn state_of(node: &Node, peer: PeerId) -> PeerState {
    node.peer_state(peer).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6_t4_forged_votes_are_refused_and_their_senders_banned() {
    let chain = Chain::new(4, "devnet-g6-t4");
    let dirs: Vec<TempDir> = (0..4).map(|i| TempDir::new(&format!("t4-{i}"))).collect();
    let wire = Wire::new();
    // Two seconds between heights: the forgeries arrive inside every node's window.
    let slow = Timeouts {
        commit: Duration::from_secs(2),
        ..FAST
    };
    let nodes = honest(&chain, &[0, 1, 2, 3], &dirs, |_| slow, &wire).await;
    let all = addresses(&nodes.iter().collect::<Vec<_>>());
    let peers: Vec<PeerId> = nodes.iter().map(|n| n.peer_id()).collect();
    let injectors = [
        Injector::start(0xE1, all.clone()).await,
        Injector::start(0xE2, all).await,
    ];
    for injector in &injectors {
        injector.ready(&peers, Duration::from_secs(60)).await;
    }

    let height = fresh_height(&nodes).await;
    let [
        relabelled,
        moved_round,
        moved_height,
        mainnet,
        other_epoch,
        _,
    ] = forgeries(&chain, height);
    // Three from the first, two from the second: each stays under the ban threshold.
    for vote in [relabelled, moved_round, moved_height] {
        injectors[0].publish(vote).await;
    }
    for vote in [mainnet, other_epoch] {
        injectors[1].publish(vote).await;
    }

    for node in &nodes {
        eventually(Duration::from_secs(30), "five bad signatures", || async {
            bad_signatures(node).await >= 5
        })
        .await;
    }
    // Nothing else is counted late.
    tokio::time::sleep(Duration::from_millis(500)).await;
    for node in &nodes {
        assert_eq!(
            bad_signatures(node).await,
            5,
            "each forgery refused by name, once"
        );
        for injector in &injectors {
            assert_ne!(
                state_of(node, injector.peer_id()).await,
                PeerState::Banned,
                "banned under the threshold"
            );
        }
    }

    // A fourth offence from the first injector crosses the threshold.
    let height = fresh_height(&nodes).await;
    let [.., fourth] = forgeries(&chain, height);
    injectors[0].publish(fourth).await;
    for node in &nodes {
        eventually(
            Duration::from_secs(30),
            "the first injector banned",
            || async { state_of(node, injectors[0].peer_id()).await == PeerState::Banned },
        )
        .await;
        assert_ne!(
            state_of(node, injectors[1].peer_id()).await,
            PeerState::Banned
        );
    }

    let target = highest(&nodes.iter().collect::<Vec<_>>()) + 2;
    for node in &nodes {
        reach(node, target, Duration::from_secs(60)).await;
    }
    for injector in injectors {
        injector.stop();
    }
    stop_and_agree(nodes, target).await;
}

// ─── G6-T5 ───────────────────────────────────────────────────────────────────────────────────

/// A block recounted from its parts: all bytes, ML-DSA signatures, ML-DSA keys, and the witness
/// verifications one check of it makes. Every input in G6-T5 is a coin of one owner spent with
/// one witness, so a check verifies each witness once.
struct BlockRecount {
    total: u64,
    signatures: u64,
    keys: u64,
    witness_per_check: u64,
}

fn recount_block(block: &Block) -> BlockRecount {
    let witnesses: u64 = block.body.iter().map(|tx| tx.witnesses.len() as u64).sum();
    BlockRecount {
        total: block.encode().len() as u64,
        signatures: witnesses + block.qc.as_ref().map_or(0, |qc| qc.sigs().len() as u64),
        keys: block
            .body
            .iter()
            .flat_map(|tx| &tx.outputs)
            .filter(|output| output.logic_ref == signature_logic())
            .count() as u64,
        witness_per_check: witnesses,
    }
}

/// Where a validator's published figures at `height` differ from the observer's recount of
/// the messages it authored there: `None` if they agree. (Both are empty at a height the
/// validator caught up on instead of voting.)
fn published_differs(record: Option<&HeightCost>, tally: Tally) -> Option<String> {
    let published = record.map(|r| r.published).unwrap_or_default();
    let agree = published.total == tally.total
        && (published.signatures, published.signature)
            == (tally.signatures, tally.signatures * SIG)
        && (published.keys, published.key) == (tally.keys, tally.keys * KEY);
    (!agree).then(|| format!("reported {published:?}, recounted {tally:?}"))
}

/// A share of `total`, in percent.
fn share(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        100.0 * part as f64 / total as f64
    }
}

/// One validator's per-height table, as the gate prints it.
fn table(name: &str, heights: &[HeightCost]) -> String {
    let mut out = format!(
        "G6-T5 · {name} · {}-{}\n\
         {:>6} | {:>7} {:>6} {:>6} | {:>7} {:>6} {:>6} | {:>7} {:>6} {:>6} | {:>12} {:>12} {:>12} {:>12} | {:>8}\n",
        std::env::consts::ARCH,
        std::env::consts::OS,
        "height",
        "block B",
        "sig %",
        "key %",
        "recv B",
        "sig %",
        "key %",
        "pub B",
        "sig %",
        "key %",
        "envelope",
        "vote",
        "certificate",
        "witness",
        "wall ms",
    );
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    for h in heights {
        let block = h.block.as_ref().map(|b| b.bytes).unwrap_or_default();
        let sites: Vec<String> = Site::ALL
            .iter()
            .map(|&site| {
                let v = h.at(site);
                format!("{}/{:.2}ms", v.count, ms(v.time))
            })
            .collect();
        out += &format!(
            "{:>6} | {:>7} {:>6.1} {:>6.1} | {:>7} {:>6.1} {:>6.1} | {:>7} {:>6.1} {:>6.1} | {:>12} {:>12} {:>12} {:>12} | {:>8}\n",
            h.height,
            block.total,
            share(block.signature, block.total),
            share(block.key, block.total),
            h.received.total,
            share(h.received.signature, h.received.total),
            share(h.received.key, h.received.total),
            h.published.total,
            share(h.published.signature, h.published.total),
            share(h.published.key, h.published.total),
            sites[0],
            sites[1],
            sites[2],
            sites[3],
            h.wall.map_or("-".to_string(), |w| format!("{:.1}", ms(w))),
        );
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6_t5_the_cost_of_post_quantum_signatures_is_measured_and_recounted() {
    /// The heights whose published traffic the observer recounts.
    const WINDOW: u64 = 8;
    let chain = Chain::new(4, "devnet-g6-t5");
    let dirs: Vec<TempDir> = (0..4).map(|i| TempDir::new(&format!("t5-{i}"))).collect();
    let wire = Wire::new();
    let nodes = honest(&chain, &[0, 1, 2, 3], &dirs, |_| FAST, &wire).await;
    let refs: Vec<&Node> = nodes.iter().collect();
    let observer = Observer::start(88, addresses(&refs)).await;
    let peers: Vec<PeerId> = nodes.iter().map(Validator::peer_id).collect();
    observer.ready(&peers, Duration::from_secs(60)).await;

    // The window opens two heights after the observer has heard every validator directly, so
    // every message naming a height in it is published once the observer is in the mesh, and
    // closes two heights before the tips stop being waited for, so no validator publishes for
    // it any more (a validator re-broadcasts at its tip's height and the next only).
    let from = highest(&refs) + 2;
    let to = from + WINDOW - 1;
    for node in &nodes {
        reach(node, from, Duration::from_secs(60)).await;
    }
    for k in 0..12u64 {
        let tx = payment(k).encode();
        nodes[(k % 4) as usize].submit(tx).await.unwrap().unwrap();
    }
    for node in &nodes {
        reach(node, to + 2, Duration::from_secs(120)).await;
    }

    // Published: what each validator reports, height by height, is what the observer recounts
    // of the messages it authored. A delivery still in flight is waited for, not slept on.
    for (i, node) in nodes.iter().enumerate() {
        let author = node.peer_id();
        let end = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let heights = node.metrics().await.unwrap().heights;
            let differ: Vec<(u64, String)> = (from..=to)
                .filter_map(|h| {
                    let record = heights.iter().find(|r| r.height == h);
                    published_differs(record, observer.tally(author, h)).map(|d| (h, d))
                })
                .collect();
            if differ.is_empty() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < end,
                "validator {i}'s published traffic is not the observer's recount: {differ:#?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    // Not an empty comparison: every height's decision took a quorum's votes, each of which
    // went out through its own validator's publish.
    for h in from..=to {
        let published = peers
            .iter()
            .filter(|&&p| observer.tally(p, h).envelopes > 0)
            .count();
        assert!(
            published >= chain.set.quorum(),
            "at height {h} only {published} validators were heard publishing"
        );
    }

    // The block figures: every height a validator committed, recounted from its own ledger.
    let mut reports = Vec::new();
    for node in &nodes {
        reports.push(node.metrics().await.unwrap());
    }
    observer.stop();
    let mut ledgers = Vec::new();
    for node in nodes {
        ledgers.push(node.stop().await.expect("no node faulted").ledger);
    }
    let refs: Vec<_> = ledgers.iter().collect();
    assert_agree(&refs, lowest_tip(&refs));

    for (i, (report, ledger)) in reports.iter().zip(&ledgers).enumerate() {
        let committed: Vec<&HeightCost> = report
            .heights
            .iter()
            .filter(|r| r.block.is_some())
            .collect();
        let tip = committed.last().expect("a committed height").height;
        assert_eq!(
            committed.iter().map(|r| r.height).collect::<Vec<_>>(),
            (1..=tip).collect::<Vec<_>>(),
            "validator {i} reports every height it committed, once"
        );
        let (mut reported, mut recounted) = ([0u64; 6], [0u64; 6]);
        for record in &committed {
            let cost = record.block.as_ref().unwrap();
            let block = ledger.store().block(record.height).unwrap().unwrap();
            assert_eq!(
                cost.id,
                block.id(),
                "validator {i}, height {}",
                record.height
            );
            let again = recount_block(&block);
            let checks = u64::from(cost.checks);
            for (sum, figure) in reported.iter_mut().zip([
                cost.bytes.total,
                cost.bytes.signature,
                cost.bytes.key,
                cost.witness.count,
                cost.certificate.count,
                cost.bytes.signatures + cost.bytes.keys,
            ]) {
                *sum += figure;
            }
            for (sum, figure) in recounted.iter_mut().zip([
                again.total,
                again.signatures * SIG,
                again.keys * KEY,
                checks * again.witness_per_check,
                u64::from(cost.judged),
                again.signatures + again.keys,
            ]) {
                *sum += figure;
            }
            assert!(cost.checks >= 1, "validator {i}: every block is checked");
        }
        assert_eq!(
            reported, recounted,
            "validator {i}: [bytes, signature bytes, key bytes, witness verifications, \
             certificate verifications, signatures and keys] reported against recounted"
        );

        // Every site was measured, and transactions put witnesses and keys in blocks.
        for site in Site::ALL {
            let made: u64 = report.heights.iter().map(|h| h.at(site).count).sum();
            let time: Duration = report.heights.iter().map(|h| h.at(site).time).sum();
            assert!(
                made > 0 && time > Duration::ZERO,
                "validator {i}: nothing measured at {}",
                site.name()
            );
        }
        assert!(
            committed
                .iter()
                .any(|r| r.block.as_ref().unwrap().bytes.keys > 0)
        );
        assert!(report.heights.iter().any(|r| r.received.total > 0));

        println!("{}", table(&format!("validator {i}"), &report.heights));
        println!("{}", report.text);
    }
}
