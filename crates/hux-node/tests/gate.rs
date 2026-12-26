//! **G6 · S8** — the gate's live tests ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D16, D27): the faults G6 must survive, injected into real validators on localhost QUIC.
//!
//! | Gate test | The fault | What must hold | Test |
//! |---|---|---|---|
//! | G6-T1 | one validator of four two-faced: block to one half, `nil` to the other; two blocks as leader | agreement; the chain moves; every honest node keeps evidence naming it, and only it | `g6_t1_a_two_faced_validator_cannot_split_the_chain` |
//! | G6-T2 | a 2 \| 2 partition | no tip moves while it lasts; after it heals the chain goes on and agrees | `g6_t2_a_partition_stalls_the_chain_and_healing_resumes_it` |
//! | G6-T3 | the leader crashes after signing its proposal, before anyone receives it, and restarts from its files | the others decide the block it signed; its signer holds one `PrePrepare` there | `g6_t3_a_leader_restarted_after_signing_proposes_the_same_block` |
//! | G6-T4 | votes whose signatures do not hold: relabelled, moved, signed for another network or with another epoch's key | each is refused by name; the injectors pay for each, and a fourth offence bans | `g6_t4_forged_votes_are_refused_and_their_senders_banned` |
//!
//! Tests wait on conditions, never on fixed sleeps, except where the property itself is about
//! time passing: G6-T2's "no tip moves for 5 s". Deadlines are generous, for slow runners.

mod common;

use std::{collections::BTreeSet, future::Future, sync::Arc, time::Duration};

use common::{
    Chain, FAST, TempDir,
    adversary::{Adversary, Injector},
    live::{
        Wire, addresses, assert_agree, disk_parts, highest, lowest_tip, memory_parts, reach, start,
    },
    payment,
};
use hux_crypto::{
    context::Network,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_network::{peer::PeerId, peers::PeerState};
use hux_node::{Timeouts, Validator};
use hux_signer::{LocalSigner, VoteSigner};
use hux_state::store::{StateStore, memory::MemoryStore};
use hux_types::{
    codec::Codec,
    consensus::{BlockId, Evidence, Vote, VotePhase},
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

/// Starts validators `which` of `chain` on memory stores, each dialling those started before it
/// and every peer in `extra`, their datagrams through `wire`.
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
        evidence.iter().any(|e| {
            let Evidence::DoubleSign(double) = e;
            double.phase() != VotePhase::PrePrepare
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
    }
    assert!(
        adversary
            .stats
            .double_votes
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0
    );
    adversary.stop();
    stop_and_agree(nodes, target).await;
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
async fn fresh_height(node: &Node) -> u64 {
    let now = node.status().borrow().tip.height;
    let mut status = node.status();
    status
        .wait_for(|s| s.tip.height > now)
        .await
        .unwrap()
        .tip
        .height
        + 1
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

    let height = fresh_height(&nodes[0]).await;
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
    let height = fresh_height(&nodes[0]).await;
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
