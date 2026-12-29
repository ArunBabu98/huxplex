//! **G6 · S7** — validators on real QUIC ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! S7, D26): each a [`Validator`] (an engine over `hux-network`'s node) with its own ledger,
//! consensus store and signer, on localhost.
//!
//! | The plan's "done when" | Test |
//! |---|---|
//! | one validator produces and finalizes blocks alone (the action plan's intermediate milestone) | `g6_s7_a_validator_alone_finalizes_blocks_on_the_network` |
//! | a 4-node cluster finalizes 100 heights with transactions | `g6_s7_four_nodes_finalize_100_heights_with_transactions` |
//! | a restarted node resumes at its tip | `g6_s7_a_restarted_node_resumes_at_its_tip` |
//! | (S9, D31) a validator alone, whose every publish fails, counts nothing as published | `g6_s9_a_validator_alone_counts_nothing_as_published` |
//!
//! Tests wait on conditions (a status reaching a height), never on fixed sleeps, with generous
//! deadlines for slow runners (G5's lesson), and check agreement on the stopped validators'
//! ledgers block by block.

mod common;

use std::{collections::BTreeSet, net::SocketAddr, sync::Arc, time::Duration};

use common::{Chain, FAST, TempDir, memory_ledger, payment};
use hux_network::peer::PeerId;
use hux_node::{Bytes, Parts, Site, Validator, ValidatorConfig};
use hux_signer::LocalSigner;
use hux_state::store::{StateStore, memory::MemoryStore};
use hux_types::{codec::Codec, consensus::TxId};

type Node = Validator<MemoryStore, LocalSigner>;

/// Validator `i` of `chain`, on `parts` (fresh if `None`), dialling `bootstrap`.
async fn start(
    chain: &Chain,
    i: usize,
    dir: &TempDir,
    parts: Option<Parts<MemoryStore, LocalSigner>>,
    bootstrap: Vec<(PeerId, SocketAddr)>,
) -> Node {
    let mut config = ValidatorConfig::new(
        chain.config(i, FAST),
        chain.keys[i].transport_seed.clone(),
        "127.0.0.1:0".parse().unwrap(),
    );
    config.bootstrap = bootstrap;
    config.heartbeat = Duration::from_millis(200);
    let parts = parts.unwrap_or_else(|| Parts {
        ledger: memory_ledger(),
        signer: chain.signer(i, dir.path()),
        store: chain.memory_store(),
    });
    Validator::start(config, parts.ledger, parts.signer, parts.store)
        .await
        .unwrap()
}

/// Starts every validator of `chain`, each dialling those started before it.
async fn cluster(chain: &Chain, dirs: &[TempDir]) -> Vec<Node> {
    let mut nodes: Vec<Node> = Vec::new();
    for (i, dir) in dirs.iter().enumerate() {
        let bootstrap = nodes
            .iter()
            .map(|n| (n.peer_id(), n.listen_addr()))
            .collect();
        nodes.push(start(chain, i, dir, None, bootstrap).await);
    }
    nodes
}

/// Waits until `node`'s tip reaches `height`, at most `deadline`.
async fn reach(node: &Node, height: u64, deadline: Duration) {
    let mut status = node.status();
    let reached = tokio::time::timeout(deadline, status.wait_for(|s| s.tip.height >= height)).await;
    assert!(
        matches!(reached, Ok(Ok(_))),
        "stuck at {:?}, waiting for height {height}",
        node.status().borrow().tip
    );
}

/// Every transaction in a ledger up to `height`, in order.
fn included<S: StateStore>(parts: &Parts<S, LocalSigner>, height: u64) -> Vec<TxId> {
    (1..=height)
        .flat_map(|h| parts.ledger.store().block(h).unwrap().unwrap().body)
        .map(|tx| tx.id())
        .collect()
}

/// Asserts that every ledger holds the same blocks up to `height`.
fn assert_agree<S: StateStore>(all: &[Parts<S, LocalSigner>], height: u64) {
    for h in 0..=height {
        let ids: BTreeSet<_> = all
            .iter()
            .map(|p| p.ledger.store().block(h).unwrap().expect("a block").id())
            .collect();
        assert_eq!(ids.len(), 1, "the validators disagree at height {h}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6_s7_a_validator_alone_finalizes_blocks_on_the_network() {
    let chain = Chain::new(1, "devnet-s7-live-alone");
    let dir = TempDir::new("alone");
    // Built before the node starts: a lone validator decides a block every `timeout_commit`,
    // whatever the test is doing.
    let tx = payment(0);
    let node = start(&chain, 0, &dir, None, Vec::new()).await;
    node.submit(tx.encode()).await.unwrap().unwrap();
    // Admitted at this tip, so in the next block.
    let admitted = node.status().borrow().tip.height;
    reach(&node, admitted + 10, Duration::from_secs(60)).await;
    let parts = node.stop().await.unwrap();
    let tip = parts.ledger.tip().unwrap().unwrap().height;
    assert_eq!(
        included(&parts, tip),
        vec![tx.id()],
        "included exactly once"
    );
    let block = parts.ledger.store().block(admitted + 1).unwrap().unwrap();
    assert_eq!(block.body.len(), 1, "in the block after it was admitted");
}

/// Only what the network accepted is published (S9, D31): with no peer, every publish is refused,
/// so a validator alone reports none, while it still decides, applies and verifies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6_s9_a_validator_alone_counts_nothing_as_published() {
    let chain = Chain::new(1, "devnet-s9-live-alone");
    let dir = TempDir::new("alone-s9");
    let node = start(&chain, 0, &dir, None, Vec::new()).await;
    node.submit(payment(0).encode()).await.unwrap().unwrap();
    // Admitted at this tip, so in the next block (as S7 asserts). A lone validator decides a
    // height every `timeout_commit`, so it may already be several heights on when the payment
    // is admitted (locally its block was anywhere from height 2 to 13). The wait runs from the
    // admission: waiting for height 5 alone could read the metrics before the payment's block,
    // and its witness, were checked (found by the CI matrix, 2026-12-29).
    let admitted = node.status().borrow().tip.height;
    reach(&node, (admitted + 1).max(5), Duration::from_secs(60)).await;
    let report = node.metrics().await.unwrap();
    node.stop().await.unwrap();

    let decided = report.heights.iter().filter(|h| h.block.is_some()).count();
    assert!(decided >= 5, "it decided heights: {decided}");
    for height in &report.heights {
        assert_eq!(
            height.published,
            Bytes::default(),
            "height {}",
            height.height
        );
        // No peer, so no gossip received either.
        assert_eq!(
            height.received,
            Bytes::default(),
            "height {}",
            height.height
        );
        assert_eq!(height.at(Site::Envelope).count, 0);
    }
    // Its own messages still go through the pipeline, and its blocks through the ledger.
    let sum = |site| report.heights.iter().map(|h| h.at(site).count).sum::<u64>();
    assert!(sum(Site::Vote) > 0 && sum(Site::Certificate) > 0 && sum(Site::Witness) > 0);
    assert!(
        report
            .text
            .contains("hux_bytes_total{scope=\"published\",part=\"all\"} 0\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6_s7_four_nodes_finalize_100_heights_with_transactions() {
    const HEIGHTS: u64 = 100;
    let chain = Arc::new(Chain::new(4, "devnet-s7-live-four"));
    let dirs: Vec<TempDir> = (0..4).map(|i| TempDir::new(&format!("four{i}"))).collect();
    let nodes = cluster(&chain, &dirs).await;
    // A payment every few heights, each to a validator in turn; gossip spreads it.
    let mut submitted = Vec::new();
    for k in 0..20u64 {
        reach(&nodes[0], k * 4, Duration::from_secs(60)).await;
        let tx = payment(k);
        nodes[k as usize % 4]
            .submit(tx.encode())
            .await
            .unwrap()
            .unwrap();
        submitted.push(tx.id());
    }
    for node in &nodes {
        reach(node, HEIGHTS, Duration::from_secs(240)).await;
    }
    let mut all = Vec::new();
    for node in nodes {
        all.push(node.stop().await.unwrap());
    }
    assert_agree(&all, HEIGHTS);
    let ids = included(&all[0], HEIGHTS);
    let unique: BTreeSet<TxId> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len(), "a transaction included twice");
    assert_eq!(
        unique,
        submitted.into_iter().collect(),
        "a payment was lost"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6_s7_a_restarted_node_resumes_at_its_tip() {
    let chain = Arc::new(Chain::new(4, "devnet-s7-live-restart"));
    let dirs: Vec<TempDir> = (0..4)
        .map(|i| TempDir::new(&format!("restart{i}")))
        .collect();
    let mut nodes = cluster(&chain, &dirs).await;
    reach(&nodes[3], 10, Duration::from_secs(120)).await;

    let stopped = nodes.pop().unwrap().stop().await.unwrap();
    let tip = stopped.ledger.tip().unwrap().unwrap().height;
    // Three of four are a quorum: the chain goes on without validator 3.
    for node in &nodes {
        reach(node, tip + 10, Duration::from_secs(120)).await;
    }

    let bootstrap = nodes
        .iter()
        .map(|n| (n.peer_id(), n.listen_addr()))
        .collect();
    let restarted = start(&chain, 3, &dirs[3], Some(stopped), bootstrap).await;
    assert_eq!(
        restarted.status().borrow().tip.height,
        tip,
        "resumed at the tip it stopped at"
    );
    let target = nodes[0].status().borrow().tip.height + 5;
    nodes.push(restarted);
    for node in &nodes {
        reach(node, target, Duration::from_secs(120)).await;
    }
    let mut all = Vec::new();
    for node in nodes {
        all.push(node.stop().await.unwrap());
    }
    assert_agree(&all, target);
}
