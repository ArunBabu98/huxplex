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
//! | (G7 · S10, D21) a validator given a record it could not publish is refused at start, by name; its own, published once a peer is there to take it (it starts alone), is found through the DHT, and from that peer's store by a node that cannot reach the validator | `g7_s10_a_validator_publishes_its_record_and_only_its_own` |
//! | (G7 · S11, D23) on the mempool topic a validator forwards a transaction its pool admits, and never bytes that are no transaction or a transaction whose witness does not verify; their sender is banned for them | `g7_s11_the_mempool_topic_carries_only_what_a_pool_admits` |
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g7_s10_a_validator_publishes_its_record_and_only_its_own() {
    use hux_crypto::{signature::Keypair, signaturescheme::SignatureSchemeId};
    use hux_network::{
        node::{Node as NetworkNode, NodeConfig},
        record::{ValidatorAddress, sign_validator_record},
    };
    let chain = Chain::new(4, "devnet-s10-live-record");
    let dir = TempDir::new("record0");
    // What a record says of the address is the operator's; it is not the listening socket's.
    let address: SocketAddr = "127.0.0.1:7999".parse().unwrap();
    let record = |signer: usize, of: usize| {
        let named = ValidatorAddress {
            peer: chain.keys[of].peer,
            address,
        };
        sign_validator_record(
            &chain.keys[signer].tx_key(),
            &chain.keys[of].id,
            &named,
            1,
            common::NET.as_str(),
        )
        .unwrap()
    };
    let config = |entry| {
        let mut config = ValidatorConfig::new(
            chain.config(0, FAST),
            chain.keys[0].transport_seed.clone(),
            "127.0.0.1:0".parse().unwrap(),
        );
        config.heartbeat = Duration::from_millis(200);
        config.record = Some(entry);
        config
    };
    let parts = || Parts {
        ledger: memory_ledger(),
        signer: chain.signer(0, dir.path()),
        store: chain.memory_store(),
    };

    // 1. Another validator's record, or one in its name signed by another's key: refused at
    //    start, each by name, rather than by every peer later.
    for (entry, why) in [
        (record(1, 1), "not stored under its own key"),
        (record(1, 0), "registered Transaction key"),
    ] {
        let p = parts();
        let refused = Validator::start(config(entry), p.ledger, p.signer, p.store).await;
        let error = refused.err().expect("refused").to_string();
        assert!(error.contains(why), "{why}: {error}");
    }

    // 2. Its own: published once a peer is there to take it (it starts with none), then found
    //    by a node that knows the set, with what it says.
    let own = record(0, 0);
    let p = parts();
    let validator: Node = Validator::start(config(own.clone()), p.ledger, p.signer, p.store)
        .await
        .unwrap();
    let mut observer = NodeConfig::new(
        common::NET,
        Keypair::generate(SignatureSchemeId::Dilithium2, [0xAB; 32]).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    );
    observer.bootstrap = vec![(validator.peer_id(), validator.listen_addr())];
    observer.validators = Some(chain.set.clone());
    let observer = NetworkNode::start(observer).await.unwrap();
    let found = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(found) = observer
                .get_validator_record(chain.keys[0].id)
                .await
                .unwrap()
            {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("the validator's record found");
    assert_eq!(found.0, own);
    assert_eq!(
        found.1,
        ValidatorAddress {
            peer: chain.keys[0].peer,
            address
        }
    );

    // 3. Published to that peer, not only held by the validator: a node that can reach the
    //    observer but not the validator finds the record in the observer's store. The validator
    //    started alone, so its first put had no peer to take it; only trying again put it there.
    let unreachable = validator.listen_addr().port();
    let mut cut_off = NodeConfig::new(
        common::NET,
        Keypair::generate(SignatureSchemeId::Dilithium2, [0xCD; 32]).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    );
    cut_off.bootstrap = vec![(observer.peer_id(), observer.listen_addr())];
    cut_off.validators = Some(chain.set.clone());
    cut_off.datagram_filter = Some(Arc::new(Unreachable(unreachable)));
    let cut_off = NetworkNode::start(cut_off).await.unwrap();
    // Slow by design, not by load: each lookup by the cut-off node, and the validator's put
    // once the cut-off node is in its routing table, waits out the DHT's 10 s query timeout on
    // the peer it cannot reach. About 20 s in all.
    let relayed = tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            if let Some(found) = cut_off
                .get_validator_record(chain.keys[0].id)
                .await
                .unwrap()
            {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("the record in the observer's store");
    assert_eq!(relayed.0, own);
    cut_off.shutdown().await;
    observer.shutdown().await;
    validator.stop().await.unwrap();
}

/// G7 D23, live: a sender reaches an observer only through a validator, on the mempool topic.
/// The sender's valid payment crosses, so the path works; its junk and its forged payments
/// never do, though each is a valid gossip envelope, and the validator bans the sender for
/// them: four offences, at the ban threshold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g7_s11_the_mempool_topic_carries_only_what_a_pool_admits() {
    use std::sync::Mutex;

    use hux_crypto::{signature::Keypair, signaturescheme::SignatureSchemeId};
    use hux_network::{
        message::GossipMessage,
        node::{Node as NetworkNode, NodeConfig, NodeEvent},
        peers::PeerState,
        topic::GossipTopic,
    };
    let chain = Chain::new(1, "devnet-s11-live-mempool");
    let dir = TempDir::new("mempool0");
    let validator = start(&chain, 0, &dir, None, vec![]).await;
    let peer = |seed: u8, filter: Option<u16>| {
        let mut config = NodeConfig::new(
            common::NET,
            Keypair::generate(SignatureSchemeId::Dilithium2, [seed; 32]).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        );
        config.bootstrap = vec![(validator.peer_id(), validator.listen_addr())];
        config.topics = vec![GossipTopic::shard_mempool(0)];
        config.heartbeat = Duration::from_millis(200);
        config.datagram_filter = filter.map(|port| Arc::new(Unreachable(port)) as Arc<_>);
        config
    };
    let sender = NetworkNode::start(peer(0xC1, None)).await.unwrap();
    let (sender_id, sender_port) = (sender.peer_id(), sender.listen_addr().port());
    let (sender, _sender_events) = sender.split();
    // The observer cannot reach the sender: what it hears from it, the validator forwarded.
    let (observer, mut events) = NetworkNode::start(peer(0xC2, Some(sender_port)))
        .await
        .unwrap()
        .split();
    let heard = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let noted = heard.clone();
    let drain = tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            if let NodeEvent::Gossip { message, .. } = event {
                noted.lock().unwrap().push(message.payload);
            }
        }
    });
    let key = Keypair::generate(SignatureSchemeId::Dilithium2, [0xC1; 32]).unwrap();
    let publish = |payload: Vec<u8>| {
        let message = GossipMessage::sign(
            &key,
            GossipTopic::shard_mempool(0),
            common::NET.as_str(),
            payload,
        )
        .unwrap();
        let sender = sender.clone();
        async move { sender.publish(message).await }
    };

    // 1. Admitted, forwarded. Sent again until it crosses (each time a new envelope, until the
    //    meshes form): a copy, or once committed a spent coin, costs the sender nothing.
    let valid = payment(0).encode();
    let crossed = tokio::time::timeout(Duration::from_secs(60), async {
        while !heard.lock().unwrap().contains(&valid) {
            let _ = publish(valid.clone()).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    })
    .await;
    assert!(
        crossed.is_ok(),
        "the admitted payment never crossed the validator"
    );

    // 2. Refused for what they are: withheld, and each costs the sender. -20 twice and -30
    //    twice reach the ban threshold of -100.
    let junk = vec![
        b"no transaction".to_vec(),
        b"nor this".to_vec(),
        common::forged_pay(2, 0).encode(),
        common::forged_pay(2, 1).encode(),
    ];
    for payload in &junk {
        let sent = tokio::time::timeout(Duration::from_secs(30), async {
            while publish(payload.clone()).await.is_err() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(sent.is_ok(), "the sender could not publish");
    }
    let banned = tokio::time::timeout(Duration::from_secs(60), async {
        while validator.peer_state(sender_id).await.unwrap() != PeerState::Banned {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(banned.is_ok(), "the sender of junk was never banned");
    // Judged before the ban, so anything forwarded was forwarded already; a margin for it to
    // cross all the same.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let heard = heard.lock().unwrap().clone();
    for payload in &junk {
        assert!(
            !heard.contains(payload),
            "the validator forwarded what its pool refused: {:?}",
            &payload[..payload.len().min(16)]
        );
    }
    drain.abort();
    observer.shutdown().await;
    sender.shutdown().await;
    validator.stop().await.unwrap();
}

/// Drops every datagram to or from one port: a node that cannot reach it.
#[derive(Debug)]
struct Unreachable(u16);

impl hux_network::transport::socket::DatagramFilter for Unreachable {
    fn deliver(&self, from: SocketAddr, to: SocketAddr, _: &[u8]) -> bool {
        from.port() != self.0 && to.port() != self.0
    }
}
