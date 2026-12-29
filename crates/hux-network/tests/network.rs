//! Gate **G5** at the swarm level — real nodes over the real transport, on localhost.
//!
//! | Test | Property |
//! |---|---|
//! | **exit** | 5 nodes discover each other, mutually authenticate over QUIC with ML-DSA certificates, gossip, and sustain sessions |
//! | **G5-T2** | every peer a node knows is the `PeerId` of the key it authenticated with |
//! | **G5-T3** | a flood of malformed, forged and replayed messages is not amplified; the offender is banned |
//! | **G5-T4** | under 20% packet loss and a healed partition, every honest node converges |
//! | **G5-T5** | the live DHT refuses forged, re-keyed and cross-network records |
//! | **D28** | a peer that crashed and restarted on its key is heard again, while its dead connection lingers and once it times out |
//! | **D35** | a peer that crashed while holding two connections, the per-peer limit, is heard again at once: the refusal of its new connection replaces the dead ones |
//! | **D33** | `shutdown` stops a node though a clone of its handle lives on: its peers see it go, its events end, its clones are refused |
//! | **D40** | on a judged topic a node forwards a message only when its application says so, and never one it withholds; other topics are forwarded as before |
//!
//! The attacker in G5-T3 and G5-T5 is a real libp2p peer with a valid Huxplex transport identity
//! — the strongest adversary that can reach a node at all — built here from the public transport
//! and stock GossipSub / Kademlia, with none of the node's validation.

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use futures::StreamExt;
use hux_crypto::{
    bip32::{KeyPurpose, derive_mldsa_seed_for_purpose},
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
};
use hux_network::{
    message::{DhtEntry, GossipMessage},
    node::{Node, NodeConfig, NodeError, NodeEvent, NodeHandle, Propagation},
    peer::PeerId,
    peers::Offence,
    topic::GossipTopic,
    transport::{
        p2p::{HuxTransport, socket_to_multiaddr},
        socket::DatagramFilter,
        tls::TransportIdentity,
    },
};
use hux_types::codec::Codec;
use libp2p::{
    StreamProtocol, Swarm,
    core::Transport as _,
    gossipsub::{self, IdentTopic, MessageAuthenticity, MessageId, ValidationMode},
    kad::{self, Quorum, Record, RecordKey, store::MemoryStore},
    swarm::{NetworkBehaviour, SwarmEvent},
};
use tokio::sync::mpsc::Receiver;

const NET: Network = Network::Testnet;

fn transport_key(i: u8) -> Keypair {
    let seed = derive_mldsa_seed_for_purpose([i; 64], KeyPurpose::Transport, 0);
    Keypair::generate(SignatureSchemeId::Dilithium2, seed).unwrap()
}

fn author_key(i: u8) -> Keypair {
    let seed = derive_mldsa_seed_for_purpose([i; 64], KeyPurpose::Transaction, 0);
    Keypair::generate(SignatureSchemeId::Dilithium2, seed).unwrap()
}

fn topics() -> Vec<GossipTopic> {
    vec![GossipTopic::intents(), GossipTopic::shard_blocks(0)]
}

async fn start(
    i: u8,
    bootstrap: &[(PeerId, SocketAddr)],
    filter: Option<Arc<dyn DatagramFilter>>,
) -> (NodeHandle, Receiver<NodeEvent>) {
    start_with(i, bootstrap, filter, |_| {}).await
}

/// As [`start`], with a chance to adjust the config.
async fn start_with(
    i: u8,
    bootstrap: &[(PeerId, SocketAddr)],
    filter: Option<Arc<dyn DatagramFilter>>,
    adjust: impl FnOnce(&mut NodeConfig),
) -> (NodeHandle, Receiver<NodeEvent>) {
    let mut config = NodeConfig::new(NET, transport_key(i), "127.0.0.1:0".parse().unwrap());
    config.topics = topics();
    config.heartbeat = Duration::from_millis(200);
    config.bootstrap = bootstrap.to_vec();
    config.datagram_filter = filter;
    adjust(&mut config);
    Node::start(config).await.unwrap().split()
}

/// A bootstrap node and `n - 1` others pointed at it.
async fn network(
    n: u8,
    filter: Option<Arc<dyn DatagramFilter>>,
) -> Vec<(NodeHandle, Receiver<NodeEvent>)> {
    let first = start(0, &[], filter.clone()).await;
    let boot = [(first.0.peer_id(), first.0.listen_addr())];
    let mut nodes = vec![first];
    for i in 1..n {
        nodes.push(start(i, &boot, filter.clone()).await);
    }
    nodes
}

/// Polls `check` until it holds or `within` elapses.
async fn eventually<F, Fut>(within: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

async fn fully_connected(nodes: &[NodeHandle]) -> bool {
    for node in nodes {
        if node.connected_peers().await.unwrap().len() < nodes.len() - 1 {
            return false;
        }
    }
    true
}

/// Collects every gossip payload each node receives, in the background.
fn collect(events: Vec<Receiver<NodeEvent>>) -> Vec<Arc<Mutex<Vec<NodeEvent>>>> {
    events
        .into_iter()
        .map(|mut rx| {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let sink = seen.clone();
            tokio::spawn(async move {
                while let Some(event) = rx.recv().await {
                    sink.lock().unwrap().push(event);
                }
            });
            seen
        })
        .collect()
}

/// The payloads delivered, each checked to come with the time its envelope's signature check
/// took (G6 · S9, D31): an ML-DSA verification is never free.
fn payloads(events: &Mutex<Vec<NodeEvent>>) -> HashSet<Vec<u8>> {
    events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|e| match e {
            NodeEvent::Gossip {
                message,
                verified_in,
                ..
            } => {
                assert!(
                    *verified_in > Duration::ZERO,
                    "a delivered envelope reports no verification time"
                );
                Some(message.payload.clone())
            }
            _ => None,
        })
        .collect()
}

fn gossip(author: u8, topic: GossipTopic, payload: &[u8]) -> GossipMessage {
    GossipMessage::sign(&author_key(author), topic, NET.as_str(), payload.to_vec()).unwrap()
}

// ─── G5 exit — five nodes ────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g5_exit_five_nodes_discover_authenticate_gossip_and_sustain_sessions() {
    let (handles, events): (Vec<_>, Vec<_>) = network(5, None).await.into_iter().unzip();
    let seen = collect(events);

    // Discovery: only node 0 was configured; everyone else is found through Kademlia.
    assert!(
        eventually(Duration::from_secs(15), || fully_connected(&handles)).await,
        "5 nodes did not all discover and authenticate each other"
    );
    // Kademlia adds a peer to its routing table once the peer has confirmed the protocol on a
    // stream, which can trail the connection itself — on a slow CI runner, by long enough to see
    // three entries instead of four (PR #24, x86_64 and macOS legs). Discovery is the property,
    // so wait for it rather than sample it.
    assert!(
        eventually(Duration::from_secs(15), || {
            let handles = handles.clone();
            async move {
                for node in &handles {
                    if node.routing_table().await.unwrap().len() != 4 {
                        return false;
                    }
                }
                true
            }
        })
        .await,
        "a routing table never learned all four other nodes"
    );

    // G5-T2, live: every authenticated peer is exactly the PeerId of a key in this network.
    let expected: HashSet<PeerId> = (0..5)
        .map(|i| PeerId::from_ml_dsa_pk(transport_key(i).public_key().clone()))
        .collect();
    for (i, node) in handles.iter().enumerate() {
        let connected: HashSet<PeerId> =
            node.connected_peers().await.unwrap().into_iter().collect();
        let mut others = expected.clone();
        others.remove(&node.peer_id());
        assert_eq!(
            connected, others,
            "node {i} is connected to a peer it should not know"
        );
    }

    // Gossip from every node reaches every other.
    for (i, node) in handles.iter().enumerate() {
        node.publish(gossip(
            i as u8,
            GossipTopic::intents(),
            format!("round 1 from {i}").as_bytes(),
        ))
        .await
        .unwrap();
    }
    let all_received = |round: usize| {
        let seen = seen.clone();
        async move {
            (0..5).all(|n| {
                let got = payloads(&seen[n]);
                (0..5)
                    .filter(|&i| i != n)
                    .all(|i| got.contains(format!("round {round} from {i}").as_bytes()))
            })
        }
    };
    assert!(
        eventually(Duration::from_secs(10), || all_received(1)).await,
        "gossip did not reach every node"
    );

    // Sessions are sustained: the same connections carry a second round, with no reconnection.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        fully_connected(&handles).await,
        "sessions dropped while idle"
    );
    for (i, node) in handles.iter().enumerate() {
        node.publish(gossip(
            i as u8,
            GossipTopic::shard_blocks(0),
            format!("round 2 from {i}").as_bytes(),
        ))
        .await
        .unwrap();
    }
    assert!(
        eventually(Duration::from_secs(10), || all_received(2)).await,
        "second round lost"
    );
    for events in &seen {
        assert!(
            !events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, NodeEvent::PeerDisconnected(_))),
            "a session was torn down"
        );
    }
}

// ─── The attacker ────────────────────────────────────────────────────────────────────────────

#[derive(NetworkBehaviour)]
struct Attacker {
    gossipsub: gossipsub::Behaviour,
    kad: kad::Behaviour<MemoryStore>,
}

/// A peer with a valid transport identity and stock GossipSub + Kademlia speaking Huxplex's
/// protocol names — and none of a node's validation.
fn attacker(seed: u8) -> (Swarm<Attacker>, PeerId) {
    let identity = Arc::new(TransportIdentity::new(transport_key(seed)).unwrap());
    let peer = identity.peer_id();
    let local = peer.to_libp2p();
    let gossip_config = gossipsub::ConfigBuilder::default()
        .protocol_id_prefix(format!("/huxplex/{NET}/meshsub"))
        .validation_mode(ValidationMode::Anonymous)
        .message_id_fn(|m| MessageId::new(&hux_crypto::hash::shake::shake256_32(&m.data)))
        .heartbeat_interval(Duration::from_millis(200))
        .build()
        .unwrap();
    let kad_config = kad::Config::new(
        StreamProtocol::try_from_owned(format!("/huxplex/{NET}/kad/1.0.0")).unwrap(),
    );
    let behaviour = Attacker {
        gossipsub: gossipsub::Behaviour::new(MessageAuthenticity::Anonymous, gossip_config)
            .unwrap(),
        kad: kad::Behaviour::with_config(local, MemoryStore::new(local), kad_config),
    };
    let swarm = Swarm::new(
        HuxTransport::new(identity, NET).boxed(),
        behaviour,
        local,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(60)),
    );
    (swarm, peer)
}

/// Drives the attacker's swarm in the background, reporting whether it is still connected to
/// `target`.
fn run_attacker(
    mut swarm: Swarm<Attacker>,
    mut outbox: tokio::sync::mpsc::UnboundedReceiver<AttackerCommand>,
) -> Arc<Mutex<Vec<String>>> {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                cmd = outbox.recv() => match cmd {
                    Some(AttackerCommand::Publish(topic, data)) => {
                        let _ = swarm.behaviour_mut().gossipsub.publish(IdentTopic::new(topic), data);
                    }
                    Some(AttackerCommand::Put(record)) => {
                        let _ = swarm.behaviour_mut().kad.put_record(record, Quorum::One);
                    }
                    Some(AttackerCommand::Dial(peer, addr)) => {
                        swarm.behaviour_mut().kad.add_address(&peer.to_libp2p(), socket_to_multiaddr(addr));
                        let _ = swarm.dial(
                            libp2p::swarm::dial_opts::DialOpts::peer_id(peer.to_libp2p())
                                .addresses(vec![socket_to_multiaddr(addr)])
                                .build(),
                        );
                    }
                    None => break,
                },
                event = swarm.select_next_some() => {
                    let line = match event {
                        SwarmEvent::ConnectionEstablished { peer_id, .. } => format!("connected {peer_id}"),
                        SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } => format!("closed {peer_id}"),
                        _ => continue,
                    };
                    sink.lock().unwrap().push(line);
                }
            }
        }
    });
    log
}

enum AttackerCommand {
    Publish(String, Vec<u8>),
    Put(Record),
    Dial(PeerId, SocketAddr),
}

// ─── G5-T3 — amplification bounded, offender banned ──────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g5_t3_a_flood_is_not_amplified_and_the_offender_is_banned() {
    // victim ←→ bystander, and the attacker connected to the victim only.
    let victim = start(40, &[], None).await;
    let bystander = start(41, &[(victim.0.peer_id(), victim.0.listen_addr())], None).await;
    let handles = [victim.0.clone(), bystander.0.clone()];
    assert!(eventually(Duration::from_secs(10), || fully_connected(&handles)).await);
    let seen = collect(vec![victim.1, bystander.1]);

    // One attacker per kind of garbage: undecodable bytes, a forged signature, and a valid message
    // replayed onto a topic it was not signed for. One each, because GossipSub graylists a peer
    // at its second invalid delivery and drops everything after — a single attacker cycling
    // through kinds shows the victim only whichever two arrive first.
    let mut forged = gossip(43, GossipTopic::intents(), b"forged");
    forged.sig.bytes[0] ^= 0x01;
    let replayed = gossip(43, GossipTopic::shard_blocks(0), b"replayed onto intents");
    let garbage = |kind: Offence, i: u32| match kind {
        Offence::Malformed => format!("not an envelope {i}").into_bytes(),
        Offence::InvalidSignature => {
            let mut m = forged.clone();
            m.payload = format!("forged {i}").into_bytes();
            m.encode()
        }
        _ => {
            let mut m = replayed.clone();
            m.payload = format!("replayed {i}").into_bytes();
            m.encode()
        }
    };

    for (seed, kind) in [
        (42u8, Offence::Malformed),
        (45, Offence::InvalidSignature),
        (46, Offence::CrossContextReplay),
    ] {
        let (mut swarm, attacker_id) = attacker(seed);
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&IdentTopic::new("huxplex/intents"))
            .unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let attacker_log = run_attacker(swarm, rx);
        tx.send(AttackerCommand::Dial(
            handles[0].peer_id(),
            handles[0].listen_addr(),
        ))
        .unwrap();
        assert!(
            eventually(Duration::from_secs(10), || {
                let h = handles[0].clone();
                async move { h.connected_peers().await.unwrap().contains(&attacker_id) }
            })
            .await,
            "{kind:?} attacker never connected"
        );

        // First prove the path: GossipSub publishes to nobody until the victim is in the
        // attacker's mesh, and a fixed pause is only a guess at when that is — one second was not
        // enough on a slow runner (CI run 37743273385, x86_64). Send until one arrives.
        let rejected = || {
            seen[0]
                .lock()
                .unwrap()
                .iter()
                .filter(|e| matches!(e, NodeEvent::Rejected { from, .. } if *from == attacker_id))
                .count()
        };
        let mut sent = 0u32;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while rejected() == 0 && tokio::time::Instant::now() < deadline {
            tx.send(AttackerCommand::Publish(
                "huxplex/intents".into(),
                garbage(kind, sent),
            ))
            .unwrap();
            sent += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            rejected() > 0,
            "no {kind:?} message reached the victim in {sent} tries"
        );

        // Then a short burst, and silence. GossipSub graylists the attacker at its second invalid
        // delivery and drops the rest unseen, so the node's own score stops short of a ban; an
        // attacker that then goes quiet would stay connected forever unless the graylisting
        // itself bans (`Offence::GossipGraylisted`). Flooding *until* banned would hide that — the
        // graylist decays and lets more offences through.
        for _ in 0..10 {
            tx.send(AttackerCommand::Publish(
                "huxplex/intents".into(),
                garbage(kind, sent),
            ))
            .unwrap();
            sent += 1;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let is_banned = || {
            let seen = seen[0].clone();
            async move {
                seen.lock()
                    .unwrap()
                    .iter()
                    .any(|e| matches!(e, NodeEvent::PeerBanned(p) if *p == attacker_id))
            }
        };
        assert!(
            eventually(Duration::from_secs(10), is_banned).await,
            "{kind:?} attacker never banned after {sent} messages"
        );

        // The victim drops its connection, and the attacker sees it closed.
        assert!(
            eventually(Duration::from_secs(5), || {
                let h = handles[0].clone();
                async move { !h.connected_peers().await.unwrap().contains(&attacker_id) }
            })
            .await,
            "a banned {kind:?} attacker is still connected"
        );
        assert!(
            eventually(Duration::from_secs(5), || {
                let log = attacker_log.clone();
                async move { log.lock().unwrap().iter().any(|l| l.starts_with("closed")) }
            })
            .await
        );

        // Its offence was recognised as itself, and as nothing else.
        let offences: HashSet<_> = seen[0]
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NodeEvent::Rejected { from, offence }
                    if *from == attacker_id && *offence != Offence::GossipGraylisted =>
                {
                    Some(*offence)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            offences,
            HashSet::from([kind]),
            "{kind:?} was misclassified"
        );
    }

    // Not amplified: nothing the attacker sent ever arrived at the bystander *through the
    // victim*. (The bystander may discover the attacker through Kademlia and be flooded directly
    // — it then refuses the traffic itself, which is the same property from its side.)
    tokio::time::sleep(Duration::from_secs(1)).await;
    let victim_id = handles[0].peer_id();
    for event in seen[1].lock().unwrap().iter() {
        match event {
            NodeEvent::Rejected { from, .. } => {
                assert_ne!(
                    *from, victim_id,
                    "the victim forwarded the attacker's traffic"
                );
            }
            NodeEvent::Gossip { message, .. } => {
                panic!(
                    "an attacker message was accepted: {:?}",
                    String::from_utf8_lossy(&message.payload)
                );
            }
            _ => {}
        }
    }

    // And the honest path still works.
    handles[0]
        .publish(gossip(44, GossipTopic::intents(), b"still alive"))
        .await
        .unwrap();
    assert!(
        eventually(Duration::from_secs(5), || {
            let seen = seen[1].clone();
            async move { payloads(&seen).contains(b"still alive".as_slice()) }
        })
        .await
    );
}

// ─── G5-T4 — loss and partition ──────────────────────────────────────────────────────────────

/// Random loss plus an optional partition between two groups of ports.
#[derive(Debug, Default)]
struct Lossy {
    loss_percent: AtomicU32,
    rng: Mutex<u64>,
    partition: Mutex<Option<(HashSet<u16>, HashSet<u16>)>>,
}

impl DatagramFilter for Lossy {
    fn deliver(&self, from: SocketAddr, to: SocketAddr, _: &[u8]) -> bool {
        if let Some((a, b)) = &*self.partition.lock().unwrap() {
            let (f, t) = (from.port(), to.port());
            if (a.contains(&f) && b.contains(&t)) || (b.contains(&f) && a.contains(&t)) {
                return false;
            }
        }
        let mut s = self.rng.lock().unwrap();
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        (*s % 100) as u32 >= self.loss_percent.load(Ordering::Relaxed)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g5_t4_propagation_under_loss_and_a_healed_partition() {
    let wire = Arc::new(Lossy {
        rng: Mutex::new(0x9E37_79B9_7F4A_7C15),
        ..Lossy::default()
    });
    let (handles, events): (Vec<_>, Vec<_>) =
        network(5, Some(wire.clone())).await.into_iter().unzip();
    let seen = collect(events);
    assert!(eventually(Duration::from_secs(15), || fully_connected(&handles)).await);

    let delivered_everywhere = |labels: Vec<(usize, String)>| {
        let seen = seen.clone();
        async move {
            (0..5).all(|n| {
                let got = payloads(&seen[n]);
                labels
                    .iter()
                    .filter(|(from, _)| *from != n)
                    .all(|(_, l)| got.contains(l.as_bytes()))
            })
        }
    };

    // Phase 1 — 20% of every datagram, in both directions, is dropped.
    wire.loss_percent.store(20, Ordering::Relaxed);
    let mut phase1 = Vec::new();
    for k in 0..10usize {
        let from = k % 5;
        let label = format!("lossy {k}");
        handles[from]
            .publish(gossip(from as u8, GossipTopic::intents(), label.as_bytes()))
            .await
            .unwrap();
        phase1.push((from, label));
    }
    assert!(
        eventually(Duration::from_secs(20), || delivered_everywhere(
            phase1.clone()
        ))
        .await,
        "messages were lost under 20% packet loss"
    );

    // Phase 2 — partition {0,1} | {2,3,4}, still lossy; publish on both sides, then heal.
    let ports = |ix: &[usize]| {
        ix.iter()
            .map(|&i| handles[i].listen_addr().port())
            .collect::<HashSet<_>>()
    };
    *wire.partition.lock().unwrap() = Some((ports(&[0, 1]), ports(&[2, 3, 4])));
    let mut phase2 = Vec::new();
    for (k, from) in [0usize, 1, 2, 3, 4, 0].into_iter().enumerate() {
        let label = format!("partitioned {k}");
        handles[from]
            .publish(gossip(
                from as u8,
                GossipTopic::shard_blocks(0),
                label.as_bytes(),
            ))
            .await
            .unwrap();
        phase2.push((from, label));
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    *wire.partition.lock().unwrap() = None;

    assert!(
        eventually(Duration::from_secs(30), || delivered_everywhere(
            phase2.clone()
        ))
        .await,
        "the network did not converge after the partition healed"
    );
}

// ─── G5-T5 — the live DHT ────────────────────────────────────────────────────────────────────

fn record_for(publisher: u8, value: &[u8], network: &str) -> DhtEntry {
    let kp = transport_key(publisher);
    let key = PeerId::from_ml_dsa_pk(kp.public_key().clone()).id.to_vec();
    DhtEntry::sign(&kp, key, value.to_vec(), network).unwrap()
}

fn record_at(publisher: u8, value: &[u8], seq: u64) -> DhtEntry {
    let kp = transport_key(publisher);
    let key = PeerId::from_ml_dsa_pk(kp.public_key().clone()).id.to_vec();
    DhtEntry::sign_with_seq(&kp, key, value.to_vec(), seq, NET.as_str()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g5_t5_the_live_dht_refuses_forgery_rekeying_and_cross_network_replay() {
    let (handles, events): (Vec<_>, Vec<_>) = network(4, None).await.into_iter().unzip();
    let seen = collect(events);
    assert!(eventually(Duration::from_secs(15), || fully_connected(&handles)).await);
    let (a, b, d) = (&handles[0], &handles[1], &handles[3]);

    // Honest publication and lookup.
    let genuine_a = record_for(0, b"/ip4/10.0.0.1/udp/9000/quic-v1", NET.as_str());
    let genuine_b = record_for(1, b"/ip4/10.0.0.2/udp/9000/quic-v1", NET.as_str());
    a.put_record(genuine_a.clone()).await.unwrap();
    b.put_record(genuine_b.clone()).await.unwrap();
    assert_eq!(
        d.get_record(a.peer_id()).await.unwrap(),
        Some(genuine_a.clone())
    );

    // A node will not even publish a record that fails validation.
    assert!(a.put_record(record_for(0, b"x", "mainnet")).await.is_err());

    // The attacker, a full DHT participant, tries three forgeries.
    let (swarm, attacker_id) = attacker(50);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    run_attacker(swarm, rx);
    for node in &handles {
        tx.send(AttackerCommand::Dial(node.peer_id(), node.listen_addr()))
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;

    // 1. Squatting: A's key, the attacker's value, the attacker's signature.
    let squat = {
        let kp = transport_key(50);
        let mut e = DhtEntry::sign(
            &kp,
            a.peer_id().id.to_vec(),
            b"/ip4/6.6.6.6/udp/1/quic-v1".to_vec(),
            NET.as_str(),
        )
        .unwrap();
        e.key = a.peer_id().id.to_vec();
        Record::new(RecordKey::new(&a.peer_id().id), e.encode())
    };
    // 2. Re-keying: A's genuine signed record, stored under B's key.
    let rekeyed = Record::new(RecordKey::new(&b.peer_id().id), genuine_a.encode());
    // 3. Cross-network replay: the attacker's own valid record — signed for mainnet.
    let cross = {
        let e = record_for(50, b"/ip4/6.6.6.6/udp/1/quic-v1", "mainnet");
        Record::new(RecordKey::new(&e.key), e.encode())
    };
    for record in [squat, rekeyed, cross] {
        tx.send(AttackerCommand::Put(record)).unwrap();
    }

    // Every honest node that was offered a forgery refused it as an invalid record.
    assert!(
        eventually(Duration::from_secs(10), || {
            let seen = seen.clone();
            async move {
                seen.iter().any(|s| {
                    s.lock().unwrap().iter().any(|e| {
                        matches!(e, NodeEvent::Rejected { from, offence: Offence::InvalidRecord } if *from == attacker_id)
                    })
                })
            }
        })
        .await,
        "no node recognised the forged records"
    );

    // And the DHT still answers with the genuine records only — from every node.
    for node in &handles {
        assert_eq!(
            node.get_record(a.peer_id()).await.unwrap(),
            Some(genuine_a.clone()),
            "A's record was overwritten"
        );
        assert_eq!(
            node.get_record(b.peer_id()).await.unwrap(),
            Some(genuine_b.clone()),
            "B's key was hijacked"
        );
        assert_eq!(
            node.get_record(attacker_id).await.unwrap(),
            None,
            "a cross-network record was stored"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g5_t5_an_old_record_cannot_be_replayed_over_a_newer_one() {
    // The replay half of G5-T5: a publisher's own, genuinely signed, *superseded* record. Every
    // check that stops forgery passes it — only the sequence number can refuse it.
    let (handles, events): (Vec<_>, Vec<_>) = network(3, None).await.into_iter().unzip();
    let _seen = collect(events);
    assert!(eventually(Duration::from_secs(15), || fully_connected(&handles)).await);
    let a = &handles[0];

    let old = record_at(0, b"/ip4/10.0.0.1/udp/9000/quic-v1", 1);
    let new = record_at(0, b"/ip4/10.0.0.9/udp/9000/quic-v1", 2);
    a.put_record(old.clone()).await.unwrap();
    a.put_record(new.clone()).await.unwrap();
    // The publisher itself refuses to step back.
    assert!(a.put_record(old.clone()).await.is_err());

    // The attacker saw the old record and replays it to everyone.
    let (swarm, _) = attacker(51);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    run_attacker(swarm, rx);
    for node in &handles {
        tx.send(AttackerCommand::Dial(node.peer_id(), node.listen_addr()))
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    tx.send(AttackerCommand::Put(Record::new(
        RecordKey::new(&old.key),
        old.encode(),
    )))
    .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;

    for (i, node) in handles.iter().enumerate() {
        assert_eq!(
            node.get_record(a.peer_id()).await.unwrap(),
            Some(new.clone()),
            "node {i} was rolled back to the old record"
        );
    }
}

// ─── Resource bounds ─────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounds_connections_never_exceed_max_peers() {
    // Four nodes all bootstrap off a hub that accepts two. Whatever order they arrive in, and
    // however Kademlia then introduces them, the hub never holds a third connection.
    let hub = start_with(60, &[], None, |c| c.max_peers = 2).await;
    let boot = [(hub.0.peer_id(), hub.0.listen_addr())];
    let mut others = Vec::new();
    for i in 61..65 {
        others.push(start(i, &boot, None).await);
    }
    let mut most = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        most = most.max(hub.0.connected_peers().await.unwrap().len());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(most >= 1, "the hub accepted nobody — the bound is vacuous");
    assert!(
        most <= 2,
        "the hub held {most} connections with max_peers = 2"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounds_an_application_that_stops_reading_cannot_grow_the_node() {
    // The receiver's event buffer holds 4. It is never read while 20 messages arrive; the node
    // must keep serving commands, and the buffer must hold no more than its bound.
    let sender = start(70, &[], None).await;
    let (receiver, mut events) = start_with(
        71,
        &[(sender.0.peer_id(), sender.0.listen_addr())],
        None,
        |c| c.event_buffer = 4,
    )
    .await;
    let _sender_events = collect(vec![sender.1]);
    let pair = [sender.0.clone(), receiver.clone()];
    assert!(eventually(Duration::from_secs(10), || fully_connected(&pair)).await);
    tokio::time::sleep(Duration::from_secs(1)).await; // mesh

    for k in 0..20 {
        sender
            .0
            .publish(gossip(
                70,
                GossipTopic::intents(),
                format!("unread {k}").as_bytes(),
            ))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        receiver.connected_peers().await.unwrap(),
        vec![sender.0.peer_id()],
        "the node stopped serving commands"
    );
    let mut held = 0;
    while events.try_recv().is_ok() {
        held += 1;
    }
    assert!(held <= 4, "{held} events queued against a bound of 4");
    assert!(held >= 1, "nothing was delivered — the bound is vacuous");
}

// ─── IPv6 ────────────────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv6_two_nodes_authenticate_and_gossip_over_loopback() {
    let v6 = |c: &mut NodeConfig| c.listen = "[::1]:0".parse().unwrap();
    let a = start_with(80, &[], None, v6).await;
    assert!(a.0.listen_addr().is_ipv6());
    let b = start_with(81, &[(a.0.peer_id(), a.0.listen_addr())], None, v6).await;
    let pair = [a.0.clone(), b.0.clone()];
    assert!(eventually(Duration::from_secs(10), || fully_connected(&pair)).await);
    let seen = collect(vec![a.1, b.1]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    a.0.publish(gossip(80, GossipTopic::intents(), b"over ipv6"))
        .await
        .unwrap();
    assert!(
        eventually(Duration::from_secs(5), || {
            let seen = seen[1].clone();
            async move { payloads(&seen).contains(b"over ipv6".as_slice()) }
        })
        .await
    );
}

// ─── The transport's listener lifecycle ──────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_the_listener_keeps_outbound_connections() {
    // One endpoint listens and dials. Closing it with the listener used to cut every outbound
    // connection too; removing the listener must only stop new inbound ones.
    let target = start(90, &[], None).await;
    let _target_events = collect(vec![target.1]);
    let (mut swarm, me) = attacker(91);
    let listener = swarm
        .listen_on("/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap())
        .unwrap();
    let my_addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            break hux_network::transport::p2p::parse_address(&address)
                .unwrap()
                .0;
        }
    };
    swarm
        .dial(
            libp2p::swarm::dial_opts::DialOpts::peer_id(target.0.peer_id().to_libp2p())
                .addresses(vec![socket_to_multiaddr(target.0.listen_addr())])
                .build(),
        )
        .unwrap();
    loop {
        if let SwarmEvent::ConnectionEstablished { .. } = swarm.select_next_some().await {
            break;
        }
    }

    assert!(swarm.remove_listener(listener));
    let quiet = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let SwarmEvent::ConnectionClosed { .. } = swarm.select_next_some().await {
                return;
            }
        }
    })
    .await;
    assert!(
        quiet.is_err(),
        "removing the listener closed an outbound connection"
    );
    assert!(swarm.is_connected(&target.0.peer_id().to_libp2p()));

    // …and the address no longer accepts: a fresh node cannot connect to it.
    let late = start(92, &[(me, my_addr)], None).await;
    let _late_events = collect(vec![late.1]);
    tokio::spawn(async move { while swarm.next().await.is_some() {} });
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        !late.0.connected_peers().await.unwrap().contains(&me),
        "a removed listener still accepted a connection"
    );
}

// ─── Reconnection after a crash (G6 · S8, plan D28) ──────────────────────────────────────────

/// Drops everything sent from the ports in it: a crashed process sends nothing, not even a close.
#[derive(Debug, Default)]
struct Silenced(Mutex<HashSet<u16>>);

impl DatagramFilter for Silenced {
    fn deliver(&self, from: SocketAddr, _: SocketAddr, _: &[u8]) -> bool {
        !self.0.lock().unwrap().contains(&from.port())
    }
}

/// Starts node 1 dialling `a`, crashes it `crash_after` its connection to `a` is up, and
/// restarts it on the same key and a new port, while `a` still holds the dead connection.
async fn crash_and_restart(
    a: &NodeHandle,
    silenced: &Arc<Silenced>,
    crash_after: Duration,
) -> (NodeHandle, Arc<Mutex<Vec<NodeEvent>>>) {
    let boot = [(a.peer_id(), a.listen_addr())];
    let (b, events) = start(1, &boot, Some(silenced.clone() as Arc<dyn DatagramFilter>)).await;
    let _drained = collect(vec![events]);
    let me = b.peer_id();
    assert!(
        eventually(Duration::from_secs(10), || async {
            a.connected_peers().await.unwrap().contains(&me)
        })
        .await
    );
    tokio::time::sleep(crash_after).await;
    silenced.0.lock().unwrap().insert(b.listen_addr().port());
    drop(b);
    let (b, events) = start(1, &boot, Some(silenced.clone() as Arc<dyn DatagramFilter>)).await;
    (b, collect(vec![events]).remove(0))
}

/// Whether, within `within`, gossip from `b` reaches `a` and gossip from `a` reaches `b`. Each
/// attempt publishes fresh payloads: a publish with no subscribed peer is refused, not queued.
async fn gossips_both_ways(
    (a, a_seen): (&NodeHandle, &Arc<Mutex<Vec<NodeEvent>>>),
    (b, b_seen): (&NodeHandle, &Arc<Mutex<Vec<NodeEvent>>>),
    within: Duration,
) -> bool {
    let attempt = AtomicU32::new(0);
    eventually(within, || async {
        let n = attempt.fetch_add(1, Ordering::Relaxed);
        let _ = b
            .publish(gossip(
                1,
                GossipTopic::intents(),
                format!("from b {n}").as_bytes(),
            ))
            .await;
        let _ = a
            .publish(gossip(
                0,
                GossipTopic::intents(),
                format!("from a {n}").as_bytes(),
            ))
            .await;
        let heard = |seen: &Mutex<Vec<NodeEvent>>, prefix: &[u8]| {
            payloads(seen).iter().any(|p| p.starts_with(prefix))
        };
        heard(a_seen, b"from b") && heard(b_seen, b"from a")
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d28_a_peer_restarted_while_its_old_connection_lingers_is_heard_again_at_once() {
    let silenced = Arc::new(Silenced::default());
    let (a, events) = start(0, &[], Some(silenced.clone() as Arc<dyn DatagramFilter>)).await;
    let a_seen = collect(vec![events]).remove(0);
    // Older than `REPLACE_AFTER` when it dies: the restarted peer's connection replaces it.
    let crash_after = hux_network::node::REPLACE_AFTER + Duration::from_secs(1);
    let (b, b_seen) = crash_and_restart(&a, &silenced, crash_after).await;
    // Well inside the 30 s QUIC idle timeout, so the dead connection is still open on `a`: only
    // starting over makes the restarted peer learn `a`'s subscriptions.
    assert!(
        gossips_both_ways((&a, &a_seen), (&b, &b_seen), Duration::from_secs(10)).await,
        "the restarted peer is not heard, or does not hear"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d28_a_peer_restarted_at_once_is_heard_again_when_its_old_connection_times_out() {
    let silenced = Arc::new(Silenced::default());
    let (a, events) = start(0, &[], Some(silenced.clone() as Arc<dyn DatagramFilter>)).await;
    let a_seen = collect(vec![events]).remove(0);
    // Restarted at once: the dead connection is too young to count as stale, so the new one
    // joins it as a second, until the idle timeout closes the dead one.
    let (b, b_seen) = crash_and_restart(&a, &silenced, Duration::ZERO).await;
    assert!(
        gossips_both_ways((&a, &a_seen), (&b, &b_seen), Duration::from_secs(60)).await,
        "the restarted peer is never heard, or never hears"
    );
}

/// Node 0 and node 1, connected twice, as a simultaneous dial leaves two peers: each dials the
/// other at once. Whether both dials complete is a race, so it is retried with fresh nodes
/// until node 0 holds two connections to node 1 (on this machine, nearly always the first try).
async fn doubly_connected(
    silenced: &Arc<Silenced>,
) -> (NodeHandle, Arc<Mutex<Vec<NodeEvent>>>, NodeHandle) {
    let filter = || Some(silenced.clone() as Arc<dyn DatagramFilter>);
    for _ in 0..20 {
        let (a, a_events) = start(0, &[], filter()).await;
        let (b, b_events) = start(1, &[], filter()).await;
        let _drained = collect(vec![b_events]);
        a.dial(b.peer_id(), b.listen_addr()).unwrap();
        b.dial(a.peer_id(), a.listen_addr()).unwrap();
        let twice = eventually(Duration::from_secs(5), || async {
            a.connections(b.peer_id()).await.unwrap() == 2
        })
        .await;
        if twice {
            return (a, collect(vec![a_events]).remove(0), b);
        }
        a.shutdown().await;
        b.shutdown().await;
    }
    panic!("twenty simultaneous dials never left two connections");
}

/// A node's events, as `collect` gathers them.
type Seen = Arc<Mutex<Vec<NodeEvent>>>;

/// Whether, within `within`, a gossip from `b` tagged `tag` reaches every one of `others`, and a
/// gossip from each of `others` tagged `tag` reaches `b`. Tags keep one restart's traffic apart
/// from the last's, since the event logs of `others` outlive each restart of `b`.
async fn heard_each_way(
    others: &[(u8, &NodeHandle, &Seen)],
    (b, b_seen): (&NodeHandle, &Seen),
    tag: &str,
    within: Duration,
) -> bool {
    let attempt = AtomicU32::new(0);
    eventually(within, || async {
        let n = attempt.fetch_add(1, Ordering::Relaxed);
        let _ = b
            .publish(gossip(
                1,
                GossipTopic::intents(),
                format!("{tag} b {n}").as_bytes(),
            ))
            .await;
        for &(i, other, _) in others {
            let _ = other
                .publish(gossip(
                    i,
                    GossipTopic::intents(),
                    format!("{tag} {i} {n}").as_bytes(),
                ))
                .await;
        }
        let heard = |seen: &Mutex<Vec<NodeEvent>>, prefix: String| {
            payloads(seen)
                .iter()
                .any(|p| p.starts_with(prefix.as_bytes()))
        };
        others.iter().all(|&(i, _, seen)| {
            heard(seen, format!("{tag} b ")) && heard(b_seen, format!("{tag} {i} "))
        })
    })
    .await
}

/// D28 under repetition, as the G6 soak restarts a validator (S11): one peer of three, its
/// connections older than `REPLACE_AFTER`, is muted, stopped, left down for `HUX_DOWN_SECONDS`
/// (default 6, the soak's at 60-second cycles), and restarted on its key and a new port, while
/// the other two still hold its dead connections; `HUX_RESTARTS` times (default 20). Each time it
/// must be heard by both, and hear both, within 20 s. Prints how long each rejoin took.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a stress run of D28, minutes long; run by hand with --ignored"]
async fn d28_a_peer_restarted_again_and_again_is_heard_again_each_time() {
    let var = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let (restarts, down) = (
        var("HUX_RESTARTS", 20),
        Duration::from_secs(var("HUX_DOWN_SECONDS", 6)),
    );
    let silenced = Arc::new(Silenced::default());
    let filter = || Some(silenced.clone() as Arc<dyn DatagramFilter>);
    let (a, a_events) = start(0, &[], filter()).await;
    let (c, c_events) = start(2, &[(a.peer_id(), a.listen_addr())], filter()).await;
    let seen = collect(vec![a_events, c_events]);
    let others = [(0, &a, &seen[0]), (2, &c, &seen[1])];
    let boot = [
        (a.peer_id(), a.listen_addr()),
        (c.peer_id(), c.listen_addr()),
    ];
    let (mut b, b_events) = start(1, &boot, filter()).await;
    let mut b_seen = collect(vec![b_events]).remove(0);
    let mut took = Vec::new();
    for k in 0..=restarts {
        let begin = std::time::Instant::now();
        let heard = heard_each_way(
            &others,
            (&b, &b_seen),
            &format!("r{k}"),
            Duration::from_secs(20),
        )
        .await;
        took.push(begin.elapsed());
        assert!(
            heard,
            "start {k}: not heard both ways within 20 s; rejoins took {took:?}"
        );
        if k == restarts {
            break;
        }
        tokio::time::sleep(hux_network::node::REPLACE_AFTER + Duration::from_secs(1)).await;
        let old = b.listen_addr().port();
        silenced.0.lock().unwrap().insert(old);
        b.shutdown().await;
        drop(b);
        tokio::time::sleep(down).await;
        // The process is gone and the system may give its port to the next node to bind.
        silenced.0.lock().unwrap().remove(&old);
        let (next, events) = start(1, &boot, filter()).await;
        b = next;
        b_seen = collect(vec![events]).remove(0);
    }
    eprintln!("D28 stress: {restarts} restarts, rejoins took {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d35_a_peer_that_crashed_holding_two_connections_is_heard_again_at_once() {
    let silenced = Arc::new(Silenced::default());
    let (a, a_seen, b) = doubly_connected(&silenced).await;
    // Both connections older than `REPLACE_AFTER` when it dies, as a validator's are.
    tokio::time::sleep(hux_network::node::REPLACE_AFTER + Duration::from_secs(1)).await;
    let (old, me) = (b.listen_addr().port(), b.peer_id());
    silenced.0.lock().unwrap().insert(old);
    b.shutdown().await;
    drop(b);
    // Node 0 still holds both dead connections: the per-peer limit is full.
    assert_eq!(a.connections(me).await.unwrap(), 2);
    let boot = [(a.peer_id(), a.listen_addr())];
    let (b, events) = start(1, &boot, Some(silenced.clone() as Arc<dyn DatagramFilter>)).await;
    let b_seen = collect(vec![events]).remove(0);
    // Well inside the 30 s idle timeout that would otherwise free the limit.
    assert!(
        heard_each_way(
            &[(0, &a, &a_seen)],
            (&b, &b_seen),
            "d35",
            Duration::from_secs(10)
        )
        .await,
        "the restarted peer is refused while two dead connections fill the limit"
    );
    // What the diagnosis shows of a peer heard again: one live connection, its subscriptions
    // known, in the mesh of the topic it gossips on.
    let report = a.peer_report(me).await.unwrap();
    assert_eq!(report.connection_ages.len(), 1, "{report:?}");
    let intents = GossipTopic::intents().as_str().to_owned();
    assert!(report.subscribed.contains(&intents), "{report:?}");
    assert!(report.gossip_score.is_some(), "{report:?}");
}

// ─── Stopping a node whose handles live on (G6 · S10, plan D33) ──────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d33_shutdown_stops_a_node_though_a_clone_of_its_handle_lives_on() {
    let (a, a_events) = start(0, &[], None).await;
    let _a_seen = collect(vec![a_events]);
    let (b, mut b_events) = start(1, &[(a.peer_id(), a.listen_addr())], None).await;
    let me = b.peer_id();
    assert!(
        eventually(Duration::from_secs(10), || async {
            a.connected_peers().await.unwrap().contains(&me)
        })
        .await
    );
    // What a spawned task would hold: before D33, this clone alone kept `b`'s swarm running.
    let clone = b.clone();
    tokio::time::timeout(Duration::from_secs(5), b.shutdown())
        .await
        .expect("shutdown returns once the swarm is dropped");
    drop(b);
    assert!(
        eventually(Duration::from_secs(5), || async {
            !a.connected_peers().await.unwrap().contains(&me)
        })
        .await,
        "the stopped node is still connected"
    );
    assert!(
        matches!(clone.connected_peers().await, Err(NodeError::Stopped)),
        "a clone of a stopped node's handle is still served"
    );
    assert!(
        clone.dial(a.peer_id(), a.listen_addr()).is_err(),
        "a stopped node still takes commands"
    );
    // The event stream ends: what it held is drained, then `None`.
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        while b_events.recv().await.is_some() {}
    })
    .await;
    assert!(ended.is_ok(), "the stopped node's events did not end");
    // Idempotent: on a stopped node it returns at once.
    tokio::time::timeout(Duration::from_secs(1), clone.shutdown())
        .await
        .expect("shutdown on a stopped node returns");
}

// ─── D40 — the application judges what is forwarded ──────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d40_a_judged_topic_is_forwarded_only_as_the_application_says() {
    // relay ←→ bystander, and a publisher connected to the relay only. The relay judges the
    // intents topic: it forwards what its application says to and withholds the rest.
    let (relay, mut relay_events) = start_with(47, &[], None, |c| {
        c.judged_topics = vec![GossipTopic::intents()];
    })
    .await;
    let bystander = start(48, &[(relay.peer_id(), relay.listen_addr())], None).await;
    let handles = [relay.clone(), bystander.0.clone()];
    assert!(eventually(Duration::from_secs(10), || fully_connected(&handles)).await);
    let seen = collect(vec![bystander.1]);

    // The relay's application: forward what says so, withhold the rest, and note whether each
    // message came with a judgement.
    let judged = Arc::new(Mutex::new(Vec::new()));
    let notes = judged.clone();
    let answering = relay.clone();
    tokio::spawn(async move {
        while let Some(event) = relay_events.recv().await {
            if let NodeEvent::Gossip {
                message, judgement, ..
            } = event
            {
                notes
                    .lock()
                    .unwrap()
                    .push((message.payload.clone(), judgement.is_some()));
                if let Some(judgement) = judgement {
                    let propagation = if message.payload.starts_with(b"forward") {
                        Propagation::Forward
                    } else {
                        Propagation::Withhold
                    };
                    answering.propagate(judgement, propagation).unwrap();
                }
            }
        }
    });

    let (mut swarm, publisher) = attacker(49);
    for topic in ["huxplex/intents", "huxplex/shard/0/blocks"] {
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&IdentTopic::new(topic))
            .unwrap();
    }
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let _log = run_attacker(swarm, rx);
    tx.send(AttackerCommand::Dial(relay.peer_id(), relay.listen_addr()))
        .unwrap();
    assert!(
        eventually(Duration::from_secs(10), || {
            let h = relay.clone();
            async move { h.connected_peers().await.unwrap().contains(&publisher) }
        })
        .await,
        "the publisher never connected"
    );

    // What reached the bystander through the relay, by payload prefix.
    let relayed = |prefix: &'static [u8]| {
        let relay_id = relay.peer_id();
        seen[0].lock().unwrap().iter().any(|e| {
            matches!(e, NodeEvent::Gossip { message, propagated_by, .. }
                if *propagated_by == relay_id && message.payload.starts_with(prefix))
        })
    };
    // Each round withheld first, so a forwarded copy behind it shows the withheld one had its
    // chance. GossipSub publishes to nobody until the relay is in the publisher's mesh: send
    // until both forwarded kinds arrive.
    let publish = |topic: GossipTopic, payload: String| {
        let message = gossip(49, topic.clone(), payload.as_bytes());
        tx.send(AttackerCommand::Publish(
            topic.as_str().into(),
            message.encode(),
        ))
        .unwrap();
    };
    let mut sent = 0u32;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !(relayed(b"forward") && relayed(b"unjudged")) && tokio::time::Instant::now() < deadline {
        publish(GossipTopic::intents(), format!("withhold {sent}"));
        publish(GossipTopic::intents(), format!("forward {sent}"));
        publish(GossipTopic::shard_blocks(0), format!("unjudged {sent}"));
        sent += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        relayed(b"forward"),
        "a message judged Forward never crossed the relay ({sent} sent)"
    );
    assert!(
        relayed(b"unjudged"),
        "a message on a topic not judged never crossed the relay ({sent} sent)"
    );
    // Give a withheld message time to arrive, if it ever would.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !relayed(b"withhold"),
        "a message judged Withhold crossed the relay"
    );
    // The relay's application saw the withheld messages, each with a judgement to answer, and
    // the other topic's without one.
    let judged = judged.lock().unwrap();
    assert!(
        judged
            .iter()
            .any(|(p, held)| p.starts_with(b"withhold") && *held)
    );
    assert!(
        judged
            .iter()
            .filter(|(p, _)| p.starts_with(b"unjudged"))
            .all(|(_, held)| !held)
    );
}
