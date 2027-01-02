//! A Huxplex network node — the libp2p swarm over [`HuxTransport`], with GossipSub (**N10**),
//! Kademlia (**N9**) and peer scoring (**N11**), driven through the lifecycle in [`crate::peers`]
//! (**N8**).
//!
//! # What is checked where
//!
//! - **Gossip.** Every message is decoded with the canonical codec and verified — descriptor,
//!   role, context, signature — **before** it is accepted or forwarded (`validate_messages`).
//!   Rejected messages are never forwarded, so a flood of garbage is not amplified (**G5-T3**);
//!   the propagating peer is penalised. On a topic in [`NodeConfig::judged_topics`], a message
//!   whose envelope checks is held unforwarded until the application judges it
//!   ([`NodeEvent::Gossip`]'s `judgement`, answered with [`NodeHandle::propagate`]): a valid
//!   envelope can carry a payload the network has already delivered, re-sent under a new
//!   signature, and only the application knows. Forwarding such replays let one peer make every
//!   honest node re-send its traffic to every other, until their own messages waited behind it
//!   long enough for GossipSub to drop them (G6 plan D40, found by the soak). Message ids are SHAKE-256 of the envelope bytes: content
//!   addressed, so duplicates collapse and nothing is ever re-signed on forward (wire spec §5).
//! - **DHT.** A record is stored only if it decodes as a [`DhtEntry`], verifies, belongs to this
//!   node's network, **and** is keyed by its signer's own `PeerId` — so a record cannot be
//!   republished under another key, and a peer cannot squat another's (**G5-T5**). Records read
//!   back from the DHT are validated again before they are returned.
//!   A stored record is replaced only by one that [`DhtEntry::supersedes`] it — a higher `seq` —
//!   so a publisher's old record cannot be replayed over its new one; a lookup returns the
//!   highest-`seq` valid record any peer holds.
//! - **Blocks.** The block protocol ([`crate::block`], G6 · S5) moves block bodies and committed
//!   batches by request. An inbound request becomes [`NodeEvent::BlockRequest`], answered with
//!   [`NodeHandle::respond`]; a request this node sends is [`NodeHandle::request_blocks`]. A
//!   response that does not decode costs the peer [`Offence::BadBlockResponse`]; one that decodes
//!   but does not check is reported by the application with [`NodeHandle::penalize`].
//! - **Identity.** Comes only from the transport, which yields no connection before mutual TLS
//!   authentication. GossipSub runs anonymous: its own signing would need a libp2p key, and every
//!   envelope already carries an ML-DSA signature.
//!
//! # Resource bounds
//!
//! Everything a remote peer can make the node hold is bounded:
//!
//! | What | Bound |
//! |---|---|
//! | Connections | [`NodeConfig::max_peers`] established, [`MAX_PENDING_INCOMING`] mid-handshake, [`MAX_CONNECTIONS_PER_PEER`] per peer (`connection_limits`); see also *Reconnection* below |
//! | Dials driven by discovery | only while fewer than [`NodeConfig::target_peers`] are connected |
//! | Events awaiting the application | [`NodeConfig::event_buffer`]; beyond it events are **dropped**, never queued |
//! | The peer table | disconnected peers forgotten after `PeerPolicy::forget_after` |
//! | A peer GossipSub has graylisted | banned and disconnected at once, not left connected and silenced |
//! | Dial configs, accepted connections | see `transport::quic` and `transport::p2p` |
//! | Block-protocol messages | a request ≤ 64 B, a response ≤ `MAX_BLOCK_RESPONSE_LEN`, [`crate::block::MAX_CONCURRENT_STREAMS`] streams per connection |
//! | Inbound block requests awaiting an answer | [`MAX_PENDING_BLOCK_REQUESTS`]; beyond it a request is dropped, and its stream times out |
//! | Gossip awaiting the application's judgement | GossipSub's message cache: a message not judged within its history window is never forwarded; one whose event was dropped is withheld at once |
//!
//! The command channel is unbounded: only the local application can write to it.
//!
//! # Reconnection
//!
//! GossipSub tells a peer which topics this node subscribes to once, on the **first**
//! connection to it (`libp2p-gossipsub` 0.50, `on_connection_established`), and every
//! connection to a peer drains one shared send queue. A peer that crashes sends no close, so its
//! connection lingers here until the QUIC idle timeout; if it restarts and connects again in
//! that time, the new connection is the second, the peer never learns what this node
//! subscribes to, and refuses everything it would publish to this node, for as long as the new
//! connection lasts. G6-T3, a validator crashed and restarted, found this (plan D28).
//!
//! No dial path of this node runs while it is connected to the peer (the peer table's
//! `may_dial`, and libp2p's default `DisconnectedAndNotDialing` for Kademlia and the block
//! protocol), so a second connection is either half of a simultaneous dial, both born within a
//! handshake of each other, or a sign that the peer has lost the first. Hence two rules:
//!
//! - a connection established more than [`REPLACE_AFTER`] after the oldest open one to the
//!   same peer means that one is stale: every connection to the peer is closed, so the next
//!   connection is the first on both sides;
//! - if the oldest connection to a peer closes while younger ones stay open, they never carried
//!   the subscriptions, and the same happens: so no connection that missed them outlives it;
//! - a connection to or from a peer that the per-peer limit refuses, while this node holds
//!   [`MAX_CONNECTIONS_PER_PEER`] connections to it and the oldest is older than
//!   [`REPLACE_AFTER`], is the first rule's case hidden by the limit, and the same happens (plan
//!   D35). A peer that crashed while holding two connections here, as a simultaneous dial
//!   leaves it, would otherwise be refused until both dead connections time out: no new
//!   connection is ever established for the first rule to see. The G6 soak found it, a
//!   restarted validator heard by no one for longer than a cycle.
//!
//! The peer is then found again as it was first: Kademlia's periodic bootstrap, every 5 s on
//! both sides, dials the peers in its table that are not connected.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use futures::StreamExt;
use hux_consensus::ValidatorSet;
use hux_crypto::{context::Network, hash::shake::shake256_32, signature::Keypair};
use hux_types::{
    codec::Codec,
    consensus::{BlockRequest, BlockResponse, ValidatorId},
};
use libp2p::{
    Multiaddr, StreamProtocol, Swarm,
    allow_block_list::{self, BlockedPeers},
    connection_limits::{self, ConnectionLimits},
    core::{ConnectedPoint, Transport as _, multiaddr::Protocol},
    gossipsub::{
        self, IdentTopic, MessageAcceptance, MessageAuthenticity, MessageId, PeerScoreParams,
        PeerScoreThresholds, TopicScoreParams, ValidationMode,
    },
    kad::{
        self, GetRecordOk, InboundRequest, Mode, QueryId, QueryResult, Quorum, Record, RecordKey,
        StoreInserts,
        store::{MemoryStore, RecordStore},
    },
    request_response::{
        self, InboundRequestId, OutboundFailure, OutboundRequestId, ProtocolSupport,
        ResponseChannel,
    },
    swarm::{
        ConnectionId, DialError, ListenError, NetworkBehaviour, SwarmEvent, dial_opts::DialOpts,
    },
};
use tokio::sync::{mpsc, oneshot};

use crate::{
    block::{self, BlockCodec},
    message::{DhtEntry, GossipMessage, MAX_ENVELOPE_LEN},
    peer::PeerId,
    peers::{Offence, PeerPolicy, PeerState, PeerTable, Verdict},
    record::{RecordKind, RecordRefusal, ValidatorAddress, check_record, validator_record_key},
    topic::GossipTopic,
    transport::{
        cert::CertError,
        p2p::{HuxTransport, socket_to_multiaddr},
        socket::DatagramFilter,
        tls::TransportIdentity,
    },
};

/// How a node is started.
pub struct NodeConfig {
    pub network: Network,
    /// The node's `Transport`-purpose ML-DSA-44 keypair, `m/44'/931931'/4'/0'/{index}'`.
    pub keypair: Keypair,
    pub listen: SocketAddr,
    /// Known peers to dial on start: identity and address. Identity is required — dials are
    /// authenticated against it.
    pub bootstrap: Vec<(PeerId, SocketAddr)>,
    pub topics: Vec<GossipTopic>,
    /// GossipSub heartbeat. Shorter converges faster at the cost of control traffic.
    pub heartbeat: Duration,
    pub policy: PeerPolicy,
    /// Fault injection for tests; `None` in production.
    pub datagram_filter: Option<Arc<dyn DatagramFilter>>,
    /// Discovery stops dialling new peers once this many are connected. Kademlia still learns
    /// them; it just does not connect to every one — which suits five nodes, not five thousand.
    pub target_peers: usize,
    /// Hard ceiling on established connections, inbound and outbound together.
    pub max_peers: u32,
    /// Events held for the application before new ones are dropped. A node must never grow
    /// without bound because its application stopped reading.
    pub event_buffer: usize,
    /// Topics whose messages are forwarded only once the application says so (G6 plan D40):
    /// each arrives with a [`Judgement`] to answer with [`NodeHandle::propagate`]. Messages on
    /// other topics are forwarded as soon as their envelope checks.
    pub judged_topics: Vec<GossipTopic>,
    /// The chain's validators, whose records this node holds to their registrations
    /// ([`crate::record`]; G7 · S10, plan D21). `None` holds no validator record at all.
    pub validators: Option<Arc<ValidatorSet>>,
}

/// What a node knows of one peer ([`NodeHandle::peer_report`]).
#[derive(Clone, Debug, PartialEq)]
pub struct PeerReport {
    /// The peer table's state.
    pub state: PeerState,
    /// How long ago each established connection to the peer was established, oldest first.
    pub connection_ages: Vec<Duration>,
    /// GossipSub's score for the peer, `None` if GossipSub does not know it.
    pub gossip_score: Option<f64>,
    /// The topics GossipSub knows the peer subscribes to: empty for a connected peer means its
    /// subscriptions never arrived (see *Reconnection*).
    pub subscribed: Vec<String>,
    /// The topics whose mesh, on this node, holds the peer.
    pub mesh: Vec<String>,
}

/// Connections allowed to sit in the TLS handshake at once.
pub const MAX_PENDING_INCOMING: u32 = 64;

/// Connections established to one peer at most: two, not one, because simultaneous dials in
/// both directions are normal between peers (see *Reconnection* for what a full peer means).
pub const MAX_CONNECTIONS_PER_PEER: u32 = 2;

/// How much younger than the oldest open connection to a peer a new one must be for the oldest
/// to count as stale (see *Reconnection*). The two connections of a simultaneous dial complete
/// within one handshake of each other, well under this; a peer that crashed and restarted takes
/// longer, and if it does not, the second rule catches it at the idle timeout.
pub const REPLACE_AFTER: Duration = Duration::from_secs(5);

impl NodeConfig {
    pub fn new(network: Network, keypair: Keypair, listen: SocketAddr) -> Self {
        NodeConfig {
            network,
            keypair,
            listen,
            bootstrap: Vec::new(),
            topics: Vec::new(),
            heartbeat: Duration::from_secs(1),
            policy: PeerPolicy::default(),
            datagram_filter: None,
            target_peers: 32,
            max_peers: 128,
            event_buffer: 4096,
            judged_topics: Vec::new(),
            validators: None,
        }
    }
}

/// A gossip message on a judged topic, held unforwarded until the application answers with
/// [`NodeHandle::propagate`] (G6 plan D40). Unanswered, it is never forwarded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgement {
    id: MessageId,
    source: libp2p::PeerId,
}

/// The application's judgement of a held gossip message ([`Judgement`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Propagation {
    /// Forward it to the mesh: it is new, or its author sends it again.
    Forward,
    /// Do not forward it, and penalise no one: a copy already delivered, re-sent by someone
    /// else, or a message the application refused (whose author it penalises itself).
    Withhold,
}

/// What a node reports.
#[derive(Clone, Debug)]
pub enum NodeEvent {
    /// First connection to a peer: mutually authenticated, `PeerId` proven.
    PeerIdentified(PeerId),
    PeerDisconnected(PeerId),
    /// A peer crossed the ban threshold and was disconnected.
    PeerBanned(PeerId),
    /// A valid gossip message, and the peer that delivered it (not necessarily its author).
    Gossip {
        message: GossipMessage,
        propagated_by: PeerId,
        /// How long checking the envelope's signature took, which the node did before handing
        /// it on: what an application reporting its verification cost counts (G6 · S9, D31).
        verified_in: Duration,
        /// On a judged topic, the handle to say whether to forward it ([`Propagation`]); `None`
        /// on other topics, already forwarded (G6 plan D40).
        judgement: Option<Judgement>,
    },
    /// Something a peer sent was refused.
    Rejected {
        from: PeerId,
        offence: Offence,
    },
    /// A peer asks for blocks. Answer with [`NodeHandle::respond`] and this `id`; an unanswered
    /// request times out on the peer's side.
    BlockRequest {
        peer: PeerId,
        request: BlockRequest,
        id: InboundId,
    },
}

/// Names an inbound block request until it is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InboundId(InboundRequestId);

/// Inbound block requests held for the application at once.
pub const MAX_PENDING_BLOCK_REQUESTS: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("transport identity: {0}")]
    Identity(#[from] CertError),
    #[error("listen failed: {0}")]
    Listen(String),
    #[error("refused to publish: {0}")]
    Invalid(String),
    #[error("gossip publish failed: {0}")]
    Publish(String),
    #[error("DHT operation failed: {0}")]
    Dht(String),
    #[error("block request failed: {0}")]
    Request(String),
    #[error("no block request with that id is waiting (answered, timed out or dropped)")]
    UnknownRequest,
    #[error("the node has stopped")]
    Stopped,
}

enum Command {
    Publish(GossipMessage, oneshot::Sender<Result<(), NodeError>>),
    PutRecord(DhtEntry, oneshot::Sender<Result<(), NodeError>>),
    GetRecord(Vec<u8>, oneshot::Sender<Option<DhtEntry>>),
    Dial(PeerId, SocketAddr),
    ConnectedPeers(oneshot::Sender<Vec<PeerId>>),
    RoutingTable(oneshot::Sender<Vec<PeerId>>),
    PeerState(PeerId, oneshot::Sender<PeerState>),
    Connections(PeerId, oneshot::Sender<usize>),
    PeerReport(PeerId, oneshot::Sender<PeerReport>),
    RequestBlocks(
        PeerId,
        BlockRequest,
        oneshot::Sender<Result<BlockResponse, NodeError>>,
    ),
    Respond(
        InboundId,
        BlockResponse,
        oneshot::Sender<Result<(), NodeError>>,
    ),
    Penalize(PeerId, Offence),
    Propagate(Judgement, Propagation),
    /// Stop the driver, then answer: see [`NodeHandle::shutdown`]. Handled by `Driver::run`.
    Shutdown(oneshot::Sender<()>),
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    limits: connection_limits::Behaviour,
    blocked: allow_block_list::Behaviour<BlockedPeers>,
    gossipsub: gossipsub::Behaviour,
    kad: kad::Behaviour<MemoryStore>,
    blocks: request_response::Behaviour<BlockCodec>,
}

/// A running node: a [`NodeHandle`] for commands, plus the event stream.
///
/// The swarm runs until [`NodeHandle::shutdown`], or until the node and every handle cloned from
/// it are dropped.
pub struct Node {
    handle: NodeHandle,
    events: mpsc::Receiver<NodeEvent>,
}

/// Commands to a running node. Cheap to clone; usable from any task.
#[derive(Clone)]
pub struct NodeHandle {
    peer_id: PeerId,
    listen_addr: SocketAddr,
    commands: mpsc::UnboundedSender<Command>,
}

impl std::ops::Deref for Node {
    type Target = NodeHandle;

    fn deref(&self) -> &NodeHandle {
        &self.handle
    }
}

impl Node {
    pub async fn start(config: NodeConfig) -> Result<Node, NodeError> {
        let network = config.network;
        let identity = Arc::new(TransportIdentity::new(config.keypair)?);
        let peer_id = identity.peer_id();
        let local = peer_id.to_libp2p();

        let mut transport = HuxTransport::new(identity, network);
        if let Some(filter) = config.datagram_filter {
            transport = transport.with_datagram_filter(filter);
        }

        let limits = ConnectionLimits::default()
            .with_max_established(Some(config.max_peers))
            .with_max_pending_incoming(Some(MAX_PENDING_INCOMING))
            .with_max_established_per_peer(Some(MAX_CONNECTIONS_PER_PEER));
        let behaviour = Behaviour {
            limits: connection_limits::Behaviour::new(limits),
            blocked: allow_block_list::Behaviour::default(),
            gossipsub: gossipsub_behaviour(network, &config.topics, config.heartbeat)?,
            kad: kad_behaviour(local, network),
            blocks: request_response::Behaviour::with_codec(
                BlockCodec,
                [(block::protocol(network), ProtocolSupport::Full)],
                block::config(),
            ),
        };
        let mut swarm = Swarm::new(
            transport.boxed(),
            behaviour,
            local,
            libp2p::swarm::Config::with_tokio_executor()
                .with_idle_connection_timeout(Duration::from_secs(300)),
        );
        for topic in &config.topics {
            swarm
                .behaviour_mut()
                .gossipsub
                .subscribe(&IdentTopic::new(topic.as_str()))
                .map_err(|e| NodeError::Listen(e.to_string()))?;
        }

        swarm
            .listen_on(socket_to_multiaddr(config.listen))
            .map_err(|e| NodeError::Listen(e.to_string()))?;
        let listen_addr = loop {
            match swarm.select_next_some().await {
                SwarmEvent::NewListenAddr { address, .. } => {
                    break crate::transport::p2p::parse_address(&address)
                        .map_err(|e| NodeError::Listen(e.to_string()))?
                        .0;
                }
                SwarmEvent::ListenerError { error, .. } => {
                    return Err(NodeError::Listen(error.to_string()));
                }
                _ => {}
            }
        };

        let (commands, command_rx) = mpsc::unbounded_channel();
        let (event_tx, events) = mpsc::channel(config.event_buffer.max(1));
        let mut driver = Driver {
            swarm,
            network,
            target_peers: config.target_peers,
            peers: PeerTable::new(config.policy),
            events: event_tx,
            pending_gets: HashMap::new(),
            pending_puts: HashMap::new(),
            pending_requests: HashMap::new(),
            inbound: HashMap::new(),
            connections: HashMap::new(),
            judged_topics: config
                .judged_topics
                .iter()
                .map(|topic| topic.as_str().to_owned())
                .collect(),
            validators: config.validators,
        };
        for (peer, addr) in config.bootstrap {
            driver.dial(peer, addr);
        }
        tokio::spawn(driver.run(command_rx));

        Ok(Node {
            handle: NodeHandle {
                peer_id,
                listen_addr,
                commands,
            },
            events,
        })
    }

    /// A handle for issuing commands from another task.
    pub fn handle(&self) -> NodeHandle {
        self.handle.clone()
    }

    /// The next event, or `None` once the node has stopped.
    pub async fn next_event(&mut self) -> Option<NodeEvent> {
        self.events.recv().await
    }

    /// Splits the node into its command handle and its event stream.
    pub fn split(self) -> (NodeHandle, mpsc::Receiver<NodeEvent>) {
        (self.handle, self.events)
    }
}

impl NodeHandle {
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// The bound socket address.
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// The full dialable address, naming this node: `…/quic-v1/p2p/<id>`.
    pub fn multiaddr(&self) -> Multiaddr {
        socket_to_multiaddr(self.listen_addr).with(Protocol::P2p(self.peer_id.to_libp2p()))
    }

    pub async fn publish(&self, message: GossipMessage) -> Result<(), NodeError> {
        self.request(|tx| Command::Publish(message, tx)).await?
    }

    pub async fn put_record(&self, entry: DhtEntry) -> Result<(), NodeError> {
        self.request(|tx| Command::PutRecord(entry, tx)).await?
    }

    /// The validated record published by `peer`, if the DHT holds one.
    pub async fn get_record(&self, peer: PeerId) -> Result<Option<DhtEntry>, NodeError> {
        self.request(|tx| Command::GetRecord(peer.id.to_vec(), tx))
            .await
    }

    /// Validator `id`'s record and the address it gives, if the DHT holds one that its
    /// registration allows ([`crate::record`]): the newest found. Always `None` on a node started
    /// without the validator set.
    pub async fn get_validator_record(
        &self,
        id: ValidatorId,
    ) -> Result<Option<(DhtEntry, ValidatorAddress)>, NodeError> {
        let entry = self
            .request(|tx| Command::GetRecord(validator_record_key(&id), tx))
            .await?;
        Ok(entry.and_then(|entry| {
            ValidatorAddress::decode(&entry.value)
                .ok()
                .map(|address| (entry, address))
        }))
    }

    /// Stops the node, whatever handles to it remain, and returns once its swarm is dropped:
    /// every connection and the listening socket closed, the event stream ended, a command in
    /// flight answered [`NodeError::Stopped`], and so every later command, from any clone.
    ///
    /// Dropping every handle stops the node too, but an application cannot always account for
    /// its handles: a task it spawned (a block request waiting out [`block::REQUEST_TIMEOUT`],
    /// say) keeps one, and with it the swarm, which goes on speaking for this identity after
    /// the application has stopped. Restarted on the same key meanwhile, the application would
    /// share its identity with its own ghost, and its peers would send part of what they mean
    /// for it into the old swarm (G6 · S10, plan D33). Idempotent: on a stopped node it returns
    /// at once.
    pub async fn shutdown(&self) {
        let (done, stopped) = oneshot::channel();
        if self.commands.send(Command::Shutdown(done)).is_ok() {
            // An error is the driver gone already, which is what is waited for.
            let _ = stopped.await;
        }
    }

    pub fn dial(&self, peer: PeerId, addr: SocketAddr) -> Result<(), NodeError> {
        self.commands
            .send(Command::Dial(peer, addr))
            .map_err(|_| NodeError::Stopped)
    }

    pub async fn connected_peers(&self) -> Result<Vec<PeerId>, NodeError> {
        self.request(Command::ConnectedPeers).await
    }

    pub async fn routing_table(&self) -> Result<Vec<PeerId>, NodeError> {
        self.request(Command::RoutingTable).await
    }

    pub async fn peer_state(&self, peer: PeerId) -> Result<PeerState, NodeError> {
        self.request(|tx| Command::PeerState(peer, tx)).await
    }

    /// What this node knows of `peer`: its peer-table state, its connections' ages, and
    /// GossipSub's view (score, subscriptions, mesh). For diagnosis: a test's stall report, or
    /// an operator asking why a connected peer is not heard.
    pub async fn peer_report(&self, peer: PeerId) -> Result<PeerReport, NodeError> {
        self.request(|tx| Command::PeerReport(peer, tx)).await
    }

    /// How many connections to `peer` are established now: at most
    /// [`MAX_CONNECTIONS_PER_PEER`]. What a test or an operator reads to see a simultaneous dial,
    /// or a dead connection still held (see *Reconnection*).
    pub async fn connections(&self, peer: PeerId) -> Result<usize, NodeError> {
        self.request(|tx| Command::Connections(peer, tx)).await
    }

    /// Asks `peer` for blocks on the block protocol and waits for its answer, at most
    /// [`block::REQUEST_TIMEOUT`]. The response has decoded; whether it checks is the caller's.
    pub async fn request_blocks(
        &self,
        peer: PeerId,
        request: BlockRequest,
    ) -> Result<BlockResponse, NodeError> {
        self.request(|tx| Command::RequestBlocks(peer, request, tx))
            .await?
    }

    /// Answers the inbound block request `id`.
    pub async fn respond(&self, id: InboundId, response: BlockResponse) -> Result<(), NodeError> {
        self.request(|tx| Command::Respond(id, response, tx))
            .await?
    }

    /// Scores an offence against `peer` that the application found: a block response that
    /// decoded but did not check, a consensus message the pipeline refused.
    pub fn penalize(&self, peer: PeerId, offence: Offence) -> Result<(), NodeError> {
        self.commands
            .send(Command::Penalize(peer, offence))
            .map_err(|_| NodeError::Stopped)
    }

    /// Answers a held gossip message's [`Judgement`]: forward it to the mesh or withhold it
    /// (G6 plan D40). A message judged after it left GossipSub's cache is not forwarded.
    pub fn propagate(
        &self,
        judgement: Judgement,
        propagation: Propagation,
    ) -> Result<(), NodeError> {
        self.commands
            .send(Command::Propagate(judgement, propagation))
            .map_err(|_| NodeError::Stopped)
    }

    async fn request<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, NodeError> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(command(tx))
            .map_err(|_| NodeError::Stopped)?;
        rx.await.map_err(|_| NodeError::Stopped)
    }
}

fn gossipsub_behaviour(
    network: Network,
    topics: &[GossipTopic],
    heartbeat: Duration,
) -> Result<gossipsub::Behaviour, NodeError> {
    let config = gossipsub::ConfigBuilder::default()
        .protocol_id_prefix(format!("/huxplex/{network}/meshsub"))
        .validation_mode(ValidationMode::Anonymous)
        .validate_messages()
        .message_id_fn(|message| MessageId::new(&shake256_32(&message.data)))
        .heartbeat_interval(heartbeat)
        .max_transmit_size(MAX_ENVELOPE_LEN)
        .build()
        .map_err(|e| NodeError::Listen(e.to_string()))?;
    let mut behaviour = gossipsub::Behaviour::new(MessageAuthenticity::Anonymous, config)
        .map_err(|e| NodeError::Listen(e.to_string()))?;

    // GossipSub's own scoring, beside the Huxplex penalties in `PeerTable`: an invalid message
    // costs the delivering peer heavily. Mesh-delivery-rate penalties are off — an honest node on
    // a quiet topic must not be penalised for silence.
    //
    // The two layers meet at the graylist. With these weights a second invalid delivery takes the
    // peer to −100 × 2² × 0.5 = −200, past the −80 graylist threshold, after which GossipSub
    // drops its traffic before the node ever sees it — so the `PeerTable` score stops moving.
    // `Driver::gossip_event` turns a graylisting into a ban (`Offence::GossipGraylisted`), so a silenced
    // peer is also disconnected. Honest peers never get there: they validate before forwarding,
    // and QUIC rules out corruption in transit.
    let mut params = PeerScoreParams::default();
    for topic in topics {
        let topic_params = TopicScoreParams {
            invalid_message_deliveries_weight: -100.0,
            invalid_message_deliveries_decay: 0.5,
            mesh_message_deliveries_weight: 0.0,
            mesh_failure_penalty_weight: 0.0,
            ..TopicScoreParams::default()
        };
        params
            .topics
            .insert(IdentTopic::new(topic.as_str()).hash(), topic_params);
    }
    behaviour
        .with_peer_score(params, gossip_thresholds())
        .map_err(|e| NodeError::Listen(e.to_string()))?;
    Ok(behaviour)
}

/// GossipSub's score thresholds — read again by `Driver::gossip_event` to catch a graylisting.
fn gossip_thresholds() -> PeerScoreThresholds {
    PeerScoreThresholds::default()
}

fn kad_behaviour(local: libp2p::PeerId, network: Network) -> kad::Behaviour<MemoryStore> {
    let protocol = StreamProtocol::try_from_owned(format!("/huxplex/{network}/kad/1.0.0"))
        .expect("a well-formed protocol name");
    let mut config = kad::Config::new(protocol);
    // Every inbound record comes to the node for validation before it is stored.
    config.set_record_filtering(StoreInserts::FilterBoth);
    config.set_query_timeout(Duration::from_secs(10));
    config.set_periodic_bootstrap_interval(Some(Duration::from_secs(5)));
    let mut kad = kad::Behaviour::with_config(local, MemoryStore::new(local), config);
    kad.set_mode(Some(Mode::Server));
    kad
}

/// Holds a DHT record to [`crate::record`]'s rule, under the key it is stored or found under.
fn validate_record(
    record: &Record,
    network: Network,
    validators: Option<&ValidatorSet>,
) -> Result<(DhtEntry, RecordKind), RecordRefusal> {
    check_record(record.key.as_ref(), &record.value, network, validators)
}

/// A lookup in flight: who asked, for which key, and the best valid record seen so far.
struct PendingGet {
    reply: oneshot::Sender<Option<DhtEntry>>,
    key: Vec<u8>,
    best: Option<DhtEntry>,
}

struct Driver {
    swarm: Swarm<Behaviour>,
    network: Network,
    target_peers: usize,
    peers: PeerTable,
    events: mpsc::Sender<NodeEvent>,
    pending_gets: HashMap<QueryId, PendingGet>,
    pending_puts: HashMap<QueryId, oneshot::Sender<Result<(), NodeError>>>,
    /// Block requests this node sent, awaiting their responses.
    pending_requests: HashMap<OutboundRequestId, oneshot::Sender<Result<BlockResponse, NodeError>>>,
    /// Block requests peers sent, awaiting the application's answer.
    inbound: HashMap<InboundId, ResponseChannel<BlockResponse>>,
    /// Each open connection to each peer and when it was established, oldest first.
    connections: HashMap<libp2p::PeerId, Vec<(ConnectionId, Instant)>>,
    /// The topics whose messages wait for the application's judgement (D40).
    judged_topics: HashSet<String>,
    /// The validator set validator records are held to (D21).
    validators: Option<Arc<ValidatorSet>>,
}

impl Driver {
    async fn run(mut self, mut commands: mpsc::UnboundedReceiver<Command>) {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        let done = loop {
            tokio::select! {
                command = commands.recv() => match command {
                    Some(Command::Shutdown(done)) => break Some(done),
                    None => break None,
                    Some(command) => self.command(command),
                },
                event = self.swarm.select_next_some() => self.swarm_event(event),
                _ = ticker.tick() => self.tick(),
            }
        };
        // The swarm, its connections and its socket go before the answer: a caller that
        // restarts on the same key once `shutdown` returns finds no old node speaking for it.
        drop(self);
        if let Some(done) = done {
            let _ = done.send(());
        }
    }

    /// Hands an event to the application, or drops it if the application is not keeping up;
    /// says which.
    fn emit(&self, event: NodeEvent) -> bool {
        self.events.try_send(event).is_ok()
    }

    /// Reports the application's judgement of a held gossip message to GossipSub (D40):
    /// `Forward` accepts it, which forwards it to the mesh; `Withhold` ignores it, which drops it
    /// and penalises no one. A message no longer in GossipSub's cache is left as it is.
    fn judged(&mut self, judgement: &Judgement, propagation: Propagation) {
        let acceptance = match propagation {
            Propagation::Forward => MessageAcceptance::Accept,
            Propagation::Withhold => MessageAcceptance::Ignore,
        };
        self.swarm
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(&judgement.id, &judgement.source, acceptance);
    }

    /// The record this node holds for `key`, if it is valid.
    fn held_record(&mut self, key: &RecordKey) -> Option<DhtEntry> {
        let network = self.network;
        let held = self.swarm.behaviour_mut().kad.store_mut().get(key)?;
        validate_record(&held, network, self.validators.as_deref())
            .ok()
            .map(|(entry, _)| entry)
    }

    fn dial(&mut self, peer: PeerId, addr: SocketAddr) {
        let remote = peer.to_libp2p();
        self.swarm
            .behaviour_mut()
            .kad
            .add_address(&remote, socket_to_multiaddr(addr));
        if self.peers.may_dial(&peer, Instant::now()) && !self.swarm.is_connected(&remote) {
            self.peers.dialing(peer);
            let opts = DialOpts::peer_id(remote)
                .addresses(vec![socket_to_multiaddr(addr)])
                .build();
            let _ = self.swarm.dial(opts);
        }
    }

    fn command(&mut self, command: Command) {
        match command {
            Command::Publish(message, reply) => {
                let _ = reply.send(self.publish(message));
            }
            Command::PutRecord(entry, reply) => {
                let record = Record::new(RecordKey::new(&entry.key), entry.encode());
                if let Err(refusal) =
                    validate_record(&record, self.network, self.validators.as_deref())
                {
                    let _ = reply.send(Err(NodeError::Invalid(refusal.to_string())));
                    return;
                }
                if let Some(held) = self.held_record(&record.key) {
                    if !entry.supersedes(&held) {
                        let _ = reply.send(Err(NodeError::Invalid(format!(
                            "seq {} does not supersede the held record's seq {}",
                            entry.seq, held.seq
                        ))));
                        return;
                    }
                }
                match self
                    .swarm
                    .behaviour_mut()
                    .kad
                    .put_record(record, Quorum::One)
                {
                    Ok(id) => {
                        self.pending_puts.insert(id, reply);
                    }
                    Err(e) => {
                        let _ = reply.send(Err(NodeError::Dht(format!("{e:?}"))));
                    }
                }
            }
            Command::GetRecord(key, reply) => {
                let id = self
                    .swarm
                    .behaviour_mut()
                    .kad
                    .get_record(RecordKey::new(&key));
                self.pending_gets.insert(
                    id,
                    PendingGet {
                        reply,
                        key,
                        best: None,
                    },
                );
            }
            Command::Dial(peer, addr) => self.dial(peer, addr),
            Command::ConnectedPeers(reply) => {
                let peers = self
                    .swarm
                    .connected_peers()
                    .filter_map(PeerId::from_libp2p)
                    .collect();
                let _ = reply.send(peers);
            }
            Command::RoutingTable(reply) => {
                let mut peers = Vec::new();
                for bucket in self.swarm.behaviour_mut().kad.kbuckets() {
                    for entry in bucket.iter() {
                        if let Some(peer) = PeerId::from_libp2p(entry.node.key.preimage()) {
                            peers.push(peer);
                        }
                    }
                }
                let _ = reply.send(peers);
            }
            Command::PeerState(peer, reply) => {
                let _ = reply.send(self.peers.state(&peer));
            }
            Command::Connections(peer, reply) => {
                let open = self.connections.get(&peer.to_libp2p()).map_or(0, Vec::len);
                let _ = reply.send(open);
            }
            Command::PeerReport(peer, reply) => {
                let _ = reply.send(self.peer_report(peer));
            }
            Command::RequestBlocks(peer, request, reply) => {
                let id = self
                    .swarm
                    .behaviour_mut()
                    .blocks
                    .send_request(&peer.to_libp2p(), request);
                self.pending_requests.insert(id, reply);
            }
            Command::Respond(id, response, reply) => {
                let result = match self.inbound.remove(&id) {
                    Some(channel) => self
                        .swarm
                        .behaviour_mut()
                        .blocks
                        .send_response(channel, response)
                        .map_err(|_| NodeError::Request("the requester has gone".into())),
                    None => Err(NodeError::UnknownRequest),
                };
                let _ = reply.send(result);
            }
            Command::Penalize(peer, offence) => self.penalize(peer, offence),
            Command::Propagate(judgement, propagation) => {
                self.judged(&judgement, propagation);
            }
            // `run` stops on it before it gets here.
            Command::Shutdown(_) => {}
        }
    }

    fn publish(&mut self, message: GossipMessage) -> Result<(), NodeError> {
        if message.network != self.network {
            return Err(NodeError::Invalid(format!(
                "message is for {}, node is on {}",
                message.network, self.network
            )));
        }
        match message.verify() {
            Ok(true) => {}
            Ok(false) => return Err(NodeError::Invalid("signature does not verify".into())),
            Err(e) => return Err(NodeError::Invalid(e.to_string())),
        }
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(IdentTopic::new(message.topic.as_str()), message.encode())
            .map(|_| ())
            .map_err(|e| NodeError::Publish(e.to_string()))
    }

    fn tick(&mut self) {
        let now = Instant::now();
        for peer in self.peers.expire_bans(now) {
            self.swarm
                .behaviour_mut()
                .blocked
                .unblock_peer(peer.to_libp2p());
        }
        self.peers.prune(now);
    }

    /// Closes every connection to `peer`, so that the next one is the first on both sides (see
    /// *Reconnection*).
    fn start_over(&mut self, peer: libp2p::PeerId) {
        let _ = self.swarm.disconnect_peer_id(peer);
    }

    /// What this node knows of `peer`, from its own tables and GossipSub's.
    fn peer_report(&self, peer: PeerId) -> PeerReport {
        let remote = peer.to_libp2p();
        let now = Instant::now();
        let gossipsub = &self.swarm.behaviour().gossipsub;
        let mut subscribed: Vec<String> = gossipsub
            .all_peers()
            .filter(|(p, _)| **p == remote)
            .flat_map(|(_, topics)| topics.into_iter().map(|t| t.as_str().to_owned()))
            .collect();
        subscribed.sort();
        let mut mesh: Vec<String> = gossipsub
            .topics()
            .filter(|topic| gossipsub.mesh_peers(topic).any(|p| *p == remote))
            .map(|topic| topic.as_str().to_owned())
            .collect();
        mesh.sort();
        PeerReport {
            state: self.peers.state(&peer),
            connection_ages: self
                .connections
                .get(&remote)
                .map(|open| open.iter().map(|(_, at)| now.duration_since(*at)).collect())
                .unwrap_or_default(),
            gossip_score: gossipsub.peer_score(&remote),
            subscribed,
            mesh,
        }
    }

    /// A connection to or from `peer` was refused by a behaviour. If this node is full for the
    /// peer, holding [`MAX_CONNECTIONS_PER_PEER`] connections to it the oldest of which is older
    /// than [`REPLACE_AFTER`], the refusal is the per-peer limit hiding a lost connection, and
    /// the node starts over with the peer (*Reconnection*, the third rule; plan D35).
    ///
    /// Inbound, the peer is authenticated before the limit is checked, so no one can make a
    /// node drop another's connections. A banned peer holds no connections, so its refusals
    /// change nothing.
    fn refused(&mut self, peer: libp2p::PeerId, now: Instant) {
        let Some(open) = self.connections.get(&peer) else {
            return;
        };
        let full = open.len() >= MAX_CONNECTIONS_PER_PEER as usize;
        if full
            && open
                .first()
                .is_some_and(|(_, at)| now.duration_since(*at) > REPLACE_AFTER)
        {
            self.start_over(peer);
        }
    }

    fn penalize(&mut self, peer: PeerId, offence: Offence) {
        self.emit(NodeEvent::Rejected {
            from: peer,
            offence,
        });
        if let Verdict::Banned { .. } = self.peers.penalize(peer, offence, Instant::now()) {
            // Blocking closes every connection to the peer and refuses new ones until the ban
            // expires (see `tick`).
            let remote = peer.to_libp2p();
            self.swarm.behaviour_mut().blocked.block_peer(remote);
            self.swarm.behaviour_mut().gossipsub.blacklist_peer(&remote);
            self.emit(NodeEvent::PeerBanned(peer));
        }
    }

    fn swarm_event(&mut self, event: SwarmEvent<BehaviourEvent>) {
        let now = Instant::now();
        match event {
            SwarmEvent::Dialing {
                peer_id: Some(peer),
                ..
            } => {
                if let Some(peer) = PeerId::from_libp2p(&peer) {
                    self.peers.dialing(peer);
                    self.peers.handshaking(peer);
                }
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                num_established,
                ..
            } => {
                let Some(peer) = PeerId::from_libp2p(&peer_id) else {
                    // Unreachable through HuxTransport (ADR-0021 I1); refuse rather than trust.
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    return;
                };
                self.peers.identified(peer);
                let open = self.connections.entry(peer_id).or_default();
                open.push((connection_id, now));
                if now.duration_since(open[0].1) > REPLACE_AFTER {
                    self.start_over(peer_id);
                }
                if let ConnectedPoint::Listener { send_back_addr, .. } = endpoint {
                    // One QUIC socket listens and dials, so the remote address is dialable.
                    self.swarm
                        .behaviour_mut()
                        .kad
                        .add_address(&peer_id, send_back_addr);
                }
                if num_established.get() == 1 {
                    self.emit(NodeEvent::PeerIdentified(peer));
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established,
                ..
            } => {
                let open = self.connections.entry(peer_id).or_default();
                let oldest = open.first().is_some_and(|(id, _)| *id == connection_id);
                open.retain(|(id, _)| *id != connection_id);
                if num_established > 0 {
                    if oldest {
                        self.start_over(peer_id);
                    }
                    return;
                }
                self.connections.remove(&peer_id);
                if let Some(peer) = PeerId::from_libp2p(&peer_id) {
                    self.peers.disconnected(peer, false, now);
                    self.emit(NodeEvent::PeerDisconnected(peer));
                }
            }
            SwarmEvent::IncomingConnectionError {
                peer_id: Some(peer),
                error: ListenError::Denied { .. },
                ..
            } => self.refused(peer, now),
            SwarmEvent::OutgoingConnectionError {
                peer_id: Some(peer),
                error,
                ..
            } => {
                if let DialError::Denied { .. } = error {
                    self.refused(peer, now);
                }
                if let Some(peer) = PeerId::from_libp2p(&peer) {
                    if !self.swarm.is_connected(&peer.to_libp2p()) {
                        self.peers.disconnected(peer, true, now);
                    }
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(event)) => self.gossip_event(event),
            SwarmEvent::Behaviour(BehaviourEvent::Kad(event)) => self.kad_event(event),
            SwarmEvent::Behaviour(BehaviourEvent::Blocks(event)) => self.block_event(event),
            _ => {}
        }
    }

    fn block_event(&mut self, event: request_response::Event<BlockRequest, BlockResponse>) {
        match event {
            request_response::Event::Message { peer, message, .. } => {
                let Some(peer) = PeerId::from_libp2p(&peer) else {
                    return;
                };
                match message {
                    request_response::Message::Request {
                        request_id,
                        request,
                        channel,
                    } => {
                        // A banned peer is not served, and the held requests are bounded: a
                        // dropped channel fails the peer's stream, nothing more.
                        if !self.peers.may_process(&peer)
                            || self.inbound.len() >= MAX_PENDING_BLOCK_REQUESTS
                        {
                            return;
                        }
                        let id = InboundId(request_id);
                        self.inbound.insert(id, channel);
                        self.emit(NodeEvent::BlockRequest { peer, request, id });
                    }
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => {
                        if let Some(reply) = self.pending_requests.remove(&request_id) {
                            let _ = reply.send(Ok(response));
                        }
                    }
                }
            }
            request_response::Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                // Bytes that did not decode, or ran past their bound, are the peer's fault; a
                // timeout or a closed connection may not be.
                if let OutboundFailure::Io(e) = &error
                    && e.kind() == std::io::ErrorKind::InvalidData
                    && let Some(peer) = PeerId::from_libp2p(&peer)
                {
                    self.penalize(peer, Offence::BadBlockResponse);
                }
                if let Some(reply) = self.pending_requests.remove(&request_id) {
                    let _ = reply.send(Err(NodeError::Request(error.to_string())));
                }
            }
            request_response::Event::InboundFailure { request_id, .. } => {
                self.inbound.remove(&InboundId(request_id));
            }
            request_response::Event::ResponseSent { .. } => {}
        }
    }

    fn gossip_event(&mut self, event: gossipsub::Event) {
        match event {
            gossipsub::Event::Message {
                propagation_source,
                message_id,
                message,
            } => {
                let Some(source) = PeerId::from_libp2p(&propagation_source) else {
                    return;
                };
                let (acceptance, verdict) = if !self.peers.may_process(&source) {
                    (Some(MessageAcceptance::Ignore), None)
                } else {
                    self.peers.active(source);
                    match self.check_gossip(&message.data, message.topic.as_str()) {
                        // On a judged topic the application answers, through `propagate` (D40).
                        Ok(checked) if self.judged_topics.contains(message.topic.as_str()) => {
                            (None, Some(Ok(checked)))
                        }
                        Ok(checked) => (Some(MessageAcceptance::Accept), Some(Ok(checked))),
                        Err(offence) => (Some(MessageAcceptance::Reject), Some(Err(offence))),
                    }
                };
                if let Some(acceptance) = acceptance {
                    self.swarm
                        .behaviour_mut()
                        .gossipsub
                        .report_message_validation_result(
                            &message_id,
                            &propagation_source,
                            acceptance,
                        );
                }
                match verdict {
                    Some(Ok((message, verified_in))) => {
                        let judgement = acceptance.is_none().then_some(Judgement {
                            id: message_id,
                            source: propagation_source,
                        });
                        let held = judgement.clone();
                        let emitted = self.emit(NodeEvent::Gossip {
                            message,
                            propagated_by: source,
                            verified_in,
                            judgement,
                        });
                        // An event the application will never see is never judged: withhold it
                        // now rather than leave it to age out of GossipSub's cache.
                        if !emitted && let Some(judgement) = held {
                            self.judged(&judgement, Propagation::Withhold);
                        }
                    }
                    Some(Err(offence)) => {
                        self.penalize(source, offence);
                        // The rejection just reported has updated GossipSub's score. If it has
                        // crossed the graylist, nothing more from this peer will reach the node
                        // — ban now. (Polling for it misses the window: with two deliveries the
                        // score is past the graylist for at most one decay interval.)
                        let graylisted = self
                            .swarm
                            .behaviour()
                            .gossipsub
                            .peer_score(&propagation_source)
                            .is_some_and(|score| score <= gossip_thresholds().graylist_threshold);
                        if graylisted && !self.peers.is_banned(&source) {
                            self.penalize(source, Offence::GossipGraylisted);
                        }
                    }
                    None => {}
                }
            }
            gossipsub::Event::Subscribed { peer_id, .. } => {
                if let Some(peer) = PeerId::from_libp2p(&peer_id) {
                    self.peers.active(peer);
                }
            }
            _ => {}
        }
    }

    /// Decode, then bind to context, then verify — cheapest refusal first. A valid envelope
    /// comes back with the time its signature check took.
    fn check_gossip(&self, data: &[u8], topic: &str) -> Result<(GossipMessage, Duration), Offence> {
        let envelope = GossipMessage::decode(data).map_err(|_| Offence::Malformed)?;
        // A valid envelope arriving on a different topic or network than it was signed for is a
        // replay attempt even before its signature is checked.
        if envelope.network != self.network || envelope.topic.as_str() != topic {
            return Err(Offence::CrossContextReplay);
        }
        let start = Instant::now();
        let verified = envelope.verify();
        let took = start.elapsed();
        match verified {
            Ok(true) => Ok((envelope, took)),
            Ok(false) => Err(Offence::InvalidSignature),
            Err(_) => Err(Offence::Malformed),
        }
    }

    fn kad_event(&mut self, event: kad::Event) {
        match event {
            kad::Event::InboundRequest {
                request:
                    InboundRequest::PutRecord {
                        source,
                        record: Some(record),
                        ..
                    },
            } => {
                let Some(peer) = PeerId::from_libp2p(&source) else {
                    return;
                };
                let Ok((entry, _)) =
                    validate_record(&record, self.network, self.validators.as_deref())
                else {
                    self.penalize(peer, Offence::InvalidRecord);
                    return;
                };
                // A stale record is ignored, not penalised: an honest peer replicating what it
                // holds can be behind. What it cannot do is roll this node back.
                if self
                    .held_record(&record.key)
                    .is_none_or(|held| entry.supersedes(&held))
                {
                    let _ = self.swarm.behaviour_mut().kad.store_mut().put(record);
                }
            }
            kad::Event::RoutingUpdated {
                peer, addresses, ..
            } => {
                // Connect to peers discovered until the target is reached, so the gossip mesh can
                // form; beyond it Kademlia keeps the peer as a contact, not a connection.
                if self.swarm.connected_peers().count() >= self.target_peers {
                    return;
                }
                if let Some(hux) = PeerId::from_libp2p(&peer) {
                    if let Ok((socket, _)) = crate::transport::p2p::parse_address(addresses.first())
                    {
                        self.dial(hux, socket);
                    }
                }
            }
            kad::Event::OutboundQueryProgressed {
                id, result, step, ..
            } => match result {
                QueryResult::GetRecord(result) => {
                    if let Ok(GetRecordOk::FoundRecord(found)) = result {
                        if let Some(pending) = self.pending_gets.get_mut(&id) {
                            let sought = pending.key.as_slice();
                            match validate_record(
                                &found.record,
                                self.network,
                                self.validators.as_deref(),
                            )
                            .ok()
                            .map(|(entry, _)| entry)
                            .filter(|entry| entry.key == sought)
                            {
                                // Peers may hold different generations; keep the newest.
                                Some(entry) => {
                                    if pending.best.as_ref().is_none_or(|b| entry.seq > b.seq) {
                                        pending.best = Some(entry);
                                    }
                                }
                                None => {
                                    if let Some(source) =
                                        found.peer.and_then(|p| PeerId::from_libp2p(&p))
                                    {
                                        self.penalize(source, Offence::InvalidRecord);
                                    }
                                }
                            }
                        }
                    }
                    if step.last {
                        if let Some(pending) = self.pending_gets.remove(&id) {
                            let _ = pending.reply.send(pending.best);
                        }
                    }
                }
                QueryResult::PutRecord(result) => {
                    if let Some(reply) = self.pending_puts.remove(&id) {
                        let _ = reply.send(
                            result
                                .map(|_| ())
                                .map_err(|e| NodeError::Dht(format!("{e:?}"))),
                        );
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
}
