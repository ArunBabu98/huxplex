//! The network driver — **G6 · S7** ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D7, D11, D26, D39, D40).
//!
//! A [`Validator`] runs an [`Engine`] over `hux-network`'s [`Node`]: one tokio task owns the
//! engine and carries out its effects, so the engine needs no lock and sees one event at a time.
//!
//! | The engine asks | The driver does |
//! |---|---|
//! | [`Effect::PublishConsensus`], [`Effect::PublishTransaction`] | signs a gossip envelope with the transport key, publishes it on `huxplex/consensus` or `huxplex/shard/0/mempool` |
//! | [`Effect::Fetch`] | asks every peer at once with `GetBlock` ([`fetch_block`]), each for at most `Timeouts::fetch_request`, in a task of its own, and hands back the first body that matches, or `None` when none did (D39) |
//! | [`Effect::CatchUp`] | runs S5's [`catch_up`] with the peer, applying each block through the engine, and stops processing other events meanwhile (D11: a node behind stops voting while it syncs); each request waits at most `Timeouts::catch_up_request` (D36) |
//! | [`Effect::Penalize`] | scores the offence in the node's peer table |
//!
//! Gossip on the consensus topic goes to [`Engine::on_consensus`] with the envelope's author and
//! the relaying peer; on the mempool topic to [`Engine::on_transaction`] with its author. Both
//! topics are judged (D40; G7 D23): `hux-network` forwards a message only once the driver hands
//! it the engine's answer ([`NodeHandle::propagate`]), so a valid envelope re-sending a message
//! the network already carried is not forwarded by honest validators, nor a transaction their
//! pool does not admit. Block requests are
//! answered from [`Engine::answer`]. Time is `tokio::time`'s; the engine is ticked at its own
//! next deadline.
//!
//! Every gossip envelope received, with the time `hux-network` took to verify it, and every
//! consensus envelope published, once the network has accepted it, goes to the engine's
//! [`crate::Meter`] (S9, D31); [`Validator::metrics`] reads it.
//!
//! A publish that fails (no peer subscribed yet, as for a validator alone) is not an error: the
//! engine delivers its own messages to itself and re-broadcasts them (D26).

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hux_crypto::{signature::Keypair, signaturescheme::SignatureSchemeId};
use hux_network::{
    message::{DhtEntry, GossipMessage},
    node::{Node, NodeConfig, NodeError, NodeEvent, NodeHandle, PeerReport, Propagation},
    peer::PeerId,
    peers::PeerState,
    record::{check_record, validator_record_key},
    sync::{catch_up, fetch_block},
    topic::GossipTopic,
    transport::socket::DatagramFilter,
};
use hux_signer::VoteSigner;
use hux_state::{ledger::Ledger, params::LedgerParams, snapshot::Snapshot, store::StateStore};
use hux_types::{
    codec::Codec,
    consensus::{Block, BlockId, Evidence, TxId},
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::Instant,
};
use zeroize::Zeroizing;

use crate::{
    engine::{Effect, Engine, EngineConfig, EngineError, Now, Status},
    mempool::Refusal,
    metrics::{Bytes, Report, envelope_bytes},
    snapshot::CertifiedSnapshot,
    store::{ConsensusStore, InvalidProposal},
};

/// How a validator joins the network, besides its engine's configuration.
pub struct ValidatorConfig {
    pub engine: EngineConfig,
    /// The keygen seed of the node's `Transport`-purpose ML-DSA-44 key: its `PeerId`, which the
    /// validator's registration names.
    pub transport_seed: Zeroizing<[u8; 32]>,
    pub listen: SocketAddr,
    /// Peers to dial on start, by identity and address.
    pub bootstrap: Vec<(PeerId, SocketAddr)>,
    /// GossipSub's heartbeat.
    pub heartbeat: Duration,
    /// Fault injection for tests (partitions, S8); `None` in production.
    pub datagram_filter: Option<Arc<dyn DatagramFilter>>,
    /// The validator's record (G7 · S10, D21): its transport identity and address, signed
    /// offline by its registered `Transaction` key (`hux-node record`), which never reaches the
    /// node. Published once the node has a peer and again every [`RECORD_REPUBLISH`], so a node
    /// joining finds it ([`crate::follower`]). `None` publishes nothing.
    pub record: Option<DhtEntry>,
}

/// How often a validator publishes its record again, once published: so a peer that restarted,
/// its DHT store empty, holds it again within a minute (D21).
pub const RECORD_REPUBLISH: Duration = Duration::from_secs(60);
/// How soon a validator tries again to publish its record when no peer took it: at start,
/// before its first connection.
pub const RECORD_RETRY: Duration = Duration::from_secs(1);

impl ValidatorConfig {
    /// A configuration with no bootstrap peers, a 1 s heartbeat and no fault injection.
    pub fn new(
        engine: EngineConfig,
        transport_seed: Zeroizing<[u8; 32]>,
        listen: SocketAddr,
    ) -> Self {
        ValidatorConfig {
            engine,
            transport_seed,
            listen,
            bootstrap: Vec::new(),
            heartbeat: Duration::from_secs(1),
            datagram_filter: None,
            record: None,
        }
    }
}

/// Why a validator stopped.
#[derive(Debug, thiserror::Error)]
pub enum NodeFault {
    #[error("the network: {0}")]
    Network(#[from] NodeError),
    #[error("the engine: {0}")]
    Engine(#[from] EngineError),
    #[error("the transport key: {0}")]
    Key(String),
    /// The record given to publish is not one every node would hold: refused at start, by
    /// name, rather than by every peer later.
    #[error("the validator's record: {0}")]
    Record(String),
    #[error("the validator's task ended without its parts")]
    Lost,
}

enum Command {
    Submit(Vec<u8>, oneshot::Sender<Result<TxId, Refusal>>),
    Evidence(oneshot::Sender<Result<Vec<Evidence>, String>>),
    InvalidProposals(oneshot::Sender<Result<Vec<InvalidProposal>, String>>),
    Metrics(oneshot::Sender<Report>),
    Parameters(oneshot::Sender<Result<LedgerParams, String>>),
    Snapshot(oneshot::Sender<Result<Option<CertifiedSnapshot>, String>>),
    Stop,
}

/// What a stopped validator gives back, so a test can restart it on the same stores.
pub struct Parts<S: StateStore, V: VoteSigner> {
    pub ledger: Ledger<S>,
    pub signer: V,
    pub store: ConsensusStore,
}

/// A running validator. See the module documentation.
pub struct Validator<S: StateStore, V: VoteSigner> {
    peer_id: PeerId,
    listen_addr: SocketAddr,
    node: NodeHandle,
    commands: mpsc::UnboundedSender<Command>,
    status: watch::Receiver<Status>,
    task: JoinHandle<Result<Parts<S, V>, NodeFault>>,
}

impl<S, V> Validator<S, V>
where
    S: StateStore + Send + 'static,
    V: VoteSigner + Send + 'static,
{
    /// Opens the engine on its stores and signer (recovering, D26), starts the network node,
    /// and runs the validator in a task of its own.
    pub async fn start(
        config: ValidatorConfig,
        ledger: Ledger<S>,
        signer: V,
        store: ConsensusStore,
    ) -> Result<Self, NodeFault> {
        let ValidatorConfig {
            engine: engine_config,
            transport_seed,
            listen,
            bootstrap,
            heartbeat,
            datagram_filter,
            record,
        } = config;
        let network = engine_config.set.network();
        if let Some(entry) = &record {
            check_own_record(entry, &engine_config)?;
        }
        let set = engine_config.set.clone();
        let transport = |seed: &Zeroizing<[u8; 32]>| {
            Keypair::generate(SignatureSchemeId::Dilithium2, **seed)
                .map_err(|e| NodeFault::Key(e.to_string()))
        };
        let gossip_key = transport(&transport_seed)?;

        let origin = Instant::now();
        let engine = Engine::open(engine_config, ledger, signer, store, now(origin))?;

        let mut node_config = NodeConfig::new(network, transport(&transport_seed)?, listen);
        node_config.bootstrap = bootstrap;
        node_config.topics = vec![GossipTopic::consensus(), GossipTopic::shard_mempool(0)];
        // Consensus messages are forwarded only once the engine has judged them (D40), and
        // transactions only once the pool has admitted them (G7 D23).
        node_config.judged_topics = vec![GossipTopic::consensus(), GossipTopic::shard_mempool(0)];
        node_config.heartbeat = heartbeat;
        node_config.datagram_filter = datagram_filter;
        // The network holds every validator record to its registration (D21).
        node_config.validators = Some(set);
        let node = Node::start(node_config).await?;
        let (peer_id, listen_addr) = (node.peer_id(), node.listen_addr());
        let (handle, events) = node.split();
        if let Some(entry) = record {
            // Ends when the network node stops, as `stop` and `abort` make it (D33).
            tokio::spawn(publish_record(handle.clone(), entry));
        }

        let (commands, command_rx) = mpsc::unbounded_channel();
        let (status_tx, status) = watch::channel(engine.status());
        let driver_node = handle.clone();
        let driver = Driver {
            engine,
            node: handle,
            gossip_key,
            network: network.as_str(),
            origin,
            status: status_tx,
        };
        let task = tokio::spawn(driver.run(events, command_rx));
        Ok(Validator {
            peer_id,
            listen_addr,
            node: driver_node,
            commands,
            status,
            task,
        })
    }

    /// The node's `PeerId`.
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// The bound address.
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// The engine's status, updated after every event.
    pub fn status(&self) -> watch::Receiver<Status> {
        self.status.clone()
    }

    /// A handle that submits transactions and reads the status and metrics, for a task that
    /// does not own the validator: the binary's HTTP routes (G7 · S8, D19). It cannot stop it.
    pub fn client(&self) -> Client {
        Client {
            commands: self.commands.clone(),
            status: self.status.clone(),
        }
    }

    /// Submits a transaction: admitted to the mempool, then published.
    pub async fn submit(&self, bytes: Vec<u8>) -> Result<Result<TxId, Refusal>, NodeFault> {
        self.client().submit(bytes).await
    }

    /// The evidence the validator keeps.
    pub async fn evidence(&self) -> Result<Vec<Evidence>, NodeFault> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Evidence(tx))
            .map_err(|_| NodeFault::Lost)?;
        rx.await
            .map_err(|_| NodeFault::Lost)?
            .map_err(|e| NodeFault::Engine(EngineError::Inconsistent(e)))
    }

    /// The invalid proposals the validator recorded, in slot order (D34): kept locally, never
    /// gossiped.
    pub async fn invalid_proposals(&self) -> Result<Vec<InvalidProposal>, NodeFault> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::InvalidProposals(tx))
            .map_err(|_| NodeFault::Lost)?;
        rx.await
            .map_err(|_| NodeFault::Lost)?
            .map_err(|e| NodeFault::Engine(EngineError::Inconsistent(e)))
    }

    /// What verifying has cost this validator: the OpenMetrics text and the per-height records
    /// (S9, D31).
    pub async fn metrics(&self) -> Result<Report, NodeFault> {
        self.client().metrics().await
    }

    /// The parameters in force at the validator's tip: those its next block is checked under,
    /// and its mempool judges by (G7 · S6). A parameter change is in force here from the commit
    /// of the block that includes it (G7-E4).
    pub async fn parameters(&self) -> Result<LedgerParams, NodeFault> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Parameters(tx))
            .map_err(|_| NodeFault::Lost)?;
        rx.await
            .map_err(|_| NodeFault::Lost)?
            .map_err(|e| NodeFault::Engine(EngineError::Inconsistent(e)))
    }

    /// What this node's peer table says of `peer`: whether it is connected, or banned.
    pub async fn peer_state(&self, peer: PeerId) -> Result<PeerState, NodeFault> {
        Ok(self.node.peer_state(peer).await?)
    }

    /// What this node's network knows of `peer`: its state, connections and GossipSub's view
    /// ([`hux_network::node::PeerReport`]), for diagnosis.
    pub async fn peer_report(&self, peer: PeerId) -> Result<PeerReport, NodeFault> {
        Ok(self.node.peer_report(peer).await?)
    }

    /// Crashes the validator: its task is cancelled where it stands, and nothing graceful
    /// runs. Its stores close as they are dropped, holding what they last committed, which is
    /// what a restart opens (G6-T3). Its network node stops with it, as a crashed process's
    /// would, though tasks the validator spawned still hold a handle to it (plan D33).
    pub async fn abort(self) {
        self.task.abort();
        let _ = self.task.await;
        self.node.shutdown().await;
    }

    /// Stops the validator and gives back its stores and signer, its network node stopped
    /// (plan D33: no task it spawned keeps the node speaking for its key). A fault that stopped
    /// it earlier is returned instead.
    pub async fn stop(self) -> Result<Parts<S, V>, NodeFault> {
        let _ = self.commands.send(Command::Stop);
        let stopped = self.task.await;
        self.node.shutdown().await;
        stopped.map_err(|_| NodeFault::Lost)?
    }
}

/// What a task beside a running validator may ask of it ([`Validator::client`]): submit a
/// transaction, read its status and its metrics. Cloned freely; it holds no part of the
/// validator, so the validator stops whatever clients remain, and their requests then fail with
/// [`NodeFault::Lost`].
#[derive(Clone)]
pub struct Client {
    commands: mpsc::UnboundedSender<Command>,
    status: watch::Receiver<Status>,
}

impl Client {
    /// The engine's status as last reported.
    pub fn status(&self) -> Status {
        self.status.borrow().clone()
    }

    /// Submits a transaction: admitted to the mempool, then published.
    pub async fn submit(&self, bytes: Vec<u8>) -> Result<Result<TxId, Refusal>, NodeFault> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Submit(bytes, tx))
            .map_err(|_| NodeFault::Lost)?;
        rx.await.map_err(|_| NodeFault::Lost)
    }

    /// What verifying has cost the validator: the OpenMetrics text and the per-height records
    /// (G6 · S9, D31).
    pub async fn metrics(&self) -> Result<Report, NodeFault> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Metrics(tx))
            .map_err(|_| NodeFault::Lost)?;
        rx.await.map_err(|_| NodeFault::Lost)
    }

    /// A certified snapshot of the ledger at its tip (G7 · S10, D21): the state and the tip's
    /// `Commit` certificate, taken together between two events, so they name the same block.
    /// `None` while the engine holds no certificate for its tip: at genesis, or after a restart
    /// until it hears the tip's `Commit` votes again.
    pub async fn snapshot(&self) -> Result<Option<CertifiedSnapshot>, NodeFault> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Snapshot(tx))
            .map_err(|_| NodeFault::Lost)?;
        rx.await
            .map_err(|_| NodeFault::Lost)?
            .map_err(|e| NodeFault::Engine(EngineError::Inconsistent(e)))
    }
}

/// Refuses, by name, a record this validator could not publish: the checks every node makes
/// ([`check_record`]), as filed under this validator's own id, so another's is `Misfiled`.
fn check_own_record(entry: &DhtEntry, config: &EngineConfig) -> Result<(), NodeFault> {
    let key = validator_record_key(&config.me);
    check_record(
        &key,
        &entry.encode(),
        config.set.network(),
        Some(&config.set),
    )
    .map(|_| ())
    .map_err(|refusal| NodeFault::Record(refusal.to_string()))
}

/// Publishes the validator's record: every [`RECORD_RETRY`] until a peer takes it, then every
/// [`RECORD_REPUBLISH`]. The same signed entry each time, which the network allows (a record
/// supersedes an identical one). Ends when the network node stops.
async fn publish_record(node: NodeHandle, entry: DhtEntry) {
    loop {
        let wait = match node.put_record(entry.clone()).await {
            Ok(()) => RECORD_REPUBLISH,
            Err(NodeError::Stopped) => return,
            // No peer yet, or none answered: soon again.
            Err(_) => RECORD_RETRY,
        };
        tokio::time::sleep(wait).await;
    }
}

/// The engine's clock from tokio's and the system's.
fn now(origin: Instant) -> Now {
    let wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    Now {
        mono: origin.elapsed(),
        wall_ms,
    }
}

/// A fetched body coming back to the driver's loop.
type Fetched = (Option<PeerId>, BlockId, Option<Block>);

/// A consensus envelope the network accepted, coming back to the driver's loop for the meter:
/// the height it names and its bytes.
type Published = (Option<u64>, Bytes);

/// Where the tasks the driver spawns send their results.
struct Returns {
    fetched: mpsc::UnboundedSender<Fetched>,
    published: mpsc::UnboundedSender<Published>,
}

struct Driver<S: StateStore, V: VoteSigner> {
    engine: Engine<S, V>,
    node: NodeHandle,
    gossip_key: Keypair,
    network: &'static str,
    origin: Instant,
    status: watch::Sender<Status>,
}

impl<S, V> Driver<S, V>
where
    S: StateStore + Send + 'static,
    V: VoteSigner + Send + 'static,
{
    async fn run(
        mut self,
        mut events: mpsc::Receiver<NodeEvent>,
        mut commands: mpsc::UnboundedReceiver<Command>,
    ) -> Result<Parts<S, V>, NodeFault> {
        let (fetched_tx, mut fetched) = mpsc::unbounded_channel::<Fetched>();
        let (published_tx, mut published) = mpsc::unbounded_channel::<Published>();
        let returns = Returns {
            fetched: fetched_tx,
            published: published_tx,
        };
        loop {
            self.carry_out(&returns).await?;
            self.status.send_replace(self.engine.status());
            let deadline = self.origin + self.engine.next_deadline();
            tokio::select! {
                command = commands.recv() => match command {
                    Some(Command::Submit(bytes, reply)) => {
                        let _ = reply.send(self.engine.submit(bytes));
                    }
                    Some(Command::Evidence(reply)) => {
                        let _ = reply.send(self.engine.evidence().map_err(|e| e.to_string()));
                    }
                    Some(Command::InvalidProposals(reply)) => {
                        let _ = reply
                            .send(self.engine.invalid_proposals().map_err(|e| e.to_string()));
                    }
                    Some(Command::Metrics(reply)) => {
                        let _ = reply.send(self.engine.meter().report());
                    }
                    Some(Command::Parameters(reply)) => {
                        let parameters = self.engine.ledger().parameters();
                        let _ = reply.send(parameters.map_err(|e| e.to_string()));
                    }
                    Some(Command::Snapshot(reply)) => {
                        let _ = reply.send(self.snapshot());
                    }
                    Some(Command::Stop) | None => break,
                },
                event = events.recv() => match event {
                    Some(event) => self.event(event)?,
                    None => return Err(NodeError::Stopped.into()),
                },
                Some((from, id, block)) = fetched.recv() => {
                    self.engine.on_block(now(self.origin), from, id, block)?;
                }
                Some((height, bytes)) = published.recv() => {
                    self.engine.meter_mut().published(height, bytes);
                }
                () = tokio::time::sleep_until(deadline) => {
                    self.engine.tick(now(self.origin))?;
                }
            }
        }
        let (ledger, signer, store) = self.engine.into_parts();
        Ok(Parts {
            ledger,
            signer,
            store,
        })
    }

    /// The ledger's state at the tip and the tip's certificate (see [`Client::snapshot`]).
    fn snapshot(&self) -> Result<Option<CertifiedSnapshot>, String> {
        let Some(commit) = self.engine.tip_commit() else {
            return Ok(None);
        };
        let snapshot = Snapshot::export(self.engine.ledger().store()).map_err(|e| e.to_string())?;
        Ok(Some(CertifiedSnapshot {
            snapshot,
            commit: commit.clone(),
        }))
    }

    fn event(&mut self, event: NodeEvent) -> Result<(), NodeFault> {
        match event {
            NodeEvent::Gossip {
                message,
                propagated_by,
                verified_in,
                judgement,
            } => {
                self.engine.meter_mut().received(&message, verified_in);
                // Both topics this node subscribes to are judged (D40, G7 D23): each message is
                // forwarded only on the engine's answer. Another topic is never subscribed to,
                // so never held; were it, withholding it is the safe answer.
                let author = PeerId::from_ml_dsa_pk(message.from.clone());
                let propagation = if message.topic == GossipTopic::consensus() {
                    self.engine.on_consensus(
                        now(self.origin),
                        author,
                        propagated_by,
                        &message.payload,
                    )?
                } else if message.topic == GossipTopic::shard_mempool(0) {
                    self.engine.on_transaction(author, &message.payload)
                } else {
                    Propagation::Withhold
                };
                if let Some(judgement) = judgement {
                    // Fails only if the network node has stopped, which its events report.
                    let _ = self.node.propagate(judgement, propagation);
                }
            }
            NodeEvent::BlockRequest { request, id, .. } => {
                let response = self.engine.answer(&request);
                let node = self.node.clone();
                tokio::spawn(async move {
                    // The peer may have gone or timed out; nothing to do about either.
                    let _ = node.respond(id, response).await;
                });
            }
            NodeEvent::PeerIdentified(_)
            | NodeEvent::PeerDisconnected(_)
            | NodeEvent::PeerBanned(_)
            | NodeEvent::Rejected { .. } => {}
        }
        Ok(())
    }

    /// Carries out the engine's effects, until a catch-up leaves none.
    async fn carry_out(&mut self, returns: &Returns) -> Result<(), NodeFault> {
        loop {
            let effects = self.engine.take_effects();
            if effects.is_empty() {
                return Ok(());
            }
            for effect in effects {
                match effect {
                    Effect::PublishConsensus(payload) => {
                        self.publish(GossipTopic::consensus(), payload, Some(&returns.published))?;
                    }
                    Effect::PublishTransaction(payload) => {
                        self.publish(GossipTopic::shard_mempool(0), payload, None)?;
                    }
                    Effect::Fetch { block, from } => {
                        let fetched = returns.fetched.clone();
                        let wait = self.engine.timeouts().fetch_request;
                        tokio::spawn(fetch(self.node.clone(), block, from, wait, fetched));
                    }
                    Effect::Penalize { peer, offence } => {
                        // Only fails if the node has stopped, which the event stream reports.
                        let _ = self.node.penalize(peer, offence);
                    }
                    Effect::CatchUp { peer } => {
                        // Shown before it runs: the driver serves nothing until it ends, and a
                        // stall report then says the node is catching up.
                        self.status.send_replace(self.engine.status());
                        let set = self.engine.set().clone();
                        let tip = self.engine.tip();
                        let wait = self.engine.timeouts().catch_up_request;
                        let engine = &mut self.engine;
                        // A failed catch-up is the peer's (already penalised) or the network's;
                        // a fault of this node is in `engine.fault()`, which `caught_up` reports.
                        let _ = catch_up(&self.node, peer, &set, tip, wait, |entry, _| {
                            engine.apply_committed(entry)
                        })
                        .await;
                        self.engine.caught_up(now(self.origin))?;
                    }
                }
            }
        }
    }

    /// Signs a gossip envelope for `payload` and publishes it in a task of its own. With
    /// `metered`, the envelope's bytes are sent there once the network accepts it.
    fn publish(
        &self,
        topic: GossipTopic,
        payload: Vec<u8>,
        metered: Option<&mpsc::UnboundedSender<Published>>,
    ) -> Result<(), NodeFault> {
        let message = GossipMessage::sign(&self.gossip_key, topic, self.network, payload)
            .map_err(|e| NodeFault::Key(e.to_string()))?;
        let metered = metered.map(|tx| (tx.clone(), envelope_bytes(&message)));
        let node = self.node.clone();
        tokio::spawn(async move {
            // No peer subscribed yet is not an error: the engine re-broadcasts (D26). Only what
            // went out is counted as published.
            if node.publish(message).await.is_ok()
                && let Some((tx, published)) = metered
            {
                let _ = tx.send(published);
            }
        });
        Ok(())
    }
}

/// Asks every peer in `from` at once for `block`'s body, each for at most `wait`, and sends back
/// the first one that matches, or `None` when none did, so the engine knows the fetch has ended
/// (D39).
async fn fetch(
    node: NodeHandle,
    block: BlockId,
    from: Vec<PeerId>,
    wait: Duration,
    fetched: mpsc::UnboundedSender<Fetched>,
) {
    let answer = fetch_block(&node, block, &from, wait).await;
    let (peer, body) = answer.map_or((None, None), |(peer, body)| (Some(peer), Some(body)));
    // Fails only once the driver has stopped, when no one waits for the body.
    let _ = fetched.send((peer, block, body));
}
