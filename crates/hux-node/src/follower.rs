//! A follower: a full node that is not a validator (G7 · S10, plan D21, the owner's decision).
//!
//! A follower holds a ledger of the chain and keeps it at the head, and does nothing else: it
//! has no vote key and no signer, holds no mempool, and votes on nothing. It is how a node joins
//! a running chain, from genesis (G7-T2) or from a certified snapshot (G7-T3, [`crate::snapshot`]),
//! without changing the validator set's quorum.
//!
//! # Finding the validators
//!
//! A follower is given one bootstrap peer, or a few. Through the DHT it then looks up each
//! validator's record (`hux_network::record`): keyed by the validator's id and signed by the
//! `Transaction` key its registration binds, so no one else can file an address under a
//! validator's name. Each validator found is dialled. A validator not yet found is looked up
//! again every [`FollowTiming::discover`].
//!
//! # Following
//!
//! Every [`FollowTiming::poll`], the follower asks the next validator it is connected to, in
//! turn, for the committed blocks after its tip ([`hux_network::sync::catch_up`]): each batch is
//! checked against the validator set (heights, parents, every `Commit` certificate) before any of
//! its blocks is applied, and each block is then checked by the follower's own ledger as it is
//! applied. A validator that answers with something that does not check is penalised and the
//! next one asked; one that does not answer within [`FollowTiming::request`] costs only time.
//! The follower therefore trusts no one validator: a quorum's certificates and its own ledger.
//!
//! It joins no gossip topic: it relays nothing, so it adds no path for a replayed or unjudged
//! message (G6 plan D40), and it answers a block request with no blocks, holding no
//! certificate to serve. Its HTTP routes serve its status and metrics, and refuse transactions
//! ([`crate::http`]).
//!
//! # Reports
//!
//! The status and the meter's report are published after every catch-up and lookup, and a route
//! reads the last published, never asking the follower's task (G7 · S11, plan D24). That task
//! waits on the network: a catch-up asking a validator that went away without closing its
//! connection waits out [`FollowTiming::request`]. A report asked of the task would wait with
//! it, and an operator's scrape time out, though nothing is wrong with the follower. A report
//! therefore says where the follower stood after its last catch-up: the same moment as its
//! ledger then, as of a stopped follower its stopped ledger.
//!
//! # Opening
//!
//! An empty ledger is given the chain's genesis. A ledger holding genesis must hold this chain's.
//! A ledger holding no genesis block but a tip was restored from a certified snapshot, whose
//! certificate was verified against this chain's set when it was restored (`hux-node restore`):
//! it is followed from that tip, its history below pruned.

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use hux_consensus::{Tip, ValidatorSet};
use hux_crypto::{signature::Keypair, signaturescheme::SignatureSchemeId};
use hux_network::{
    node::{Node, NodeConfig, NodeError, NodeEvent, NodeHandle},
    peer::PeerId,
    sync::{SyncError, catch_up},
};
use hux_state::{
    authority::Authority,
    error::StoreError,
    ledger::{BlockError, GenesisConfig, Ledger},
    params::LedgerParams,
    store::{StateStore, memory::MemoryStore},
};
use hux_types::consensus::{BlockResponse, ValidatorId};
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};
use zeroize::Zeroizing;

use crate::{
    authority::SetAuthority,
    metrics::{Meter, Report},
};

/// How often a follower does what it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FollowTiming {
    /// Between two catch-ups.
    pub poll: Duration,
    /// Between two lookups of the validators not yet found.
    pub discover: Duration,
    /// The longest one block request may wait.
    pub request: Duration,
}

impl FollowTiming {
    /// A devnet's: a catch-up four times a second, a lookup every second, a request 5 s.
    pub const DEVNET: FollowTiming = FollowTiming {
        poll: Duration::from_millis(250),
        discover: Duration::from_secs(1),
        request: Duration::from_secs(5),
    };
}

/// What a follower needs to join.
pub struct FollowerConfig {
    /// The chain's validators: whose records it looks up, and whose certificates it checks.
    pub set: Arc<ValidatorSet>,
    /// The chain's genesis.
    pub genesis: GenesisConfig,
    /// The ledger's parameters, as the validators', for the reference genesis.
    pub params: LedgerParams,
    /// The keygen seed of the follower's transport key: its `PeerId`.
    pub transport_seed: Zeroizing<[u8; 32]>,
    pub listen: SocketAddr,
    /// Peers to dial on start, by identity and address: one is enough.
    pub bootstrap: Vec<(PeerId, SocketAddr)>,
    /// GossipSub's heartbeat.
    pub heartbeat: Duration,
    pub timing: FollowTiming,
}

/// What a follower reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FollowerStatus {
    /// The ledger's tip.
    pub tip: Tip,
    /// The tip's state root.
    pub state_root: [u8; 32],
    /// Validators whose record it has found and dialled.
    pub validators_found: usize,
    /// Catch-ups made, and how many of them applied at least one block.
    pub catch_ups: u64,
    pub catch_ups_applied: u64,
    /// Blocks applied since it started.
    pub applied: u64,
}

/// Why a follower stopped.
#[derive(Debug, thiserror::Error)]
pub enum FollowerFault {
    #[error("the network: {0}")]
    Network(#[from] NodeError),
    #[error("the ledger's store: {0}")]
    Store(#[from] StoreError),
    #[error("the genesis: {0}")]
    Genesis(#[from] BlockError),
    #[error("the ledger holds another chain's genesis")]
    WrongGenesis,
    #[error("the transport key: {0}")]
    Key(String),
    #[error("the ledger refused a block every check before it passed: {0}")]
    Inconsistent(String),
    #[error("the follower's task ended without its ledger")]
    Lost,
}

/// What the follower's task is asked. Its reports are not asked of it: they are published
/// (the module documentation's *Reports*).
enum Command {
    Stop,
}

/// A follower running in a task of its own.
pub struct Follower<S: StateStore> {
    peer_id: PeerId,
    listen_addr: SocketAddr,
    node: NodeHandle,
    commands: mpsc::UnboundedSender<Command>,
    status: watch::Receiver<FollowerStatus>,
    report: watch::Receiver<Report>,
    task: JoinHandle<Result<Ledger<S>, FollowerFault>>,
}

/// A cloneable handle on a running follower's reports, for its HTTP routes.
#[derive(Clone)]
pub struct FollowerClient {
    status: watch::Receiver<FollowerStatus>,
    report: watch::Receiver<Report>,
}

impl FollowerClient {
    /// The latest status.
    pub fn status(&self) -> FollowerStatus {
        self.status.borrow().clone()
    }

    /// The meter's report as of the last catch-up: what the follower applied and the state's
    /// growth. Served at once, whatever the follower's task is waiting on (D24); after the
    /// follower stops, its last.
    pub fn metrics(&self) -> Report {
        self.report.borrow().clone()
    }
}

impl<S: StateStore + Send + 'static> Follower<S> {
    /// Opens `ledger` (the module documentation's *Opening*), starts the network node, and
    /// follows the chain in a task of its own.
    pub async fn start(
        config: FollowerConfig,
        mut ledger: Ledger<S>,
    ) -> Result<Self, FollowerFault> {
        let FollowerConfig {
            set,
            genesis,
            params,
            transport_seed,
            listen,
            bootstrap,
            heartbeat,
            timing,
        } = config;
        let authority: Arc<dyn Authority> = Arc::new(SetAuthority::new(set.clone()));
        ledger.set_authority(authority.clone());
        let mut reference = Ledger::open(MemoryStore::new(), params);
        reference.set_authority(authority);
        let (expected, _) = reference.genesis(&genesis)?;
        match (ledger.store().block(0)?, ledger.tip()?) {
            (None, None) => {
                ledger.init_genesis(&genesis)?;
            }
            (Some(stored), _) if stored.id() == expected.id() => {}
            // Restored from a certified snapshot: no history below its tip.
            (None, Some(_)) => {}
            _ => return Err(FollowerFault::WrongGenesis),
        }
        let tip = ledger
            .tip()?
            .ok_or_else(|| FollowerFault::Inconsistent("no tip after genesis".into()))?;

        let keypair = Keypair::generate(SignatureSchemeId::Dilithium2, *transport_seed)
            .map_err(|e| FollowerFault::Key(e.to_string()))?;
        let mut node_config = NodeConfig::new(set.network(), keypair, listen);
        node_config.bootstrap = bootstrap;
        node_config.heartbeat = heartbeat;
        node_config.validators = Some(set.clone());
        // No gossip topic: a follower relays no consensus message or transaction, which would
        // forward what no engine judged (G6 plan D40); it learns blocks by asking for them.
        node_config.topics = Vec::new();
        let node = Node::start(node_config).await?;
        let (peer_id, listen_addr) = (node.peer_id(), node.listen_addr());
        let (handle, events) = node.split();

        let mut meter = Meter::new(tip.height + 1);
        meter.sized(ledger.store().sizes()?);
        let first = FollowerStatus {
            tip: Tip {
                height: tip.height,
                id: tip.id(),
            },
            state_root: tip.state_root,
            validators_found: 0,
            catch_ups: 0,
            catch_ups_applied: 0,
            applied: 0,
        };
        let (status_tx, status) = watch::channel(first.clone());
        let (report_tx, report) = watch::channel(meter.report());
        let (commands, command_rx) = mpsc::unbounded_channel();
        let driver = Driver {
            ledger,
            set,
            node: handle.clone(),
            timing,
            meter,
            found: BTreeMap::new(),
            turn: 0,
            status: first,
            status_tx,
            report_tx,
        };
        let task = tokio::spawn(driver.run(events, command_rx));
        Ok(Follower {
            peer_id,
            listen_addr,
            node: handle,
            commands,
            status,
            report,
            task,
        })
    }

    /// The follower's `PeerId`.
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Where it listens.
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Its status, updated after every catch-up and lookup.
    pub fn status(&self) -> watch::Receiver<FollowerStatus> {
        self.status.clone()
    }

    /// A handle for its HTTP routes.
    pub fn client(&self) -> FollowerClient {
        FollowerClient {
            status: self.status.clone(),
            report: self.report.clone(),
        }
    }

    /// Stops the follower: its task, then its network node. Returns its ledger.
    pub async fn stop(self) -> Result<Ledger<S>, FollowerFault> {
        let _ = self.commands.send(Command::Stop);
        let ledger = self.task.await.map_err(|_| FollowerFault::Lost)?;
        self.node.shutdown().await;
        ledger
    }
}

struct Driver<S: StateStore> {
    ledger: Ledger<S>,
    set: Arc<ValidatorSet>,
    node: NodeHandle,
    timing: FollowTiming,
    meter: Meter,
    /// The validators found, by id: the transport identity their record named.
    found: BTreeMap<ValidatorId, PeerId>,
    /// Which found validator the next catch-up asks.
    turn: usize,
    status: FollowerStatus,
    status_tx: watch::Sender<FollowerStatus>,
    /// Where the meter's report is published, after each catch-up (D24).
    report_tx: watch::Sender<Report>,
}

impl<S: StateStore> Driver<S> {
    async fn run(
        mut self,
        mut events: mpsc::Receiver<NodeEvent>,
        mut commands: mpsc::UnboundedReceiver<Command>,
    ) -> Result<Ledger<S>, FollowerFault> {
        let mut poll = tokio::time::interval(self.timing.poll);
        let mut discover = tokio::time::interval(self.timing.discover);
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    Some(Command::Stop) | None => break,
                },
                event = events.recv() => match event {
                    // A follower holds no committed certificates to serve: it answers a block
                    // request with nothing, so the asker moves on at once.
                    Some(NodeEvent::BlockRequest { id, .. }) => {
                        let node = self.node.clone();
                        tokio::spawn(async move {
                            let _ = node.respond(id, BlockResponse::Committed(Vec::new())).await;
                        });
                    }
                    Some(_) => {}
                    None => return Err(NodeError::Stopped.into()),
                },
                _ = discover.tick() => self.discover().await?,
                _ = poll.tick() => {
                    self.follow().await?;
                    // Only a catch-up moves the meter: published once it returns (D24).
                    self.report_tx.send_replace(self.meter.report());
                }
            }
            self.status_tx.send_replace(self.status.clone());
        }
        Ok(self.ledger)
    }

    /// Looks up the record of every validator not yet found, and dials those found.
    async fn discover(&mut self) -> Result<(), FollowerFault> {
        let missing: Vec<ValidatorId> = self
            .set
            .ids()
            .iter()
            .filter(|id| !self.found.contains_key(id))
            .copied()
            .collect();
        for id in missing {
            // The network node checked the record against the set: the registered key signed
            // it, and it names the registered transport identity.
            if let Some((_, address)) = self.node.get_validator_record(id).await? {
                self.node.dial(address.peer, address.address)?;
                self.found.insert(id, address.peer);
            }
        }
        self.status.validators_found = self.found.len();
        Ok(())
    }

    /// One catch-up with the next found validator this node is connected to.
    async fn follow(&mut self) -> Result<(), FollowerFault> {
        let connected = self.node.connected_peers().await?;
        let candidates: Vec<PeerId> = self
            .found
            .values()
            .filter(|peer| connected.contains(peer))
            .copied()
            .collect();
        if candidates.is_empty() {
            return Ok(());
        }
        let peer = candidates[self.turn % candidates.len()];
        self.turn = self.turn.wrapping_add(1);
        let workers = self.ledger.workers();
        let (ledger, meter) = (&mut self.ledger, &mut self.meter);
        // A block the ledger refuses is the peer's fault, which `catch_up` penalises; a store
        // that fails is this node's, kept here to stop the follower once the catch-up returns.
        let mut failure: Option<StoreError> = None;
        let synced = catch_up(
            &self.node,
            peer,
            &self.set,
            self.status.tip,
            self.timing.request,
            |entry, _| {
                let (applied, validation) = ledger.apply_block_on(&entry.block, workers);
                meter.checked(entry.block.id(), &validation);
                let burned = match applied {
                    Ok(burned) => burned,
                    Err(BlockError::Invalid(why)) => return Err(why.to_string()),
                    Err(BlockError::Store(e)) => {
                        let why = e.to_string();
                        failure = Some(e);
                        return Err(why);
                    }
                };
                meter.committed(&entry.block, false, burned);
                // The state's growth, one sample per applied height, as a validator's (D20).
                match ledger.store().sizes() {
                    Ok(sizes) => meter.sized(sizes),
                    Err(e) => {
                        let why = e.to_string();
                        failure = Some(e);
                        return Err(why);
                    }
                }
                Ok(())
            },
        )
        .await;
        if let Some(e) = failure {
            return Err(e.into());
        }
        self.status.catch_ups += 1;
        let tip = self
            .ledger
            .tip()?
            .ok_or_else(|| FollowerFault::Inconsistent("no tip".into()))?;
        let moved = tip.height > self.status.tip.height;
        self.status.applied += tip.height - self.status.tip.height;
        if moved {
            self.status.catch_ups_applied += 1;
        }
        self.status.tip = Tip {
            height: tip.height,
            id: tip.id(),
        };
        self.status.state_root = tip.state_root;
        match synced {
            // The node itself has stopped: so does the follower.
            Err(SyncError::Network(NodeError::Stopped)) => Err(NodeError::Stopped.into()),
            // Anything else is the peer's (penalised by `catch_up`) or the network's: the next
            // validator is asked at the next poll.
            Ok(_) | Err(_) => Ok(()),
        }
    }
}
