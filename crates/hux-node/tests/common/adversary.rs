//! The live adversary of G6-T1 and the soak ([plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D16, D27, D32): one validator's vote keys held directly, with no signer and so no guard,
//! behind two network identities ("faces"), each confined by the shared [`Wire`] to one half of
//! the honest validators. It signs with the vote key of each height's epoch, so it follows
//! rotations.
//!
//! What it does depends on its [`Strategy`], which the soak changes while it runs (G6-T1 keeps
//! the first):
//!
//! | Strategy | On an honest proposal at `(h, r)` | As round-0 leader, once synced | On a `GetBlock` |
//! |---|---|---|---|
//! | [`Strategy::TwoFaced`] | prevotes and precommits the block on face 0, `nil` on face 1: two double signs | builds two valid blocks and proposes one per face, voting for each on its own face | answers with either of its blocks |
//! | [`Strategy::Silent`] | nothing | nothing | no answer |
//! | [`Strategy::StaleReplayer`] | keeps every consensus message it receives, and re-sends each to both faces [`REPLAY_AFTER`] later | nothing | answers |
//! | [`Strategy::NilVoter`] | prevotes and precommits `nil` on both faces | nothing | answers |
//!
//! It follows the chain with `GetCommitted` from an honest peer of face 0, every 100 ms, so it
//! can build on the real tip with the real certificate. The request runs beside the events, never
//! in their way: one to a peer that is down waits out its 2-second timeout, and meanwhile the
//! adversary must still read and answer every proposal (found by the 1-hour soak, S11).

use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use hux_consensus::{Tip, check_batch};
use hux_crypto::{
    bip32::{KeyPurpose, derive_mldsa_seed_for_purpose},
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_network::{
    message::GossipMessage,
    node::{Node, NodeConfig, NodeEvent, NodeHandle},
    peer::PeerId,
    topic::GossipTopic,
    transport::socket::DatagramFilter,
};
use hux_state::{
    ledger::{Ledger, Proposal},
    store::memory::MemoryStore,
};
use hux_types::{
    codec::Codec,
    consensus::{
        Block, BlockId, BlockRequest, BlockResponse, CommittedBlock, ConsensusMessage,
        MAX_COMMITTED_BATCH, ProposalEnvelope, QuorumCertificate, ValidatorId, Vote, VotePhase,
    },
};
use tokio::{sync::mpsc, task::JoinHandle};

use super::{Chain, NET, live::Wire};

/// A sync request in flight: the committed blocks it was answered with, empty if none.
type Syncing = Pin<Box<dyn Future<Output = Vec<CommittedBlock>> + Send>>;

/// How long the stale replayer holds a message before re-sending it.
pub const REPLAY_AFTER: Duration = Duration::from_secs(2);

/// Messages the stale replayer holds at most; past it, the oldest is dropped.
const REPLAY_CAP: usize = 512;

/// What the adversary does (the module documentation's table; plan D32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    TwoFaced,
    Silent,
    StaleReplayer,
    NilVoter,
}

impl Strategy {
    /// The soak's rotation, in order.
    pub const ALL: [Strategy; 4] = [
        Strategy::TwoFaced,
        Strategy::Silent,
        Strategy::StaleReplayer,
        Strategy::NilVoter,
    ];

    fn from_u8(code: u8) -> Strategy {
        Strategy::ALL[usize::from(code) % Strategy::ALL.len()]
    }

    fn code(self) -> u8 {
        Strategy::ALL.iter().position(|&s| s == self).unwrap() as u8
    }

    /// The strategy's name, for a report (`Debug` output ignores width and alignment).
    pub fn name(self) -> &'static str {
        match self {
            Strategy::TwoFaced => "TwoFaced",
            Strategy::Silent => "Silent",
            Strategy::StaleReplayer => "StaleReplayer",
            Strategy::NilVoter => "NilVoter",
        }
    }
}

/// What the adversary did, for the test to check that it did attack.
#[derive(Debug, Default)]
pub struct Stats {
    /// Heights at which it proposed two blocks.
    pub equivocations: AtomicU64,
    /// Pairs of conflicting votes it sent.
    pub double_votes: AtomicU64,
    /// Messages it re-sent late.
    pub replays: AtomicU64,
    /// `(height, round)`s it voted `nil` in, in both phases.
    pub nil_votes: AtomicU64,
    /// Proposals it read (all but the stale replayer, which holds every message unread): what
    /// the two-faced and `nil`-voting strategies answer.
    pub proposals: AtomicU64,
}

impl Stats {
    /// The counts now: double votes, two-block proposals, replays, `nil` rounds, proposals read.
    pub fn snapshot(&self) -> [u64; 5] {
        [
            &self.double_votes,
            &self.equivocations,
            &self.replays,
            &self.nil_votes,
            &self.proposals,
        ]
        .map(|count| count.load(Ordering::Relaxed))
    }
}

/// A running adversary.
pub struct Adversary {
    pub stats: Arc<Stats>,
    pub id: ValidatorId,
    strategy: Arc<AtomicU8>,
    ports: [u16; 2],
    faces: [NodeHandle; 2],
    task: JoinHandle<()>,
}

impl Adversary {
    /// Starts validator `me`'s adversary: face 0 dials `halves[0]` and is kept from
    /// `halves[1]`, face 1 the other way round; it syncs from `sync_from`, a peer of face 0.
    pub async fn start(
        chain: Arc<Chain>,
        me: usize,
        halves: [Vec<(PeerId, SocketAddr)>; 2],
        wire: Arc<Wire>,
        sync_from: PeerId,
    ) -> Adversary {
        // Face 0 is the registered transport identity; face 1 is another one.
        let seeds = [
            *chain.keys[me].transport_seed,
            derive_mldsa_seed_for_purpose([0xAD; 64], KeyPurpose::Transport, 0),
        ];
        let mut faces = Vec::new();
        let mut events = Vec::new();
        let mut keys = Vec::new();
        for (side, seed) in seeds.iter().enumerate() {
            let keypair = Keypair::generate(SignatureSchemeId::Dilithium2, *seed).unwrap();
            let mut config = NodeConfig::new(NET, keypair, "127.0.0.1:0".parse().unwrap());
            config.bootstrap = halves[side].clone();
            config.topics = vec![GossipTopic::consensus()];
            config.heartbeat = Duration::from_millis(200);
            config.datagram_filter = Some(wire.clone() as Arc<dyn DatagramFilter>);
            let (handle, rx) = Node::start(config).await.unwrap().split();
            // Confined to its half: nothing passes between this face and the other half.
            let other: Vec<u16> = halves[1 - side].iter().map(|(_, a)| a.port()).collect();
            wire.partition(&[handle.listen_addr().port()], &other);
            faces.push(handle);
            events.push(rx);
            keys.push(Keypair::generate(SignatureSchemeId::Dilithium2, *seed).unwrap());
        }
        let stats = Arc::new(Stats::default());
        let strategy = Arc::new(AtomicU8::new(Strategy::TwoFaced.code()));
        let id = chain.keys[me].id;
        let ports = [faces[0].listen_addr().port(), faces[1].listen_addr().port()];
        let handles = [faces[0].clone(), faces[1].clone()];
        // Under the set, as the honest engines' ledgers are: a bonded genesis needs it (G7 · S4).
        let ledger = chain.genesis_ledger();
        let state = State {
            chain,
            me,
            id,
            vote_keys: HashMap::new(),
            faces: [faces[0].clone(), faces[1].clone()],
            gossip_keys: [keys.remove(0), keys.remove(0)],
            ledger,
            tip_commit: None,
            blocks: HashMap::new(),
            proposed: BTreeSet::new(),
            voted: BTreeSet::new(),
            held: VecDeque::new(),
            strategy: strategy.clone(),
            stats: stats.clone(),
            sync_from,
        };
        let (e1, e0) = (events.pop().unwrap(), events.pop().unwrap());
        let task = tokio::spawn(state.run(e0, e1));
        Adversary {
            stats,
            id,
            strategy,
            ports,
            faces: handles,
            task,
        }
    }

    /// Switches to `strategy`, from its next event on.
    pub fn set_strategy(&self, strategy: Strategy) {
        self.strategy.store(strategy.code(), Ordering::Relaxed);
    }

    /// Its two faces' ports: face `s` must stay cut off from the honest half it was not given,
    /// so a test that restarts an honest node on a new port confines the faces again.
    pub fn face_ports(&self) -> [u16; 2] {
        self.ports
    }

    /// Has face `face` dial an honest node that restarted on a new port. Nothing else would:
    /// the restarted node dials the nodes it is given, and the faces know only the addresses
    /// they started with. Without it, the adversary loses each honest node at its first
    /// restart, and a long soak ends with an adversary that reaches no one.
    pub fn reach(&self, face: usize, (peer, addr): (PeerId, SocketAddr)) {
        self.faces[face].dial(peer, addr).unwrap();
    }

    /// Stops the adversary, both faces' network nodes included (plan D33).
    pub async fn stop(self) {
        self.task.abort();
        for face in &self.faces {
            face.shutdown().await;
        }
    }
}

struct State {
    chain: Arc<Chain>,
    /// Its position in `chain.keys`.
    me: usize,
    id: ValidatorId,
    /// Its vote keys, by epoch, made as heights reach them.
    vote_keys: HashMap<u64, Keypair>,
    faces: [NodeHandle; 2],
    gossip_keys: [Keypair; 2],
    ledger: Ledger<MemoryStore>,
    tip_commit: Option<QuorumCertificate>,
    blocks: HashMap<BlockId, Block>,
    proposed: BTreeSet<u64>,
    voted: BTreeSet<(u64, u32)>,
    /// The stale replayer's messages, with when each arrived.
    held: VecDeque<(Instant, Vec<u8>)>,
    strategy: Arc<AtomicU8>,
    stats: Arc<Stats>,
    sync_from: PeerId,
}

impl State {
    async fn run(mut self, mut e0: mpsc::Receiver<NodeEvent>, mut e1: mpsc::Receiver<NodeEvent>) {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        // The sync request in flight, if any: polled beside the events, so a peer that is down
        // or unreachable delays the adversary's view of the tip, never its answers.
        let mut syncing: Option<Syncing> = None;
        loop {
            tokio::select! {
                Some(event) = e0.recv() => self.event(0, event).await,
                Some(event) = e1.recv() => self.event(1, event).await,
                batch = async { syncing.as_mut().expect("guarded by the branch condition").await },
                    if syncing.is_some() =>
                {
                    syncing = None;
                    self.apply_batch(batch);
                }
                _ = tick.tick() => {
                    if syncing.is_none() {
                        syncing = Some(self.sync_request());
                    }
                    match self.strategy() {
                        Strategy::TwoFaced => self.maybe_propose().await,
                        Strategy::StaleReplayer => self.replay().await,
                        Strategy::Silent | Strategy::NilVoter => {}
                    }
                }
            }
        }
    }

    fn strategy(&self) -> Strategy {
        Strategy::from_u8(self.strategy.load(Ordering::Relaxed))
    }

    async fn event(&mut self, side: usize, event: NodeEvent) {
        let strategy = self.strategy();
        match event {
            NodeEvent::Gossip { message, .. } if message.topic == GossipTopic::consensus() => {
                if strategy == Strategy::StaleReplayer {
                    if self.held.len() >= REPLAY_CAP {
                        self.held.pop_front();
                    }
                    self.held
                        .push_back((Instant::now(), message.payload.clone()));
                    return;
                }
                let Ok(ConsensusMessage::Proposal(envelope)) =
                    ConsensusMessage::decode(&message.payload)
                else {
                    return;
                };
                self.stats.proposals.fetch_add(1, Ordering::Relaxed);
                let vote = envelope.pre_prepare();
                if vote.voter == self.id || !self.voted.insert((vote.height, vote.round)) {
                    return;
                }
                let (h, r, block) = (vote.height, vote.round, vote.block_id);
                match strategy {
                    Strategy::TwoFaced => {
                        // The block to face 0, nil to face 1, in both voting phases.
                        for phase in [VotePhase::Prepare, VotePhase::Commit] {
                            self.vote(0, h, r, phase, block).await;
                            self.vote(1, h, r, phase, BlockId::NIL).await;
                            self.stats.double_votes.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Strategy::NilVoter => {
                        for phase in [VotePhase::Prepare, VotePhase::Commit] {
                            for face in 0..2 {
                                self.vote(face, h, r, phase, BlockId::NIL).await;
                            }
                        }
                        self.stats.nil_votes.fetch_add(1, Ordering::Relaxed);
                    }
                    Strategy::Silent | Strategy::StaleReplayer => {}
                }
            }
            // Silent: it answers nothing; the asker times out.
            NodeEvent::BlockRequest { .. } if strategy == Strategy::Silent => {}
            NodeEvent::BlockRequest { request, id, .. } => {
                let response = match request {
                    BlockRequest::GetBlock(block) => {
                        BlockResponse::Block(self.blocks.get(&block).cloned().map(Box::new))
                    }
                    BlockRequest::GetCommitted { .. } => BlockResponse::Committed(Vec::new()),
                };
                let _ = self.faces[side].respond(id, response).await;
            }
            _ => {}
        }
    }

    /// Follows the chain: committed blocks from an honest peer, checked and applied.
    /// Asks `sync_from`, through face 0, for the committed blocks above the adversary's tip.
    /// The answer, or `None` if there is none within 2 s, is the future's; nothing is waited for
    /// here.
    fn sync_request(&self) -> Syncing {
        let tip = self.ledger.tip().unwrap().unwrap();
        let request = BlockRequest::GetCommitted {
            from: tip.height + 1,
            max: MAX_COMMITTED_BATCH,
        };
        let (face, peer) = (self.faces[0].clone(), self.sync_from);
        Box::pin(async move {
            let asked = face.request_blocks(peer, request);
            match tokio::time::timeout(Duration::from_secs(2), asked).await {
                Ok(Ok(BlockResponse::Committed(batch))) => batch,
                _ => Vec::new(),
            }
        })
    }

    /// Applies a sync answer: checked as an honest node checks it, from the tip it was asked
    /// from (only a sync moves the adversary's ledger, and one runs at a time).
    fn apply_batch(&mut self, batch: Vec<CommittedBlock>) {
        let tip = self.ledger.tip().unwrap().unwrap();
        let from = Tip {
            height: tip.height,
            id: tip.id(),
        };
        if batch.is_empty()
            || check_batch(&self.chain.set, from, MAX_COMMITTED_BATCH as usize, &batch).is_err()
        {
            return;
        }
        for entry in batch {
            if self.ledger.apply_block(&entry.block).is_err() {
                return;
            }
            self.tip_commit = Some(entry.commit);
        }
    }

    /// The stale replayer's turn: every held message older than [`REPLAY_AFTER`] is re-sent
    /// to both faces, under its own transport key.
    async fn replay(&mut self) {
        while let Some((at, _)) = self.held.front() {
            if at.elapsed() < REPLAY_AFTER {
                break;
            }
            let (_, payload) = self.held.pop_front().unwrap();
            for face in 0..2 {
                self.publish_raw(face, payload.clone()).await;
            }
            self.stats.replays.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// As round-0 leader of the next height, proposes two valid blocks, one per face.
    async fn maybe_propose(&mut self) {
        let tip = self.ledger.tip().unwrap().unwrap();
        let height = tip.height + 1;
        let Some(commit) = self.tip_commit.clone() else {
            return;
        };
        if self.chain.set.leader(height, 0) != self.id || !self.proposed.insert(height) {
            return;
        }
        for side in 0..2 {
            let mut causal_stamp = tip.causal_stamp.clone();
            *causal_stamp
                .vclock
                .entry(hux_state::ledger::SHARD)
                .or_default() += 1;
            causal_stamp.hlc += 1;
            let block = self
                .ledger
                .propose(
                    Vec::new(),
                    Proposal {
                        qc: commit.clone(),
                        proposer: self.id,
                        causal_stamp,
                        // Two timestamps: two blocks, both valid.
                        timestamp: tip.timestamp + side as u64,
                    },
                )
                .unwrap();
            let id = block.id();
            let pre_prepare = self.sign(height, 0, VotePhase::PrePrepare, id);
            let envelope =
                ProposalEnvelope::new(pre_prepare, None, None, block.header.clone()).unwrap();
            self.blocks.insert(id, block);
            self.publish(side, ConsensusMessage::Proposal(envelope))
                .await;
            for phase in [VotePhase::Prepare, VotePhase::Commit] {
                self.vote(side, height, 0, phase, id).await;
            }
        }
        self.stats.equivocations.fetch_add(1, Ordering::Relaxed);
        self.stats.double_votes.fetch_add(2, Ordering::Relaxed);
    }

    /// Signs with the vote key of `height`'s epoch.
    fn sign(&mut self, height: u64, round: u32, phase: VotePhase, block: BlockId) -> Vote {
        let suite = AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1);
        let epoch = height / self.chain.epoch_heights;
        let (chain, me) = (&self.chain, self.me);
        let key = self
            .vote_keys
            .entry(epoch)
            .or_insert_with(|| chain.keys[me].vote_key(epoch));
        Vote::sign(key, suite, NET, height, round, phase, block, self.id).unwrap()
    }

    async fn vote(
        &mut self,
        side: usize,
        height: u64,
        round: u32,
        phase: VotePhase,
        block: BlockId,
    ) {
        let vote = self.sign(height, round, phase, block);
        self.publish(side, ConsensusMessage::Vote(vote)).await;
    }

    async fn publish(&self, side: usize, message: ConsensusMessage) {
        self.publish_raw(side, message.encode()).await;
    }

    /// Publishes `payload` on face `side`, in an envelope under that face's transport key.
    async fn publish_raw(&self, side: usize, payload: Vec<u8>) {
        let gossip = GossipMessage::sign(
            &self.gossip_keys[side],
            GossipTopic::consensus(),
            NET.as_str(),
            payload,
        )
        .unwrap();
        let _ = self.faces[side].publish(gossip).await;
    }
}

/// A peer of G6-T4 that publishes consensus messages a test builds, with no validator behind
/// it: what an attacker with a network identity and nothing else can do.
pub struct Injector {
    handle: NodeHandle,
    key: Keypair,
    /// The honest peers it has received gossip from directly: each of them knows it subscribes
    /// to the consensus topic, so a message it publishes reaches each of them.
    heard: Arc<std::sync::Mutex<BTreeSet<PeerId>>>,
    drain: JoinHandle<()>,
}

impl Injector {
    /// Starts an injector whose transport seed is `seed`, dialling every peer in `bootstrap`.
    pub async fn start(seed: u8, bootstrap: Vec<(PeerId, SocketAddr)>) -> Injector {
        let seed = derive_mldsa_seed_for_purpose([seed; 64], KeyPurpose::Transport, 0);
        let keypair = Keypair::generate(SignatureSchemeId::Dilithium2, seed).unwrap();
        let mut config = NodeConfig::new(NET, keypair, "127.0.0.1:0".parse().unwrap());
        config.bootstrap = bootstrap;
        config.topics = vec![GossipTopic::consensus()];
        config.heartbeat = Duration::from_millis(200);
        let (handle, mut events) = Node::start(config).await.unwrap().split();
        let heard = Arc::new(std::sync::Mutex::new(BTreeSet::new()));
        let seen = heard.clone();
        // Drained for as long as it runs, so the node never waits on a full channel.
        let drain = tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                if let NodeEvent::Gossip { propagated_by, .. } = event {
                    seen.lock().unwrap().insert(propagated_by);
                }
            }
        });
        Injector {
            handle,
            key: Keypair::generate(SignatureSchemeId::Dilithium2, seed).unwrap(),
            heard,
            drain,
        }
    }

    pub fn peer_id(&self) -> PeerId {
        self.handle.peer_id()
    }

    /// Waits, at most `deadline`, until it has heard each of `peers` directly.
    pub async fn ready(&self, peers: &[PeerId], deadline: Duration) {
        let end = tokio::time::Instant::now() + deadline;
        while !peers.iter().all(|p| self.heard.lock().unwrap().contains(p)) {
            assert!(
                tokio::time::Instant::now() < end,
                "the injector never heard every honest peer"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Publishes `vote` on the consensus topic, signed by this injector's transport key.
    pub async fn publish(&self, vote: Vote) {
        let gossip = GossipMessage::sign(
            &self.key,
            GossipTopic::consensus(),
            NET.as_str(),
            ConsensusMessage::Vote(vote).encode(),
        )
        .unwrap();
        self.handle.publish(gossip).await.unwrap();
    }

    pub fn stop(self) {
        self.drain.abort();
    }
}
