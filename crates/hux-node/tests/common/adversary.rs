//! The live adversary of G6-T1 ([plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D16, D27): one validator's vote keys held directly, with no signer and so no guard, behind
//! two network identities ("faces"), each confined by the shared [`Wire`] to one half of the
//! honest validators.
//!
//! | It sees | It does |
//! |---|---|
//! | an honest proposal at `(h, r)` | prevotes and precommits the block on face 0, `nil` on face 1: two double signs |
//! | its own round-0 turn as leader, once synced | builds two valid blocks and proposes one per face, prevoting and precommitting each on its own face |
//! | a `GetBlock` | answers with either of its blocks |
//!
//! It follows the chain with `GetCommitted` from an honest peer of face 0, every 100 ms, so it
//! can build on the real tip with the real certificate.

use std::{
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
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
        Block, BlockId, BlockRequest, BlockResponse, ConsensusMessage, MAX_COMMITTED_BATCH,
        ProposalEnvelope, QuorumCertificate, ValidatorId, Vote, VotePhase,
    },
};
use tokio::{sync::mpsc, task::JoinHandle};

use super::{Chain, NET, live::Wire, memory_ledger};

/// What the adversary did, for the test to check that it did attack.
#[derive(Debug, Default)]
pub struct Stats {
    /// Heights at which it proposed two blocks.
    pub equivocations: AtomicU64,
    /// Pairs of conflicting votes it sent.
    pub double_votes: AtomicU64,
}

/// A running adversary.
pub struct Adversary {
    pub stats: Arc<Stats>,
    pub id: ValidatorId,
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
        let id = chain.keys[me].id;
        let mut ledger = memory_ledger();
        ledger.init_genesis(&chain.genesis).unwrap();
        let state = State {
            vote_key: chain.keys[me].vote_key(0),
            chain,
            id,
            faces: [faces[0].clone(), faces[1].clone()],
            gossip_keys: [keys.remove(0), keys.remove(0)],
            ledger,
            tip_commit: None,
            blocks: HashMap::new(),
            proposed: BTreeSet::new(),
            voted: BTreeSet::new(),
            stats: stats.clone(),
            sync_from,
        };
        let (e1, e0) = (events.pop().unwrap(), events.pop().unwrap());
        let task = tokio::spawn(state.run(e0, e1));
        Adversary { stats, id, task }
    }

    pub fn stop(self) {
        self.task.abort();
    }
}

struct State {
    chain: Arc<Chain>,
    id: ValidatorId,
    vote_key: Keypair,
    faces: [NodeHandle; 2],
    gossip_keys: [Keypair; 2],
    ledger: Ledger<MemoryStore>,
    tip_commit: Option<QuorumCertificate>,
    blocks: HashMap<BlockId, Block>,
    proposed: BTreeSet<u64>,
    voted: BTreeSet<(u64, u32)>,
    stats: Arc<Stats>,
    sync_from: PeerId,
}

impl State {
    async fn run(mut self, mut e0: mpsc::Receiver<NodeEvent>, mut e1: mpsc::Receiver<NodeEvent>) {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                Some(event) = e0.recv() => self.event(0, event).await,
                Some(event) = e1.recv() => self.event(1, event).await,
                _ = tick.tick() => {
                    self.sync().await;
                    self.maybe_propose().await;
                }
            }
        }
    }

    async fn event(&mut self, side: usize, event: NodeEvent) {
        match event {
            NodeEvent::Gossip { message, .. } if message.topic == GossipTopic::consensus() => {
                if let Ok(ConsensusMessage::Proposal(envelope)) =
                    ConsensusMessage::decode(&message.payload)
                {
                    let vote = envelope.pre_prepare();
                    if vote.voter != self.id && self.voted.insert((vote.height, vote.round)) {
                        // The block to face 0, nil to face 1, in both voting phases.
                        let (h, r, block) = (vote.height, vote.round, vote.block_id);
                        for phase in [VotePhase::Prepare, VotePhase::Commit] {
                            self.vote(0, h, r, phase, block).await;
                            self.vote(1, h, r, phase, BlockId::NIL).await;
                            self.stats.double_votes.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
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
    async fn sync(&mut self) {
        let tip = self.ledger.tip().unwrap().unwrap();
        let request = BlockRequest::GetCommitted {
            from: tip.height + 1,
            max: MAX_COMMITTED_BATCH,
        };
        let asked = self.faces[0].request_blocks(self.sync_from, request);
        let Ok(Ok(BlockResponse::Committed(batch))) =
            tokio::time::timeout(Duration::from_secs(2), asked).await
        else {
            return;
        };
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

    fn sign(&self, height: u64, round: u32, phase: VotePhase, block: BlockId) -> Vote {
        let suite = AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1);
        Vote::sign(
            &self.vote_key,
            suite,
            NET,
            height,
            round,
            phase,
            block,
            self.id,
        )
        .unwrap()
    }

    async fn vote(&self, side: usize, height: u64, round: u32, phase: VotePhase, block: BlockId) {
        let vote = self.sign(height, round, phase, block);
        self.publish(side, ConsensusMessage::Vote(vote)).await;
    }

    async fn publish(&self, side: usize, message: ConsensusMessage) {
        let gossip = GossipMessage::sign(
            &self.gossip_keys[side],
            GossipTopic::consensus(),
            NET.as_str(),
            message.encode(),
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
