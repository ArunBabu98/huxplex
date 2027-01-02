//! The deterministic simulator — **G6 · S4**
//! ([plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D15, D23).
//!
//! `n` validators (4 or 7) run real [`Core`]s, sign with real ML-DSA keys and verify every message
//! with the crate's own verification, over a seeded network in **virtual time**. Only the blocks
//! are synthetic, because the ledger is above this crate (D19): a [`BlockId`] spells its height,
//! round, proposer and variant, and carries the validity bit the ledger's verdict is read from.
//!
//! # A run
//!
//! [`run`] takes a [`Config`] and returns a [`Report`], or the first [`Violation`] with the seed
//! that replays it. After **every** event it checks:
//!
//! - **agreement**: no two honest nodes decide different blocks at one height;
//! - **validity**: only valid blocks are decided, each with a `Commit` certificate that passes
//!   `verify_qc`;
//! - **no honest double sign**: no honest core asks for two different votes at one slot. The
//!   harness signs what the core asks without a guard, so this tests the core itself;
//! - **no honest vote for a refused block**: no honest core proposes, prevotes or precommits a
//!   block the ledger refuses (D1: prevote only for a block the ledger accepts);
//! - **liveness after GST**: once the network is synchronous, every height commits within a
//!   bound of `n + 1` rounds' worth of timeouts (D15, D23). Not `f + 2`: locks taken before GST
//!   can differ, and a round decides only under an honest leader whose valid round is the highest
//!   among honest nodes (every honest lock is at or below it, so all accept its re-proposal).
//!   Round-robin reaches that leader within `n` rounds, and one more brings the rounds together;
//! - **round synchronisation after GST** (the lemma liveness rests on, line 55): once `f + 1`
//!   honest nodes at a height are in round `r` or later, every honest node there reaches `r`
//!   within a propose timeout, a gossip period and a message's delay.
//!
//! # The network
//!
//! Before GST it delays (up to `max_delay`), drops, duplicates and reorders messages, and
//! partitions nodes (each [`Split`] drops messages between its groups). After GST every message
//! arrives within `delta`. Honest nodes re-broadcast every message they accepted at their current
//! height every `gossip` ms, their own and others', older rounds included. That is the paper's
//! gossip assumption (a message one correct process receives, every correct process receives by
//! `max(t, GST) + Δ`), as CometBFT's vote gossip provides it. They also serve a verified decision
//! to a peer that shows it is a height behind (D11's catch-up, in miniature).
//!
//! # Restarts (G7 D29)
//!
//! [`Config::restarts`] kills honest nodes and brings them back at once, as the node's engine
//! does: with what the signer signed at the height, the valid value kept there
//! ([`Output::KeepValid`]), and its own messages to send again. Everything else is lost: its
//! tallies, the others' messages, its timeouts and the verdicts it waited for. The harness also
//! checks that no core asks for a precommit that locks a block whose proof it has not first asked
//! to keep.
//!
//! # Chance
//!
//! Every random choice (a delay, a drop, a duplicate, a verdict's timing, what a Byzantine node
//! does next) comes from one source. By default it is a generator seeded from
//! [`Config::seed`], so a seed replays a run exactly. With [`Config::choices`] set, the choices
//! are read from those bytes instead, two at a time, until they run out and the seeded
//! generator takes over: how the `consensus_sim` fuzz target lets a coverage-guided fuzzer pick
//! the schedule (plan D32), while the invariants above stay the oracle.
//!
//! # Bounds
//!
//! Every run is bounded: at most [`MAX_EVENTS`] events and [`MAX_TIME`] of virtual time, the
//! next-height buffer and the replay log are capped, and the signature cache shared across runs
//! holds at most [`CACHE_CAP`] votes. A bug can fail a run; it cannot make one grow without limit.

#![allow(dead_code)] // Each test binary uses its own part of the simulator.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, OnceLock},
};

use hux_consensus::{
    Core, Decision, Input, Output, Step, Timeout, ValidatorSet, VerifiedProposal, VerifiedVote,
    VoteRequest, verify_proposal, verify_qc, verify_vote,
};
use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_types::consensus::{
    BlockId, ChainName, ChainSpec, QuorumCertificate, RegistrationTerms, ValidatorId,
    ValidatorRegistration, Vote, VotePhase,
};

/// The most events one run may process.
pub const MAX_EVENTS: usize = 400_000;
/// The most virtual time one run may take, in ms.
pub const MAX_TIME: u64 = 3_600_000;
/// The most signed votes the cache shared across runs keeps; it is emptied when full.
pub const CACHE_CAP: usize = 20_000;
/// The most messages a node buffers for the next height.
const BUFFER_CAP: usize = 4_096;
/// The most messages a stale replayer remembers.
const REPLAY_LOG: usize = 256;

const NET: Network = Network::Testnet;
/// Heights per key epoch: one epoch covers every simulated height.
const EPOCH: u64 = 1 << 40;
/// Identity seeds: validators are seeds `1 ..= 7`; a set of `n` takes the first `n`.
const MAX_N: u8 = 7;

// ── The validators ────────────────────────────────────────────────────────────────────────────

fn vote_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

fn identity(seed: u8) -> Keypair {
    Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, &[seed; 48]).unwrap()
}

/// Vote keys, by identity seed (index `seed - 1`).
fn vote_keys() -> &'static [Keypair] {
    static KEYS: OnceLock<Vec<Keypair>> = OnceLock::new();
    KEYS.get_or_init(|| {
        (1..=MAX_N)
            .map(|seed| {
                Keypair::generate(SignatureSchemeId::Dilithium2, [seed ^ 0x3C; 32]).unwrap()
            })
            .collect()
    })
}

/// Registrations, by identity seed: SLH-DSA signing is slow, so each is signed once.
fn registrations() -> &'static [ValidatorRegistration] {
    static REGISTRATIONS: OnceLock<Vec<ValidatorRegistration>> = OnceLock::new();
    REGISTRATIONS.get_or_init(|| {
        (1..=MAX_N)
            .map(|seed| {
                let terms = RegistrationTerms {
                    suite: AlgoSuite::new(SigRole::Identity, SuiteVersion::V1),
                    chain: ChainName::new("devnet-sim").unwrap(),
                    epoch_heights: EPOCH,
                    transport: [seed; 32],
                    tx_suite: AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1),
                    tx_key: Keypair::generate(SignatureSchemeId::Dilithium2, [0xE0 ^ seed; 32])
                        .unwrap()
                        .public_key()
                        .clone(),
                    vote_suite: vote_suite(),
                    vote_keys: vec![vote_keys()[seed as usize - 1].public_key().clone()],
                };
                ValidatorRegistration::sign(&identity(seed), NET, terms).unwrap()
            })
            .collect()
    })
}

/// A signed vote's content, as the signature cache keys it: voter, height, round, phase, block.
type VoteKey = (ValidatorId, u64, u32, u8, BlockId);

/// A validator set of `n`, and the vote key of each position.
pub struct Validators {
    pub set: Arc<ValidatorSet>,
    /// The vote key's index in [`vote_keys`], by position in the set.
    keys: Vec<usize>,
}

impl Validators {
    pub fn n(&self) -> usize {
        self.set.len()
    }

    pub fn id(&self, position: usize) -> ValidatorId {
        self.set.ids()[position]
    }

    pub fn position(&self, id: &ValidatorId) -> usize {
        self.set.position(id).unwrap()
    }

    pub fn leader(&self, height: u64, round: u32) -> usize {
        self.position(&self.set.leader(height, round))
    }

    /// The validator at `position`'s signed vote, from the cache if it was signed before.
    pub fn sign(
        &self,
        position: usize,
        height: u64,
        round: u32,
        phase: VotePhase,
        block: BlockId,
    ) -> Vote {
        static CACHE: OnceLock<Mutex<BTreeMap<VoteKey, Vote>>> = OnceLock::new();
        let voter = self.id(position);
        let key = (voter, height, round, u8::from(phase), block);
        let cache = CACHE.get_or_init(Default::default);
        if let Some(vote) = cache.lock().unwrap().get(&key) {
            return vote.clone();
        }
        let vote = Vote::sign(
            &vote_keys()[self.keys[position]],
            vote_suite(),
            NET,
            height,
            round,
            phase,
            block,
            voter,
        )
        .unwrap();
        let mut cache = cache.lock().unwrap();
        if cache.len() >= CACHE_CAP {
            cache.clear();
        }
        cache.insert(key, vote.clone());
        vote
    }
}

/// The validator set of `n` (4 or 7), built once.
pub fn validators(n: usize) -> &'static Validators {
    static FOUR: OnceLock<Validators> = OnceLock::new();
    static SEVEN: OnceLock<Validators> = OnceLock::new();
    let cell = match n {
        4 => &FOUR,
        7 => &SEVEN,
        _ => panic!("the simulator runs n = 4 or n = 7"),
    };
    cell.get_or_init(|| {
        let spec = ChainSpec::new(
            NET,
            ChainName::new("devnet-sim").unwrap(),
            EPOCH,
            registrations()[..n].to_vec(),
        )
        .unwrap();
        let set = ValidatorSet::from_spec(spec).unwrap();
        let keys = set
            .ids()
            .iter()
            .map(|id| {
                (0..n)
                    .find(|i| registrations()[*i].validator_id() == *id)
                    .unwrap()
            })
            .collect();
        Validators {
            set: Arc::new(set),
            keys,
        }
    })
}

// ── Synthetic blocks ──────────────────────────────────────────────────────────────────────────

/// A synthetic block: its id spells what it is, never all zero, with the ledger's verdict in it.
pub fn block(height: u64, round: u32, proposer: usize, variant: u8, valid: bool) -> BlockId {
    let mut id = [0u8; 32];
    id[0] = 0xB1;
    id[1..9].copy_from_slice(&height.to_be_bytes());
    id[9..13].copy_from_slice(&round.to_be_bytes());
    id[13] = proposer as u8;
    id[14] = variant;
    id[15] = u8::from(valid);
    BlockId(id)
}

/// The ledger's verdict on a synthetic block.
pub fn is_valid(block: &BlockId) -> bool {
    block.0[0] == 0xB1 && block.0[15] == 1
}

// ── Configuration ─────────────────────────────────────────────────────────────────────────────

/// D15's Byzantine strategies. A Byzantine node holds its keys with no guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    /// As leader, proposes two valid blocks, one to each half of the honest nodes (and sometimes
    /// both to one), and votes for each to its half.
    EquivocatingProposer,
    /// Votes for two different blocks in every prevote and precommit, to everyone.
    DoubleVoter,
    /// Votes `nil` and the leader's block in every prevote and precommit, to everyone.
    NilAndValue,
    /// Sends nothing.
    Withholder,
    /// Re-sends messages it has received, later, to everyone.
    StaleReplayer,
    /// As leader, proposes a block the ledger refuses, and votes for it.
    InvalidProposer,
    /// Prevotes and precommits every proposal it sees, whatever it voted before.
    LockIgnorer,
    /// Beyond D15 (D23): an amnesia attack. It prevotes every proposal to everyone but precommits
    /// it to **one** honest node, so that node may decide alone, and then (before GST, once per
    /// height) cuts that node off from the other honest nodes; as leader it re-proposes its own
    /// earlier block with the proof-of-lock it can assemble, `2f` prevotes (its own and the honest
    /// ones it saw), which verification refuses, or else proposes a fresh block. A lock ignored, or
    /// a short proof accepted, then lets the others decide a second block.
    LockBreaker,
    /// Beyond D15 (D23): prevotes and precommits `nil` in every round it sees. With honest nodes on
    /// its side of a partition it keeps rounds turning without a decision, so a node cut off falls
    /// many rounds behind and must skip ahead (line 55) when it rejoins.
    NilVoter,
}

impl Strategy {
    /// D15's seven, then the two D23 adds.
    pub const ALL: [Strategy; 9] = [
        Strategy::EquivocatingProposer,
        Strategy::DoubleVoter,
        Strategy::NilAndValue,
        Strategy::Withholder,
        Strategy::StaleReplayer,
        Strategy::InvalidProposer,
        Strategy::LockIgnorer,
        Strategy::LockBreaker,
        Strategy::NilVoter,
    ];

    /// Whether the strategy signs two messages for one slot (and so must be caught as evidence).
    pub fn double_signs(self) -> bool {
        matches!(
            self,
            Strategy::EquivocatingProposer | Strategy::DoubleVoter | Strategy::NilAndValue
        )
    }
}

/// A partition: between `from` and `to`, messages between nodes in different groups are dropped.
#[derive(Clone, Debug)]
pub struct Split {
    pub from: u64,
    pub to: u64,
    pub groups: Vec<Vec<usize>>,
}

/// One run's parameters. Times are virtual milliseconds.
#[derive(Clone, Debug)]
pub struct Config {
    pub n: usize,
    pub heights: u64,
    pub seed: u64,
    /// Byzantine positions and their strategies; at most `f`.
    pub byzantine: Vec<(usize, Strategy)>,
    /// The global stabilisation time.
    pub gst: u64,
    /// After GST, the most a message takes.
    pub delta: u64,
    /// Before GST, the most a message takes.
    pub max_delay: u64,
    /// Before GST, the chance (per mille) a message is dropped, and duplicated.
    pub drop: u64,
    pub duplicate: u64,
    pub splits: Vec<Split>,
    /// When honest nodes crash and restart, by `(time, position)`.
    pub restarts: Vec<(u64, usize)>,
    /// The ledger's most time to answer `Validate`.
    pub verdict: u64,
    /// The gossip period.
    pub gossip: u64,
    /// Bytes to draw the run's choices from before the seeded generator (the module
    /// documentation's "Chance"); `None` in every seeded test.
    pub choices: Option<Arc<[u8]>>,
}

impl Config {
    /// An honest run with D23's defaults: a faulty network until GST at 3 s.
    pub fn new(n: usize, heights: u64, seed: u64) -> Self {
        Config {
            n,
            heights,
            seed,
            byzantine: Vec::new(),
            gst: 3_000,
            delta: 50,
            max_delay: 1_500,
            drop: 200,
            duplicate: 100,
            splits: Vec::new(),
            restarts: Vec::new(),
            verdict: 50,
            gossip: 400,
            choices: None,
        }
    }

    /// Timeout durations, as D9's: propose `300 + 100 r`, prevote and precommit `200 + 50 r`.
    pub fn timeout(&self, step: Step, round: u32) -> u64 {
        let r = u64::from(round);
        match step {
            Step::Propose => 300 + 100 * r,
            Step::Prevote | Step::Precommit => 200 + 50 * r,
        }
    }

    /// After GST, the most time a height may take from round `r0`: `n + 1` rounds of every
    /// timeout (see the module documentation), each with its messages' delays and the ledger's
    /// verdict, plus two gossip periods and a catch-up exchange.
    pub fn liveness_bound(&self, r0: u32) -> u64 {
        let rounds: u64 = (r0..r0 + self.n as u32 + 1)
            .map(|r| {
                self.timeout(Step::Propose, r)
                    + 2 * self.timeout(Step::Prevote, r)
                    + 4 * self.delta
                    + self.verdict
            })
            .sum();
        rounds + 2 * self.gossip + 4 * self.delta
    }
}

// ── The outcome ───────────────────────────────────────────────────────────────────────────────

/// One decided height, as its first honest decider saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decided {
    pub height: u64,
    pub round: u32,
    pub block: BlockId,
    /// The certificate's signers, by position.
    pub signers: Vec<usize>,
    /// When it was first decided.
    pub at: u64,
}

/// A run that held every property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub decided: Vec<Decided>,
    /// Evidence reports by honest nodes.
    pub evidence: usize,
    pub events: usize,
    pub end: u64,
    /// After GST, the height that came closest to the liveness bound: `(took, bound)` in ms.
    pub tightest: (u64, u64),
    /// Re-proposals the lock-breaker got through verification with a short proof-of-lock: zero
    /// unless verification is broken.
    pub short_proofs: usize,
}

/// The first property a run broke, with what replays it.
#[derive(Clone, Debug)]
pub struct Violation {
    pub seed: u64,
    pub at: u64,
    pub what: String,
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "seed {:#x} at {} ms: {} (replay with HUX_SIM_SEED={:#x})",
            self.seed, self.at, self.what, self.seed
        )
    }
}

// ── The engine ────────────────────────────────────────────────────────────────────────────────

/// What travels between nodes.
#[derive(Clone, Debug)]
enum Msg {
    Proposal(VerifiedProposal),
    Vote(VerifiedVote),
    /// A decision served for catch-up: the block and its verified-on-arrival certificate.
    Decided(Decision),
}

impl Msg {
    fn height(&self) -> u64 {
        match self {
            Msg::Proposal(p) => p.height(),
            Msg::Vote(v) => v.vote().height,
            Msg::Decided(d) => d.height,
        }
    }

    fn round(&self) -> u32 {
        match self {
            Msg::Proposal(p) => p.round(),
            Msg::Vote(v) => v.vote().round,
            Msg::Decided(d) => d.round,
        }
    }

    /// What makes a message distinct within a height: its round, its kind (the phase, or 3 for a
    /// decision), its signer and its block. A proposal re-sent with a proof-of-lock is the same
    /// message for relaying.
    fn key(&self) -> (u32, u8, ValidatorId, BlockId) {
        match self {
            Msg::Proposal(p) => (p.round(), 0, p.proposer(), p.block_id()),
            Msg::Vote(v) => {
                let v = v.vote();
                (v.round, u8::from(v.phase), v.voter, v.block_id)
            }
            Msg::Decided(d) => (d.round, 3, ValidatorId([0; 32]), d.block_id),
        }
    }
}

/// Events hold messages behind an `Arc`: a vote carries a 2.4 KB signature, and one message is
/// queued to every node, often more than once.
#[derive(Debug)]
enum Event {
    Deliver {
        from: usize,
        to: usize,
        msg: Arc<Msg>,
    },
    Timeout {
        node: usize,
        life: u64,
        timeout: Timeout,
    },
    Verdict {
        node: usize,
        life: u64,
        height: u64,
        block: BlockId,
    },
    Restart {
        node: usize,
    },
    Gossip {
        node: usize,
    },
}

struct Honest {
    core: Option<Core>,
    height: u64,
    /// How often it has restarted: what it waited for in an earlier life never comes.
    life: u64,
    /// The valid value's proof its cores asked to keep at its height.
    kept: Option<QuorumCertificate>,
    /// Its own proposals at its height, which the node's store keeps with their proofs.
    proposals: Vec<Arc<Msg>>,
    buffer: Vec<Arc<Msg>>,
    /// Every vote this node's cores asked for, by `(height, round, phase)`.
    asked: BTreeMap<(u64, u32, u8), BlockId>,
    decisions: BTreeMap<u64, Decision>,
    /// The messages this node accepted at its current height, its own and others', every
    /// round, for gossip: each distinct message once (`relayed` holds their keys). A vote the
    /// keeper dropped under its future-round bound can be accepted again later, and must not be
    /// stored twice.
    recent: Vec<Arc<Msg>>,
    relayed: BTreeSet<(u32, u8, ValidatorId, BlockId)>,
    /// When it last served a decision to a peer, by `(peer, height)`.
    served: BTreeMap<(usize, u64), u64>,
}

struct Byzantine {
    strategy: Strategy,
    acted: BTreeSet<(u64, u32)>,
    log: Vec<Arc<Msg>>,
    /// The lock-breaker's view: honest prevotes seen, by `(height, round, block)`, and the blocks
    /// it proposed, by `(height, round)`. Heights two behind the newest seen are forgotten.
    prevotes: BTreeMap<(u64, u32, BlockId), Vec<Vote>>,
    proposed: BTreeMap<(u64, u32), BlockId>,
    voted: BTreeSet<(u64, u32)>,
    /// Heights at which it has cut off the honest node it precommitted to.
    isolated: BTreeSet<u64>,
}

enum Node {
    Honest(Box<Honest>),
    Byzantine(Byzantine),
}

/// The run's only source of chance: the caller's choices while they last, then xorshift64*
/// seeded from the run's seed (the module documentation's "Chance").
struct Rng {
    state: u64,
    choices: Option<Arc<[u8]>>,
    at: usize,
}

impl Rng {
    fn new(cfg: &Config) -> Rng {
        Rng {
            state: cfg.seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            choices: cfg.choices.clone(),
            at: 0,
        }
    }

    fn next(&mut self) -> u64 {
        if let Some(choices) = &self.choices
            && self.at < choices.len()
        {
            // Two bytes a choice, little-endian; a last odd byte stands alone.
            let low = u64::from(choices[self.at]);
            let high = choices.get(self.at + 1).map_or(0, |&b| u64::from(b));
            self.at += 2;
            return low | high << 8;
        }
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    /// `true` with probability `per_mille / 1000`.
    fn chance(&mut self, per_mille: u64) -> bool {
        self.below(1000) < per_mille
    }
}

struct Sim {
    cfg: Config,
    v: &'static Validators,
    rng: Rng,
    now: u64,
    seq: u64,
    queue: BTreeMap<(u64, u64), Event>,
    nodes: Vec<Node>,
    decided: BTreeMap<u64, Decided>,
    evidence: usize,
    events: usize,
    /// The liveness clock, after GST: from when, and from which round, the slowest honest
    /// node's height must commit. Restarted whenever that height advances.
    clock: Option<(u64, u32)>,
    tightest: (u64, u64),
    /// Partitions a Byzantine node imposes before GST (the adversary controls the network until
    /// then). They separate honest nodes only.
    imposed: Vec<Split>,
    /// The round-synchronisation check's target: `(height, round, since)`.
    sync: Option<(u64, u32, u64)>,
    short_proofs: usize,
    violation: Option<String>,
}

/// Runs one simulation to its end: every honest node has decided every height.
pub fn run(cfg: &Config) -> Result<Report, Violation> {
    let v = validators(cfg.n);
    assert!(
        cfg.byzantine.len() <= v.set.max_faulty(),
        "at most f Byzantine nodes"
    );
    let nodes = (0..cfg.n)
        .map(|i| match cfg.byzantine.iter().find(|(p, _)| *p == i) {
            Some((_, strategy)) => Node::Byzantine(Byzantine {
                strategy: *strategy,
                acted: BTreeSet::new(),
                log: Vec::new(),
                prevotes: BTreeMap::new(),
                proposed: BTreeMap::new(),
                voted: BTreeSet::new(),
                isolated: BTreeSet::new(),
            }),
            None => Node::Honest(Box::new(Honest {
                core: None,
                height: 0,
                life: 0,
                kept: None,
                proposals: Vec::new(),
                buffer: Vec::new(),
                asked: BTreeMap::new(),
                decisions: BTreeMap::new(),
                recent: Vec::new(),
                relayed: BTreeSet::new(),
                served: BTreeMap::new(),
            })),
        })
        .collect();
    let mut sim = Sim {
        cfg: cfg.clone(),
        v,
        rng: Rng::new(cfg),
        now: 0,
        seq: 0,
        queue: BTreeMap::new(),
        nodes,
        decided: BTreeMap::new(),
        evidence: 0,
        events: 0,
        clock: None,
        tightest: (0, 1),
        imposed: Vec::new(),
        sync: None,
        short_proofs: 0,
        violation: None,
    };
    sim.start();
    sim.drive();
    match sim.violation {
        Some(what) => Err(Violation {
            seed: cfg.seed,
            at: sim.now,
            what,
        }),
        None => Ok(Report {
            decided: sim.decided.into_values().collect(),
            evidence: sim.evidence,
            events: sim.events,
            end: sim.now,
            tightest: sim.tightest,
            short_proofs: sim.short_proofs,
        }),
    }
}

impl Sim {
    fn honest(&self) -> impl Iterator<Item = (usize, &Honest)> {
        self.nodes
            .iter()
            .enumerate()
            .filter_map(|(i, node)| match node {
                Node::Honest(h) => Some((i, h.as_ref())),
                Node::Byzantine(_) => None,
            })
    }

    fn honest_mut(&mut self, i: usize) -> Option<&mut Honest> {
        match &mut self.nodes[i] {
            Node::Honest(h) => Some(h),
            Node::Byzantine(_) => None,
        }
    }

    fn fail(&mut self, what: String) {
        if self.violation.is_none() {
            self.violation = Some(what);
        }
    }

    fn at(&mut self, time: u64, event: Event) {
        self.seq += 1;
        self.queue.insert((time, self.seq), event);
    }

    fn start(&mut self) {
        for i in 0..self.cfg.n {
            if self.honest_mut(i).is_some() {
                self.start_height(i, 0);
                let first = self.rng.below(self.cfg.gossip);
                self.at(first, Event::Gossip { node: i });
            }
        }
        for (time, node) in self.cfg.restarts.clone() {
            self.at(time, Event::Restart { node });
        }
    }

    /// The minimum height among honest nodes: the chain's progress.
    fn min_height(&self) -> u64 {
        self.honest().map(|(_, h)| h.height).min().unwrap_or(0)
    }

    fn drive(&mut self) {
        while self.violation.is_none() {
            if self.min_height() >= self.cfg.heights {
                return;
            }
            let Some(((time, _), event)) = self.queue.pop_first() else {
                self.fail("the network went quiet before every height committed".into());
                return;
            };
            self.now = time;
            self.events += 1;
            if self.events > MAX_EVENTS || self.now > MAX_TIME {
                let recent: Vec<usize> = self.honest().map(|(_, h)| h.recent.len()).collect();
                let byzantine = format!("{:?}", self.cfg.byzantine);
                self.fail(format!(
                    "past the run's bounds ({} events, {} queued; gossip stores {recent:?}; \
                     byzantine {byzantine}); {}",
                    self.events,
                    self.queue.len(),
                    self.describe()
                ));
                return;
            }
            self.liveness();
            match event {
                Event::Deliver { from, to, msg } => self.deliver(from, to, msg),
                Event::Timeout {
                    node,
                    life,
                    timeout,
                } => {
                    let current = self.honest_mut(node).map(|h| (h.height, h.life));
                    if current == Some((timeout.height, life)) {
                        self.input(node, Input::Timeout(timeout));
                    }
                }
                Event::Verdict {
                    node,
                    life,
                    height,
                    block,
                } => {
                    if self.honest_mut(node).map(|h| (h.height, h.life)) == Some((height, life)) {
                        let valid = is_valid(&block);
                        self.input(
                            node,
                            Input::Verdict {
                                block_id: block,
                                valid,
                            },
                        );
                    }
                }
                Event::Gossip { node } => self.gossip(node),
                Event::Restart { node } => self.restart(node),
            }
        }
    }

    /// Every honest node's height, round, step, lock and valid value, for a failure message.
    fn describe(&self) -> String {
        self.honest()
            .map(|(i, h)| match &h.core {
                Some(core) => format!(
                    "node {i}: h{} r{} {:?} lock {:?} valid {:?}",
                    h.height,
                    core.round(),
                    core.step(),
                    core.lock().map(|(r, b)| (r, b.0[14], b.0[13])),
                    core.valid().map(|(r, b)| (r, b.0[14], b.0[13])),
                ),
                None => format!("node {i}: done at h{}", h.height),
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// The highest round an honest node has reached at the slowest honest node's height.
    fn top_round(&self) -> u32 {
        let height = self.min_height();
        self.honest()
            .filter(|(_, h)| h.height == height)
            .filter_map(|(_, h)| h.core.as_ref().map(Core::round))
            .max()
            .unwrap_or(0)
    }

    /// D15's liveness check: after GST, the slowest honest node's height commits within the
    /// bound, counted from GST or from when that height began, whichever is later, and from the
    /// highest round an honest node had then reached at it.
    fn liveness(&mut self) {
        if self.now < self.cfg.gst {
            return;
        }
        if self.clock.is_none() {
            self.clock = Some((self.cfg.gst, self.top_round()));
        }
        let (since, r0) = self.clock.unwrap();
        let bound = self.cfg.liveness_bound(r0);
        if self.now > since + bound {
            let height = self.min_height();
            let state = self.describe();
            self.fail(format!(
                "liveness: height {height} did not commit within {bound} ms of {since} ms (after \
                 GST); {state}"
            ));
        }
        self.round_sync();
    }

    /// The round-synchronisation lemma Tendermint's liveness rests on (line 55): after GST, once
    /// `f + 1` honest nodes at a height are in round `r` or later, every honest node at that height
    /// reaches round `r` within the time those nodes take to send something in `r` (at most their
    /// propose timeout) plus a gossip period and a message's delay. Timing out round by round
    /// instead cannot keep this, however the height's own deadline turns out.
    fn round_sync(&mut self) {
        let height = self.min_height();
        let mut rounds: Vec<u32> = self
            .honest()
            .filter(|(_, h)| h.height == height)
            .filter_map(|(_, h)| h.core.as_ref().map(Core::round))
            .collect();
        let f = self.v.set.max_faulty();
        if rounds.len() <= f {
            return;
        }
        rounds.sort_unstable_by(|a, b| b.cmp(a));
        let reached = rounds[f];
        let lowest = *rounds.last().unwrap();
        match self.sync {
            Some((h, r, _)) if h == height && r >= reached => {}
            _ => self.sync = Some((height, reached, self.now)),
        }
        let (_, target, since) = self.sync.unwrap();
        let bound = self.cfg.timeout(Step::Propose, target) + self.cfg.gossip + 3 * self.cfg.delta;
        if lowest < target && self.now > since + bound {
            let state = self.describe();
            self.fail(format!(
                "round sync: f + 1 honest nodes reached round {target} at height {height} by \
                 {since} ms, and an honest node is still behind {bound} ms later; {state}"
            ));
        }
    }

    /// Delivers a message, or drops it if the node is a Byzantine one that ignores it.
    fn deliver(&mut self, from: usize, to: usize, msg: Arc<Msg>) {
        if matches!(self.nodes[to], Node::Byzantine(_)) {
            self.byzantine(to, from, msg);
            return;
        }
        let height = self.honest_mut(to).unwrap().height;
        let at = msg.height();
        if at < height {
            // The sender is behind: serve it this height's decision, at most every gossip period.
            if matches!(*msg, Msg::Decided(_)) {
                return;
            }
            let now = self.now;
            let gossip = self.cfg.gossip;
            let node = self.honest_mut(to).unwrap();
            let due = node
                .served
                .get(&(from, at))
                .is_none_or(|last| now >= last + gossip);
            if let Some(decision) = node.decisions.get(&at).cloned()
                && due
            {
                node.served.insert((from, at), now);
                self.send(to, from, Arc::new(Msg::Decided(decision)));
            }
            return;
        }
        if at > height {
            let node = self.honest_mut(to).unwrap();
            if at == height + 1 && node.buffer.len() < BUFFER_CAP {
                node.buffer.push(msg);
            }
            return;
        }
        let input = match msg.as_ref() {
            Msg::Proposal(p) => Input::Proposal(p.clone()),
            Msg::Vote(v) => Input::Vote(v.clone()),
            Msg::Decided(d) => return self.catch_up(to, d.clone()),
        };
        // An accepted message is relayed by gossip from now on, while the height lasts.
        if self.input(to, input)
            && let Some(honest) = self.honest_mut(to)
            && honest.height == at
            && honest.relayed.insert(msg.key())
        {
            honest.recent.push(msg);
        }
    }

    /// A served decision for the node's height: adopted if its certificate verifies and its
    /// block is valid.
    fn catch_up(&mut self, node: usize, decision: Decision) {
        let certified = verify_qc(&self.v.set, decision.commit.clone(), VotePhase::Commit)
            .is_ok_and(|qc| {
                qc.block_id() == decision.block_id && qc.qc().height == decision.height
            });
        if certified && is_valid(&decision.block_id) {
            self.decide(node, decision);
        }
    }

    /// Hands the node's core an input and does the node's part for its outputs. Whether the
    /// core accepted it.
    fn input(&mut self, node: usize, input: Input) -> bool {
        let Some(core) = self.honest_mut(node).and_then(|h| h.core.as_mut()) else {
            return false;
        };
        match core.handle(input) {
            Ok(outputs) => {
                self.outputs(node, outputs);
                true
            }
            Err(_) => false,
        }
    }

    /// Does the node's part for each output of its core.
    fn outputs(&mut self, node: usize, outputs: Vec<Output>) {
        let mut work: std::collections::VecDeque<Output> = outputs.into();
        while let Some(output) = work.pop_front() {
            if self.violation.is_some() {
                return;
            }
            match output {
                Output::GetValue { height, round } => {
                    let value = Input::Value {
                        round,
                        block_id: block(height, round, node, 0, true),
                    };
                    let core = self.honest_mut(node).unwrap().core.as_mut().unwrap();
                    if let Ok(more) = core.handle(value) {
                        work.extend(more);
                    }
                }
                Output::Propose {
                    vote,
                    valid_round,
                    proof,
                } => {
                    self.asked(node, vote);
                    let signed =
                        self.v
                            .sign(node, vote.height, vote.round, vote.phase, vote.block_id);
                    match verify_proposal(&self.v.set, signed, valid_round, proof) {
                        Ok(proposal) => {
                            let msg = Arc::new(Msg::Proposal(proposal));
                            self.honest_mut(node).unwrap().proposals.push(msg.clone());
                            self.broadcast_own(node, msg);
                        }
                        Err(why) => self.fail(format!("node {node}'s own proposal: {why}")),
                    }
                }
                Output::Vote(vote) => {
                    self.asked(node, vote);
                    let signed =
                        self.v
                            .sign(node, vote.height, vote.round, vote.phase, vote.block_id);
                    match verify_vote(&self.v.set, signed) {
                        Ok(verified) => self.broadcast_own(node, Arc::new(Msg::Vote(verified))),
                        Err(why) => self.fail(format!("node {node}'s own vote: {why}")),
                    }
                }
                Output::KeepValid(proof) => self.honest_mut(node).unwrap().kept = Some(proof),
                Output::Validate(block) => {
                    let honest = self.honest_mut(node).unwrap();
                    let (height, life) = (honest.height, honest.life);
                    let delay = self.rng.below(self.cfg.verdict + 1);
                    self.at(
                        self.now + delay,
                        Event::Verdict {
                            node,
                            life,
                            height,
                            block,
                        },
                    );
                }
                Output::Schedule(timeout) => {
                    let delay = self.cfg.timeout(timeout.step, timeout.round);
                    let life = self.honest_mut(node).unwrap().life;
                    self.at(
                        self.now + delay,
                        Event::Timeout {
                            node,
                            life,
                            timeout,
                        },
                    );
                }
                Output::Decide(decision) => {
                    self.decide(node, decision);
                    return;
                }
                Output::Evidence(_) => self.evidence += 1,
                // The simulator keeps no duplicate memory: every copy it delivers reaches the
                // core, so there is nothing to forget (D41 concerns the node's pipeline).
                Output::Dropped(_) => {}
            }
        }
    }

    /// The no-double-sign check (an honest core never asks for two different votes at one slot)
    /// and D1's (never for a block the ledger refuses).
    fn asked(&mut self, node: usize, vote: VoteRequest) {
        if !vote.block_id.is_nil() && !is_valid(&vote.block_id) {
            return self.fail(format!(
                "honest node {node} asked to sign a {:?} for a block the ledger refuses",
                vote.phase
            ));
        }
        let slot = (vote.height, vote.round, u8::from(vote.phase));
        let honest = self.honest_mut(node).unwrap();
        // G7 D29: the proof is kept before the lock is signed. A newer one may be kept already.
        if vote.phase == VotePhase::Commit
            && !vote.block_id.is_nil()
            && honest.kept.as_ref().is_none_or(|proof| {
                proof.round < vote.round
                    || (proof.round == vote.round && proof.block_id != vote.block_id)
            })
        {
            return self.fail(format!(
                "honest node {node} asked to lock a block at {slot:?} whose proof it did not keep"
            ));
        }
        match honest.asked.insert(slot, vote.block_id) {
            Some(earlier) if earlier != vote.block_id => self.fail(format!(
                "honest node {node} asked for two votes at {slot:?}: {earlier:?} and {:?}",
                vote.block_id
            )),
            _ => {}
        }
    }

    /// Records a node's decision and checks agreement and validity, then starts its next height.
    fn decide(&mut self, node: usize, decision: Decision) {
        let commit = verify_qc(&self.v.set, decision.commit.clone(), VotePhase::Commit);
        if !commit
            .as_ref()
            .is_ok_and(|qc| qc.block_id() == decision.block_id)
        {
            return self.fail(format!("node {node} decided without a valid certificate"));
        }
        if !is_valid(&decision.block_id) {
            return self.fail(format!(
                "validity: node {node} decided an invalid block at height {}",
                decision.height
            ));
        }
        match self.decided.get(&decision.height) {
            Some(first) if first.block != decision.block_id => {
                return self.fail(format!(
                    "agreement: height {} decided as {:?} and as {:?}",
                    decision.height, first.block, decision.block_id
                ));
            }
            Some(_) => {}
            None => {
                let signers = decision
                    .commit
                    .signers()
                    .iter()
                    .map(|id| self.v.position(id))
                    .collect();
                self.decided.insert(
                    decision.height,
                    Decided {
                        height: decision.height,
                        round: decision.round,
                        block: decision.block_id,
                        signers,
                        at: self.now,
                    },
                );
            }
        }
        let before = self.min_height();
        let next = decision.height + 1;
        let honest = self.honest_mut(node).unwrap();
        honest.decisions.insert(decision.height, decision);
        honest.height = next;
        honest.core = None;
        honest.recent.clear();
        honest.relayed.clear();
        honest.kept = None;
        honest.proposals.clear();
        if next < self.cfg.heights {
            self.start_height(node, next);
        }
        // The chain advanced: note how close the height came to the bound, and restart the
        // liveness clock (set at GST if this is before it).
        if self.min_height() > before {
            if let Some((since, r0)) = self.clock {
                let (took, bound) = (self.now - since, self.cfg.liveness_bound(r0));
                let (t, b) = self.tightest;
                if u128::from(took) * u128::from(b) > u128::from(t) * u128::from(bound) {
                    self.tightest = (took, bound);
                }
            }
            self.clock = (self.now >= self.cfg.gst).then(|| (self.now, self.top_round()));
        }
    }

    /// A new core for `height` (D22), then the messages buffered for it.
    fn start_height(&mut self, node: usize, height: u64) {
        let me = self.v.id(node);
        let (core, outputs) = match Core::new(self.v.set.clone(), me, height, Vec::new(), None) {
            Ok(started) => started,
            Err(why) => {
                return self.fail(format!("node {node} cannot start height {height}: {why}"));
            }
        };
        let honest = self.honest_mut(node).unwrap();
        honest.core = Some(core);
        let buffered = std::mem::take(&mut honest.buffer);
        self.outputs(node, outputs);
        for msg in buffered {
            if self.honest_mut(node).map(|h| h.height) == Some(msg.height()) {
                self.deliver(node, node, msg);
            }
        }
    }

    /// Kills an honest node and starts it again at once (the module documentation's "Restarts").
    /// A node that has decided every height is left alone.
    fn restart(&mut self, node: usize) {
        let me = self.v.id(node);
        let Some(honest) = self.honest_mut(node) else {
            return;
        };
        if honest.core.take().is_none() {
            return;
        }
        let height = honest.height;
        honest.life += 1;
        honest.buffer.clear();
        honest.recent.clear();
        honest.relayed.clear();
        let (kept, proposals) = (honest.kept.clone(), honest.proposals.clone());
        let slots: Vec<(u32, u8, BlockId)> = honest
            .asked
            .range((height, 0, 0)..=(height, u32::MAX, u8::MAX))
            .map(|((_, round, phase), block)| (*round, *phase, *block))
            .collect();
        let signed: Vec<Vote> = slots
            .into_iter()
            .map(|(round, phase, block)| {
                let phase = VotePhase::try_from(phase).unwrap();
                self.v.sign(node, height, round, phase, block)
            })
            .collect();
        let set = self.v.set.clone();
        let (core, outputs) = match Core::new(set, me, height, signed.clone(), kept) {
            Ok(started) => started,
            Err(why) => {
                return self.fail(format!("node {node} cannot restart at {height}: {why}"));
            }
        };
        self.honest_mut(node).unwrap().core = Some(core);
        self.outputs(node, outputs);
        // Its own messages again. Its core was given its votes, so it refuses their copies:
        // they are put back among what it gossips directly.
        for vote in signed {
            if vote.phase != VotePhase::PrePrepare {
                let msg = Arc::new(Msg::Vote(verify_vote(&self.v.set, vote).unwrap()));
                let honest = self.honest_mut(node).unwrap();
                if honest.relayed.insert(msg.key()) {
                    honest.recent.push(msg.clone());
                }
                self.broadcast_own(node, msg);
            }
        }
        for msg in proposals {
            self.broadcast_own(node, msg);
        }
    }

    /// Re-sends the messages the node accepted at its current height, and schedules the next
    /// gossip. Older rounds and others' messages matter: a peer still in round `r` may need a
    /// round-`r` precommit this node counted, to time out of it, though this node has moved on.
    fn gossip(&mut self, node: usize) {
        let Some(honest) = self.honest_mut(node) else {
            return;
        };
        let recent = honest.recent.clone();
        for msg in recent {
            for to in 0..self.cfg.n {
                if to != node {
                    self.send(node, to, msg.clone());
                }
            }
        }
        let next = self.now + self.cfg.gossip;
        self.at(next, Event::Gossip { node });
    }

    /// A node's own message: to itself at once (where it is accepted, and so kept for gossip),
    /// and to the others over the network.
    fn broadcast_own(&mut self, node: usize, msg: Arc<Msg>) {
        for to in 0..self.cfg.n {
            self.send(node, to, msg.clone());
        }
    }

    fn partitioned(&self, a: usize, b: usize) -> bool {
        let apart = |split: &Split| {
            (split.from..split.to).contains(&self.now)
                && split.groups.iter().position(|g| g.contains(&a))
                    != split.groups.iter().position(|g| g.contains(&b))
        };
        let honest = |i: usize| matches!(self.nodes[i], Node::Honest(_));
        self.cfg.splits.iter().any(apart)
            || (honest(a) && honest(b) && self.imposed.iter().any(apart))
    }

    /// One message over the network: before GST delayed, dropped, duplicated or partitioned;
    /// after GST within `delta`.
    fn send(&mut self, from: usize, to: usize, msg: Arc<Msg>) {
        if from == to {
            return self.at(self.now, Event::Deliver { from, to, msg });
        }
        if self.now < self.cfg.gst {
            if self.partitioned(from, to) || self.rng.chance(self.cfg.drop) {
                return;
            }
            if self.rng.chance(self.cfg.duplicate) {
                let delay = self.rng.below(self.cfg.max_delay + 1);
                self.at(
                    self.now + delay,
                    Event::Deliver {
                        from,
                        to,
                        msg: msg.clone(),
                    },
                );
            }
            let delay = self.rng.below(self.cfg.max_delay + 1);
            self.at(self.now + delay, Event::Deliver { from, to, msg });
        } else {
            let delay = self.rng.below(self.cfg.delta + 1);
            self.at(self.now + delay, Event::Deliver { from, to, msg });
        }
    }

    // ── Byzantine nodes ───────────────────────────────────────────────────────────────────────

    /// A message reaches a Byzantine node. It looks one round ahead (so its proposal is there
    /// when the honest nodes arrive) only when an honest node's message prompts it: two Byzantine
    /// nodes answering each other's look-ahead would climb rounds without end.
    fn byzantine(&mut self, me: usize, from: usize, msg: Arc<Msg>) {
        let rounds = self.prompted(from, msg.round());
        let Node::Byzantine(byz) = &mut self.nodes[me] else {
            unreachable!()
        };
        let strategy = byz.strategy;
        if strategy == Strategy::Withholder {
            return;
        }
        if strategy == Strategy::StaleReplayer {
            if byz.log.len() < REPLAY_LOG {
                byz.log.push(msg);
            } else {
                let slot = (self.seq as usize) % REPLAY_LOG;
                byz.log[slot] = msg;
            }
            if self.rng.chance(300) {
                let Node::Byzantine(byz) = &self.nodes[me] else {
                    unreachable!()
                };
                let old = byz.log[self.rng.below(byz.log.len() as u64) as usize].clone();
                self.broadcast(me, old);
            }
            return;
        }
        let (height, round) = (msg.height(), msg.round());
        if strategy == Strategy::LockBreaker {
            return self.lock_breaker(me, &msg, &rounds);
        }
        if strategy == Strategy::LockIgnorer {
            if let Msg::Proposal(p) = msg.as_ref()
                && byz.acted.insert((height, round))
            {
                let block = p.block_id();
                for phase in [VotePhase::Prepare, VotePhase::Commit] {
                    self.byzantine_vote(me, height, round, phase, block, None);
                }
            }
            return;
        }
        // The rest act once per round they are prompted for.
        for &r in &rounds {
            let Node::Byzantine(byz) = &mut self.nodes[me] else {
                unreachable!()
            };
            if byz.acted.insert((height, r)) {
                self.byzantine_round(me, strategy, height, r);
            }
        }
    }

    fn byzantine_round(&mut self, me: usize, strategy: Strategy, height: u64, round: u32) {
        let leader = self.v.leader(height, round);
        let honest_block = block(height, round, leader, 0, true);
        match strategy {
            Strategy::EquivocatingProposer if leader == me => {
                let (x, y) = (
                    block(height, round, me, 1, true),
                    block(height, round, me, 2, true),
                );
                let cross = self.rng.chance(500);
                for (b, parity) in [(x, 0), (y, 1)] {
                    let signed = self.v.sign(me, height, round, VotePhase::PrePrepare, b);
                    let proposal = verify_proposal(&self.v.set, signed, None, None).unwrap();
                    for phase in [VotePhase::Prepare, VotePhase::Commit] {
                        self.byzantine_vote(me, height, round, phase, b, Some(parity));
                    }
                    let proposal = Arc::new(Msg::Proposal(proposal));
                    for to in (0..self.cfg.n).filter(|to| *to != me) {
                        if to % 2 == parity || cross {
                            self.send(me, to, proposal.clone());
                        }
                    }
                }
            }
            Strategy::DoubleVoter | Strategy::NilAndValue => {
                let other = if strategy == Strategy::DoubleVoter {
                    block(height, round, me, 9, true)
                } else {
                    BlockId::NIL
                };
                for phase in [VotePhase::Prepare, VotePhase::Commit] {
                    for b in [honest_block, other] {
                        self.byzantine_vote(me, height, round, phase, b, None);
                    }
                }
            }
            Strategy::NilVoter => {
                for phase in [VotePhase::Prepare, VotePhase::Commit] {
                    self.byzantine_vote(me, height, round, phase, BlockId::NIL, None);
                }
            }
            Strategy::InvalidProposer if leader == me => {
                let bad = block(height, round, me, 3, false);
                let signed = self.v.sign(me, height, round, VotePhase::PrePrepare, bad);
                let proposal = verify_proposal(&self.v.set, signed, None, None).unwrap();
                self.broadcast(me, Arc::new(Msg::Proposal(proposal)));
                for phase in [VotePhase::Prepare, VotePhase::Commit] {
                    self.byzantine_vote(me, height, round, phase, bad, None);
                }
            }
            _ => {}
        }
    }

    /// The lock-breaker: see [`Strategy::LockBreaker`].
    /// The rounds a Byzantine node acts for on a message of `round` from `from`: that round, and
    /// the next one if the sender is honest.
    fn prompted(&self, from: usize, round: u32) -> Vec<u32> {
        if matches!(self.nodes[from], Node::Honest(_)) {
            vec![round, round.saturating_add(1)]
        } else {
            vec![round]
        }
    }

    fn lock_breaker(&mut self, me: usize, msg: &Msg, rounds: &[u32]) {
        let (height, round) = (msg.height(), msg.round());
        let Node::Byzantine(byz) = &mut self.nodes[me] else {
            unreachable!()
        };
        byz.prevotes.retain(|(h, _, _), _| h + 2 > height);
        if let Msg::Vote(v) = msg
            && v.vote().phase == VotePhase::Prepare
            && !v.vote().block_id.is_nil()
        {
            let seen = byz
                .prevotes
                .entry((height, round, v.vote().block_id))
                .or_default();
            if !seen.iter().any(|s| s.voter == v.vote().voter) {
                seen.push(v.vote().clone());
            }
        }
        // Every proposal is prevoted to all. The first one it precommits at a height goes to one
        // honest node only, which may then decide alone; before GST that node is then cut off
        // from the other honest nodes (once the messages on their way to it have landed), so its
        // decision does not spread. Later precommits go to all, so the others keep moving through
        // rounds toward the lock-breaker's next lead.
        if let Msg::Proposal(p) = msg
            && byz.voted.insert((height, round))
        {
            let first = !byz.isolated.contains(&height);
            let honest: Vec<usize> = (0..self.cfg.n)
                .filter(|i| matches!(self.nodes[*i], Node::Honest(_)))
                .collect();
            let target = honest[round as usize % honest.len()];
            let block = p.block_id();
            self.byzantine_vote(me, height, round, VotePhase::Prepare, block, None);
            if !first {
                self.byzantine_vote(me, height, round, VotePhase::Commit, block, None);
            } else {
                let precommit = verify_vote(
                    &self.v.set,
                    self.v.sign(me, height, round, VotePhase::Commit, block),
                )
                .unwrap();
                self.send(me, target, Arc::new(Msg::Vote(precommit)));
                let Node::Byzantine(byz) = &mut self.nodes[me] else {
                    unreachable!()
                };
                byz.isolated.insert(height);
                if self.now < self.cfg.gst {
                    let others = honest.iter().copied().filter(|i| *i != target).collect();
                    self.imposed.push(Split {
                        from: self.now + self.cfg.max_delay,
                        to: self.cfg.gst,
                        groups: vec![vec![target], others],
                    });
                }
            }
        }
        for &r in rounds {
            let Node::Byzantine(byz) = &mut self.nodes[me] else {
                unreachable!()
            };
            if self.v.leader(height, r) == me && byz.acted.insert((height, r)) {
                self.lock_breaker_lead(me, height, r);
            }
        }
    }

    /// The lock-breaker as leader: a re-proposal with a `2f` proof if verification lets it
    /// through, else a fresh block.
    fn lock_breaker_lead(&mut self, me: usize, height: u64, round: u32) {
        let short = self.v.set.quorum() - 1;
        let Node::Byzantine(byz) = &self.nodes[me] else {
            unreachable!()
        };
        // Its own earlier blocks, newest round first, with the honest prevotes seen for them.
        let candidates: Vec<(u32, BlockId, Vec<Vote>)> = byz
            .proposed
            .iter()
            .rev()
            .filter(|((h, vr), _)| *h == height && *vr < round)
            .map(|((_, vr), b)| {
                let seen = byz
                    .prevotes
                    .get(&(height, *vr, *b))
                    .cloned()
                    .unwrap_or_default();
                (*vr, *b, seen)
            })
            .collect();
        for (vr, b, mut votes) in candidates {
            votes.retain(|v| v.voter != self.v.id(me));
            votes.push(self.v.sign(me, height, vr, VotePhase::Prepare, b));
            if votes.len() < short {
                continue;
            }
            votes.truncate(short);
            let Ok(proof) = hux_types::consensus::QuorumCertificate::from_votes(&votes) else {
                continue;
            };
            let signed = self.v.sign(me, height, round, VotePhase::PrePrepare, b);
            if let Ok(proposal) = verify_proposal(&self.v.set, signed, Some(vr), Some(proof)) {
                self.short_proofs += 1;
                self.broadcast(me, Arc::new(Msg::Proposal(proposal)));
                for phase in [VotePhase::Prepare, VotePhase::Commit] {
                    self.byzantine_vote(me, height, round, phase, b, None);
                }
                return;
            }
        }
        let fresh = block(height, round, me, 4, true);
        let signed = self.v.sign(me, height, round, VotePhase::PrePrepare, fresh);
        let proposal = verify_proposal(&self.v.set, signed, None, None).unwrap();
        self.broadcast(me, Arc::new(Msg::Proposal(proposal)));
        for phase in [VotePhase::Prepare, VotePhase::Commit] {
            self.byzantine_vote(me, height, round, phase, fresh, None);
        }
        let Node::Byzantine(byz) = &mut self.nodes[me] else {
            unreachable!()
        };
        byz.proposed.insert((height, round), fresh);
    }

    /// A Byzantine vote, to everyone, or to the honest nodes of one parity.
    fn byzantine_vote(
        &mut self,
        me: usize,
        height: u64,
        round: u32,
        phase: VotePhase,
        block: BlockId,
        parity: Option<usize>,
    ) {
        let vote = verify_vote(&self.v.set, self.v.sign(me, height, round, phase, block)).unwrap();
        let vote = Arc::new(Msg::Vote(vote));
        for to in (0..self.cfg.n).filter(|to| *to != me) {
            if parity.is_none_or(|p| to % 2 == p) {
                self.send(me, to, vote.clone());
            }
        }
    }

    fn broadcast(&mut self, me: usize, msg: Arc<Msg>) {
        for to in (0..self.cfg.n).filter(|to| *to != me) {
            self.send(me, to, msg.clone());
        }
    }
}

/// How many seeds a test runs: its base, times `HUX_SIM_SEEDS` (default 1). `HUX_SIM_SEED` runs
/// that one seed alone.
pub fn seeds(base: u64) -> Vec<u64> {
    if let Ok(seed) = std::env::var("HUX_SIM_SEED") {
        let seed = seed.trim_start_matches("0x");
        return vec![u64::from_str_radix(seed, 16).expect("HUX_SIM_SEED is a hex seed")];
    }
    let scale = std::env::var("HUX_SIM_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1u64);
    (0..base * scale).collect()
}
