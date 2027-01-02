//! The engine — **G6 · S7** ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D9, D11, D13, D14, D26, D39, D40, D41).
//!
//! Where a validator's parts meet, without I/O: one height's [`Core`], the [`Ledger`], the
//! signer, the [`Mempool`], the D10 [`Pipeline`] and the [`ConsensusStore`]. The engine takes
//! events (a consensus message, a transaction, a fetched block, the passing of time, always given
//! as a [`Now`]) and answers with [`Effect`]s for its driver to carry out: publish, fetch a block,
//! penalise a peer, catch up. It owns no socket, no runtime and no clock, so the same engine runs
//! in a deterministic harness (virtual time, an in-process bus) and under the network driver
//! ([`crate::node`]). It is to the node what the core is to Algorithm 1 (D26). (Its [`Meter`]
//! reads a clock to measure what verifying costs, S9; nothing the engine decides reads it.)
//!
//! # A height
//!
//! 1. [`Core::new`] for `tip + 1`, given what the signer holds there, so a restart resumes its
//!    round, step and lock (D22). Own proposals kept at that height are re-broadcast and
//!    re-delivered (G6-T3's live half), then the messages buffered for it are replayed.
//! 2. The core's outputs are carried out: a value is built from the mempool with
//!    [`Ledger::propose`] (`GetValue`); a vote is signed by the signer, published, and delivered
//!    back through the pipeline like anyone's; a block is judged (`Validate`), after fetching its
//!    body if need be; a timeout is scheduled on the engine's clock.
//! 3. On `Decide`, the decision is written to the consensus store **before** the ledger applies
//!    the block (D26); the mempool is re-checked; the next height's core starts after
//!    `timeout_commit` (D14).
//!
//! # The tip's certificate (D26)
//!
//! A block carries a `Commit` certificate for its parent, block 1 included, so genesis needs one:
//! at start-up a validator at genesis signs a `Commit` for the genesis block at height 0, round
//! 0, and a quorum of those is the genesis certificate. A node that lacks its tip's certificate
//! assembles it from `Commit` votes at the tip's height, or adopts it from a valid block that
//! carries it. Until then it builds no block: asked for a value, it waits, and as leader
//! prevotes `nil` on timeout like any leader without a value.
//!
//! # Verdicts
//!
//! A block is valid for the current height when its proposer is a member, its parent certificate
//! passes `verify_qc` as a `Commit` certificate for the tip (the ledger checks only that it
//! *names* the tip), and the ledger's `check_block` accepts it. A body fetched for a header must
//! have the header's id and `tx_root`; one that does not costs the peer that sent it.
//!
//! **A bad copy is not a bad block** (G7 · S14, D31). The id covers the header, the transactions'
//! bodies and the state they lead to, but not the parent's certificate or any witness, so a peer
//! can damage those and keep the id. What is wrong is the block's only if it is wrong in every
//! copy ([`InvalidBlock::holds_for_every_copy`](hux_state::ledger::InvalidBlock::holds_for_every_copy)).
//! Otherwise there is no verdict: the copy is dropped, its sender is penalised and not asked for
//! this block again, and the other sources are asked at once. If no good copy comes, the round
//! ends as it does with no body, in a `nil` prevote on the propose timeout. Taking the copy's
//! fault for the block's let one leader halt the chain: it handed one validator a damaged copy,
//! let two others lock on the block, and fell silent; the two accept nothing else, and the third
//! had refused it for good.
//!
//! A block judged invalid gets a `nil` prevote from the core, and is recorded locally (D5, D34):
//! the leader's `PrePrepare` that proposed it, its header and why, under the leader's slot in the
//! consensus store ([`InvalidProposal`]). The record is for this operator and the research data,
//! never gossiped: whether a block is valid depends on the ledger, so no other node could check it
//! with the validator set alone, as it can a double sign.
//!
//! # Slashing (G7 · S4)
//!
//! The ledger checks a slash under the chain's authority, which the engine builds from the set
//! ([`crate::authority::SetAuthority`]) and gives its ledger, so its mempool and its blocks judge
//! slashes alike. Each validator's bond is read from the genesis allocations once.
//!
//! - **A regressing proposal is evidence.** When the ledger refuses a proposed block because its
//!   causal stamp does not follow the tip's (`InvalidBlock::CausalRegression`), the leader's
//!   `PrePrepare`, the block's header and the tip's header are causal-regression evidence, which
//!   any node can check with the set alone (ADR-0027 §3). It is kept and gossiped like a
//!   double-sign. The block is still recorded as an invalid proposal.
//! - **New evidence is slashed.** Evidence this node keeps for the first time, detected here or
//!   received, becomes the slash of the offender's bond ([`hux_state::builder::slash`]), admitted
//!   to the mempool and published, if that bond is still live. The slash is the same transaction
//!   whichever node builds it, so the network's copies are one; a second piece of evidence
//!   against the same validator claims the same nullifier and is refused. On opening, the kept
//!   evidence is slashed again, in case a crash lost the mempool before its slash was included.
//!   A full mempool never refuses it: a slash is held outside the caps and proposed before any
//!   payment (G7 · S6, plan D17), so no flood of payments can hold it off.
//! - **Enough is enough.** A validator can make new, valid evidence against itself without end, so
//!   at most [`hux_consensus::EVIDENCE_CAP`] pieces against any one are kept, gossiped and passed
//!   on, received and found together (G7 · S14, plan D32). One already burns its bond.
//!
//! # A signer that does not answer (G7 · S7, plan D18)
//!
//! The signer may be a process of its own ([`hux_signer::RemoteSigner`]), which can be
//! restarting or slow: [`SignerError::Unavailable`]. That costs votes, never the node (the
//! owner's decision):
//!
//! - **A vote or proposal it does not answer is asked for again**, every [`SIGNER_RETRY`], for
//!   as long as the core is still at its height and round; each unanswered request is counted
//!   in [`Status::signer_unreachable`]. The core has moved on as if it were sent, so it is never
//!   skipped for good: a quorum that needs it (a validator alone, or a set with no slack) would
//!   otherwise wait forever, since no round times out before a quorum of votes is seen. Once
//!   the core is in another round or height the request is dropped, as a vote that came too
//!   late. Asking again is safe: the guard judges each request as it would the first, and a
//!   vote the signer recorded before its answer was lost comes back as stored, never as a second
//!   signature.
//! - **A height does not start without the signer's memory of it.** The core's lock across a
//!   restart is what the signer signed at the height ([`hux_signer::VoteSigner::signed_at`]); a
//!   core started without it could prevote against its own lock. So the height waits, its core
//!   cleared and its messages buffered, and is tried again [`SIGNER_RETRY`] later.
//! - **A re-broadcast it does not answer is skipped** until the next interval.
//!
//! A signer that answers for another validator or network ([`SignerError::WrongStore`]), or a
//! log that fails or is corrupt, still stops the engine: those are not absences.
//!
//! # Fetching a body (D26, D39)
//!
//! An envelope carries the header; the body is fetched ([`Effect::Fetch`]) from every source
//! known at once: the peers that relayed the envelope, the builder's registered transport peer,
//! and those of the validators whose vote named the block, who judged it and so held it. The
//! first body that matches wins, and if it proves a bad copy the rest are asked again without its
//! sender (D31). Each request waits at most `fetch_request`, and a block is not
//! fetched again while a fetch for it may still be running. Asking one source after another,
//! each for the block protocol's 30 s, let one unreachable peer (cut off, or restarted on a new
//! port) hold a body back for many rounds while another source held it, with a new request to
//! that peer at every re-broadcast until its connection refused more: the soak's cycle with an
//! adversary that never votes, where every round needs every honest validator, stalled on it
//! (plan D39).
//!
//! # What is forwarded (D40)
//!
//! The network forwards a consensus message only once the engine has judged it
//! ([`Engine::on_consensus`] returns the [`Propagation`]): what the pipeline lets through is
//! forwarded; a copy it has seen is forwarded only when the envelope carrying it is signed by the
//! validator that signed the vote or proposal, re-broadcasting it (below) for peers that missed
//! it; everything else is withheld, at no one's cost. A valid gossip envelope can carry any
//! message ever sent, re-signed by whoever re-sends it; forwarding those made every honest
//! validator re-send an adversary's replays to every other, and in the soak their own votes
//! waited behind that traffic in GossipSub's per-peer queue until they were dropped, with every
//! connection up.
//!
//! # Gossip and a node behind (D26, D11)
//!
//! Every `rebroadcast` interval the engine re-publishes its own messages of the current round,
//! its `Commit` votes for a block of earlier rounds (G7 D22), and its `Commit` votes at the
//! height below, the genesis vote included, so a peer that missed them still gets them; a peer
//! rounds behind catches up by the round skip. On verified messages from `f + 1` validators
//! above this node's height, whether the next one or past the pipeline's window, it asks its
//! driver to catch up with the peer that delivered the last of them ([`Effect::CatchUp`]); the
//! driver applies the committed blocks through [`Engine::apply_committed`] and resumes the engine
//! with [`Engine::caught_up`]. Nothing less starts one, since the node votes on nothing until it
//! ends: not an unverified message, nor one validator's word (G7 · S14, D30).
//!
//! A catch-up can end with nothing: the peer may be Byzantine and answer with no blocks, or be
//! out of reach. While `f + 1` validators are still known to be ahead, the engine asks again
//! every `catch_up` interval, each time the next of the peers that delivered their messages and
//! then their registered transport peers, so one such peer delays it by a turn, never stops it.
//! Without this a node could stay behind for good: every later message from the height ahead
//! is a duplicate, refused before it could ask again (plan D29, found by G6-T1).
//!
//! A node can also be behind with no one ahead to see: it holds a quorum of `Commit` votes for a
//! block at its own height, so the block is decided, but it missed the proposal, and the core
//! cannot decide without one. The others have moved on and wait at the next height, saying
//! nothing until their own timeout fires (plan D37, found by G6-T3 on a loaded CI runner, where
//! the lagging node was the next leader). So a quorum of `Commit` votes for one block, held a
//! `rebroadcast` and a `catch_up` interval without a decision, also starts a catch-up, from the
//! voters' registered transport peers: a quorum carries `2f + 1` signatures, so a Byzantine
//! minority cannot fake one, and a catch-up applies only blocks with a valid certificate. The
//! wait lets a proposer that is still up re-broadcast its proposal first, and asking the voters
//! themselves, not whoever relayed their votes, keeps a relay that never answers out of the turn.
//!
//! A catch-up stops the engine until it ends, up to `catch_up_request` a request, so the next
//! one, by either rule, waits a `catch_up` interval from the end of the last, not its start:
//! however long a catch-up takes, the engine then runs a whole interval before it can stop again
//! (D37). [`Status`] counts the catch-ups started and those that moved nothing, and says whether
//! one is running and whether an undecided quorum is held, so a stall shows where it is.
//!
//! # What verifying costs (S9, D31)
//!
//! The engine feeds its [`Meter`] where signatures are verified: the pipeline's checks of
//! consensus messages (`vote`), a judged block's parent certificate (`certificate`), and every
//! ledger check of a block, the judgement's and the apply's alike (`witness`); and, on each
//! commit, the block itself. The driver adds the gossip it receives and publishes
//! ([`Engine::meter_mut`]).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

use hux_consensus::{
    Checked, Core, CoreError, Ignored, Input, Output, Pipeline, Refusal as PipelineRefusal, Step,
    Timeout, Tip, ValidatorSet, VoteRequest, verify_qc,
};
use hux_network::{node::Propagation, peer::PeerId, peers::Offence, sync::committed_response};
use hux_signer::{SignerError, Slot, VoteSigner};
use hux_state::{
    StoreError,
    authority::Authority,
    builder,
    ledger::{BlockError, GenesisConfig, InvalidBlock, Ledger, Proposal},
    logic::bond_validator,
    params::LedgerParams,
    stf::{InvalidTx, StfError},
    store::{StateStore, memory::MemoryStore},
};
use hux_types::{
    codec::Codec,
    consensus::{
        Block, BlockHeader, BlockId, BlockRequest, BlockResponse, CausalRegression, CausalStamp,
        CommittedBlock, ConsensusMessage, Evidence, ProposalEnvelope, QuorumCertificate, Resource,
        TxId, ValidatorId, Vote, VotePhase,
    },
};

use crate::{
    authority::SetAuthority,
    mempool::{Caps, Mempool, Refusal as MempoolRefusal},
    metrics::{Meter, Site, Verifications},
    store::{ConsensusStore, ConsensusStoreError, InvalidProposal},
};

/// Checked messages held for the next height at most. Beyond it a message is dropped: its
/// author re-broadcasts it (D26), so dropping costs time, never safety.
pub const MAX_BUFFERED: usize = 4096;

/// How long the engine waits to ask the signer again when it did not answer (G7 · S7, D18): a
/// height start, a vote or a proposal. Long enough not to spin against a restarting signer,
/// short against a round.
pub const SIGNER_RETRY: Duration = Duration::from_millis(250);

/// The engine's clock, given with every event: never read by the engine itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Now {
    /// Monotonic time since an origin the driver chooses: what timers run on.
    pub mono: Duration,
    /// Wall-clock milliseconds since the Unix epoch: what a proposed header's advisory time and
    /// HLC are taken from (D8). Never compared against anyone else's.
    pub wall_ms: u64,
}

/// Timeout durations: node configuration, never consensus (D9, D14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// `timeoutPropose` at round 0.
    pub propose: Duration,
    /// Added to `timeoutPropose` per round.
    pub propose_delta: Duration,
    /// `timeoutPrevote` and `timeoutPrecommit` at round 0.
    pub vote: Duration,
    /// Added to them per round.
    pub vote_delta: Duration,
    /// Between a decision and the next height's start (D14).
    pub commit: Duration,
    /// Between re-broadcasts of the validator's own messages (D26).
    pub rebroadcast: Duration,
    /// Between two catch-ups started by the engine (D26).
    pub catch_up: Duration,
    /// How long one catch-up request waits for its answer (D36): what a peer that never
    /// answers costs a node behind, which votes on nothing while it syncs (D11).
    pub catch_up_request: Duration,
    /// How long one body fetch waits for its answers (D39): a block is not fetched again while
    /// a fetch for it may still be running.
    pub fetch_request: Duration,
}

impl Timeouts {
    /// The devnet's (D9, D14, D26, D36, D39): propose 1 s + 0.5 s per round, prevote and
    /// precommit 0.5 s + 0.25 s per round, 1 s between heights, re-broadcast every 2 s, a
    /// catch-up at most every second, and 10 s for one catch-up request or body fetch: a full
    /// batch or body, at most `MAX_BLOCK_RESPONSE_LEN`, is about 7 s at 20 Mbit/s.
    pub const DEVNET: Timeouts = Timeouts {
        propose: Duration::from_millis(1_000),
        propose_delta: Duration::from_millis(500),
        vote: Duration::from_millis(500),
        vote_delta: Duration::from_millis(250),
        commit: Duration::from_millis(1_000),
        rebroadcast: Duration::from_millis(2_000),
        catch_up: Duration::from_millis(1_000),
        catch_up_request: Duration::from_secs(10),
        fetch_request: Duration::from_secs(10),
    };

    /// How long a timeout for `step` at `round` runs.
    pub fn duration(&self, step: Step, round: u32) -> Duration {
        let (base, delta) = match step {
            Step::Propose => (self.propose, self.propose_delta),
            Step::Prevote | Step::Precommit => (self.vote, self.vote_delta),
        };
        base.saturating_add(delta.saturating_mul(round))
    }
}

/// What an engine is started with, besides its stores and signer.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// The validator set, from the chain spec.
    pub set: Arc<ValidatorSet>,
    /// This validator.
    pub me: ValidatorId,
    /// The chain's genesis; its `chain_spec` must be the set's spec id.
    pub genesis: GenesisConfig,
    /// The ledger's parameters, which the mempool shares.
    pub params: LedgerParams,
    pub timeouts: Timeouts,
    /// The mempool's caps (D12).
    pub caps: Caps,
}

/// What the engine asks its driver to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Publish this canonical `ConsensusMessage` on the consensus topic.
    PublishConsensus(Vec<u8>),
    /// Publish this canonical transaction on the mempool topic.
    PublishTransaction(Vec<u8>),
    /// Fetch `block`'s body with `GetBlock`, asking every peer in `from` at once, each for at
    /// most [`Timeouts::fetch_request`], and hand the first body that matches the id to
    /// [`Engine::on_block`], or `None` once every peer has answered without one or timed out
    /// (D39).
    Fetch { block: BlockId, from: Vec<PeerId> },
    /// Catch up with `peer` (S5's catch-up), applying each block through
    /// [`Engine::apply_committed`], then call [`Engine::caught_up`].
    CatchUp { peer: PeerId },
    /// Score this offence against `peer`.
    Penalize { peer: PeerId, offence: Offence },
}

/// A message of this validator's that the signer did not answer (D18), asked for again every
/// [`SIGNER_RETRY`] while it is still current.
#[derive(Clone, Debug)]
enum Unsent {
    /// The genesis `Commit` vote (D26): current while the tip is genesis.
    Genesis,
    /// A vote or proposal the core asked for: current while the core is at its height and round.
    /// Boxed: a proposal may carry a proof-of-lock certificate.
    Core(Box<Output>),
}

/// What the signer made of a request: a vote, a refusal, or no answer (D18).
enum Asked {
    Signed(Vote),
    Refused,
    Unanswered,
}

/// One phase's votes held at a round, as `(voter's index in the set, block)`: [`Status::voters`].
pub type RoundVotes = Vec<(usize, BlockId)>;

/// What the engine reports about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// The ledger's tip.
    pub tip: Tip,
    /// The tip's state root.
    pub state_root: [u8; 32],
    /// The current height's round, `None` between heights.
    pub round: Option<u32>,
    /// Whether the tip's `Commit` certificate is held (a block can be built on it).
    pub certified: bool,
    /// Transactions in the mempool.
    pub mempool: usize,
    /// Evidence kept: at most [`hux_consensus::EVIDENCE_CAP`] pieces against any one validator.
    pub evidence: usize,
    /// Invalid proposals recorded (D34).
    pub invalid_proposals: usize,
    /// Slashes this node built and admitted to its mempool since it opened (G7 · S4).
    pub slashes: usize,
    /// Consensus messages the pipeline refused, duplicates and window misses included.
    pub refused: u64,
    /// The same refusals by kind ([`refusal_kind`]'s names): what G6-T4 counts.
    pub refused_by: BTreeMap<&'static str, u64>,
    /// Votes the signer did not sign when asked (a refusal, a missing key).
    pub unsigned: u64,
    /// Requests the signer did not answer: unreachable, restarting or too slow (G7 · S7, D18),
    /// a request asked again counted again. Each delayed a vote, a proposal or a height start,
    /// or skipped a re-broadcast; never the node.
    pub signer_unreachable: u64,
    /// The last proposal this validator signed while running: `(height, round, block)`.
    pub proposed: Option<(u64, u32, BlockId)>,
    /// Whether a catch-up is running: the engine processes nothing else meanwhile (D11).
    pub catching_up: bool,
    /// Catch-ups started (D26, D29, D37).
    pub catch_ups: u64,
    /// Catch-ups that ended without moving the tip: the peer had nothing above it, did not
    /// answer in time, or was out of reach.
    pub catch_ups_empty: u64,
    /// Whether a quorum of `Commit` votes for a block at the current height is held without a
    /// decision (D37).
    pub undecided_quorum: bool,
    /// The core's step in its round, `None` between heights.
    pub step: Option<Step>,
    /// At the current round: distinct prevoters and precommitters held, and whether the
    /// leader's proposal is held. A round that does not end shows which is short.
    pub held: (usize, usize, bool),
    /// Timeouts scheduled and not yet fired: none, with a phase short of `2f + 1`, means the
    /// node waits on votes only.
    pub timeouts_pending: usize,
    /// Those timeouts as `(step, round, ms)`, `ms` from the last [`Engine::tick`] to the
    /// deadline: one long overdue means the engine is not being ticked.
    pub timers: Vec<(Step, u32, i64)>,
    /// At the current round, the prevotes and precommits held, as `(voter's index in the set,
    /// block)`: a phase short of `2f + 1` shows whose vote it lacks.
    pub voters: (RoundVotes, RoundVotes),
    /// The core's lock and valid value (Algorithm 1's `lockedRound/Value`, `validRound/Value`).
    pub lock: Option<(u32, BlockId)>,
    pub valid: Option<(u32, BlockId)>,
    /// This node's own prevote and precommit at the current round, if asked.
    pub own: (Option<BlockId>, Option<BlockId>),
    /// The current round's proposal and the ledger's verdict on it.
    pub proposal_verdict: Option<(BlockId, Option<bool>)>,
    /// Bodies asked for and not yet held.
    pub awaiting: usize,
}

/// Why the engine stopped. Each is a fault of this node, not of a peer: a store or signer
/// failure, or stores that disagree with each other or with the chain.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("this validator is not in the set")]
    NotMember,
    #[error("the genesis config commits another chain spec than the validator set's")]
    WrongChainSpec,
    #[error("the ledger holds another chain's genesis")]
    WrongGenesis,
    #[error("the ledger: {0}")]
    Ledger(#[from] StoreError),
    #[error("a block: {0}")]
    Block(#[from] BlockError),
    #[error("the consensus store: {0}")]
    Store(#[from] ConsensusStoreError),
    #[error("the signer: {0}")]
    Signer(SignerError),
    #[error("the core: {0}")]
    Core(#[from] CoreError),
    #[error("the stores disagree: {0}")]
    Inconsistent(String),
}

/// Why a committed block from a catch-up was not applied.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// The block is not the next one, or the ledger refuses it: the peer's fault.
    #[error("the ledger refuses the block: {0}")]
    Refused(String),
    /// This node failed. The engine is no longer usable ([`Engine::fault`]).
    #[error("the node failed: {0}")]
    Fault(String),
}

/// Where a proposed body can be fetched from: the peers that relayed its envelope, the
/// builder's registered transport peer, and those of validators whose vote named it (D39).
#[derive(Debug, Default)]
struct Sources {
    peers: Vec<PeerId>,
    /// Peers that handed over a bad copy of this block, never asked for it again (G7 D31).
    bad: BTreeSet<PeerId>,
}

impl Sources {
    fn add(&mut self, peer: PeerId) {
        if !self.peers.contains(&peer) && !self.bad.contains(&peer) {
            self.peers.push(peer);
        }
    }

    fn drop_bad(&mut self, peer: PeerId) {
        self.peers.retain(|p| *p != peer);
        self.bad.insert(peer);
    }
}

/// What the engine makes of a copy of a block (G7 · S14, D31).
enum Judgement {
    Valid,
    /// The block is invalid, in every copy, and why.
    Invalid(String),
    /// Something the block's id does not cover is wrong: this copy is bad, and the block may be
    /// valid.
    BadCopy,
}

/// A validator's engine. See the module documentation.
pub struct Engine<S: StateStore, V: VoteSigner> {
    set: Arc<ValidatorSet>,
    me: ValidatorId,
    timeouts: Timeouts,
    ledger: Ledger<S>,
    signer: V,
    store: ConsensusStore,
    mempool: Mempool,
    pipeline: Pipeline,
    /// The ledger's tip.
    tip: BlockHeader,
    /// The tip's `Commit` certificate, once held.
    tip_commit: Option<QuorumCertificate>,
    /// `Commit` votes for the tip at its height, by round and voter, while its certificate is not
    /// held.
    tip_votes: BTreeMap<u32, BTreeMap<ValidatorId, Vote>>,
    /// The current height's core; `None` between a decision and the next height's start.
    core: Option<Core>,
    /// When the next height's core starts, while waiting `timeout_commit`.
    start_at: Option<Duration>,
    /// A round whose value the core asked for before the tip's certificate was held.
    value_wanted: Option<u32>,
    /// Bodies held for the current height: built, fetched or restored.
    candidates: BTreeMap<BlockId, Block>,
    /// Where to fetch the current height's bodies from, learnt from envelopes.
    sources: BTreeMap<BlockId, Sources>,
    /// The first `PrePrepare` and header seen for each block proposed at the current height:
    /// what an invalid proposal's record is made of (D34). Kept beside `sources`, and as many.
    proposals: BTreeMap<BlockId, (Vote, BlockHeader)>,
    /// Blocks the core asked to validate whose bodies are not held yet.
    awaiting: BTreeSet<BlockId>,
    /// Fetches that may still be running, by block, with when each started (D39).
    fetching: BTreeMap<BlockId, Duration>,
    /// When [`Self::tick`] last ran, for [`Status::timers`].
    last_tick: Duration,
    /// Checked messages for a height the core has not started, with who delivered them.
    buffered: Vec<(Option<PeerId>, Checked)>,
    /// Validators whose verified messages were for a height above this node's, and the peer that
    /// delivered the last of each.
    ahead: BTreeMap<ValidatorId, PeerId>,
    /// The voters of `Commit` votes for a block at the current height, by round and block, this
    /// node's own included: a quorum means the block is decided (D37).
    commit_votes: BTreeMap<(u32, BlockId), BTreeSet<ValidatorId>>,
    /// When a quorum in `commit_votes` first formed without the core deciding (D37).
    decided_at: Option<Duration>,
    /// Scheduled timeouts by deadline, with a sequence number to keep equal deadlines apart.
    timers: BTreeMap<(Duration, u64), Timeout>,
    seq: u64,
    next_rebroadcast: Duration,
    catching_up: bool,
    /// When the last catch-up ended, or started if it is running; the next waits a `catch_up`
    /// interval from it (D29, D37).
    last_catch_up: Option<Duration>,
    /// The tip's height when the running catch-up started, to tell whether it moved anything.
    catch_up_from: u64,
    catch_ups: u64,
    catch_ups_empty: u64,
    /// How many catch-ups the retry has asked for since the tip last moved: which peer is next.
    catch_up_turn: usize,
    effects: Vec<Effect>,
    refused: u64,
    refused_by: BTreeMap<&'static str, u64>,
    unsigned: u64,
    signer_unreachable: u64,
    /// Own messages the signer did not answer, to ask for again at `retry_at` (D18).
    unsent: Vec<Unsent>,
    retry_at: Option<Duration>,
    proposed: Option<(u64, u32, BlockId)>,
    evidence: usize,
    invalid_proposals: usize,
    /// Each validator's bond, from the genesis allocations: what a slash consumes (G7 · S4).
    bonds: BTreeMap<ValidatorId, Resource>,
    slashes: usize,
    /// Set when the engine failed inside a call that cannot return the error (a catch-up's
    /// apply); the driver checks it and stops.
    fault: Option<String>,
    /// What verifying costs, per height (S9, D31).
    meter: Meter,
}

impl<S: StateStore, V: VoteSigner> std::fmt::Debug for Engine<S, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("me", &self.me)
            .field("tip", &self.tip.height)
            .field("round", &self.core.as_ref().map(Core::round))
            .finish_non_exhaustive()
    }
}

impl<S: StateStore, V: VoteSigner> Engine<S, V> {
    /// Opens the engine over its stores and signer, recovers, and starts the height after the
    /// tip. The first effects are waiting in [`Self::take_effects`].
    ///
    /// Recovery (D26): an empty ledger is given the configured genesis; a ledger holding another
    /// genesis is refused. A decision kept one height above the ledger's tip (a crash between
    /// the two writes) is applied first. The tip's certificate is taken from the consensus
    /// store when it names the tip, after checking it against the set.
    pub fn open(
        config: EngineConfig,
        mut ledger: Ledger<S>,
        signer: V,
        store: ConsensusStore,
        now: Now,
    ) -> Result<Self, EngineError> {
        let EngineConfig {
            set,
            me,
            genesis,
            params,
            timeouts,
            caps,
        } = config;
        if !set.contains(&me) {
            return Err(EngineError::NotMember);
        }
        if genesis.chain_spec != Some(set.spec_id()) {
            return Err(EngineError::WrongChainSpec);
        }
        // The chain's authority: the ledger judges slashes, and a genesis with bonds, under it.
        let authority: Arc<dyn Authority> = Arc::new(SetAuthority::new(set.clone()));
        ledger.set_authority(authority.clone());
        let mut reference = Ledger::open(MemoryStore::new(), params);
        reference.set_authority(authority);
        let (expected, _) = reference.genesis(&genesis)?;
        let bonds = genesis
            .allocations
            .iter()
            .filter_map(|resource| bond_validator(resource).map(|v| (v, resource.clone())))
            .collect();
        match ledger.store().block(0)? {
            None if ledger.tip()?.is_none() => {
                ledger.init_genesis(&genesis)?;
            }
            Some(stored) if stored.id() == expected.id() => {}
            _ => return Err(EngineError::WrongGenesis),
        }
        let mut tip = ledger
            .tip()?
            .ok_or_else(|| EngineError::Inconsistent("no tip after genesis".into()))?;
        let mut meter = Meter::new(tip.height + 1);

        let mut tip_commit = None;
        if let Some(decided) = store.tip()? {
            let height = decided.block.header.height;
            if height == tip.height + 1 {
                // Decided, written, and not yet applied when the node stopped.
                let workers = ledger.workers();
                let (applied, validation) = ledger.apply_block_on(&decided.block, workers);
                meter.checked(decided.block.id(), &validation);
                let burned = applied.map_err(|e| {
                    EngineError::Inconsistent(format!(
                        "the decided block {height} does not apply: {e}"
                    ))
                })?;
                meter.committed(&decided.block, false, burned);
                tip = decided.block.header.clone();
            }
            if decided.block.id() == tip.id() {
                let verified = verify_qc(&set, decided.commit.clone(), VotePhase::Commit)
                    .map_err(|e| EngineError::Inconsistent(format!("the kept certificate: {e}")))?;
                if verified.block_id() != tip.id() || verified.qc().height != tip.height {
                    return Err(EngineError::Inconsistent(
                        "the kept certificate is for another block".into(),
                    ));
                }
                tip_commit = Some(decided.commit);
            } else if height > tip.height {
                return Err(EngineError::Inconsistent(format!(
                    "a decision at height {height} above the ledger's tip {}",
                    tip.height
                )));
            }
            // Below the tip: the ledger moved on without it (a lost store); the certificate is
            // assembled again.
        }
        // The state the node starts on, sized once: the first sample of its growth (S9, D20).
        meter.sized(ledger.store().sizes()?);

        let mut engine = Engine {
            pipeline: Pipeline::new(set.clone()),
            mempool: Mempool::new(caps),
            set,
            me,
            timeouts,
            ledger,
            signer,
            store,
            tip,
            tip_commit,
            tip_votes: BTreeMap::new(),
            core: None,
            start_at: None,
            value_wanted: None,
            candidates: BTreeMap::new(),
            sources: BTreeMap::new(),
            proposals: BTreeMap::new(),
            awaiting: BTreeSet::new(),
            fetching: BTreeMap::new(),
            last_tick: now.mono,
            buffered: Vec::new(),
            ahead: BTreeMap::new(),
            commit_votes: BTreeMap::new(),
            decided_at: None,
            timers: BTreeMap::new(),
            seq: 0,
            next_rebroadcast: now.mono + timeouts.rebroadcast,
            catching_up: false,
            last_catch_up: None,
            catch_up_from: 0,
            catch_ups: 0,
            catch_ups_empty: 0,
            catch_up_turn: 0,
            effects: Vec::new(),
            refused: 0,
            refused_by: BTreeMap::new(),
            proposed: None,
            unsigned: 0,
            signer_unreachable: 0,
            unsent: Vec::new(),
            retry_at: None,
            evidence: 0,
            invalid_proposals: 0,
            bonds,
            slashes: 0,
            fault: None,
            meter,
        };
        let kept = engine.store.evidence()?;
        engine.evidence = kept.len();
        for evidence in &kept {
            // Counted against its offender's cap. A store from before the cap may hold more: all
            // of it stays, and no more is taken (G7 D32).
            engine.pipeline.hold_evidence(evidence);
            engine.slash(evidence)?;
        }
        engine.invalid_proposals = engine.store.invalid_proposals()?.len();
        if engine.tip_commit.is_none() && engine.tip.height == 0 {
            engine.sign_genesis(now)?;
        }
        engine.start_height(now)?;
        Ok(engine)
    }

    /// What verifying has cost, per height (S9, D31).
    pub fn meter(&self) -> &Meter {
        &self.meter
    }

    /// The meter, for the driver to add the gossip it receives and publishes.
    pub fn meter_mut(&mut self) -> &mut Meter {
        &mut self.meter
    }

    /// The effects produced since the last call, in order.
    pub fn take_effects(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.effects)
    }

    /// The height the engine is deciding: the tip's next.
    pub fn height(&self) -> u64 {
        self.tip.height + 1
    }

    /// The ledger's tip, as catch-up starts from it.
    pub fn tip(&self) -> Tip {
        Tip {
            height: self.tip.height,
            id: self.tip.id(),
        }
    }

    /// This validator.
    pub fn me(&self) -> ValidatorId {
        self.me
    }

    /// The validator set.
    pub fn set(&self) -> &Arc<ValidatorSet> {
        &self.set
    }

    /// The ledger, read-only.
    pub fn ledger(&self) -> &Ledger<S> {
        &self.ledger
    }

    /// The `Commit` certificate of the tip, once the engine holds one: kept from the decision,
    /// or assembled again after a restart from the `Commit` votes it hears. What a certified
    /// snapshot of the ledger carries (G7 · S10, D21).
    pub fn tip_commit(&self) -> Option<&QuorumCertificate> {
        self.tip_commit.as_ref()
    }

    /// The mempool, read-only.
    pub fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    /// The engine's timeouts, as configured.
    pub fn timeouts(&self) -> Timeouts {
        self.timeouts
    }

    /// How many proposed blocks of the current height this node remembers the proposal of, or
    /// where to fetch: those its core keeps, so at most two for each round reached and two for
    /// each voter's one round above (G7 D32). For diagnosis, and for the test of that bound.
    pub fn known_proposals(&self) -> usize {
        self.proposals.len().max(self.sources.len())
    }

    /// The evidence kept, in slot order.
    pub fn evidence(&self) -> Result<Vec<Evidence>, EngineError> {
        Ok(self.store.evidence()?)
    }

    /// The invalid proposals recorded, in slot order (D34).
    pub fn invalid_proposals(&self) -> Result<Vec<InvalidProposal>, EngineError> {
        Ok(self.store.invalid_proposals()?)
    }

    /// A failure inside [`Self::apply_committed`], which cannot stop the catch-up loop itself.
    pub fn fault(&self) -> Option<&str> {
        self.fault.as_deref()
    }

    /// What the engine reports about itself.
    pub fn status(&self) -> Status {
        Status {
            tip: self.tip(),
            state_root: self.tip.state_root,
            round: self.core.as_ref().map(Core::round),
            certified: self.tip_commit.is_some(),
            mempool: self.mempool.len(),
            evidence: self.evidence,
            invalid_proposals: self.invalid_proposals,
            slashes: self.slashes,
            refused: self.refused,
            refused_by: self.refused_by.clone(),
            unsigned: self.unsigned,
            signer_unreachable: self.signer_unreachable,
            proposed: self.proposed,
            catching_up: self.catching_up,
            catch_ups: self.catch_ups,
            catch_ups_empty: self.catch_ups_empty,
            undecided_quorum: self.decided_at.is_some(),
            step: self.core.as_ref().map(Core::step),
            held: self
                .core
                .as_ref()
                .map_or((0, 0, false), |core| core.held(core.round())),
            timeouts_pending: self.timers.len(),
            timers: self
                .timers
                .iter()
                .map(|((deadline, _), timeout)| {
                    let ms = |d: Duration| i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
                    (
                        timeout.step,
                        timeout.round,
                        ms(*deadline) - ms(self.last_tick),
                    )
                })
                .collect(),
            voters: self.core.as_ref().map_or_else(Default::default, |core| {
                let index = |voters: Vec<(ValidatorId, BlockId)>| {
                    voters
                        .into_iter()
                        .map(|(voter, block)| {
                            let at = self.set.ids().iter().position(|id| *id == voter);
                            (at.unwrap_or(usize::MAX), block)
                        })
                        .collect()
                };
                (
                    index(core.voters(core.round(), VotePhase::Prepare)),
                    index(core.voters(core.round(), VotePhase::Commit)),
                )
            }),
            lock: self.core.as_ref().and_then(Core::lock),
            valid: self.core.as_ref().and_then(Core::valid),
            own: self.core.as_ref().map_or((None, None), |core| {
                (
                    core.own_vote(core.round(), VotePhase::Prepare),
                    core.own_vote(core.round(), VotePhase::Commit),
                )
            }),
            proposal_verdict: self
                .core
                .as_ref()
                .and_then(|core| core.proposal_verdict(core.round())),
            awaiting: self.awaiting.len(),
        }
    }

    /// Takes the signer, store and ledger back, for a restart in tests.
    pub fn into_parts(self) -> (Ledger<S>, V, ConsensusStore) {
        (self.ledger, self.signer, self.store)
    }

    // ─── Events ──────────────────────────────────────────────────────────────────────────────

    /// The earliest instant at which [`Self::tick`] has something to do.
    pub fn next_deadline(&self) -> Duration {
        let mut next = self.next_rebroadcast;
        if let Some(((deadline, _), _)) = self.timers.first_key_value() {
            next = next.min(*deadline);
        }
        if let Some(start) = self.start_at {
            next = next.min(start);
        }
        if let Some(retry) = self.retry_at {
            next = next.min(retry);
        }
        if let Some(retry) = self.catch_up_retry_at() {
            next = next.min(retry);
        }
        next
    }

    /// Lets time pass: fires every timeout that is due, starts the next height when
    /// `timeout_commit` has passed, and re-broadcasts when its interval has.
    pub fn tick(&mut self, now: Now) -> Result<(), EngineError> {
        self.last_tick = now.mono;
        while let Some(entry) = self.timers.first_entry() {
            if entry.key().0 > now.mono {
                break;
            }
            let timeout = entry.remove();
            if let Some(core) = &mut self.core
                && let Ok(outputs) = core.handle(Input::Timeout(timeout))
            {
                self.run(now, outputs)?;
            }
        }
        if self.start_at.is_some_and(|start| start <= now.mono) {
            self.start_height(now)?;
        }
        if self.retry_at.is_some_and(|retry| retry <= now.mono) {
            self.send_unsent(now)?;
        }
        if self.next_rebroadcast <= now.mono {
            self.rebroadcast(now)?;
            self.next_rebroadcast = now.mono + self.timeouts.rebroadcast;
        }
        if self
            .catch_up_retry_at()
            .is_some_and(|retry| retry <= now.mono)
        {
            let peers = self.catch_up_peers();
            if peers.is_empty() {
                // No one to ask (not reachable while a validator is ahead): wait an interval, so
                // the deadline does not stay in the past.
                self.last_catch_up = Some(now.mono);
            } else {
                let peer = peers[self.catch_up_turn % peers.len()];
                self.catch_up_turn += 1;
                self.want_catch_up(now, peer);
            }
        }
        Ok(())
    }

    /// A consensus message from gossip: `bytes` is the gossip payload, `author` the peer whose
    /// envelope signature carried it, `relay` the peer that delivered it. Returns whether the
    /// network should forward it (D40): a message the pipeline lets through is forwarded; a copy
    /// it has seen is forwarded only when its envelope's author is the validator that signed
    /// it, re-broadcasting it for peers that missed it (D26), never when someone else re-sends
    /// it; anything else refused is withheld.
    pub fn on_consensus(
        &mut self,
        now: Now,
        author: PeerId,
        relay: PeerId,
        bytes: &[u8],
    ) -> Result<Propagation, EngineError> {
        match self.check(bytes) {
            Ok(checked) => {
                self.accept(now, Some(relay), checked)?;
                Ok(Propagation::Forward)
            }
            Err(refusal) => {
                self.refused += 1;
                *self.refused_by.entry(refusal_kind(&refusal)).or_default() += 1;
                match refusal {
                    PipelineRefusal::Duplicate if self.sent_by_signer(author, bytes) => {
                        return Ok(Propagation::Forward);
                    }
                    PipelineRefusal::Duplicate => {}
                    PipelineRefusal::OutsideWindow { .. } => {}
                    PipelineRefusal::EnoughEvidence { .. } => {}
                    PipelineRefusal::Ahead { voter, .. } => self.saw_ahead(now, voter, relay),
                    PipelineRefusal::Undecodable(_) => self.penalize(author, Offence::Malformed),
                    _ => self.penalize(author, Offence::InvalidSignature),
                }
                Ok(Propagation::Withhold)
            }
        }
    }

    /// Whether `author`, the peer whose envelope carried `bytes`, is the registered transport
    /// peer of the validator that signed the vote or proposal in it: its own re-broadcast, not
    /// a copy someone else re-sends (D40). Evidence names two signers and is anyone's to relay,
    /// so a copy of it is never anyone's own.
    fn sent_by_signer(&self, author: PeerId, bytes: &[u8]) -> bool {
        let signer = match ConsensusMessage::decode(bytes) {
            Ok(ConsensusMessage::Vote(vote)) => vote.voter,
            Ok(ConsensusMessage::Proposal(envelope)) => envelope.pre_prepare().voter,
            _ => return false,
        };
        self.set
            .registration(&signer)
            .is_some_and(|r| r.terms().transport == author.id)
    }

    /// A transaction from gossip (G7 D23): `bytes` is the gossip payload, `author` the peer
    /// whose envelope signature carried it. Returns whether the network should forward it: only
    /// a transaction the pool admits now. Anything refused is withheld, and its author penalised
    /// only when the refusal is its own fault whatever the tip ([`transaction_offence`]); a
    /// refusal is otherwise the mempool's answer, not a fault, and costs no one.
    pub fn on_transaction(&mut self, author: PeerId, bytes: &[u8]) -> Propagation {
        match self.mempool.admit(&self.ledger, bytes) {
            Ok(_) => Propagation::Forward,
            Err(refusal) => {
                if let Some(offence) = transaction_offence(&refusal) {
                    self.penalize(author, offence);
                }
                Propagation::Withhold
            }
        }
    }

    /// A transaction submitted to this node: admitted, then published.
    pub fn submit(&mut self, bytes: Vec<u8>) -> Result<TxId, MempoolRefusal> {
        let id = self.mempool.admit(&self.ledger, &bytes)?;
        self.effects.push(Effect::PublishTransaction(bytes));
        Ok(id)
    }

    /// The answer to a `GetBlock` asked by [`Effect::Fetch`]: `block` from `from`, `None` if
    /// every peer asked answered without one or timed out. Either way the fetch has ended, so
    /// the block may be fetched again at the next re-broadcast (D39).
    pub fn on_block(
        &mut self,
        now: Now,
        from: Option<PeerId>,
        id: BlockId,
        block: Option<Block>,
    ) -> Result<(), EngineError> {
        self.fetching.remove(&id);
        let Some(block) = block else {
            return Ok(());
        };
        if !self.awaiting.contains(&id) {
            return Ok(());
        }
        if block.id() != id || block.compute_tx_root() != block.header.tx_root {
            self.bad_copy(now, from, id);
            return Ok(());
        }
        match self.take_body(now, from, block)? {
            Some(verdict) => self.feed(now, verdict),
            None => Ok(()),
        }
    }

    /// Judges `block`, a body whose id and `tx_root` are its header's, and keeps it: the verdict
    /// for the core. None for a bad copy, which is not kept, so this node never hands it on; the
    /// block is asked of the other sources.
    fn take_body(
        &mut self,
        now: Now,
        from: Option<PeerId>,
        block: Block,
    ) -> Result<Option<Input>, EngineError> {
        let block_id = block.id();
        let valid = match self.assess(&block)? {
            Judgement::Valid => true,
            Judgement::Invalid(reason) => {
                self.record_invalid(block_id, reason)?;
                false
            }
            Judgement::BadCopy => {
                self.bad_copy(now, from, block_id);
                return Ok(None);
            }
        };
        self.awaiting.remove(&block_id);
        self.candidates.insert(block_id, block);
        Ok(Some(Input::Verdict { block_id, valid }))
    }

    /// A copy of `id` that is not the block its leader could have built: its sender, if it has
    /// one, is penalised and not asked for this block again, and the other sources are asked at
    /// once rather than at the next re-broadcast, since a round waits for the body. Each sender
    /// can do this once for a block, so it cannot hold the body back for good.
    ///
    /// Safe to penalise: an honest node hands over only copies it has judged, here, and every
    /// node judges a copy the same.
    fn bad_copy(&mut self, now: Now, from: Option<PeerId>, id: BlockId) {
        self.candidates.remove(&id);
        self.awaiting.insert(id);
        if let Some(peer) = from {
            self.penalize(peer, Offence::BadBlockResponse);
            self.sources.entry(id).or_default().drop_bad(peer);
        }
        self.fetch(now, id);
    }

    /// The answer to a peer's block request.
    pub fn answer(&self, request: &BlockRequest) -> BlockResponse {
        match *request {
            BlockRequest::GetBlock(id) => {
                let block = self.candidates.get(&id).cloned().or_else(|| {
                    // The tip is still asked for by a peer finishing its height.
                    let tip = self.ledger.store().block(self.tip.height).ok().flatten()?;
                    (tip.id() == id).then_some(tip)
                });
                BlockResponse::Block(block.map(Box::new))
            }
            BlockRequest::GetCommitted { from, max } => {
                committed_response(from, max, |height| self.committed_at(height))
            }
        }
    }

    /// The committed block at `height` with a `Commit` certificate for it: the next block's
    /// parent certificate below the tip, the kept certificate at it.
    fn committed_at(&self, height: u64) -> Option<CommittedBlock> {
        if height == 0 || height > self.tip.height {
            return None;
        }
        let block = self.ledger.store().block(height).ok().flatten()?;
        let commit = if height == self.tip.height {
            self.tip_commit.clone()?
        } else {
            self.ledger.store().block(height + 1).ok().flatten()?.qc?
        };
        Some(CommittedBlock { block, commit })
    }

    /// Applies one committed block of a catch-up batch, which `check_batch` has checked against
    /// the set: written as the tip, then applied by the ledger, after the ledger has checked it.
    pub fn apply_committed(&mut self, entry: &CommittedBlock) -> Result<(), ApplyError> {
        if entry.block.header.height != self.tip.height + 1 {
            return Err(ApplyError::Refused(format!(
                "height {}, not the next",
                entry.block.header.height
            )));
        }
        let (checked, validation) = self
            .ledger
            .check_block_on(&entry.block, self.ledger.workers());
        self.meter.checked(entry.block.id(), &validation);
        match checked {
            Ok(_) => {}
            Err(BlockError::Invalid(why)) => return Err(ApplyError::Refused(why.to_string())),
            Err(BlockError::Store(e)) => return Err(self.fail(e.to_string())),
        }
        self.commit(entry.clone(), false)
            .map_err(|e| self.fail(e.to_string()))
    }

    /// Records a fault from a call that cannot return an [`EngineError`].
    fn fail(&mut self, why: String) -> ApplyError {
        self.fault = Some(why.clone());
        ApplyError::Fault(why)
    }

    /// A catch-up the engine asked for has ended. If it moved the tip, the height after the new
    /// tip starts at once.
    pub fn caught_up(&mut self, now: Now) -> Result<(), EngineError> {
        self.catching_up = false;
        // The next catch-up rests a whole interval from here, however long this one took (D37).
        self.last_catch_up = Some(now.mono);
        if self.tip.height == self.catch_up_from {
            self.catch_ups_empty += 1;
        }
        if let Some(why) = &self.fault {
            return Err(EngineError::Inconsistent(why.clone()));
        }
        let behind = self
            .core
            .as_ref()
            .is_none_or(|core| core.height() != self.height());
        if behind {
            self.start_height(now)?;
        }
        Ok(())
    }

    // ─── Heights ─────────────────────────────────────────────────────────────────────────────

    /// Starts the core for the height after the tip, re-delivers own kept proposals there, and
    /// replays what was buffered for it.
    ///
    /// If the signer does not answer for what it signed here, the height waits (see the module
    /// documentation): no core runs, messages for it are buffered, and it is tried again
    /// [`SIGNER_RETRY`] later.
    fn start_height(&mut self, now: Now) -> Result<(), EngineError> {
        let height = self.height();
        self.value_wanted = None;
        let signed = match self.signer.signed_at(height) {
            Ok(signed) => signed,
            Err(SignerError::Unavailable(_)) => {
                self.signer_unreachable += 1;
                // No core runs here: every path to a height start has just committed (which
                // clears the core) or never had one. Cleared again all the same, so a deferral
                // can never leave another height's core taking this height's messages.
                self.core = None;
                self.start_at = Some(now.mono + SIGNER_RETRY);
                return Ok(());
            }
            Err(error) => return Err(EngineError::Signer(error)),
        };
        self.start_at = None;
        // The valid value kept before a crash, with its body, so this validator can re-propose the
        // block it may be locked on (G7 D29).
        let valid = self.store.valid(height)?.map(|(block, proof)| {
            self.candidates.insert(proof.block_id, block);
            proof
        });
        let (core, outputs) = Core::new(self.set.clone(), self.me, height, signed, valid)?;
        self.core = Some(core);
        self.run(now, outputs)?;

        for envelope in self.store.proposals(height)? {
            let id = envelope.pre_prepare().block_id;
            if !self.candidates.contains_key(&id)
                && let Some(block) = self.store.own_block(height, id)?
            {
                self.candidates.insert(id, block);
            }
            let bytes = ConsensusMessage::Proposal(envelope).encode();
            self.effects.push(Effect::PublishConsensus(bytes.clone()));
            self.deliver_own(now, &bytes)?;
        }

        for (relay, checked) in std::mem::take(&mut self.buffered) {
            self.accept(now, relay, checked)?;
        }
        Ok(())
    }

    /// Signs the genesis `Commit` vote and delivers it, at a validator's first start (D26).
    fn sign_genesis(&mut self, now: Now) -> Result<(), EngineError> {
        let request = VoteRequest {
            height: 0,
            round: 0,
            phase: VotePhase::Commit,
            block_id: self.tip.id(),
        };
        match self.sign(&request)? {
            Asked::Signed(vote) => {
                let bytes = ConsensusMessage::Vote(vote).encode();
                self.effects.push(Effect::PublishConsensus(bytes.clone()));
                self.deliver_own(now, &bytes)?;
            }
            Asked::Unanswered => self.keep_unsent(now, Unsent::Genesis),
            Asked::Refused => {}
        }
        Ok(())
    }

    /// Keeps a message the signer did not answer, to ask for again in [`SIGNER_RETRY`] (D18).
    fn keep_unsent(&mut self, now: Now, unsent: Unsent) {
        self.unsent.push(unsent);
        self.retry_at.get_or_insert(now.mono + SIGNER_RETRY);
    }

    /// Asks the signer again for the messages it did not answer that are still current: the
    /// genesis vote while the tip is genesis; a core's vote or proposal while the core is at its
    /// height and round. The rest came too late and are dropped. One still unanswered is kept
    /// again, for the next retry (D18).
    fn send_unsent(&mut self, now: Now) -> Result<(), EngineError> {
        self.retry_at = None;
        for unsent in std::mem::take(&mut self.unsent) {
            match unsent {
                Unsent::Genesis if self.tip.height == 0 => self.sign_genesis(now)?,
                Unsent::Core(output) if self.current(&output) => self.run(now, vec![*output])?,
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether a vote or proposal the core asked for is still for the core's height and round.
    fn current(&self, output: &Output) -> bool {
        let request = match output {
            Output::Vote(request) | Output::Propose { vote: request, .. } => request,
            _ => return false,
        };
        self.core
            .as_ref()
            .is_some_and(|core| core.height() == request.height && core.round() == request.round)
    }

    /// Makes `decided` the tip: written to the consensus store, applied by the ledger, the
    /// mempool re-checked, the height's state cleared (D26's order). `by_core` says whether this
    /// node's core decided it, or a catch-up brought it (for the meter's wall time).
    fn commit(&mut self, decided: CommittedBlock, by_core: bool) -> Result<(), EngineError> {
        self.store.set_tip(&decided)?;
        let (applied, validation) = self
            .ledger
            .apply_block_on(&decided.block, self.ledger.workers());
        self.meter.checked(decided.block.id(), &validation);
        let burned = applied?;
        self.meter.committed(&decided.block, by_core, burned);
        // The state's growth, one sample per committed height (S9, D20): two counts the store
        // keeps and a file's length, so cheap enough for every block.
        self.meter.sized(self.ledger.store().sizes()?);
        self.mempool.committed(&self.ledger, &decided.block)?;
        self.tip = decided.block.header;
        self.tip_commit = Some(decided.commit);
        self.tip_votes.clear();
        self.core = None;
        // What the signer did not answer was for this height, or for genesis: too late now.
        self.unsent.clear();
        self.candidates.clear();
        self.sources.clear();
        self.proposals.clear();
        self.awaiting.clear();
        self.fetching.clear();
        self.ahead.clear();
        self.commit_votes.clear();
        self.decided_at = None;
        self.catch_up_turn = 0;
        self.timers.clear();
        let height = self.height();
        self.buffered
            .retain(|(_, checked)| checked_height(checked) >= height);
        Ok(())
    }

    // ─── Messages ────────────────────────────────────────────────────────────────────────────

    /// A message that passed the pipeline: evidence is kept whatever its height; a message for
    /// the current height goes to the core (or is buffered between heights); the next height's is
    /// buffered; a `Commit` vote for the tip helps assemble its certificate.
    fn accept(
        &mut self,
        now: Now,
        relay: Option<PeerId>,
        checked: Checked,
    ) -> Result<(), EngineError> {
        if let Checked::Evidence(evidence) = checked {
            if self.store.save_evidence(evidence.evidence())? {
                self.evidence += 1;
                self.slash(evidence.evidence())?;
            }
            return Ok(());
        }
        let height = checked_height(&checked);
        let current = self.height();
        if height + 1 == current {
            if let Checked::Vote(vote) = checked {
                self.tip_vote(now, vote.into_vote())?;
            }
            return Ok(());
        }
        if height == current + 1 {
            if let (Some(peer), Some(voter)) = (relay, checked_voter(&checked)) {
                self.saw_ahead(now, voter, peer);
            }
            self.buffer(relay, checked);
            return Ok(());
        }
        if height != current {
            return Ok(());
        }
        if self.core.is_none() {
            self.buffer(relay, checked);
            return Ok(());
        }
        let memory = Pipeline::memory(&checked);
        let mut proposed = None;
        let input = match checked {
            Checked::Proposal { proposal, header } => {
                proposed = Some((proposal.vote().clone(), header));
                Input::Proposal(proposal)
            }
            Checked::Vote(vote) => {
                self.count_commit(now, vote.vote());
                self.learn_voter(vote.vote());
                Input::Vote(vote)
            }
            Checked::Evidence(_) => unreachable!("evidence is kept above"),
        };
        let Some(core) = &mut self.core else {
            return Ok(());
        };
        match core.handle(input) {
            Ok(outputs) => {
                // Learnt before the outputs run: they may ask for the body. And only from a
                // proposal the core kept, so a leader signing ever more of them leaves nothing
                // here (G7 D32).
                if let Some((pre_prepare, header)) = proposed {
                    self.learn_sources(relay, &header);
                    self.proposals
                        .entry(header.id())
                        .or_insert((pre_prepare, header));
                }
                self.run(now, outputs)
            }
            // Dropped by the keeper's bound: forgotten, so its voter's next re-broadcast is
            // checked again and counted once its round is kept (D38).
            Err(Ignored::Stale) => {
                self.pipeline.forget(memory);
                Ok(())
            }
            Err(_ignored) => Ok(()),
        }
    }

    /// Holds a checked message until its height starts. A full buffer drops it, and the pipeline
    /// forgets it, so a later copy can still be checked and held (D38).
    fn buffer(&mut self, relay: Option<PeerId>, checked: Checked) {
        if self.buffered.len() < MAX_BUFFERED {
            self.buffered.push((relay, checked));
        } else {
            self.pipeline.forget(Pipeline::memory(&checked));
        }
    }

    /// Remembers where a proposed block's body can be fetched: the peer that relayed the
    /// envelope, then the builder's registered transport peer; never this validator itself.
    fn learn_sources(&mut self, relay: Option<PeerId>, header: &BlockHeader) {
        let transport = |id: &ValidatorId| {
            self.set.registration(id).map(|r| PeerId {
                id: r.terms().transport,
            })
        };
        let (builder, me) = (transport(&header.proposer), transport(&self.me));
        let sources = self.sources.entry(header.id()).or_default();
        for peer in relay.into_iter().chain(builder) {
            if Some(peer) != me {
                sources.add(peer);
            }
        }
    }

    /// A vote at the current height for a proposed block makes its voter's registered transport
    /// peer a source of the body: a validator prevotes or precommits a block only once it has
    /// judged it, which needs the body (D39). Only blocks whose envelope was seen gain sources,
    /// so votes for blocks never proposed cost nothing.
    fn learn_voter(&mut self, vote: &Vote) {
        // `nil` needs no check: no envelope proposes it, so it has no sources.
        if vote.voter == self.me {
            return;
        }
        let Some(peer) = self.set.registration(&vote.voter).map(|r| PeerId {
            id: r.terms().transport,
        }) else {
            return;
        };
        if let Some(sources) = self.sources.get_mut(&vote.block_id) {
            sources.add(peer);
        }
    }

    /// A `Commit` vote at the tip's height. While the tip's certificate is not held, a quorum of
    /// them for the tip in one round becomes it (D26).
    fn tip_vote(&mut self, now: Now, vote: Vote) -> Result<(), EngineError> {
        if self.tip_commit.is_some()
            || vote.phase != VotePhase::Commit
            || vote.block_id != self.tip.id()
        {
            return Ok(());
        }
        let round = self.tip_votes.entry(vote.round).or_default();
        round.insert(vote.voter, vote.clone());
        if round.len() < self.set.quorum() {
            return Ok(());
        }
        let votes: Vec<Vote> = round.values().cloned().collect();
        let commit = QuorumCertificate::from_votes(&votes)
            .map_err(|e| EngineError::Inconsistent(format!("a tip certificate: {e}")))?;
        self.certify_tip(now, commit)
    }

    /// Holds `commit`, a verified `Commit` certificate for the tip, and keeps it; then builds the
    /// value the core is waiting for, if any.
    fn certify_tip(&mut self, now: Now, commit: QuorumCertificate) -> Result<(), EngineError> {
        let block = self.ledger.store().block(self.tip.height)?.ok_or_else(|| {
            EngineError::Inconsistent("the ledger does not hold its tip's block".into())
        })?;
        self.store.set_tip(&CommittedBlock {
            block,
            commit: commit.clone(),
        })?;
        self.tip_commit = Some(commit);
        self.tip_votes.clear();
        if let Some(round) = self.value_wanted.take() {
            let input = self.build(now, round)?;
            self.feed(now, input)?;
        }
        Ok(())
    }

    /// Delivers an own message back through the pipeline, as anyone's would be, and on to the
    /// core. Gossip's echo of it is then a duplicate.
    fn deliver_own(&mut self, now: Now, bytes: &[u8]) -> Result<(), EngineError> {
        match self.check(bytes) {
            Ok(checked) => self.accept(now, None, checked),
            // A re-delivered message the pipeline has seen, or the genesis vote once the height
            // moved on: nothing new.
            Err(PipelineRefusal::Duplicate | PipelineRefusal::OutsideWindow { .. }) => Ok(()),
            Err(refusal) => Err(EngineError::Inconsistent(format!(
                "an own message was refused: {refusal}"
            ))),
        }
    }

    /// Gives the current core one input and carries out what it causes.
    fn feed(&mut self, now: Now, input: Input) -> Result<(), EngineError> {
        let Some(core) = &mut self.core else {
            return Ok(());
        };
        match core.handle(input) {
            Ok(outputs) => self.run(now, outputs),
            Err(_ignored) => Ok(()),
        }
    }

    /// Carries out the core's outputs, and those they cause, in order.
    fn run(&mut self, now: Now, outputs: Vec<Output>) -> Result<(), EngineError> {
        let mut work: std::collections::VecDeque<Output> = outputs.into();
        while let Some(output) = work.pop_front() {
            for input in self.output(now, output)? {
                if let Some(core) = &mut self.core
                    && let Ok(more) = core.handle(input)
                {
                    work.extend(more);
                }
            }
        }
        Ok(())
    }

    /// Carries out one output; returns the inputs it gives back to the core.
    fn output(&mut self, now: Now, output: Output) -> Result<Vec<Input>, EngineError> {
        let mut back = Vec::new();
        match output {
            Output::GetValue { round, .. } => {
                if self.tip_commit.is_some() {
                    back.push(self.build(now, round)?);
                } else {
                    self.value_wanted = Some(round);
                }
            }
            Output::Propose {
                vote,
                valid_round,
                proof,
            } => {
                if let Some(input) = self.propose(now, vote, valid_round, proof)? {
                    back.push(input);
                }
            }
            Output::Vote(request) => match self.sign(&request)? {
                Asked::Signed(vote) => {
                    let bytes = ConsensusMessage::Vote(vote).encode();
                    self.effects.push(Effect::PublishConsensus(bytes.clone()));
                    back.extend(self.own_input(&bytes)?);
                }
                Asked::Unanswered => {
                    self.keep_unsent(now, Unsent::Core(Box::new(Output::Vote(request))));
                }
                Asked::Refused => {}
            },
            // Durable before the next output, the precommit that locks the block, is signed.
            Output::KeepValid(proof) => {
                let block = self.candidates.get(&proof.block_id).ok_or_else(|| {
                    EngineError::Inconsistent("a valid block whose body is not held".into())
                })?;
                self.store.save_valid(block, &proof)?;
            }
            Output::Validate(id) => {
                if let Some(block) = self.candidates.get(&id).cloned() {
                    back.extend(self.take_body(now, None, block)?);
                } else {
                    self.awaiting.insert(id);
                    self.fetch(now, id);
                }
            }
            Output::Schedule(timeout) => {
                let deadline = now.mono + self.timeouts.duration(timeout.step, timeout.round);
                self.seq += 1;
                self.timers.insert((deadline, self.seq), timeout);
            }
            Output::Decide(decision) => {
                let block = self
                    .candidates
                    .get(&decision.block_id)
                    .cloned()
                    .ok_or_else(|| {
                        EngineError::Inconsistent("decided a block whose body is not held".into())
                    })?;
                self.commit(
                    CommittedBlock {
                        block,
                        commit: decision.commit,
                    },
                    true,
                )?;
                self.start_at = Some(now.mono + self.timeouts.commit);
            }
            Output::Evidence(evidence) => self.keep_evidence(evidence)?,
            // Kept, then let go by the keeper's bound: forgotten, so the voter's re-broadcast is
            // checked again and counted once its round is reached (D41). What this node knows of a
            // proposal let go goes with it, or a leader proposing at ever higher rounds would
            // leave a header and a signature here for each (G7 D32).
            Output::Dropped(memories) => {
                for memory in memories {
                    self.pipeline.forget(memory);
                }
                if let Some(core) = &self.core {
                    self.proposals.retain(|id, _| core.holds_proposal(*id));
                    self.sources.retain(|id, _| core.holds_proposal(*id));
                }
            }
        }
        Ok(back)
    }

    /// An own message through the pipeline, as the core input it becomes. Unlike
    /// [`Self::deliver_own`] it returns the input instead of feeding it, for [`Self::run`]'s
    /// queue.
    fn own_input(&mut self, bytes: &[u8]) -> Result<Option<Input>, EngineError> {
        match self.check(bytes) {
            Ok(Checked::Vote(vote)) => Ok(Some(Input::Vote(vote))),
            Ok(Checked::Proposal { proposal, .. }) => Ok(Some(Input::Proposal(proposal))),
            Ok(Checked::Evidence(_)) => Ok(None),
            Err(PipelineRefusal::Duplicate) => Ok(None),
            Err(refusal) => Err(EngineError::Inconsistent(format!(
                "an own message was refused: {refusal}"
            ))),
        }
    }

    /// Builds this round's value from the mempool on the tip and its certificate. If the ledger
    /// refuses the selection, the value is an empty block (D26).
    fn build(&mut self, now: Now, round: u32) -> Result<Input, EngineError> {
        let commit = self.tip_commit.clone().ok_or_else(|| {
            EngineError::Inconsistent("a value without the tip's certificate".into())
        })?;
        let proposal = self.proposal(now, commit)?;
        let selected = self.mempool.select(&self.ledger)?;
        let block = match self.ledger.propose(selected, proposal.clone()) {
            Ok(block) => block,
            Err(BlockError::Invalid(_)) => self.ledger.propose(Vec::new(), proposal)?,
            Err(error) => return Err(error.into()),
        };
        let block_id = block.id();
        self.candidates.insert(block_id, block);
        Ok(Input::Value { round, block_id })
    }

    /// A proposer's choices beyond the transactions: the causal stamp is the one the ledger
    /// requires of a block on the tip (G7 plan D5: shard 0's counter plus one, nothing else), with
    /// the HLC advanced to at least the wall clock; the advisory timestamp never goes back (D8).
    ///
    /// Fails only if the tip's causal counter is exhausted: 2^64 − 1 heights from a genesis
    /// counter of 0, so in practice only a genesis that starts it at the maximum. No block can
    /// follow such a tip, and the engine says so rather than propose one the ledger refuses.
    fn proposal(&self, now: Now, commit: QuorumCertificate) -> Result<Proposal, EngineError> {
        let vclock = CausalStamp::successor_vclock(&self.tip.causal_stamp).ok_or_else(|| {
            EngineError::Inconsistent("the causal counter is exhausted: no block can follow".into())
        })?;
        let causal_stamp = CausalStamp {
            vclock,
            hlc: self.tip.causal_stamp.hlc.saturating_add(1).max(now.wall_ms),
        };
        Ok(Proposal {
            qc: commit,
            proposer: self.me,
            causal_stamp,
            timestamp: self.tip.timestamp.max(now.wall_ms / 1_000),
        })
    }

    /// Signs and sends a proposal for a block the core chose: the block is kept before the
    /// signature, the envelope after (D26). One the signer does not answer is kept, to ask for
    /// again (D18).
    fn propose(
        &mut self,
        now: Now,
        request: VoteRequest,
        valid_round: Option<u32>,
        proof: Option<QuorumCertificate>,
    ) -> Result<Option<Input>, EngineError> {
        let block = self
            .candidates
            .get(&request.block_id)
            .cloned()
            .ok_or_else(|| {
                EngineError::Inconsistent("the core proposes a block whose body is not held".into())
            })?;
        self.store.save_block(&block)?;
        let vote = match self.sign(&request)? {
            Asked::Signed(vote) => vote,
            Asked::Refused => return Ok(None),
            Asked::Unanswered => {
                let output = Output::Propose {
                    vote: request,
                    valid_round,
                    proof,
                };
                self.keep_unsent(now, Unsent::Core(Box::new(output)));
                return Ok(None);
            }
        };
        self.proposed = Some((vote.height, vote.round, vote.block_id));
        let envelope = ProposalEnvelope::new(vote, valid_round, proof, block.header)
            .map_err(|e| EngineError::Inconsistent(format!("an own envelope: {e}")))?;
        self.store.save_proposal(&envelope)?;
        let bytes = ConsensusMessage::Proposal(envelope).encode();
        self.effects.push(Effect::PublishConsensus(bytes.clone()));
        self.own_input(&bytes)
    }

    /// Asks the signer for a vote. A refusal or a missing key is counted and gives no vote; so
    /// is a signer that does not answer, whose caller keeps the request to ask again (D18). A
    /// failing log, or a signer for another validator, stops the engine.
    fn sign(&mut self, request: &VoteRequest) -> Result<Asked, EngineError> {
        let slot = Slot::new(request.height, request.round, request.phase);
        match self.signer.sign(slot, request.block_id) {
            Ok(vote) => Ok(Asked::Signed(vote)),
            Err(
                error @ (SignerError::Backend(_)
                | SignerError::Corrupt(_)
                | SignerError::WrongStore(_)),
            ) => Err(EngineError::Signer(error)),
            Err(SignerError::Unavailable(_)) => {
                self.signer_unreachable += 1;
                Ok(Asked::Unanswered)
            }
            Err(_) => {
                self.unsigned += 1;
                Ok(Asked::Refused)
            }
        }
    }

    /// Records the proposal of `id` as invalid for `reason`, if an envelope for it was seen at
    /// this height; the first record per leader's slot is kept (D34). An own block judged
    /// invalid has no envelope from another validator and is not recorded: that is this node's
    /// fault, not a leader's.
    fn record_invalid(&mut self, id: BlockId, reason: String) -> Result<(), EngineError> {
        let Some((pre_prepare, header)) = self.proposals.get(&id) else {
            return Ok(());
        };
        let record = InvalidProposal {
            pre_prepare: pre_prepare.clone(),
            header: header.clone(),
            reason,
        };
        if self.store.save_invalid_proposal(&record)? {
            self.invalid_proposals += 1;
        }
        Ok(())
    }

    /// Keeps `evidence` this node found, and if it is new, gossips it and slashes its offender.
    /// Once enough is held against the offender, nothing is done with more (G7 D32).
    fn keep_evidence(&mut self, evidence: Evidence) -> Result<(), EngineError> {
        if self.pipeline.hold_evidence(&evidence) && self.store.save_evidence(&evidence)? {
            self.evidence += 1;
            self.slash(&evidence)?;
            let bytes = ConsensusMessage::Evidence(evidence).encode();
            self.effects.push(Effect::PublishConsensus(bytes));
        }
        Ok(())
    }

    /// `block`, refused for its causal stamp, made into evidence against its proposer: the
    /// leader's `PrePrepare` for it, its header, and the tip's header, its parent (G7 · S4;
    /// ADR-0027 §3). Nothing is made if no envelope for it was seen (an own block, or a block
    /// only fetched), or if its `PrePrepare` is not its builder's (a re-proposal, which convicts
    /// the block's builder, whose own `PrePrepare` this node may not hold).
    fn convict_regression(&mut self, block: &Block) -> Result<(), EngineError> {
        let Some((pre_prepare, header)) = self.proposals.get(&block.id()).cloned() else {
            return Ok(());
        };
        match CausalRegression::new(pre_prepare, header, self.tip.clone()) {
            Ok(regression) => self.keep_evidence(Evidence::CausalRegression(Box::new(regression))),
            Err(_) => Ok(()),
        }
    }

    /// Submits the slash `evidence` calls for, if its offender's bond is still live: built,
    /// admitted to the mempool and published (see the module documentation). A refusal by the
    /// mempool is not an error: the same slash may already be pooled from another node, or
    /// another slash of the same bond. (Never `Full`: the caps do not apply to a slash, S6.) The liveness check is a saving, not a guard: a slash of a
    /// burned bond is refused by the mempool anyway (`InputNotLive`), after building it and
    /// verifying its evidence.
    fn slash(&mut self, evidence: &Evidence) -> Result<(), EngineError> {
        let Some(bond) = self.bonds.get(&evidence.offender()) else {
            return Ok(());
        };
        if self.ledger.store().resource(&bond.commitment())?.is_none() {
            return Ok(());
        }
        let tx = builder::slash(self.ledger.params().network, bond, evidence.clone())
            .map_err(|e| EngineError::Inconsistent(format!("a slash could not be built: {e}")))?;
        let bytes = tx.encode();
        if self.mempool.admit(&self.ledger, &bytes).is_ok() {
            self.slashes += 1;
            self.effects.push(Effect::PublishTransaction(bytes));
        }
        Ok(())
    }

    /// The module documentation's rules for a valid block, and an error only for this node's own
    /// failures. Adopts a valid block's parent certificate as the tip's if that is still missing.
    ///
    /// What is wrong is the block's only if it is wrong in every copy. The parent's certificate
    /// and the transactions' witnesses are not under the block's id, so whoever sent this copy
    /// may have damaged them: then it is the copy that is bad (G7 D31).
    fn assess(&mut self, block: &Block) -> Result<Judgement, EngineError> {
        if block.header.height != self.height() {
            return Ok(Judgement::Invalid(format!(
                "the block is for height {}, not {}",
                block.header.height,
                self.height()
            )));
        }
        if !self.set.contains(&block.header.proposer) {
            return Ok(Judgement::Invalid(
                "the block's proposer is not a validator".into(),
            ));
        }
        let Some(parent) = block.qc.clone() else {
            return Ok(Judgement::BadCopy);
        };
        // Its signatures and quorum here; that it names the tip is the ledger's check 3.
        let start = Instant::now();
        let parent = verify_qc(&self.set, parent, VotePhase::Commit);
        self.meter.judged(block.id(), start.elapsed());
        let parent = match parent {
            Ok(parent) => parent,
            Err(_) => return Ok(Judgement::BadCopy),
        };
        let (checked, validation) = self.ledger.check_block_on(block, self.ledger.workers());
        self.meter.checked(block.id(), &validation);
        match checked {
            Ok(_) => {}
            Err(BlockError::Invalid(why)) => {
                if matches!(why, InvalidBlock::CausalRegression(_)) {
                    self.convict_regression(block)?;
                }
                return Ok(if why.holds_for_every_copy() {
                    Judgement::Invalid(format!("the ledger: {why}"))
                } else {
                    Judgement::BadCopy
                });
            }
            Err(BlockError::Store(e)) => return Err(e.into()),
        }
        if self.tip_commit.is_none() {
            let block = self.ledger.store().block(self.tip.height)?.ok_or_else(|| {
                EngineError::Inconsistent("the ledger does not hold its tip's block".into())
            })?;
            let commit = parent.into_qc();
            self.store.set_tip(&CommittedBlock {
                block,
                commit: commit.clone(),
            })?;
            self.tip_commit = Some(commit);
            self.tip_votes.clear();
        }
        Ok(Judgement::Valid)
    }

    /// The pipeline's check of a consensus message at the current height, timed for the meter
    /// when it reached the message's signatures: a message refused before them (undecodable, a
    /// duplicate, a stranger's, outside the window, a lone `PrePrepare`, not the leader's or not
    /// its builder's, under a key or suite not registered) cost no verification.
    fn check(&mut self, bytes: &[u8]) -> Result<Checked, PipelineRefusal> {
        let start = Instant::now();
        let checked = self.pipeline.check(self.height(), bytes);
        let took = start.elapsed();
        let verified = matches!(
            &checked,
            Ok(_)
                | Err(PipelineRefusal::Ahead { .. }
                    | PipelineRefusal::BadSignature { .. }
                    | PipelineRefusal::Proposal(_)
                    | PipelineRefusal::Evidence(_))
        );
        if verified {
            self.meter.verified(
                Site::Vote,
                Verifications {
                    count: 1,
                    time: took,
                },
            );
        }
        checked
    }

    /// Asks every known source for `id`'s body at once, unless a fetch for it may still be
    /// running (D39). One fetch per block at a time: a peer that never answers would otherwise
    /// gather a new request from every re-broadcast until its connection refuses more, and a
    /// fetch that ended (its answer handed to [`Self::on_block`]) or outlived
    /// [`Timeouts::fetch_request`] frees the block for the next one, with every source learnt
    /// since.
    fn fetch(&mut self, now: Now, id: BlockId) {
        let running = self
            .fetching
            .get(&id)
            .is_some_and(|started| now.mono < *started + self.timeouts.fetch_request);
        if running {
            return;
        }
        let from: Vec<PeerId> = self
            .sources
            .get(&id)
            .map(|s| s.peers.clone())
            .unwrap_or_default();
        if !from.is_empty() {
            self.fetching.insert(id, now.mono);
            self.effects.push(Effect::Fetch { block: id, from });
        }
    }

    /// Re-publishes own `Commit` votes at the tip's height, own messages of the core's current
    /// round (its votes and its proposal), and own `Commit` votes for a block, not `nil`, of
    /// any earlier round at the height (G7 D22); and asks again for bodies still missing (D26)
    /// whose last fetch has ended (D39).
    ///
    /// The rest of earlier rounds is not re-sent: re-sending every round grew each interval's
    /// burst with every failed round, while the chain was already struggling (G6 D42). A peer
    /// behind by rounds reaches this one by the round skip (`f + 1` messages from a later
    /// round), and a lock from an earlier round travels inside the proposal that names it, as
    /// its proof (G6 D1). A precommit for a block is kept because a decision is a quorum of
    /// precommits at *any* round (Algorithm 1, line 49): validators that precommitted a block in
    /// one round, each missing the others' precommits before moving on, would otherwise never
    /// learn that round decided, and with one of them gone ahead and `f` silent, no later round
    /// could reach a quorum either. A validator precommits a block only on a quorum of prevotes
    /// for it, so these are few. With no core (between a commit and the next height's start, or
    /// while the signer does not answer) nothing at the height is re-sent.
    fn rebroadcast(&mut self, now: Now) -> Result<(), EngineError> {
        let height = self.height();
        let below = self.signed_or_skip(self.tip.height)?;
        for vote in below.into_iter().filter(|v| v.phase == VotePhase::Commit) {
            self.effects.push(Effect::PublishConsensus(
                ConsensusMessage::Vote(vote).encode(),
            ));
        }
        // Asked even with no core, so a signer that stopped answering is counted (D18).
        let current = self.signed_or_skip(height)?;
        if let Some(round) = self.core.as_ref().map(Core::round) {
            for vote in current
                .into_iter()
                .filter(|v| v.phase != VotePhase::PrePrepare)
                .filter(|v| {
                    v.round == round || (v.phase == VotePhase::Commit && v.block_id != BlockId::NIL)
                })
            {
                self.effects.push(Effect::PublishConsensus(
                    ConsensusMessage::Vote(vote).encode(),
                ));
            }
            for envelope in self.store.proposals(height)? {
                if envelope.pre_prepare().round == round {
                    self.effects.push(Effect::PublishConsensus(
                        ConsensusMessage::Proposal(envelope).encode(),
                    ));
                }
            }
        }
        for id in self.awaiting.clone() {
            self.fetch(now, id);
        }
        Ok(())
    }

    /// What the signer signed at `height`, for a re-broadcast: none if it does not answer
    /// (counted; the next interval asks again, D18), the engine stopped if its log fails.
    fn signed_or_skip(&mut self, height: u64) -> Result<Vec<Vote>, EngineError> {
        match self.signer.signed_at(height) {
            Ok(votes) => Ok(votes),
            Err(SignerError::Unavailable(_)) => {
                self.signer_unreachable += 1;
                Ok(Vec::new())
            }
            Err(error) => Err(EngineError::Signer(error)),
        }
    }

    /// Counts a `Commit` vote for a block at the current height; notes when the first quorum
    /// for one block forms (D37). If the core decides on that same vote, the height's reset
    /// clears the note before any catch-up is due.
    fn count_commit(&mut self, now: Now, vote: &Vote) {
        if vote.phase != VotePhase::Commit || vote.block_id == BlockId::NIL {
            return;
        }
        let voters = self
            .commit_votes
            .entry((vote.round, vote.block_id))
            .or_default();
        voters.insert(vote.voter);
        if voters.len() >= self.set.quorum() && self.decided_at.is_none() {
            self.decided_at = Some(now.mono);
        }
    }

    /// The voters of every quorum of `Commit` votes at the current height: who can hand the
    /// decided block over (D37).
    fn decided_voters(&self) -> impl Iterator<Item = &ValidatorId> + '_ {
        self.commit_votes
            .values()
            .filter(|voters| voters.len() >= self.set.quorum())
            .flatten()
    }

    /// When the next catch-up is due, if none is running: while `f + 1` validators are known to
    /// be ahead, `catch_up` after the last one ended (D29); once a quorum of `Commit` votes has
    /// been held a `rebroadcast` and a `catch_up` interval without a decision, then, and
    /// `catch_up` after the last one ended (D37).
    fn catch_up_retry_at(&self) -> Option<Duration> {
        if self.catching_up {
            return None;
        }
        let rested = |at: Duration| {
            self.last_catch_up
                .map_or(at, |last| at.max(last + self.timeouts.catch_up))
        };
        let behind = (self.ahead.len() > self.set.max_faulty()).then(|| rested(Duration::ZERO));
        let decided = self
            .decided_at
            .map(|at| rested(at + self.timeouts.rebroadcast + self.timeouts.catch_up));
        behind.into_iter().chain(decided).min()
    }

    /// The peers a retried catch-up asks, in turn: those that delivered the messages of the
    /// validators ahead, then those validators' registered transport peers (D29), then the
    /// registered transport peers of a decided block's voters (D37), never this node's.
    fn catch_up_peers(&self) -> Vec<PeerId> {
        let me = self.set.registration(&self.me).map(|r| r.terms().transport);
        let transport = |id: &ValidatorId| {
            self.set.registration(id).map(|r| PeerId {
                id: r.terms().transport,
            })
        };
        let relays = self.ahead.values().copied();
        let registered = self.ahead.keys().filter_map(transport);
        let voters = self.decided_voters().filter_map(transport);
        let mut peers: Vec<PeerId> = Vec::new();
        for peer in relays.chain(registered).chain(voters) {
            if Some(peer.id) != me && !peers.contains(&peer) {
                peers.push(peer);
            }
        }
        peers
    }

    /// Notes that `voter` signed a message for a height above this node's, which `peer`
    /// delivered, and asks for a catch-up once `f + 1` validators have: one of them is honest,
    /// so the height here is decided. Fewer prove nothing, and must cost nothing: a catch-up
    /// stops the node until the peer answers, for up to [`Timeouts::catch_up_request`], so if one
    /// faulty validator's word started it, that validator and a silent peer could keep a node
    /// from voting for good (G7 · S14, D30).
    fn saw_ahead(&mut self, now: Now, voter: ValidatorId, peer: PeerId) {
        self.ahead.insert(voter, peer);
        if self.ahead.len() > self.set.max_faulty() {
            self.want_catch_up(now, peer);
        }
    }

    /// Asks for a catch-up from `peer`, unless one runs or the last one ended less than
    /// [`Timeouts::catch_up`] ago.
    fn want_catch_up(&mut self, now: Now, peer: PeerId) {
        let rested = self
            .last_catch_up
            .is_none_or(|last| now.mono >= last + self.timeouts.catch_up);
        if !self.catching_up && rested {
            self.catching_up = true;
            self.last_catch_up = Some(now.mono);
            self.catch_up_from = self.tip.height;
            self.catch_ups += 1;
            self.effects.push(Effect::CatchUp { peer });
        }
    }

    fn penalize(&mut self, peer: PeerId, offence: Offence) {
        self.effects.push(Effect::Penalize { peer, offence });
    }
}

/// The offence a gossip author committed by sending a transaction the mempool refused for
/// `refusal`, if any (G7 D23).
///
/// An honest node publishes only transactions its own pool admitted, and the network forwards
/// its envelope unchanged, so two refusals are always the author's fault: bytes that are not a
/// canonical, bounded transaction (`Malformed`), and a signature the transaction carries that
/// does not verify (`InvalidSignature`): a witness under the owner key its input's commitment
/// fixes, a slash's evidence under the chain's validator set, or a quorum signature under its
/// signer's registered key. The STF reaches these only once every input is live (check 10
/// follows the state's checks), and the verdict is then the same at every honest node whatever
/// its tip: the keys are the input's own or the set's, fixed for the chain's life in v1. The
/// evidence is counted with the signatures because a slash is fee-exempt and outside the pool's
/// caps (G7 D17): forged ones would otherwise cost their sender nothing. Every other refusal can
/// be honest: a copy already pooled, a full pool, a conflict with a pooled transaction, and a
/// transaction invalid against this node's tip, which may be behind or ahead of the author's.
pub fn transaction_offence(refusal: &MempoolRefusal) -> Option<Offence> {
    match refusal {
        MempoolRefusal::Undecodable(_) => Some(Offence::Malformed),
        MempoolRefusal::Invalid(StfError::Invalid(
            InvalidTx::BadWitness { .. }
            | InvalidTx::BadEvidence { .. }
            | InvalidTx::QuorumBadSignature { .. },
        )) => Some(Offence::InvalidSignature),
        MempoolRefusal::Duplicate
        | MempoolRefusal::Full { .. }
        | MempoolRefusal::Conflict { .. }
        | MempoolRefusal::Invalid(_) => None,
    }
}

/// A stable name for each kind of pipeline refusal, as [`Status::refused_by`] counts them.
pub fn refusal_kind(refusal: &PipelineRefusal) -> &'static str {
    match refusal {
        PipelineRefusal::Undecodable(_) => "undecodable",
        PipelineRefusal::Duplicate => "duplicate",
        PipelineRefusal::NotMember(_) => "not_member",
        PipelineRefusal::OutsideWindow { .. } => "outside_window",
        PipelineRefusal::Ahead { .. } => "ahead",
        PipelineRefusal::NoKeyForEpoch { .. } => "no_key_for_epoch",
        PipelineRefusal::WrongSuite { .. } => "wrong_suite",
        PipelineRefusal::BadSignature { .. } => "bad_signature",
        PipelineRefusal::LoneProposal => "lone_proposal",
        PipelineRefusal::NotLeader { .. } => "not_leader",
        PipelineRefusal::WrongProposer { .. } => "wrong_proposer",
        PipelineRefusal::Proposal(_) => "proposal",
        PipelineRefusal::Evidence(_) => "evidence",
        PipelineRefusal::EnoughEvidence { .. } => "enough_evidence",
    }
}

/// The height a checked message is for.
fn checked_height(checked: &Checked) -> u64 {
    match checked {
        Checked::Proposal { proposal, .. } => proposal.height(),
        Checked::Vote(vote) => vote.vote().height,
        Checked::Evidence(evidence) => evidence.evidence().height(),
    }
}

/// The validator that signed a checked proposal or vote.
fn checked_voter(checked: &Checked) -> Option<ValidatorId> {
    match checked {
        Checked::Proposal { proposal, .. } => Some(proposal.proposer()),
        Checked::Vote(vote) => Some(vote.vote().voter),
        Checked::Evidence(_) => None,
    }
}
