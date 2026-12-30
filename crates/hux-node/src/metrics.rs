//! What post-quantum signatures cost a validator — **G6 · S9**
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D17, D31).
//!
//! Two things live here:
//!
//! - **[`Meter`]**: the per-height cost records a node keeps, at most [`RECORDS`] of them, and
//!   running totals since it started. The engine and its driver feed it where the cost is
//!   spent; nothing it holds is ever read back by consensus.
//! - **[`Registry`]**: a small OpenMetrics text renderer — counters and gauges with labels,
//!   ending in `# EOF` — which [`Meter::render`] fills from the totals. Serving the text is G7's.
//!
//! # What is counted
//!
//! **Bytes** ([`Bytes`]) come as all bytes and two series beside them: ML-DSA **signatures**
//! and ML-DSA **public keys**, each counted as its raw bytes (2,420 and 1,312 at ML-DSA-44), the
//! encoding's scheme tag and length prefix left out, with how many of each.
//!
//! | Where | All bytes | Signatures | Keys |
//! |---|---|---|---|
//! | a committed block ([`block_bytes`]) | its canonical encoding | every transaction witness; the parent certificate's | every output under signature logic, which carries its owner's key |
//! | a consensus gossip envelope ([`envelope_bytes`]) | its canonical encoding, as sent | the envelope's own; a vote's; a proposal's and its proof-of-lock's; evidence's two | the envelope's sender key |
//!
//! Consensus traffic is counted **received and published apart**, at the height the message
//! names. A received message naming a height this node keeps no record for (older than the
//! oldest kept, or further ahead than the next) is counted at the current height instead, so a
//! peer naming far-off heights cannot make the node keep records for them. A published one is
//! this node's own, and names a height no further ahead than the next: it is counted at that
//! height, kept or not, as an observer counts it; a vote the network accepts only after the node
//! has moved on (the genesis vote, which has no record, under a loaded scheduler) would otherwise
//! be counted at a height it does not name (found by G6-T5 on a loaded runner).
//!
//! **Verification time** is timed where it is spent, with a count beside it ([`Site`]):
//!
//! | Site | What is timed | What is counted |
//! |---|---|---|
//! | `envelope` | `hux-network`'s check of a gossip envelope's signature, every topic | envelopes |
//! | `vote` | the pipeline's check of a consensus message that reached its signature checks | messages |
//! | `certificate` | a block's parent certificate, verified when the block is judged | certificates |
//! | `witness` | every witness verification of a block check: when judged, and again when applied, which re-checks it | signatures (one per distinct witness and key in a transaction) |
//!
//! Verification time is counted at the height the node is at when it is spent, so a height's
//! verification time and its wall time — from the moment the node moved to the height to its
//! decision — measure the same stretch of time. The witness time is CPU time summed over
//! `hux-state`'s workers, so on a block checked in parallel it can exceed the wall time.
//!
//! **The burn** (G7 · S3; plan D2, D12): each committed block's burned HUX, as the ledger
//! reports it when it applies the block ([`hux_state::store::StateChanges::burned`]), is kept in
//! its record and summed into `hux_burned_total`. It is the research instrument the fee exists
//! for; a block's burn is the sum of its transactions', each at least its fee.
//!
//! **The economy's other two rules** (G7 · S9; plan D11): each committed block's slashes (its
//! transactions carrying evidence) and parameter changes (those carrying a quorum), kept in its
//! record and summed into `hux_slashes_total` and `hux_parameter_changes_total`. A committed
//! block is valid, so each such claim is a real slash or change (check 3 holds them to their
//! shapes).
//!
//! **Parallel validation** (G7 · S9; plan D11): every ledger check of a block, its wall time and
//! the workers it ran on, as [`Validation`] reports them: judging a proposal, applying a decided
//! block, checking a catch-up's. Summed into `hux_block_checks_total` and
//! `hux_block_check_seconds_total`; the latest check's workers are `hux_block_check_workers`.
//! A decided block's own checks are kept in its record.
//!
//! **State growth** (G7 · S9; plan D11, D20, the owner's decisions): after every commit, and
//! once at start, the ledger's [`StoreSizes`]: live resources, spent nullifiers, and the
//! store's size on disk as the filesystem reports it. Kept in the tip's record, so a report has
//! one sample per height, and served as the gauges `hux_state_resources`,
//! `hux_state_nullifiers` and `hux_state_disk_bytes`.
//!
//! The clock read here is `std::time::Instant`, not the engine's [`crate::Now`]: measuring never
//! changes what is decided.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    ops::AddAssign,
    time::{Duration, Instant},
};

use hux_network::{message::GossipMessage, topic::GossipTopic};
use hux_state::{
    logic::{owner_key, signature_logic},
    parallel::Validation,
    store::StoreSizes,
};
use hux_types::{
    codec::Codec,
    consensus::{Block, BlockId, ConsensusMessage, LogicProof, Vote},
};

/// How many heights' records a [`Meter`] keeps: the oldest is dropped past this.
pub const RECORDS: usize = 1_024;

// ─── Counting ────────────────────────────────────────────────────────────────────────────────

/// Bytes, with the ML-DSA signatures and public keys among them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bytes {
    /// Every byte.
    pub total: u64,
    /// The raw bytes of the signatures among them.
    pub signature: u64,
    /// How many signatures.
    pub signatures: u64,
    /// The raw bytes of the public keys among them.
    pub key: u64,
    /// How many public keys.
    pub keys: u64,
}

impl Bytes {
    fn sign(&mut self, raw: &[u8]) {
        self.signature += len(raw);
        self.signatures += 1;
    }

    fn key(&mut self, raw: &[u8]) {
        self.key += len(raw);
        self.keys += 1;
    }
}

impl AddAssign for Bytes {
    fn add_assign(&mut self, other: Bytes) {
        self.total += other.total;
        self.signature += other.signature;
        self.signatures += other.signatures;
        self.key += other.key;
        self.keys += other.keys;
    }
}

/// A length as a counter value.
fn len(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// A committed block's bytes: all of them, its witnesses and parent certificate's signatures,
/// and the owner keys its outputs carry.
pub fn block_bytes(block: &Block) -> Bytes {
    let mut bytes = Bytes {
        total: len(&block.encode()),
        ..Bytes::default()
    };
    for tx in &block.body {
        for witness in &tx.witnesses {
            bytes.sign(&witness.bytes);
        }
        for output in &tx.outputs {
            if output.logic_ref == signature_logic()
                && let Some(owner) = owner_key(output)
            {
                bytes.key(&owner.bytes);
            }
        }
    }
    for sig in block.qc.iter().flat_map(|qc| qc.sigs()) {
        bytes.sign(&sig.bytes);
    }
    bytes
}

/// A consensus gossip envelope's bytes, and the height its message names (`None` if the payload
/// does not decode: then only the envelope's own signature and key are counted).
pub fn envelope_bytes(envelope: &GossipMessage) -> (Option<u64>, Bytes) {
    let mut bytes = Bytes {
        total: len(&envelope.encode()),
        ..Bytes::default()
    };
    bytes.sign(&envelope.sig.bytes);
    bytes.key(&envelope.from.bytes);
    let height = match ConsensusMessage::decode(&envelope.payload) {
        Ok(ConsensusMessage::Vote(vote)) => {
            bytes.sign(&vote.sig.bytes);
            Some(vote.height)
        }
        Ok(ConsensusMessage::Proposal(proposal)) => {
            let pre_prepare: &Vote = proposal.pre_prepare();
            bytes.sign(&pre_prepare.sig.bytes);
            for sig in proposal.proof().iter().flat_map(|qc| qc.sigs()) {
                bytes.sign(&sig.bytes);
            }
            Some(pre_prepare.height)
        }
        Ok(ConsensusMessage::Evidence(evidence)) => {
            for sig in evidence.signatures() {
                bytes.sign(&sig.bytes);
            }
            Some(evidence.height())
        }
        Err(_) => None,
    };
    (height, bytes)
}

/// Where a node spends time verifying ML-DSA signatures (the module documentation's table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Site {
    Envelope,
    Vote,
    Certificate,
    Witness,
}

impl Site {
    /// Every site, in the order records and the text list them.
    pub const ALL: [Site; 4] = [Site::Envelope, Site::Vote, Site::Certificate, Site::Witness];

    /// The site's label value.
    pub fn name(self) -> &'static str {
        match self {
            Site::Envelope => "envelope",
            Site::Vote => "vote",
            Site::Certificate => "certificate",
            Site::Witness => "witness",
        }
    }

    fn index(self) -> usize {
        match self {
            Site::Envelope => 0,
            Site::Vote => 1,
            Site::Certificate => 2,
            Site::Witness => 3,
        }
    }
}

/// Verifications made, and the time they took.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verifications {
    pub count: u64,
    pub time: Duration,
}

impl AddAssign for Verifications {
    fn add_assign(&mut self, other: Verifications) {
        self.count += other.count;
        self.time += other.time;
    }
}

impl From<&Validation> for Verifications {
    fn from(validation: &Validation) -> Self {
        Verifications {
            count: u64::try_from(validation.signatures).unwrap_or(u64::MAX),
            time: validation.verify_time,
        }
    }
}

// ─── Records ─────────────────────────────────────────────────────────────────────────────────

/// The decided block of a height, and what checking it cost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockCost {
    pub id: BlockId,
    /// [`block_bytes`] of it.
    pub bytes: Bytes,
    /// How many times the ledger checked it here: each time it was judged (its certificate
    /// holding), and once more when applied (a catch-up checks a block once before applying it).
    pub checks: u32,
    /// How many times its parent certificate was verified: once each time it was judged.
    pub judged: u32,
    /// The witness verifications of all its checks.
    pub witness: Verifications,
    /// The verifications of its parent certificate, one per judgement.
    pub certificate: Verifications,
    /// The HUX it burned (G7 · S3).
    pub burned: u128,
    /// Its slashes: transactions carrying evidence (G7 · S9).
    pub slashes: u32,
    /// Its parameter changes: transactions carrying a quorum (G7 · S9).
    pub changes: u32,
    /// The wall time of all its checks here ([`Validation::time`]).
    pub check_time: Duration,
    /// The workers its last check ran on: the one that applied it.
    pub workers: usize,
}

/// A committed block's slashes and parameter changes, by the proofs its transactions carry.
pub fn economy_of(block: &Block) -> (u32, u32) {
    let carrying = |is: fn(&LogicProof) -> bool| {
        block
            .body
            .iter()
            .filter(|tx| tx.body.proofs.iter().any(is))
            .count() as u32
    };
    (
        carrying(|p| matches!(p, LogicProof::Evidence(_))),
        carrying(|p| matches!(p, LogicProof::Quorum { .. })),
    )
}

/// What one height cost this node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeightCost {
    pub height: u64,
    /// The block decided at it, once it is.
    pub block: Option<BlockCost>,
    /// Consensus gossip received that names this height.
    pub received: Bytes,
    /// Consensus gossip this node published, the network accepting it, that names this height.
    pub published: Bytes,
    /// Verifications at each [`Site`] while the node was at this height, in [`Site::ALL`]'s
    /// order. Each block judged at it counts here, the decided one and any other.
    pub verify: [Verifications; 4],
    /// From the moment the node moved to this height to its decision; `None` for a height the
    /// node did not decide itself (applied from a catch-up, or on recovery).
    pub wall: Option<Duration>,
    /// The ledger's sizes once this height's block was committed (or at start, for the tip the
    /// node started on); `None` for a height not yet committed (G7 · S9).
    pub state: Option<StoreSizes>,
}

impl HeightCost {
    /// The verifications at `site`.
    pub fn at(&self, site: Site) -> Verifications {
        self.verify[site.index()]
    }
}

/// A meter's state at one moment: what a [`crate::Validator`] gives a caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// [`Meter::render`]: the totals as OpenMetrics text.
    pub text: String,
    /// [`Meter::records`]: the kept heights, ascending.
    pub heights: Vec<HeightCost>,
}

/// What the checks of one block at the current height cost, until it is decided or the height
/// moves on.
#[derive(Clone, Copy, Debug, Default)]
struct Checks {
    checks: u32,
    judged: u32,
    witness: Verifications,
    certificate: Verifications,
    time: Duration,
    workers: usize,
}

/// Running totals since the node started; they do not drop with the records.
#[derive(Clone, Copy, Debug, Default)]
struct Totals {
    block: Bytes,
    received: Bytes,
    published: Bytes,
    verify: [Verifications; 4],
    decided: u64,
    applied: u64,
    wall: Duration,
    /// HUX burned by the committed blocks; saturates, which no real supply reaches.
    burned: u128,
    slashes: u64,
    changes: u64,
    /// Every block check: how many, their wall time, and the latest one's workers.
    checks: u64,
    check_time: Duration,
    workers: Option<usize>,
    /// The latest [`Meter::sized`].
    state: Option<StoreSizes>,
}

/// A node's cost records. See the module documentation.
#[derive(Debug)]
pub struct Meter {
    /// The node's current height: the one after its tip.
    current: u64,
    /// When the node moved to the current height.
    since: Instant,
    /// The kept records, by height.
    records: BTreeMap<u64, HeightCost>,
    /// The current height's block checks, by block.
    checks: BTreeMap<BlockId, Checks>,
    totals: Totals,
}

impl Meter {
    /// A meter for a node now at `current`.
    pub fn new(current: u64) -> Self {
        Meter {
            current,
            since: Instant::now(),
            records: BTreeMap::new(),
            checks: BTreeMap::new(),
            totals: Totals::default(),
        }
    }

    /// The record of `height`, made if need be. A height with no record that is older than the
    /// oldest kept, or past the next, gives the current height's instead.
    fn record(&mut self, height: u64) -> &mut HeightCost {
        let oldest = self.records.keys().next().copied().unwrap_or(self.current);
        let kept =
            (oldest..=self.current + 1).contains(&height) || self.records.contains_key(&height);
        self.record_at(if kept { height } else { self.current })
    }

    /// The record of `height`, made if need be, whatever height it is.
    fn record_at(&mut self, height: u64) -> &mut HeightCost {
        self.records.entry(height).or_insert_with(|| HeightCost {
            height,
            ..HeightCost::default()
        })
    }

    /// Drops the oldest records past [`RECORDS`].
    fn prune(&mut self) {
        while self.records.len() > RECORDS {
            self.records.pop_first();
        }
    }

    /// A gossip envelope `hux-network` delivered, whose signature check took `verified_in`:
    /// its verification counts at the current height, and on the consensus topic its bytes at
    /// the height it names.
    pub fn received(&mut self, envelope: &GossipMessage, verified_in: Duration) {
        self.verified(
            Site::Envelope,
            Verifications {
                count: 1,
                time: verified_in,
            },
        );
        if envelope.topic == GossipTopic::consensus() {
            let (height, bytes) = envelope_bytes(envelope);
            self.record(height.unwrap_or(self.current)).received += bytes;
            self.totals.received += bytes;
            self.prune();
        }
    }

    /// A consensus envelope this node published, the network accepting it: `height` and `bytes`
    /// are [`envelope_bytes`] of it. Counted at the height it names if that is no further ahead
    /// than the next, kept or not (the module documentation); otherwise at the current height.
    pub fn published(&mut self, height: Option<u64>, bytes: Bytes) {
        let height = height
            .filter(|named| *named <= self.current + 1)
            .unwrap_or(self.current);
        self.record_at(height).published += bytes;
        self.totals.published += bytes;
        self.prune();
    }

    /// Verifications at `site`, made now.
    pub fn verified(&mut self, site: Site, made: Verifications) {
        self.record(self.current).verify[site.index()] += made;
        self.totals.verify[site.index()] += made;
        self.prune();
    }

    /// `block` judged at the current height: its parent certificate verified, in `took`.
    pub fn judged(&mut self, block: BlockId, took: Duration) {
        let made = Verifications {
            count: 1,
            time: took,
        };
        let checks = self.checks.entry(block).or_default();
        checks.judged += 1;
        checks.certificate += made;
        self.verified(Site::Certificate, made);
    }

    /// `block` checked by the ledger, as `validation` reports: its witness verifications, its
    /// wall time and its workers.
    pub fn checked(&mut self, block: BlockId, validation: &Validation) {
        let made = Verifications::from(validation);
        let checks = self.checks.entry(block).or_default();
        checks.checks += 1;
        checks.witness += made;
        checks.time += validation.time;
        checks.workers = validation.workers;
        self.totals.checks += 1;
        self.totals.check_time += validation.time;
        self.totals.workers = Some(validation.workers);
        self.verified(Site::Witness, made);
    }

    /// `block` is the tip now, having burned `burned` HUX. `decided` says whether this node
    /// decided it, at the end of its height's wall time, or applied it otherwise (a catch-up, a
    /// recovery). The node moves to the next height.
    pub fn committed(&mut self, block: &Block, decided: bool, burned: u128) {
        let height = block.header.height;
        let id = block.id();
        let checks = self.checks.remove(&id).unwrap_or_default();
        let bytes = block_bytes(block);
        let (slashes, changes) = economy_of(block);
        let wall = decided.then(|| self.since.elapsed());
        let record = self.record(height);
        record.block = Some(BlockCost {
            id,
            bytes,
            checks: checks.checks,
            judged: checks.judged,
            witness: checks.witness,
            certificate: checks.certificate,
            burned,
            slashes,
            changes,
            check_time: checks.time,
            workers: checks.workers,
        });
        record.wall = wall;
        self.totals.block += bytes;
        self.totals.burned = self.totals.burned.saturating_add(burned);
        self.totals.slashes += u64::from(slashes);
        self.totals.changes += u64::from(changes);
        match wall {
            Some(wall) => {
                self.totals.decided += 1;
                self.totals.wall += wall;
            }
            None => self.totals.applied += 1,
        }
        self.current = height + 1;
        self.since = Instant::now();
        self.checks.clear();
        self.prune();
    }

    /// The ledger's sizes now, after the tip was committed or as the node starts: kept in the
    /// tip's record (the height before the current one) and served as the state gauges.
    pub fn sized(&mut self, sizes: StoreSizes) {
        let tip = self.current.saturating_sub(1);
        self.record_at(tip).state = Some(sizes);
        self.totals.state = Some(sizes);
        self.prune();
    }

    /// The kept records, by ascending height.
    pub fn records(&self) -> Vec<HeightCost> {
        self.records.values().cloned().collect()
    }

    /// The text and the records together.
    pub fn report(&self) -> Report {
        Report {
            text: self.render(),
            heights: self.records(),
        }
    }

    /// The totals as OpenMetrics text.
    pub fn render(&self) -> String {
        let t = &self.totals;
        let mut registry = Registry::default();
        registry
            .family(
                "hux_height",
                Kind::Gauge,
                None,
                "The height this node is at: the one after its tip.",
            )
            .sample(&[], Value::Int(self.current));
        registry
            .family(
                "hux_heights",
                Kind::Counter,
                None,
                "Heights committed since start: decided by this node, or applied (catch-up, recovery).",
            )
            .sample(&[("how", "decided")], Value::Int(t.decided))
            .sample(&[("how", "applied")], Value::Int(t.applied));
        registry
            .family(
                "hux_height_seconds",
                Kind::Counter,
                Some("seconds"),
                "Wall time of the heights this node decided, from moving to each to its decision.",
            )
            .sample(&[], Value::Seconds(t.wall));
        registry
            .family(
                "hux_burned",
                Kind::Counter,
                None,
                "HUX burned by the committed blocks: each transaction's burn, at least its fee (G7).",
            )
            .sample(&[], Value::Quantity(t.burned));
        registry
            .family(
                "hux_slashes",
                Kind::Counter,
                None,
                "Slashes committed: transactions carrying evidence, each burning a bond (G7).",
            )
            .sample(&[], Value::Int(t.slashes));
        registry
            .family(
                "hux_parameter_changes",
                Kind::Counter,
                None,
                "Parameter changes committed: transactions carrying a quorum of validators (G7).",
            )
            .sample(&[], Value::Int(t.changes));
        registry
            .family(
                "hux_block_checks",
                Kind::Counter,
                None,
                "Ledger checks of blocks: judging a proposal, applying a decided block, checking a catch-up's.",
            )
            .sample(&[], Value::Int(t.checks));
        registry
            .family(
                "hux_block_check_seconds",
                Kind::Counter,
                Some("seconds"),
                "Wall time of the ledger's block checks, validated in parallel; commits left out.",
            )
            .sample(&[], Value::Seconds(t.check_time));
        if let Some(workers) = t.workers {
            registry
                .family(
                    "hux_block_check_workers",
                    Kind::Gauge,
                    None,
                    "The workers the latest block check ran on.",
                )
                .sample(&[], Value::Int(workers as u64));
        }
        if let Some(state) = t.state {
            registry
                .family(
                    "hux_state_resources",
                    Kind::Gauge,
                    None,
                    "Live resources in the committed state: the CommitmentSet's members.",
                )
                .sample(&[], Value::Int(state.resources));
            registry
                .family(
                    "hux_state_nullifiers",
                    Kind::Gauge,
                    None,
                    "Spent nullifiers in the committed state: the NullifierSet's members; never falls.",
                )
                .sample(&[], Value::Int(state.spent));
            if let Some(disk) = state.disk_bytes {
                registry
                    .family(
                        "hux_state_disk_bytes",
                        Kind::Gauge,
                        Some("bytes"),
                        "The ledger store's size on disk, as the filesystem reports it, free pages included.",
                    )
                    .sample(&[], Value::Int(disk));
            }
        }
        let series: [(&str, Bytes); 3] = [
            ("block", t.block),
            ("received", t.received),
            ("published", t.published),
        ];
        let bytes = registry.family(
            "hux_bytes",
            Kind::Counter,
            Some("bytes"),
            "Bytes of committed blocks and of consensus gossip, and the raw ML-DSA signature and public-key bytes among them.",
        );
        for (scope, b) in series {
            bytes
                .sample(&[("scope", scope), ("part", "all")], Value::Int(b.total))
                .sample(
                    &[("scope", scope), ("part", "signature")],
                    Value::Int(b.signature),
                )
                .sample(&[("scope", scope), ("part", "key")], Value::Int(b.key));
        }
        let signatures = registry.family(
            "hux_signatures",
            Kind::Counter,
            None,
            "ML-DSA signatures in committed blocks and in consensus gossip.",
        );
        for (scope, b) in series {
            signatures.sample(&[("scope", scope)], Value::Int(b.signatures));
        }
        let keys = registry.family(
            "hux_public_keys",
            Kind::Counter,
            None,
            "ML-DSA public keys in committed blocks and in consensus gossip.",
        );
        for (scope, b) in series {
            keys.sample(&[("scope", scope)], Value::Int(b.keys));
        }
        let count = registry.family(
            "hux_verifications",
            Kind::Counter,
            None,
            "ML-DSA verifications, by where they are made.",
        );
        for site in Site::ALL {
            count.sample(
                &[("site", site.name())],
                Value::Int(t.verify[site.index()].count),
            );
        }
        let time = registry.family(
            "hux_verify_seconds",
            Kind::Counter,
            Some("seconds"),
            "Time spent in ML-DSA verifications, by where they are made; witness time is summed over workers.",
        );
        for site in Site::ALL {
            time.sample(
                &[("site", site.name())],
                Value::Seconds(t.verify[site.index()].time),
            );
        }
        registry.render()
    }
}

// ─── OpenMetrics text ────────────────────────────────────────────────────────────────────────

/// A metric family's type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Only goes up; its samples are named `<family>_total`.
    Counter,
    /// Goes up and down; its samples carry the family's name.
    Gauge,
}

/// A sample's value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    Int(u64),
    /// A quantity of a label, which can exceed `u64`.
    Quantity(u128),
    /// A duration, written in seconds.
    Seconds(Duration),
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Int(n) => write!(f, "{n}"),
            Value::Quantity(n) => write!(f, "{n}"),
            // Nanosecond precision, never in exponent notation.
            Value::Seconds(d) => write!(f, "{}.{:09}", d.as_secs(), d.subsec_nanos()),
        }
    }
}

/// One metric family: its metadata and samples.
#[derive(Clone, Debug)]
pub struct Family {
    name: &'static str,
    kind: Kind,
    unit: Option<&'static str>,
    help: &'static str,
    samples: Vec<(Vec<(&'static str, String)>, Value)>,
}

impl Family {
    /// Adds a sample with `labels`, in order.
    pub fn sample(&mut self, labels: &[(&'static str, &str)], value: Value) -> &mut Self {
        let labels = labels
            .iter()
            .map(|&(name, value)| {
                debug_assert!(valid_label(name), "{name:?} is not a label name");
                (name, value.to_owned())
            })
            .collect();
        self.samples.push((labels, value));
        self
    }
}

/// Metric families, rendered in the order they were added. See the module documentation.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    families: Vec<Family>,
}

impl Registry {
    /// Adds a family. `name` is a metric name, without the `_total` a counter's samples get, and
    /// ending in `_<unit>` when `unit` is given.
    pub fn family(
        &mut self,
        name: &'static str,
        kind: Kind,
        unit: Option<&'static str>,
        help: &'static str,
    ) -> &mut Family {
        debug_assert!(valid_name(name), "{name:?} is not a metric name");
        debug_assert!(
            unit.is_none_or(|unit| name.ends_with(&format!("_{unit}"))),
            "{name:?} does not end in its unit"
        );
        debug_assert!(
            kind != Kind::Counter || !name.ends_with("_total"),
            "a counter family is named without _total"
        );
        self.families.push(Family {
            name,
            kind,
            unit,
            help,
            samples: Vec::new(),
        });
        let last = self.families.len() - 1;
        &mut self.families[last]
    }

    /// The OpenMetrics text exposition: each family's `TYPE`, `UNIT` and `HELP`, its samples,
    /// and `# EOF`.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for family in &self.families {
            let (kind, suffix) = match family.kind {
                Kind::Counter => ("counter", "_total"),
                Kind::Gauge => ("gauge", ""),
            };
            // Writing to a `String` cannot fail.
            let _ = writeln!(out, "# TYPE {} {kind}", family.name);
            if let Some(unit) = family.unit {
                let _ = writeln!(out, "# UNIT {} {unit}", family.name);
            }
            let _ = writeln!(out, "# HELP {} {}", family.name, escape(family.help, false));
            for (labels, value) in &family.samples {
                out.push_str(family.name);
                out.push_str(suffix);
                if !labels.is_empty() {
                    let labels: Vec<String> = labels
                        .iter()
                        .map(|(name, value)| format!("{name}=\"{}\"", escape(value, true)))
                        .collect();
                    let _ = write!(out, "{{{}}}", labels.join(","));
                }
                let _ = writeln!(out, " {value}");
            }
        }
        out.push_str("# EOF\n");
        out
    }
}

/// Escapes a `HELP` text (backslash, newline) or a label value (also the double quote).
fn escape(text: &str, quote: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '"' if quote => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

/// `[a-zA-Z_:][a-zA-Z0-9_:]*`.
fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == ':')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

/// `[a-zA-Z_][a-zA-Z0-9_]*`.
fn valid_label(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_is_openmetrics() {
        let mut registry = Registry::default();
        registry
            .family("hux_things", Kind::Counter, None, "Things.\nAnd a \\.")
            .sample(&[("site", "a\"b\\c\nd")], Value::Int(3))
            .sample(&[("site", "e"), ("part", "all")], Value::Int(0));
        registry
            .family(
                "hux_wait_seconds",
                Kind::Counter,
                Some("seconds"),
                "Waiting.",
            )
            .sample(&[], Value::Seconds(Duration::from_micros(1_500_001)));
        registry
            .family("hux_level", Kind::Gauge, None, "A level.")
            .sample(&[], Value::Int(7));
        assert_eq!(
            registry.render(),
            "# TYPE hux_things counter\n\
             # HELP hux_things Things.\\nAnd a \\\\.\n\
             hux_things_total{site=\"a\\\"b\\\\c\\nd\"} 3\n\
             hux_things_total{site=\"e\",part=\"all\"} 0\n\
             # TYPE hux_wait_seconds counter\n\
             # UNIT hux_wait_seconds seconds\n\
             # HELP hux_wait_seconds Waiting.\n\
             hux_wait_seconds_total 1.500001000\n\
             # TYPE hux_level gauge\n\
             # HELP hux_level A level.\n\
             hux_level 7\n\
             # EOF\n"
        );
    }

    #[test]
    fn names_are_checked() {
        assert!(valid_name("hux_a:b_1") && valid_name("_x") && valid_name(":x"));
        assert!(!valid_name("") && !valid_name("1x") && !valid_name("a-b") && !valid_name("é"));
        assert!(valid_label("site_2") && valid_label("_x"));
        assert!(!valid_label("") && !valid_label(":x") && !valid_label("2x"));
    }

    #[test]
    fn the_meters_text_names_every_family_once_and_ends_in_eof() {
        let text = Meter::new(1).render();
        assert!(text.ends_with("# EOF\n") && text.matches("# EOF").count() == 1);
        for family in [
            "hux_height",
            "hux_heights",
            "hux_height_seconds",
            "hux_bytes",
            "hux_signatures",
            "hux_public_keys",
            "hux_verifications",
            "hux_verify_seconds",
        ] {
            assert_eq!(
                text.matches(&format!("# TYPE {family} ")).count(),
                1,
                "{family}"
            );
        }
        assert!(text.contains("hux_height 1\n"));
        assert!(text.contains("hux_verify_seconds_total{site=\"witness\"} 0.000000000\n"));
    }

    #[test]
    fn verifications_count_at_the_current_height_and_a_far_height_counts_there_too() {
        let mut meter = Meter::new(5);
        let one = Verifications {
            count: 1,
            time: Duration::from_millis(2),
        };
        meter.verified(Site::Vote, one);
        meter.verified(Site::Vote, one);
        meter.published(
            Some(6),
            Bytes {
                total: 10,
                ..Bytes::default()
            },
        );
        // Far ahead: counted at the current height, no record kept for it.
        meter.published(
            Some(1_000_000),
            Bytes {
                total: 1,
                ..Bytes::default()
            },
        );
        let records = meter.records();
        assert_eq!(
            records.iter().map(|r| r.height).collect::<Vec<_>>(),
            vec![5, 6]
        );
        assert_eq!(records[0].at(Site::Vote).count, 2);
        assert_eq!(records[0].at(Site::Vote).time, Duration::from_millis(4));
        assert_eq!(records[0].published.total, 1);
        assert_eq!(records[1].published.total, 10);
    }

    #[test]
    fn an_own_vote_accepted_after_the_node_moved_on_counts_at_its_height() {
        // The genesis vote, published at height 0 and accepted by the network once the node,
        // which keeps no record for height 0, is at height 2.
        let mut meter = Meter::new(1);
        meter.published(Some(1), Bytes::default());
        meter.current = 2;
        let vote = Bytes {
            total: 6_254,
            ..Bytes::default()
        };
        meter.published(Some(0), vote);
        let records = meter.records();
        assert_eq!(
            records.iter().map(|r| r.height).collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert_eq!(
            records[0].published.total, 6_254,
            "counted at the height it names"
        );
        assert_eq!(records[1].published.total, 0);
        // A received message naming the same height is still folded into the current one.
        let mut received = Meter::new(1);
        received.published(Some(1), Bytes::default());
        received.current = 2;
        assert_eq!(received.record(0).height, 2);
    }

    #[test]
    fn at_most_records_heights_are_kept() {
        let mut meter = Meter::new(1);
        for height in 1..=(RECORDS as u64 + 10) {
            meter.current = height;
            meter.published(Some(height), Bytes::default());
        }
        let records = meter.records();
        assert_eq!(records.len(), RECORDS);
        assert_eq!(records[0].height, 11);
    }
}
