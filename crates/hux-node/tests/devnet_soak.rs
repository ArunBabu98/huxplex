//! **G7-T1** — the soak ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D14, D26):
//! "3–5 nodes produce and finalize blocks for ≥ 24 h with zero safety faults and no unbounded
//! memory or state growth".
//!
//! Four validators and four signers as processes, started from nothing by `scripts/devnet.sh`,
//! for `HUX_SOAK_SECONDS` (default 300; at least 300). The same test runs for five minutes in CI
//! and for 24 hours on the reference machine (`scripts/g7-soak.sh`): [`schedule`] squeezes every
//! event into the shorter run.
//!
//! | What happens | When |
//! |---|---|
//! | a payment a second, each lane of coins spending its own outputs ([`common::load`]) | throughout |
//! | a transaction that runs a program | every minute (every 20 s in a short run) |
//! | a burst of [`BURST`] payments | every hour (twice in a short run) |
//! | a node or a signer SIGKILLed, down 30 s, restarted | every 5 minutes, in rotation (40 s, down 10 s) |
//! | two nodes SIGKILLed together: the chain must stop, and resume when they are back | every 6 hours (once) |
//! | a follower joins from genesis; one from a certified snapshot | at 10 % and 50 % |
//! | the gas price is raised, then restored, by a quorum | at 30 % and 60 % |
//! | a validator is slashed on evidence of a double-sign | at 40 % |
//!
//! **One validator is never killed** ([`ANCHOR`]). The rotation restarts every other node within
//! the hour, and a restart resets a process's memory, so a slow leak would never show in them. The
//! anchor and both followers run to the end, and it is their memory that must level off. Its
//! counters cover the whole run too.
//!
//! **The slash's evidence is made here,** from the validator's own offline seed: two votes it never
//! cast in the live rounds. The devnet's signers refuse to equivocate, which is what they are for;
//! that a live equivocator is caught is G7-E2's.
//!
//! # What must hold
//!
//! - **Safety:** no two nodes ever report different blocks at one height (each second); at the end
//!   every ledger holds the same blocks, from genesis or from its snapshot, and passes
//!   `hux-state`'s audit after its crashes.
//! - **Liveness:** outside a planned halt the chain is never [`STALL`] without a block; each
//!   restarted node reaches the tip; each planned halt stops it, and it resumes.
//! - **The economy:** exactly one slash and two parameter changes; no transaction twice, none the
//!   soak did not send, and almost none lost; the HUX missing at the end is exactly what the
//!   anchor's `/metrics` says burned.
//! - **Growth** (the owner's decision, D26): v1 nodes keep every block and nullifier, so a ledger
//!   grows with the chain. The live state must stay flat, each ledger file within a fixed multiple
//!   of what its blocks encode to, the other stores small, and memory level ([`levelled`]).
//!
//! It is `#[ignore]`d: `scripts/g7-gate.sh` runs it on every architecture. With `HUX_SOAK_DIR` set,
//! to a directory that does not exist, everything is kept there: the CSV files
//! ([`common::watch`]), `summary.txt`, and the devnet with its ledgers and logs.

mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::{Duration, Instant, SystemTime},
};

use common::{
    NET, TempDir,
    devnet::{DEADLINE, Devnet, N},
    load::{Answer, Load, Tally},
    watch::{self, Memory, STALL, Shared},
};
use hux_crypto::suite::{AlgoSuite, SigRole, SuiteVersion};
use hux_node::{
    http,
    metrics::economy_of,
    store::CACHE_BYTES as CONSENSUS_CACHE_BYTES,
    tool::{
        self,
        genesis::decode as decode_genesis,
        keys::{CHAIN_INDEX, master},
        load::params_at_genesis,
    },
};
use hux_signer::keygen;
use hux_state::{
    builder,
    fee::hux_label,
    ledger::GenesisConfig,
    logic::{bond_validator, is_parameters, owned_resource, parameters_resource},
    params::Parameters,
    store::{StateStore, audit::audit, redb::CACHE_BYTES as LEDGER_CACHE_BYTES},
};
use hux_types::{
    codec::Codec,
    consensus::{
        BlockId, CausalStamp, DoubleSign, Evidence, Resource, ResourceCommitment, Transaction,
        TxId, ValidatorId, ValidatorRegistration, Vote, VotePhase,
    },
};

/// The validator never killed, nor its signer. See the module documentation.
const ANCHOR: usize = 3;
/// The validator slashed. It goes on validating: the set is fixed in v1.
const SLASHED: usize = 1;
/// Payments in a burst.
const BURST: u64 = 200;
/// Load coins at genesis: a lane's turn comes round only after minutes, long after its last
/// payment committed.
const COINS: u64 = 1_024;
/// Vote-key epochs each validator registers, and how many the run should cross at one block a
/// second, the most the devnet's 1 s commit timeout allows: the rest is margin.
const EPOCHS: u64 = 24;
const EPOCHS_CROSSED: u64 = 20;
/// A soak at least this long is a day's run, on the schedule the table above gives first.
const LONG: u64 = 4 * 3_600;

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

// ─── The schedule ────────────────────────────────────────────────────────────────────────────

/// Something the soak does to the devnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    CrashNode(usize),
    CrashSigner(usize),
    /// Both nodes at once: no quorum is left.
    Halt(usize, usize),
    Burst,
    JoinFromGenesis,
    JoinFromSnapshot,
    RaisePrice,
    RestorePrice,
    Slash,
}

/// Every event of a soak of `total` seconds, by when it is due. Events run one at a time, so one
/// that is due while another recovers starts late.
fn schedule(total: u64) -> Vec<(Duration, Event)> {
    let long = total >= LONG;
    let share = |percent: u64| secs(total * percent / 100);
    let mut events = vec![
        (share(10), Event::JoinFromGenesis),
        (share(30), Event::RaisePrice),
        (share(40), Event::Slash),
        (share(50), Event::JoinFromSnapshot),
        (share(60), Event::RestorePrice),
    ];
    let burst_every = if long { 3_600 } else { total / 2 };
    events.extend(
        (0..total / burst_every).map(|k| (secs(burst_every * k + burst_every / 2), Event::Burst)),
    );
    let halts = if long { total / (6 * 3_600) } else { 0 }.max(1);
    let pairs = [(0, 1), (1, 2), (0, 2)];
    events.extend((0..halts).map(|k| {
        let (a, b) = pairs[k as usize % pairs.len()];
        (secs(total * (10 * k + 7) / (10 * halts)), Event::Halt(a, b))
    }));
    // Every node and every signer but the anchor's, a node and a signer in turn.
    let rotation = [
        Event::CrashNode(0),
        Event::CrashSigner(1),
        Event::CrashNode(2),
        Event::CrashSigner(0),
        Event::CrashNode(1),
        Event::CrashSigner(2),
    ];
    let crash_every = if long { 300 } else { 40 };
    // The last leaves its recovery time before the end.
    events.extend((1..total / crash_every).map(|k| {
        (
            secs(crash_every * k),
            rotation[(k as usize - 1) % rotation.len()],
        )
    }));
    events.sort_by_key(|(at, _)| *at);
    events
}

// ─── Memory ──────────────────────────────────────────────────────────────────────────────────

/// How long memory must be watched, once warm, before it can be called level.
const LEVEL_WATCH: f64 = 3_600.0;
/// How far a process's memory may rise between the first and last thirds of its warm samples:
/// a fifth, and 16 MiB for what an allocator keeps.
const LEVEL_SLACK: u64 = 16 * 1024 * 1024;
/// What a node holds with its stores' caches full: both caps (D27), and 48 MiB for everything else
/// (a node measured 105 MiB in all, its ledger's cache just filled by the repair after a kill).
///
/// redb drops its whole cache each time its file grows, and the file grows by doubling, so the
/// cache can be empty for much of one third of a day and full for another. Filling it again is
/// not a leak, and may be a rise larger than [`LEVEL_SLACK`].
const NODE_FULL: u64 = (LEDGER_CACHE_BYTES + CONSENSUS_CACHE_BYTES) as u64 + 48 * 1024 * 1024;

fn median(samples: &[Memory]) -> u64 {
    let mut bytes: Vec<u64> = samples.iter().map(|s| s.bytes).collect();
    bytes.sort_unstable();
    bytes[bytes.len() / 2]
}

/// Whether one process's memory has levelled off: the medians of the first and last thirds of its
/// samples, the first quarter of its life left out (caches fill, and the meter keeps up to 1,024
/// heights). `Err` with both if the last is above the first by more than a fifth and
/// [`LEVEL_SLACK`], and above `full`, what the process may hold once its caches are full (0 for
/// one whose caches fit in the slack); `Ok(None)` if the samples span too little to say.
fn levelled(samples: &[Memory], full: u64) -> Result<Option<(u64, u64)>, (u64, u64)> {
    let warm = &samples[samples.len() / 4..];
    let (Some(first), Some(last)) = (warm.first(), warm.last()) else {
        return Ok(None);
    };
    if last.at - first.at < LEVEL_WATCH || warm.len() < 9 {
        return Ok(None);
    }
    let third = warm.len() / 3;
    let (early, late) = (median(&warm[..third]), median(&warm[warm.len() - third..]));
    if late > full.max(early + early / 5 + LEVEL_SLACK) {
        Err((early, late))
    } else {
        Ok(Some((early, late)))
    }
}

// ─── The run ─────────────────────────────────────────────────────────────────────────────────

/// Ends the soak's threads however the test leaves the scope: a failed assertion included.
struct Ending<'a>(&'a Shared);

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        self.0.load_off.store(true, Ordering::SeqCst);
        self.0.stop.store(true, Ordering::SeqCst);
    }
}

struct Run<'a> {
    devnet: &'a Devnet,
    shared: &'a Shared,
    genesis: &'a GenesisConfig,
    events: BufWriter<File>,
    /// How long a crashed process stays down, and a halted chain is watched.
    down: Duration,
    /// How long each recovery took, by what recovered.
    recovered: BTreeMap<&'static str, Vec<Duration>>,
}

impl Run<'_> {
    fn check(&self) {
        if let Some(why) = self.shared.failure() {
            panic!("the soak failed {why}");
        }
    }

    /// Waits `time`, failing at once if the soak has.
    fn pass(&self, time: Duration) {
        let end = Instant::now() + time;
        while Instant::now() < end {
            self.check();
            std::thread::sleep(
                Duration::from_millis(200).min(end.saturating_duration_since(Instant::now())),
            );
        }
        self.check();
    }

    /// Waits until `done`, at most [`DEADLINE`], failing at once if the soak has.
    fn wait(&self, what: &str, done: impl Fn() -> bool) {
        let end = Instant::now() + DEADLINE;
        while !done() {
            self.check();
            if Instant::now() > end {
                let nodes = self.shared.nodes.lock().unwrap().clone();
                panic!("at {:.0} s: never {what}: {nodes:#?}", self.shared.at());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn highest(&self) -> u64 {
        self.shared.highest.load(Ordering::SeqCst)
    }

    /// Node `i`'s height now: validators, then followers.
    fn height(&self, i: usize) -> Option<u64> {
        if i < N {
            self.devnet.height(i)
        } else {
            self.devnet.follower_height(i - N)
        }
    }

    /// Notes what was done, and how long its recovery took, in `events.csv`.
    fn note(&mut self, kind: &'static str, detail: &str, took: Option<Duration>) {
        let seconds = took.map_or(String::new(), |t| format!("{:.1}", t.as_secs_f64()));
        writeln!(
            self.events,
            "{:.1},{},{kind},{},{seconds}",
            self.shared.at(),
            self.highest(),
            watch::field(detail)
        )
        .and_then(|()| self.events.flush())
        .unwrap();
        if let Some(took) = took {
            self.recovered.entry(kind).or_default().push(took);
        }
    }

    /// Waits until node `i` holds the highest tip known now; how long since `since`.
    fn catch_up(&self, i: usize, since: Instant) -> Duration {
        let tip = self.highest();
        self.wait(&format!("node {i} at height {tip}"), || {
            self.height(i).is_some_and(|h| h >= tip)
        });
        since.elapsed()
    }

    /// Posts `tx` to the anchor, which must admit it.
    fn post(&self, tx: &Transaction) {
        let (code, body) = http::request(
            self.devnet.http(ANCHOR),
            "POST",
            "/transactions",
            &tx.encode(),
        )
        .expect("the anchor answers");
        assert_eq!(code, 200, "refused: {body}");
    }

    /// Waits until the anchor has metered `count` of `metric`.
    fn metered(&self, metric: &str, count: u128) {
        self.wait(&format!("{metric} at {count}"), || {
            self.devnet.metrics(ANCHOR).get(metric) == Some(&count)
        });
    }

    fn act(&mut self, event: Event) {
        match event {
            Event::CrashNode(i) => {
                let name = i.to_string();
                self.devnet.run("kill", &["node", &name]);
                self.pass(self.down);
                let back = Instant::now();
                self.devnet.run("restart", &["node", &name]);
                self.note("node_ready", &name, Some(back.elapsed()));
                let took = self.catch_up(i, back);
                self.note("node_caught_up", &name, Some(took));
            }
            Event::CrashSigner(i) => {
                let name = i.to_string();
                self.devnet.run("kill", &["signer", &name]);
                self.pass(self.down);
                let back = Instant::now();
                self.devnet.run("restart", &["signer", &name]);
                // Answered again: over three heights its node counts no request unanswered.
                let end = Instant::now() + DEADLINE;
                loop {
                    let before = self.devnet.number(i, "signer_unreachable");
                    let from = self.highest();
                    self.wait("three more heights", || self.highest() >= from + 3);
                    if before.is_some() && self.devnet.number(i, "signer_unreachable") == before {
                        break;
                    }
                    assert!(Instant::now() < end, "signer {i} is still not answering");
                }
                self.note("signer_serving", &name, Some(back.elapsed()));
            }
            Event::Halt(a, b) => {
                let names = [a.to_string(), b.to_string()];
                self.shared.halted.store(true, Ordering::SeqCst);
                for name in &names {
                    self.devnet.run("kill", &["node", name]);
                }
                // Votes already sent may still decide one block.
                self.pass(secs(5));
                let left: Vec<usize> = (0..N).filter(|i| *i != a && *i != b).collect();
                let halted_at = self.devnet.highest(&left);
                self.pass(self.down);
                assert_eq!(
                    self.devnet.highest(&left),
                    halted_at,
                    "SAFETY: two validators of four finalized a block alone"
                );
                let back = Instant::now();
                for name in &names {
                    self.devnet.run("restart", &["node", name]);
                }
                self.wait("the halted chain moving again", || {
                    self.devnet.highest(&left) >= halted_at + 3
                });
                self.shared.halted.store(false, Ordering::SeqCst);
                self.note(
                    "chain_resumed",
                    &format!("{a} and {b} at height {halted_at}"),
                    Some(back.elapsed()),
                );
                for i in [a, b] {
                    self.catch_up(i, back);
                }
            }
            Event::Burst => {
                self.shared.burst.fetch_add(BURST, Ordering::SeqCst);
                self.note("burst", &BURST.to_string(), None);
            }
            Event::JoinFromGenesis => self.join(0, None),
            Event::JoinFromSnapshot => self.join(1, Some(ANCHOR)),
            Event::RaisePrice => {
                // Payments pay the higher price from now, which the lower one also accepts.
                let price = self.shared.price.load(Ordering::SeqCst);
                self.shared.price.store(price * 2, Ordering::SeqCst);
                self.change_price(0, price * 2);
            }
            Event::RestorePrice => {
                let price = self.shared.price.load(Ordering::SeqCst);
                self.change_price(1, price / 2);
                self.shared.price.store(price / 2, Ordering::SeqCst);
            }
            Event::Slash => {
                let tx = self.slash();
                self.post(&tx);
                self.metered("hux_slashes_total", 1);
                self.note("slashed", &SLASHED.to_string(), None);
            }
        }
    }

    /// Follower `k` joins, from genesis or from validator `from`'s certified snapshot, and
    /// reaches the tip.
    fn join(&mut self, k: usize, from: Option<usize>) {
        let begin = Instant::now();
        let mut args = vec![k.to_string()];
        args.extend(from.map(|i| i.to_string()));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.devnet.run("join", &args);
        self.shared.followers.store(k + 1, Ordering::SeqCst);
        let took = self.catch_up(N + k, begin);
        let kind = match from {
            None => "joined_from_genesis",
            Some(_) => "joined_from_snapshot",
        };
        self.note(kind, &k.to_string(), Some(took));
    }

    /// Validator `i`'s offline key directory.
    fn offline(&self, i: usize) -> PathBuf {
        self.devnet.path().join(format!("offline/v{i}"))
    }

    /// Validator `i`'s registration.
    fn registration(&self, i: usize) -> ValidatorRegistration {
        let path = self.devnet.path().join(format!("offline/v{i}.reg"));
        ValidatorRegistration::decode(&tool::read(&path).unwrap()).unwrap()
    }

    /// The chain's `done + 1`-th parameter change, setting the gas price: signed by three
    /// validators' offline `Transaction` keys, a quorum.
    fn change_price(&mut self, done: u64, price: u64) {
        let at_genesis: &Resource = self
            .genesis
            .allocations
            .iter()
            .find(|r| is_parameters(r))
            .expect("parameters in state");
        let governed = params_at_genesis(self.genesis, NET).governed();
        let priced = |gas_price| Parameters {
            gas_price,
            ..governed
        };
        // The one live now: genesis's, or what the first change made, twice genesis's price.
        let current = if done == 0 {
            at_genesis.clone()
        } else {
            parameters_resource(
                at_genesis.suite,
                &priced(governed.gas_price * 2),
                at_genesis.nonce + done,
            )
        };
        let signers: Vec<_> = (0..3)
            .map(|i| {
                let master = master(&self.offline(i)).unwrap();
                let seed = keygen::transaction_seed(&master, CHAIN_INDEX).unwrap();
                let id = self.registration(i).validator_id();
                (id, keygen::transaction_keypair(&seed).unwrap())
            })
            .collect();
        let signers: Vec<_> = signers.iter().map(|(id, key)| (*id, key)).collect();
        let tx = builder::change_parameters(NET, &current, &priced(price), &signers).unwrap();
        self.post(&tx);
        self.metered("hux_parameter_changes_total", u128::from(done) + 1);
        self.note("gas_price", &price.to_string(), None);
    }

    /// The slash of [`SLASHED`], on two votes its key for this epoch signs here.
    fn slash(&self) -> Transaction {
        let registration = self.registration(SLASHED);
        let voter: ValidatorId = registration.validator_id();
        let height = self.highest();
        let epoch = height / registration.terms().epoch_heights;
        let master = master(&self.offline(SLASHED)).unwrap();
        let seed = keygen::vote_seed(&master, CHAIN_INDEX, epoch).unwrap();
        let key = keygen::vote_keypair(&seed).unwrap();
        let vote = |block: u8| {
            Vote::sign(
                &key,
                AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
                NET,
                height,
                0,
                VotePhase::Prepare,
                BlockId([block; 32]),
                voter,
            )
            .unwrap()
        };
        let evidence = Evidence::DoubleSign(DoubleSign::new(vote(0xA0), vote(0xB0)).unwrap());
        let bond = self
            .genesis
            .allocations
            .iter()
            .find(|r| bond_validator(r) == Some(voter))
            .expect("the validator's bond");
        builder::slash(NET, bond, evidence).unwrap()
    }
}

/// Posts `tx` to the next running validator in turn that is at the tip; the anchor if none is.
fn submit(devnet: &Devnet, shared: &Shared, turn: &mut usize, tx: &Transaction) -> Answer {
    let top = shared.highest.load(Ordering::SeqCst);
    let nodes = shared.nodes.lock().unwrap().clone();
    let node = (0..N)
        .map(|k| (*turn + k) % N)
        .find(|&i| {
            nodes[i]
                .as_ref()
                .is_some_and(|s| s.height + 1 >= top && !s.catching_up)
        })
        .unwrap_or(ANCHOR);
    *turn = node + 1;
    match http::request(devnet.http(node), "POST", "/transactions", &tx.encode()) {
        Ok((200, _)) => Answer::Admitted,
        Ok((_, why)) => Answer::Refused(why),
        Err(_) => Answer::Unanswered,
    }
}

/// The load's thread: a payment a second, a program every `program_every`, and each burst as fast
/// as the nodes take it, until the soak turns it off.
fn pay(devnet: &Devnet, shared: &Shared, mut load: Load, program_every: Duration) -> Load {
    let _alarm = watch::Alarm(shared, "load");
    let mut turn = 0;
    let mut next = Instant::now();
    let mut next_program = next + program_every;
    while !shared.load_off.load(Ordering::SeqCst) {
        let price = shared.price.load(Ordering::SeqCst);
        let mut send = |tx: &Transaction| submit(devnet, shared, &mut turn, tx);
        load.pay(price, &mut send);
        if Instant::now() >= next_program {
            load.run_program(price, &mut send);
            next_program += program_every;
        }
        if shared.burst.load(Ordering::SeqCst) > 0 {
            shared.burst.fetch_sub(1, Ordering::SeqCst);
            next = Instant::now();
            continue;
        }
        // One a second; time lost to a slow answer is not made up in a burst of its own.
        next = (next + secs(1)).max(Instant::now());
        shared.sleep_until(next);
    }
    load
}

/// What the stopped ledgers showed.
struct Ledgers {
    /// The lowest tip among the validators.
    height: u64,
    committed: BTreeSet<TxId>,
    /// What the anchor's blocks encode to.
    block_bytes: u64,
    ledger_bytes: u64,
    /// HUX the live state holds.
    hux: u128,
    resources: u64,
    nullifiers: u64,
}

/// Opens every stopped ledger in turn: audits it, holds its blocks to the anchor's, and reads the
/// anchor's transactions.
fn read_ledgers(devnet: &Devnet) -> Ledgers {
    let anchor = devnet.ledger(&format!("v{ANCHOR}/data/ledger.redb"));
    let tip = anchor.tip().unwrap().unwrap().height;
    let mut chain: Vec<BlockId> = Vec::new();
    let mut committed = BTreeSet::new();
    let (mut block_bytes, mut slashes, mut changes) = (0, 0, 0);
    for h in 0..=tip {
        let block = anchor.store().block(h).unwrap().expect("the whole history");
        chain.push(block.id());
        block_bytes += block.encode().len() as u64;
        let (s, c) = economy_of(&block);
        (slashes, changes) = (slashes + s, changes + c);
        for tx in &block.body {
            assert!(committed.insert(tx.id()), "a transaction committed twice");
        }
    }
    assert_eq!((slashes, changes), (1, 2), "slashes and parameter changes");
    let mut hux = 0;
    anchor
        .store()
        .scan_resources(&mut |(_, resource)| {
            if resource.label == hux_label() {
                hux += resource.quantity;
            }
            Ok(())
        })
        .unwrap();
    let sizes = anchor.store().sizes().unwrap();
    audit(anchor.store()).expect("the anchor's ledger is consistent");
    drop(anchor);

    let mut height = tip;
    for name in ["v0", "v1", "v2", "f0", "f1"] {
        let ledger = devnet.ledger(&format!("{name}/data/ledger.redb"));
        audit(ledger.store()).unwrap_or_else(|e| panic!("{name}'s ledger: {e}"));
        let theirs = ledger.tip().unwrap().unwrap().height;
        let common = theirs.min(tip);
        height = height.min(theirs);
        // Only the follower restored from a snapshot lacks its first blocks.
        let first = (0..=common)
            .find(|h| ledger.store().block(*h).unwrap().is_some())
            .expect("a block");
        assert!(first == 0 || name == "f1", "{name} starts at {first}");
        for h in first..=common {
            let block = ledger.store().block(h).unwrap().expect("no gap");
            assert_eq!(
                block.id(),
                chain[h as usize],
                "SAFETY: {name} disagrees at height {h}"
            );
        }
    }
    let file = devnet.path().join(format!("v{ANCHOR}/data/ledger.redb"));
    Ledgers {
        height,
        committed,
        block_bytes,
        ledger_bytes: std::fs::metadata(file).unwrap().len(),
        hux,
        resources: sizes.resources,
        nullifiers: sizes.spent,
    }
}

const MIB: u64 = 1024 * 1024;

/// Holds the disk to its bounds: a ledger file within a fixed multiple of what its blocks encode
/// to (redb grows a file in regions and keeps freed pages; about 2.2 times, measured), the stores
/// that keep no history small.
fn check_disk(devnet: &Devnet, ledgers: &Ledgers) {
    assert!(
        ledgers.ledger_bytes <= 4 * ledgers.block_bytes + 64 * MIB,
        "GROWTH: a ledger of {} bytes for {} bytes of blocks",
        ledgers.ledger_bytes,
        ledgers.block_bytes
    );
    for i in 0..N {
        for file in ["data/consensus.redb", "signer.redb"] {
            let path = devnet.path().join(format!("v{i}/{file}"));
            let bytes = std::fs::metadata(&path).unwrap().len();
            assert!(bytes <= 64 * MIB, "GROWTH: {}: {bytes}", path.display());
        }
    }
}

/// Where the soak keeps what it gathers: `HUX_SOAK_DIR`, which must not exist, or a scratch
/// directory removed at the end.
fn directory() -> (PathBuf, Option<TempDir>) {
    match std::env::var_os("HUX_SOAK_DIR") {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            assert!(!dir.exists(), "{} exists", dir.display());
            std::fs::create_dir_all(&dir).unwrap();
            (dir, None)
        }
        None => {
            let scratch = TempDir::new("soak");
            (scratch.path().to_path_buf(), Some(scratch))
        }
    }
}

fn report(out: &Path, lines: &[String]) {
    let text = lines.join("\n") + "\n";
    print!("{text}");
    std::fs::write(out.join("summary.txt"), text).unwrap();
}

#[test]
#[ignore = "five minutes to a day long: scripts/g7-gate.sh and scripts/g7-soak.sh run it (D26)"]
fn g7_t1_a_devnet_survives_crashes_halts_and_load_without_unbounded_growth() {
    let total = std::env::var("HUX_SOAK_SECONDS").map_or(300, |v| {
        v.parse::<u64>()
            .expect("HUX_SOAK_SECONDS is a number of seconds")
    });
    assert!(total >= 300, "every event needs 300 s to fit");
    let long = total >= LONG;
    let (out, scratch) = directory();
    // Short epochs, so every signer changes keys many times; enough never to run out.
    let settings = vec![
        ("HUX_DEVNET_COINS", COINS.to_string()),
        ("HUX_DEVNET_EPOCHS", EPOCHS.to_string()),
        (
            "HUX_DEVNET_EPOCH_HEIGHTS",
            total.div_ceil(EPOCHS_CROSSED).to_string(),
        ),
    ];
    let devnet = Devnet::at(out.join("net"), scratch, 0, settings);
    devnet.run("init", &[&N.to_string()]);
    devnet.run("start", &[]);
    devnet.reach(&(0..N).collect::<Vec<_>>(), 2);

    let genesis = decode_genesis(&tool::read(&devnet.path().join("chain/genesis.bin")).unwrap());
    let genesis = genesis.unwrap();
    let supply: u128 = genesis
        .allocations
        .iter()
        .filter(|r| r.label == hux_label())
        .map(|r| r.quantity)
        .sum();
    let price = params_at_genesis(&genesis, NET).gas_price;
    let mut load = Load::new(&genesis, &devnet.path().join("offline/load.seed"));

    let shared = Shared::new(price);
    let began = SystemTime::now();
    let mut run = Run {
        devnet: &devnet,
        shared: &shared,
        genesis: &genesis,
        events: watch::csv(
            &out,
            "events.csv",
            "seconds,height,event,detail,took_seconds",
        ),
        down: secs(if long { 30 } else { 10 }),
        recovered: BTreeMap::new(),
    };
    let (load, burned) = std::thread::scope(|scope| {
        let _ending = Ending(&shared);
        scope.spawn(|| watch::tips(&devnet, &shared));
        scope.spawn(|| watch::sample(&devnet, &shared, &out));
        let deploy_by = Instant::now() + DEADLINE;
        load.deploy(
            price,
            &mut |tx| submit(&devnet, &shared, &mut 0, tx),
            || {
                assert!(Instant::now() < deploy_by, "the program was never deployed");
                std::thread::sleep(Duration::from_millis(500));
            },
        );
        let program_every = secs(if long { 60 } else { 20 });
        let (on, with) = (&devnet, &shared);
        let paying = scope.spawn(move || pay(on, with, load, program_every));

        for (at, event) in schedule(total) {
            run.pass(at.saturating_sub(shared.begin.elapsed()));
            run.act(event);
        }
        run.pass(secs(total).saturating_sub(shared.begin.elapsed()));

        // The load ends and the pools drain, so only empty blocks follow and the anchor's last
        // count of the burn is the whole chain's.
        shared.load_off.store(true, Ordering::SeqCst);
        while !paying.is_finished() {
            run.pass(Duration::from_millis(200));
        }
        let load = paying.join().unwrap();
        run.wait("every pool empty", || {
            (0..N).all(|i| devnet.number(i, "mempool") == Some(0))
        });
        let drained = run.highest();
        run.wait("every node two heights past the last payment", || {
            (0..N + 2).all(|i| run.height(i).is_some_and(|h| h >= drained + 2))
        });
        (load, devnet.metrics(ANCHOR)["hux_burned_total"])
    });
    run.check();
    // A machine that slept stops the run's clock, not the wall's: the hours claimed must be real.
    let ran = shared.begin.elapsed();
    let wall = began.elapsed().unwrap_or(ran);
    assert!(
        wall.abs_diff(ran) < STALL,
        "the machine slept: {ran:?} by the run's clock, {wall:?} by the wall's"
    );
    devnet.run("stop", &[]);
    for name in ["node0", "node1", "node2", "node3", "follower0", "follower1"] {
        devnet.assert_stopped(name);
    }

    let ledgers = read_ledgers(&devnet);
    check_disk(&devnet, &ledgers);
    assert_eq!(
        supply - ledgers.hux,
        burned,
        "the HUX missing from the state is what the anchor metered as burned"
    );
    // Live now: genesis, less the coins merged and the bond burned, and the program's code.
    assert!(
        ledgers.resources <= genesis.allocations.len() as u64 + 1,
        "GROWTH: {} live resources from {}",
        ledgers.resources,
        genesis.allocations.len()
    );
    let sent = &load.sent;
    // The slash and the two changes are the soak's own, posted beside the load.
    let own = 3;
    let strangers = ledgers.committed.difference(&sent.offered).count();
    assert_eq!(strangers, own, "a transaction the soak did not send");
    let lost = sent.admitted.difference(&ledgers.committed).count() as u64;
    let Tally {
        admitted,
        refused,
        unanswered,
    } = sent.tally;
    assert!(
        lost <= 5 + admitted / 200,
        "{lost} of {admitted} admitted transactions never committed"
    );
    assert!(
        admitted >= total * 8 / 10,
        "only {admitted} transactions admitted in {total} s"
    );
    let epoch_heights = total.div_ceil(EPOCHS_CROSSED);
    assert!(
        ledgers.height >= 2 * epoch_heights,
        "the vote keys rotated under twice"
    );

    let mut lines = vec![
        format!(
            "G7-T1 soak · {}-{} · {:.0} s · {} validators, 2 followers · reached height {} \
             ({} vote-key epochs)",
            std::env::consts::ARCH,
            std::env::consts::OS,
            ran.as_secs_f64(),
            N,
            ledgers.height,
            ledgers.height / epoch_heights
        ),
        format!(
            "  blocks: one every {:.2} s on average; the longest wait outside a planned halt {:.1} s",
            ran.as_secs_f64() / ledgers.height as f64,
            shared.longest_gap.lock().unwrap().as_secs_f64()
        ),
        format!(
            "  transactions: {} committed; {admitted} admitted, {lost} of them lost; \
             {refused} turns refused, {unanswered} unanswered; {burned} HUX burned",
            ledgers.committed.len()
        ),
        format!(
            "  state: {} live resources (genesis {}), {} nullifiers; ledger {:.1} MiB for {:.1} \
             MiB of blocks",
            ledgers.resources,
            genesis.allocations.len(),
            ledgers.nullifiers,
            ledgers.ledger_bytes as f64 / MIB as f64,
            ledgers.block_bytes as f64 / MIB as f64
        ),
        format!(
            "  metrics scrapes missed (a node restarting or catching up): {}",
            shared.scrapes_missed.load(Ordering::SeqCst)
        ),
    ];
    for (what, took) in &run.recovered {
        let mut took = took.clone();
        took.sort_unstable();
        lines.push(format!(
            "  {what}: {} times, median {:.1} s, longest {:.1} s",
            took.len(),
            took[took.len() / 2].as_secs_f64(),
            took[took.len() - 1].as_secs_f64()
        ));
    }
    let memory = shared.memory.lock().unwrap();
    let mut leaks = Vec::new();
    for name in ["node3", "signer3", "follower0", "follower1"] {
        let samples = &memory[name];
        assert!(
            samples.iter().all(|s| s.pid == samples[0].pid),
            "{name} was restarted"
        );
        let mib = |bytes: u64| bytes as f64 / MIB as f64;
        let peak = mib(samples.iter().map(|s| s.bytes).max().unwrap());
        // A signer's cache, 8 MiB, is within the slack.
        let full = if name.starts_with("signer") {
            0
        } else {
            NODE_FULL
        };
        lines.push(match levelled(samples, full) {
            Ok(Some((early, late))) => format!(
                "  memory of {name}: level, {:.1} then {:.1} MiB, peak {peak:.1}",
                mib(early),
                mib(late)
            ),
            Ok(None) => format!("  memory of {name}: peak {peak:.1} MiB (too short to judge)"),
            Err((early, late)) => {
                leaks.push(name);
                format!(
                    "  memory of {name}: GROWING, {:.1} then {:.1} MiB, peak {peak:.1}",
                    mib(early),
                    mib(late)
                )
            }
        });
    }
    report(&out, &lines);
    assert!(leaks.is_empty(), "GROWTH: the memory of {leaks:?}");
}

// ─── The soak's own rules ────────────────────────────────────────────────────────────────────

#[test]
fn every_event_is_in_the_shortest_and_the_longest_schedule_and_none_touches_the_anchor() {
    for total in [300, LONG, 24 * 3_600] {
        let events = schedule(total);
        let has = |event: Event| events.iter().any(|(_, e)| *e == event);
        for event in [
            Event::Burst,
            Event::JoinFromGenesis,
            Event::JoinFromSnapshot,
            Event::RaisePrice,
            Event::RestorePrice,
            Event::Slash,
        ] {
            assert!(has(event), "{total} s: no {event:?}");
        }
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Halt(..))));
        for i in 0..N {
            assert_eq!(has(Event::CrashNode(i)), i != ANCHOR, "{total} s: node {i}");
            assert_eq!(
                has(Event::CrashSigner(i)),
                i != ANCHOR,
                "{total} s: signer {i}"
            );
            assert!(!events.iter().any(|(_, e)| {
                matches!(e, Event::Halt(a, b) if *a == ANCHOR || *b == ANCHOR || a == b)
            }));
        }
        assert!(events.is_sorted_by_key(|(at, _)| *at));
        assert!(events.iter().all(|(at, _)| *at < secs(total)));
    }
    // The owner's choices for the day (D26).
    let day = schedule(24 * 3_600);
    let count = |is: fn(&Event) -> bool| day.iter().filter(|(_, e)| is(e)).count();
    assert_eq!(count(|e| matches!(e, Event::Halt(..))), 4);
    assert_eq!(count(|e| matches!(e, Event::Burst)), 24);
    assert_eq!(
        count(|e| matches!(e, Event::CrashNode(_) | Event::CrashSigner(_))),
        287
    );
}

#[test]
fn a_slow_leak_is_not_level_and_a_filling_cache_is() {
    // A day of samples a minute apart, `bytes` of MiB at each hour.
    let day = |bytes: fn(f64) -> f64| -> Vec<Memory> {
        (0..24 * 60)
            .map(|m| Memory {
                at: f64::from(m) * 60.0,
                pid: 1,
                bytes: (bytes(f64::from(m) / 60.0) * MIB as f64) as u64,
            })
            .collect()
    };
    // Filling for four hours, then flat, a sample in seven high.
    let cache = day(|h| 40.0 + 20.0 * h.min(4.0) + if (h * 60.0) % 7.0 < 1.0 { 30.0 } else { 0.0 });
    let level = Ok(Some((120 * MIB, 120 * MIB)));
    assert_eq!(levelled(&cache, NODE_FULL), level);
    assert_eq!(levelled(&cache, 0), level);
    // Four MiB an hour, for ever: a leak, in a node or a signer.
    let leak = day(|h| 100.0 + 4.0 * h);
    assert!(levelled(&leak, NODE_FULL).is_err());
    assert!(levelled(&leak, 0).is_err());
    // A node's cache, empty for the first third of the warm samples and full for the last: no
    // leak. The same rise in a signer, which has no such cache, is one.
    let refilled = day(|h| if h < 13.0 { 25.0 } else { 105.0 });
    assert_eq!(
        levelled(&refilled, NODE_FULL),
        Ok(Some((25 * MIB, 105 * MIB)))
    );
    assert!(levelled(&refilled, 0).is_err());
    // The same leak under the same cache: the full cache does not hide it.
    let both = day(|h| 4.0 * h + if h < 13.0 { 25.0 } else { 105.0 });
    assert!(levelled(&both, NODE_FULL).is_err());
    // Too short to say.
    assert_eq!(levelled(&cache[..60], NODE_FULL), Ok(None));
    assert_eq!(levelled(&[], NODE_FULL), Ok(None));
}

/// A node as the load sees one: it admits a transaction whose inputs are live and unclaimed.
#[derive(Default)]
struct FakeNode {
    live: BTreeSet<ResourceCommitment>,
    pool: Vec<Transaction>,
    committed: BTreeSet<TxId>,
    asked: u64,
}

impl FakeNode {
    /// Every fifth request goes unanswered, admitted or not in turn.
    fn submit(&mut self, tx: &Transaction) -> Answer {
        self.asked += 1;
        let unanswered = self.asked.is_multiple_of(5);
        if unanswered && self.asked.is_multiple_of(2) {
            return Answer::Unanswered;
        }
        let claimed = |c| self.pool.iter().any(|p| p.body.consumed.contains(c));
        let (live, free) = (&self.live, &tx.body.consumed);
        if !free.iter().all(|c| live.contains(c) && !claimed(c)) {
            return Answer::Refused("not live".into());
        }
        self.pool.push(tx.clone());
        if unanswered {
            Answer::Unanswered
        } else {
            Answer::Admitted
        }
    }

    /// Commits the pool, or loses it, as a crash or a dearer price does.
    fn block(&mut self, lose: bool) {
        for tx in std::mem::take(&mut self.pool) {
            if !lose {
                tx.body.consumed.iter().for_each(|c| {
                    assert!(self.live.remove(c), "a coin spent twice");
                });
                self.live.extend(&tx.body.created);
                self.committed.insert(tx.id());
            }
        }
    }
}

/// The load goes on for a day through lost, unanswered and refused payments and a change of price,
/// which the five-minute soak hardly meets.
#[test]
fn every_lane_goes_on_after_lost_unanswered_and_refused_payments() {
    let dir = TempDir::new("lanes");
    let key_file = dir.path().join("load.seed");
    tool::write_new(&key_file, &[7; 32], true).unwrap();
    let key = tool::keys::load_keypair(&zeroize::Zeroizing::new([7; 32])).unwrap();
    let suite = AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1);
    // 64 coins go to the program; four lanes are left.
    let coins: Vec<Resource> = (0..68)
        .map(|n| owned_resource(suite, key.public_key(), hux_label(), 1_000_000, n))
        .collect();
    let mut node = FakeNode {
        live: coins.iter().map(Resource::commitment).collect(),
        ..FakeNode::default()
    };
    let genesis = GenesisConfig {
        suite: AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
        allocations: coins,
        causal_stamp: CausalStamp {
            vclock: [(0, 0)].into_iter().collect(),
            hlc: 0,
        },
        timestamp: 0,
        chain_spec: None,
    };
    let mut load = Load::new(&genesis, &key_file);
    let shared = std::cell::RefCell::new(&mut node);
    load.deploy(1, &mut |tx| shared.borrow_mut().submit(tx), || {
        shared.borrow_mut().block(false)
    });
    node.block(false);
    for round in 0..60u64 {
        let price = if (20..40).contains(&round) { 2 } else { 1 };
        for _ in 0..4 {
            load.pay(price, &mut |tx| node.submit(tx));
        }
        load.run_program(price, &mut |tx| node.submit(tx));
        // Two rounds share a block now and then, so a lane's turn comes before it commits.
        if round % 7 != 0 {
            node.block(round % 5 == 0);
        }
    }
    let tally = load.sent.tally;
    assert!(tally.refused > 0 && tally.unanswered > 0, "{tally:?}");
    assert!(node.committed.is_subset(&load.sent.offered));
    // With every block now committed and every answer given, no lane is stuck.
    node.block(false);
    node.asked = 0;
    for lane in 0..5 {
        let before = load.sent.tally.admitted;
        let mut send = |tx: &Transaction| {
            node.asked = 0;
            node.submit(tx)
        };
        if lane < 4 {
            load.pay(1, &mut send);
        } else {
            load.run_program(1, &mut send);
        }
        assert_eq!(load.sent.tally.admitted, before + 1, "lane {lane} is stuck");
    }
}

#[test]
fn the_memory_tool_and_the_metrics_are_read_as_written() {
    let line = "zsh [18187]: 64-bit    Footprint: 1888 KB (16384 bytes per page)";
    assert_eq!(watch::parse_footprint(line), Some(1_888 * 1_024));
    assert_eq!(watch::parse_footprint("Footprint: 2 MB (…"), Some(2 * MIB));
    assert_eq!(watch::parse_footprint("no such process"), None);
    let text = "# TYPE x counter\nx_total{site=\"vote\",how=\"a\"} 3\nh 7\n# EOF\n";
    let samples = watch::samples(text);
    assert_eq!(samples.len(), 2);
    assert_eq!(samples[1], ("h".to_string(), "7".to_string()));
    assert_eq!(
        watch::field(&samples[0].0),
        "\"x_total{site=\"\"vote\"\",how=\"\"a\"\"}\""
    );
}
