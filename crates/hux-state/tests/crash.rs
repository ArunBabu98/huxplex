//! **G3-T5 — crash consistency** ([plan](../../../docs/18-implementation-plan/06-g3-hrm-state.md),
//! decision D2; ADR-0024 §2).
//!
//! > Kill the process at randomized points during commit; on restart the ledger is at a
//! > consistent height. No partial block: the stored tip's `state_root` equals the root
//! > recomputed from the stored sets.
//!
//! # How
//!
//! The test binary runs **itself** as a child process (selected by an environment variable),
//! and the child applies a pre-built chain to a [`RedbStore`], printing `committed <height>`
//! after each commit returns. The parent kills it with `SIGKILL`, which no handler can delay or
//! clean up after, at a random point. It then reopens the file and checks:
//!
//! 1. it **opens**: redb repairs to its last committed transaction;
//! 2. it passes the full [`audit`]: every key reachable, no orphan node, no missing row, and the
//!    tip's `state_root` the stored roots';
//! 3. the tip is **the chain's** block at its height, so nothing was half-applied or invented;
//! 4. **every acknowledged commit survived** (`stored ≥ acknowledged`), and at most the one
//!    commit in flight went through unacknowledged (`stored ≤ acknowledged + 1`);
//! 5. **no block is half-pruned**: the child prunes witnesses two blocks behind its tip (S8), in
//!    a write transaction of its own, so kills land there too. Every block at or below the
//!    stored mark has no witnesses, and every block above it has all of them.
//!
//! The next trial's child resumes from whatever the kill left, so recovery is also tested as the
//! start of more work, not only as something to inspect.
//!
//! # Where the kills land
//!
//! A kill after a fixed delay drifts with machine speed: on a fast runner most would land after
//! the child had finished. So kills key off the child's progress instead. Most trials wait for a
//! random target height to be acknowledged, then kill after a random fraction of a block's time,
//! so the kill falls in the validation or the commit of the next block. The rest kill during
//! startup and genesis. Per-block time is measured by a calibration run.

mod common;

use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Instant,
};

use common::*;
use hux_crypto::signature::Keypair;
use hux_state::{
    ledger::Ledger,
    store::{StateStore, audit, memory::MemoryStore, redb::RedbStore},
};
use hux_types::{
    codec::Codec,
    consensus::{Block, BlockId, Resource},
};

/// Set in the child's environment to the trial directory: "you are the child".
const CHILD_ENV: &str = "HUX_STATE_G3_T5_CHILD";
/// This test's name, which the child is started with.
const TEST: &str = "g3_t5_a_killed_commit_leaves_a_consistent_ledger";

/// Blocks after genesis, transfers per block, owners passing resources round.
const BLOCKS: u64 = 30;
const TXS_PER_BLOCK: usize = 6;
const OWNERS: usize = 6;
/// Kill trials after the calibration run.
const TRIALS: usize = 24;

fn owners() -> Vec<Keypair> {
    (0..OWNERS as u8).map(|i| key(50 + i)).collect()
}

/// Genesis: four resources per owner. Deterministic, so the child rebuilds the same config.
fn allocations(owners: &[Keypair]) -> Vec<Resource> {
    owners
        .iter()
        .enumerate()
        .flat_map(|(i, owner)| (0..4).map(move |j| owned(owner, HUX, 100, (i * 4 + j) as u64)))
        .collect()
}

#[test]
fn g3_t5_a_killed_commit_leaves_a_consistent_ledger() {
    if let Ok(dir) = std::env::var(CHILD_ENV) {
        child(Path::new(&dir));
        // Skip the harness's summary: the parent reads only `committed` lines anyway.
        std::process::exit(0);
    }

    let dir = TempDir::new("g3-t5");
    let expected = write_chain(dir.path());
    let db = dir.path().join("ledger.redb");

    // Calibration: one uninterrupted run, which must reach the chain's tip.
    let started = Instant::now();
    let mut run = Run::spawn(dir.path());
    run.wait_for(0);
    let genesis_time = started.elapsed();
    let full = run.finish();
    assert_eq!(
        full.acknowledged,
        Some(BLOCKS),
        "the calibration run did not finish"
    );
    let per_block = started.elapsed().saturating_sub(genesis_time) / BLOCKS as u32;
    check_recovered(&db, &expected, None, full.acknowledged);
    fs::remove_file(&db).unwrap();

    let mut rng = Rng(0x6735_0000_0000_0005);
    // Statistics only: where a kill lands within a block depends on the machine, so they are
    // reported, never asserted. The mutation checks in the plan are what show the kills reach
    // the commit.
    let (mut in_flight_landed, mut interrupted, mut early) = (0, 0, 0);
    let mut stored: Option<u64> = None;
    for trial in 0..TRIALS {
        let mut run = Run::spawn(dir.path());
        let first = stored.map_or(0, |h| h + 1);
        if trial % 4 == 0 || first >= BLOCKS - 1 {
            // During startup or genesis, or at the start of a resumed run.
            thread::sleep(genesis_time.mul_f64(rng.unit() * 1.2));
            early += 1;
        } else {
            let target = first + rng.below(BLOCKS - 1 - first);
            run.wait_for(target);
            thread::sleep(per_block.mul_f64(rng.unit() * 1.5));
        }
        let outcome = run.kill();

        let height = check_recovered(&db, &expected, stored, outcome.acknowledged);
        if !outcome.finished {
            interrupted += 1;
        }
        // The kill fell after the commit was on its way to disk but before it was acknowledged.
        if height > outcome.acknowledged.max(stored) {
            in_flight_landed += 1;
        }
        stored = height;
        if stored.is_some_and(|h| h >= BLOCKS - 1) {
            fs::remove_file(&db).unwrap();
            stored = None;
        }
    }
    eprintln!(
        "G3-T5: {TRIALS} kills ({early} early), {interrupted} before the chain's end; the commit \
         in flight survived unacknowledged {in_flight_landed} times; every reopen consistent"
    );
    // Robust to machine speed: a mid-chain kill waits for a height at least two blocks short of
    // the end, then at most 1.5 blocks' time. Most runs must really have been cut short.
    assert!(
        interrupted >= TRIALS / 2,
        "only {interrupted} of {TRIALS} kills interrupted the chain"
    );
}

/// Builds the chain in memory, writes each block after genesis to `<dir>/chain/<height>.bin`,
/// and returns every block's id by height.
fn write_chain(dir: &Path) -> Vec<BlockId> {
    let owners = owners();
    let genesis = allocations(&owners);
    let mut ledger = Ledger::open(MemoryStore::new(), params());
    ledger.init_genesis(&config(genesis.clone())).unwrap();

    // Each owner's live resources; each transfer passes one on to the next owner.
    let mut held: Vec<Vec<Resource>> = vec![Vec::new(); OWNERS];
    for (i, resource) in genesis.into_iter().enumerate() {
        held[i / 4].push(resource);
    }
    let chain = dir.join("chain");
    fs::create_dir_all(&chain).unwrap();
    let mut nonce = 1_000;
    let mut from = 0;
    for _ in 1..=BLOCKS {
        let mut txs = Vec::new();
        for _ in 0..TXS_PER_BLOCK {
            let to = (from + 1) % OWNERS;
            let input = held[from].remove(0);
            let output = owned(&owners[to], HUX, 100, nonce);
            nonce += 1;
            txs.push(transfer(&[input], &[&owners[from]], vec![output.clone()]));
            held[to].push(output);
            from = to;
        }
        let block = extend(&mut ledger, txs);
        fs::write(
            chain.join(format!("{}.bin", block.header.height)),
            block.encode(),
        )
        .unwrap();
    }
    (0..=BLOCKS)
        .map(|h| ledger.store().block(h).unwrap().unwrap().header.id())
        .collect()
}

/// The child: open (or create) the store, commit genesis if absent, then every stored block
/// above the tip, acknowledging each commit on stdout once `commit` has returned.
fn child(dir: &Path) {
    let store = RedbStore::open(dir.join("ledger.redb")).expect("child: open");
    let mut ledger = Ledger::open(store, params());
    let mut next = match ledger.tip().unwrap() {
        Some(tip) => tip.height + 1,
        None => {
            ledger
                .init_genesis(&config(allocations(&owners())))
                .unwrap();
            println!("committed 0");
            1
        }
    };
    while let Ok(bytes) = fs::read(dir.join("chain").join(format!("{next}.bin"))) {
        ledger.apply_block(&Block::decode(&bytes).unwrap()).unwrap();
        println!("committed {next}");
        // Prune as a node would behind a two-block finality lag (S8): a second kind of write
        // transaction for the kills to land in.
        if next >= 2 {
            ledger.prune_witnesses(next - 2).unwrap();
        }
        next += 1;
    }
}

/// Reopens the store after a run and checks G3-T5's four properties. `previous` is the height the
/// run started from, durable before it began; `acknowledged`, the last height the run reported
/// committed. Returns the stored height.
fn check_recovered(
    db: &PathBuf,
    expected: &[BlockId],
    previous: Option<u64>,
    acknowledged: Option<u64>,
) -> Option<u64> {
    let store = RedbStore::open(db).expect("the store did not reopen after a kill");
    let audit = audit(&store).expect("the reopened store fails its audit");
    let height = audit.tip.map(|(height, id)| {
        assert_eq!(
            id, expected[height as usize],
            "the tip at height {height} is not the chain's block"
        );
        height
    });
    check_pruning(&store, height);
    // `None < Some(_)`: no height is below any height.
    let durable = previous.max(acknowledged);
    assert!(
        height >= durable,
        "a durable commit was lost: started at {previous:?}, acknowledged {acknowledged:?}, \
         stored {height:?}"
    );
    let at_most = durable.map_or(0, |d| d + 1);
    assert!(
        height.is_none_or(|h| h <= at_most),
        "more than the one in-flight commit went through unacknowledged: started at \
         {previous:?}, acknowledged {acknowledged:?}, stored {height:?}"
    );
    height
}

/// No block is half-pruned: every stored block at or below the pruning mark has no witnesses,
/// every one above it has all of them (one per transfer), and the mark is not above the tip.
fn check_pruning(store: &RedbStore, height: Option<u64>) {
    let mark = store.pruned_through().unwrap();
    let Some(height) = height else {
        assert_eq!(mark, None, "a pruning mark before genesis");
        return;
    };
    assert!(
        mark.is_none_or(|m| m <= height),
        "pruned through {mark:?}, above the tip at {height}"
    );
    for h in 1..=height {
        let block = store.block(h).unwrap().unwrap();
        let witnesses: usize = block.body.iter().map(|tx| tx.witnesses.len()).sum();
        let expected = if mark.is_some_and(|m| h <= m) {
            0
        } else {
            TXS_PER_BLOCK
        };
        assert_eq!(
            witnesses, expected,
            "block {h} is half-pruned (mark {mark:?})"
        );
    }
}

/// A child process applying the chain.
struct Run {
    process: std::process::Child,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
    acknowledged: Option<u64>,
}

/// How a run ended.
struct Outcome {
    /// The last height the child acknowledged.
    acknowledged: Option<u64>,
    /// Whether it reached the end of the chain before the kill.
    finished: bool,
}

impl Run {
    fn spawn(dir: &Path) -> Run {
        let mut process = Command::new(std::env::current_exe().unwrap())
            .args([TEST, "--exact", "--nocapture", "--test-threads=1", "-q"])
            .env(CHILD_ENV, dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(process.stdout.take().unwrap()).lines();
        Run {
            process,
            lines,
            acknowledged: None,
        }
    }

    /// Reads acknowledgements until `height` is acknowledged. A child that stops before then
    /// failed on its own, which is a test failure, not a crash.
    fn wait_for(&mut self, height: u64) {
        while self.acknowledged.is_none_or(|a| a < height) {
            if !self.read_line() {
                panic!(
                    "the child stopped before height {height}:\n{}",
                    self.stderr()
                );
            }
        }
    }

    /// Reads one line; `false` at the end of the output.
    fn read_line(&mut self) -> bool {
        match self.lines.next() {
            Some(line) => {
                if let Some(height) = line.unwrap().strip_prefix("committed ") {
                    self.acknowledged = Some(height.parse().unwrap());
                }
                true
            }
            None => false,
        }
    }

    /// Kills the child (if it is still running) and collects every acknowledgement it made.
    fn kill(mut self) -> Outcome {
        // An error means it had already exited, which `wait` reports.
        let _ = self.process.kill();
        self.finish()
    }

    /// Waits for the child to end, collecting every acknowledgement it made.
    fn finish(mut self) -> Outcome {
        while self.read_line() {}
        let status = self.process.wait().unwrap();
        let stderr = self.stderr();
        assert!(
            !stderr.contains("panicked"),
            "the child failed on its own:\n{stderr}"
        );
        Outcome {
            acknowledged: self.acknowledged,
            finished: status.success() && self.acknowledged == Some(BLOCKS),
        }
    }

    fn stderr(&mut self) -> String {
        let mut out = String::new();
        if let Some(mut stderr) = self.process.stderr.take() {
            let _ = stderr.read_to_string(&mut out);
        }
        out
    }
}

/// xorshift64*: the suite's deterministic generator. Only *which* heights are targeted is
/// deterministic; where a kill lands within a block depends on the machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    /// Uniform in `[0, 1)`.
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}
