//! **G6-T3, the signer's half** ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md),
//! S2; ADR-0026 §4; D21).
//!
//! > The signer guard is unconditional: a validator cannot be made to sign two different blocks
//! > at one `(height, round)`, including across a restart.
//!
//! # How
//!
//! The harness is G3-T5's (`hux-state/tests/crash.rs`). The test binary runs **itself** as a child
//! process, selected by an environment variable. The child opens the log, imports its keys and
//! signs a seeded stream of requests near its high-water mark. It prints `signed <vote>` after
//! each [`VoteSigner::sign`] returns a vote, and `refused` after each refusal. Its first request
//! is always the mark's slot with a random block: the "restarted with a different mempool" case.
//! The parent kills it with `SIGKILL` at a random point, reopens the log itself and checks:
//!
//! 1. the log **opens**, which also re-verifies every kept vote under its epoch key;
//! 2. **no slot was ever answered with two different votes**, across all children and the log;
//! 3. **every acknowledged vote survived**: the mark is at or above each one, and every
//!    acknowledged vote at the two kept heights is still stored, byte for byte, while every
//!    older height is pruned from the log;
//! 4. at most **one** vote, the one in flight at the kill, is stored without having been
//!    acknowledged, and it is the mark;
//! 5. **the counts are exact**: each epoch's count equals the number of votes ever signed in that
//!    epoch, so a kill neither loses nor double-counts against the 50,000 cap;
//! 6. **a conflicting request is refused** for every slot ever signed, and the identical request
//!    at the mark gets back the stored vote.
//!
//! The next child resumes from whatever the kill left, so recovery is tested as the start of more
//! signing, not only as something to inspect. When the mark reaches the last registered height,
//! the log is removed and the next child creates a new one, so kills also land in creation and in
//! key imports.
//!
//! # Where the kills land
//!
//! Kills key off the child's progress, not a fixed delay, so they land mid-stream on a fast
//! machine too. Most trials wait for a random number of answered requests, then kill after a
//! random fraction of one signature's time, inside the next request's sign-and-commit. The rest
//! kill during startup: creation, opening and key imports. Times come from a calibration run.

mod common;

use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::Instant,
};

use common::{g6t3::*, *};
use hux_signer::{LocalSigner, SignerError, Slot, VoteSigner};
use hux_types::{codec::Codec, consensus::Vote};

/// Set in the child's environment to the trial directory: "you are the child".
const CHILD_ENV: &str = "HUX_SIGNER_G6_T3_CHILD";
/// The child's request-stream seed.
const SEED_ENV: &str = "HUX_SIGNER_G6_T3_SEED";
/// This test's name, which the child is started with.
const TEST: &str = "g6_t3_a_killed_signer_never_equivocates";
/// Requests per child run.
const STEPS: u64 = 120;
/// Kill trials after the calibration run.
const TRIALS: usize = 30;

#[test]
fn g6_t3_a_killed_signer_never_equivocates() {
    if let Ok(dir) = std::env::var(CHILD_ENV) {
        let seed = std::env::var(SEED_ENV).unwrap().parse().unwrap();
        child(Path::new(&dir), seed);
        // Skip the harness's summary: the parent reads only `ready` and `signed` lines.
        std::process::exit(0);
    }

    let dir = TempDir::new("g6-t3");
    // The child must open with the very same registration bytes: write them once for it.
    fs::write(dir.path().join("registration.bin"), registration().encode()).unwrap();
    let log = dir.path().join("signer.redb");
    let mut rng = Rng(0x6763_0000_0000_0003);

    // Calibration: one uninterrupted run, from creation to its last request.
    let started = Instant::now();
    let mut run = Run::spawn(dir.path(), rng.next());
    run.wait_ready();
    let startup = started.elapsed();
    let full = run.finish();
    assert!(
        full.finished && full.answered == STEPS,
        "the calibration run did not finish"
    );
    assert!(!full.votes.is_empty(), "the calibration run signed nothing");
    let per_request = started.elapsed().saturating_sub(startup) / STEPS as u32;
    let mut known = Known::default();
    known.check(&log, &full.votes, &mut rng);

    // Statistics: where a kill lands depends on the machine, so only `interrupted` is asserted.
    let (mut interrupted, mut early, mut in_flight, mut resets) = (0, 0, 0, 0);
    for trial in 0..TRIALS {
        let mut run = Run::spawn(dir.path(), rng.next());
        if trial % 5 == 0 {
            // During creation, opening or key imports.
            thread::sleep(startup.mul_f64(rng.unit() * 1.2));
            early += 1;
        } else {
            run.wait_for(rng.below(STEPS - 2));
            thread::sleep(per_request.mul_f64(rng.unit() * 1.5));
        }
        let outcome = run.kill();
        if !outcome.finished {
            interrupted += 1;
        }
        if known.check(&log, &outcome.votes, &mut rng) {
            in_flight += 1;
        }
        // Out of heights: start a new log, so kills land in creation and imports again.
        if known.high.is_some_and(|h| h.height >= LAST) {
            fs::remove_file(&log).unwrap();
            known = Known::default();
            resets += 1;
        }
    }
    eprintln!(
        "G6-T3 signer: {TRIALS} kills ({early} early), {interrupted} cut a run short; the vote in \
         flight was stored unacknowledged {in_flight} times; {resets} new logs; no slot ever \
         answered twice"
    );
    assert!(
        interrupted >= TRIALS / 2,
        "only {interrupted} of {TRIALS} kills interrupted a run"
    );
}

/// The child: open (or create) the log, import every key not yet held or retired, then sign
/// `STEPS` requests near the mark from the `stream` seed. Each answer is one line on stdout,
/// printed once `sign` has returned: `signed <vote>`, the acknowledgement, or `refused`.
fn child(dir: &Path, stream: u64) {
    let log = dir.join("signer.redb");
    let mut signer = LocalSigner::open(&log, NET, stored_registration(&log)).expect("child: open");
    for epoch in 0..EPOCHS {
        match signer.import_key(epoch, &seed(epoch)) {
            Ok(()) | Err(SignerError::KeyRetired { .. }) => {}
            Err(other) => panic!("child: import {epoch}: {other}"),
        }
    }
    println!("ready");

    let mut rng = Rng(stream | 1);
    let mut returned: Vec<Vote> = Vec::new();
    for step in 0..STEPS {
        let mark = signer.high_water();
        let (slot, block) = match mark {
            // A restart with a different mempool: the mark's slot again, with any block.
            Some(mark) if step == 0 => (mark, any_block(&mut rng)),
            // A replay of a vote this run returned, the same block or another.
            _ if !returned.is_empty() && rng.below(4) == 0 => {
                let v = &returned[rng.below(returned.len() as u64) as usize];
                let block = if rng.below(2) == 0 {
                    v.block_id
                } else {
                    any_block(&mut rng)
                };
                (Slot::new(v.height, v.round, v.phase), block)
            }
            _ => (near(mark, &mut rng), any_block(&mut rng)),
        };
        match signer.sign(slot, block) {
            Ok(vote) => {
                println!("signed {}", hex(&vote.encode()));
                returned.push(vote);
            }
            Err(SignerError::Refused(_)) => println!("refused"),
            Err(other) => panic!("child: sign {slot:?}: {other}"),
        }
    }
}

/// A child process signing.
struct Run {
    process: std::process::Child,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
    ready: bool,
    votes: Vec<Vote>,
    /// Requests answered.
    answered: u64,
    done: bool,
    /// A `signed` line that did not decode. Only the last line may be one: the kill cut it off
    /// mid-write, so that vote was never acknowledged.
    torn: bool,
}

/// How a run ended.
struct Outcome {
    /// Every vote the child acknowledged, in order.
    votes: Vec<Vote>,
    /// Whether it got through all its requests before the kill.
    finished: bool,
    /// Requests answered.
    answered: u64,
}

impl Run {
    fn spawn(dir: &Path, seed: u64) -> Run {
        let mut process = Command::new(std::env::current_exe().unwrap())
            .args([TEST, "--exact", "--nocapture", "--test-threads=1", "-q"])
            .env(CHILD_ENV, dir)
            .env(SEED_ENV, seed.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(process.stdout.take().unwrap()).lines();
        Run {
            process,
            lines,
            ready: false,
            votes: Vec::new(),
            answered: 0,
            done: false,
            torn: false,
        }
    }

    fn wait_ready(&mut self) {
        while !self.ready {
            assert!(
                self.read_line(),
                "the child stopped before it was ready:\n{}",
                self.stderr()
            );
        }
    }

    /// Reads until `count` requests are answered. A child that stops before then failed on its
    /// own, which is a test failure, not a crash.
    fn wait_for(&mut self, count: u64) {
        self.wait_ready();
        while self.answered < count {
            if !self.read_line() {
                let answered = self.answered;
                panic!(
                    "the child stopped after {answered} requests:\n{}",
                    self.stderr()
                );
            }
        }
    }

    /// Reads one line; `false` at the end of the output.
    fn read_line(&mut self) -> bool {
        if self.done {
            return false;
        }
        match self.lines.next() {
            Some(line) => {
                let line = line.unwrap();
                assert!(
                    !self.torn,
                    "a malformed acknowledgement was not the last line"
                );
                if line == "ready" {
                    self.ready = true;
                } else if line == "refused" {
                    self.answered += 1;
                } else if let Some(vote) = line.strip_prefix("signed ") {
                    self.answered += 1;
                    match unhex(vote).and_then(|bytes| Vote::decode(&bytes).ok()) {
                        Some(vote) => self.votes.push(vote),
                        None => self.torn = true,
                    }
                }
                true
            }
            None => {
                self.done = true;
                false
            }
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
            votes: self.votes,
            finished: status.success(),
            answered: self.answered,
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
