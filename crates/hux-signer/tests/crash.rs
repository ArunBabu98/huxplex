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
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::Instant,
};

use common::*;
use hux_signer::{LocalSigner, SignRefusal, SignerError, Slot, VoteSigner};
use hux_types::{
    codec::Codec,
    consensus::{BlockId, ValidatorRegistration, Vote, VotePhase},
};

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
/// The last registered height.
const LAST: u64 = EPOCHS * EPOCH_HEIGHTS - 1;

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

/// Everything the parent knows was signed on the current log.
#[derive(Default)]
struct Known {
    /// Every vote ever returned or found stored, by slot.
    votes: HashMap<Slot, Vote>,
    /// The highest slot among them.
    high: Option<Slot>,
}

impl Known {
    /// Folds in a run's acknowledged votes, then reopens the log and checks G6-T3's properties.
    /// Returns whether the log held a vote that was never acknowledged (the one in flight).
    fn check(&mut self, log: &Path, acknowledged: &[Vote], rng: &mut Rng) -> bool {
        // 2 · across runs, one slot has one vote.
        for vote in acknowledged {
            self.learn(vote.clone(), "acknowledged");
        }
        if !log.exists() {
            // Killed while creating: the rename had not happened, so nothing was signed.
            assert!(self.votes.is_empty(), "the log vanished with votes signed");
            return false;
        }
        // 1 · it opens, which re-verifies the kept votes.
        let mut signer = LocalSigner::open(log, NET, stored_registration(log))
            .expect("the log did not reopen after a kill");

        // 3, 4 · the mark covers every acknowledged vote, and at most one more is stored.
        let mark = signer.high_water();
        assert!(
            mark >= self.high,
            "the mark {mark:?} is below {:?}",
            self.high
        );
        let mut kept = Vec::new();
        if let Some(mark) = mark {
            for height in mark.height.saturating_sub(1)..=mark.height {
                kept.extend(signer.signed_at(height).unwrap());
            }
        }
        let mut unacknowledged = Vec::new();
        for vote in &kept {
            let slot = Slot::new(vote.height, vote.round, vote.phase);
            match self.votes.get(&slot) {
                Some(earlier) => assert_eq!(vote, earlier, "the log changed the vote for {slot:?}"),
                None => unacknowledged.push(slot),
            }
        }
        assert!(
            unacknowledged.len() <= 1 && unacknowledged.iter().all(|s| Some(*s) == mark),
            "votes stored but never acknowledged: {unacknowledged:?} (mark {mark:?}, last \
             acknowledged {:?})",
            self.high
        );
        let landed = !unacknowledged.is_empty();
        for vote in kept {
            self.learn(vote, "stored");
        }
        for (slot, vote) in &self.votes {
            let stored = signer.signed_at(slot.height).unwrap();
            if mark.is_some_and(|m| slot.height + 1 >= m.height) {
                assert!(
                    stored.contains(vote),
                    "the acknowledged vote at {slot:?} was lost"
                );
            } else {
                assert!(
                    stored.is_empty(),
                    "height {} was not pruned from the log",
                    slot.height
                );
            }
        }

        // 5 · each epoch's count is exactly the votes signed in it.
        for epoch in 0..EPOCHS {
            let signed = self
                .votes
                .keys()
                .filter(|s| s.height / EPOCH_HEIGHTS == epoch);
            assert_eq!(
                signer.signatures(epoch),
                signed.count() as u64,
                "epoch {epoch}'s count is wrong after the kill"
            );
        }

        // 6 · no slot ever signed takes another block; the mark's own vote comes back as stored.
        for (slot, vote) in &self.votes {
            let other = BlockId([vote.block_id.0[0].wrapping_add(1 + rng.below(200) as u8); 32]);
            match signer.sign(*slot, other) {
                Err(SignerError::Refused(
                    SignRefusal::Conflicting { .. } | SignRefusal::NotAdvancing { .. },
                )) => {}
                other => panic!("a second block at {slot:?} was not refused: {other:?}"),
            }
        }
        if let Some(mark) = mark {
            let stored = self.votes[&mark].clone();
            assert!(matches!(
                signer.sign(mark, BlockId([0xEE; 32])),
                Err(SignerError::Refused(SignRefusal::Conflicting { .. }))
            ));
            assert_eq!(signer.sign(mark, stored.block_id).unwrap(), stored);
        }
        landed
    }

    /// Records `vote`, failing if its slot already has a different one.
    fn learn(&mut self, vote: Vote, how: &str) {
        let slot = Slot::new(vote.height, vote.round, vote.phase);
        if let Some(earlier) = self.votes.get(&slot) {
            assert_eq!(&vote, earlier, "equivocation at {slot:?} ({how})");
        }
        self.high = self.high.max(Some(slot));
        self.votes.insert(slot, vote);
    }
}

/// The registration the parent wrote for the children.
fn stored_registration(log: &Path) -> ValidatorRegistration {
    let bytes = fs::read(log.with_file_name("registration.bin")).unwrap();
    ValidatorRegistration::decode(&bytes).unwrap()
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

/// A slot near `mark`: mostly at its height, at its round or the next; sometimes the next height;
/// sometimes one height below, which is refused.
fn near(mark: Option<Slot>, rng: &mut Rng) -> Slot {
    let mark = mark.unwrap_or(Slot::new(0, 0, VotePhase::PrePrepare));
    let phase = VotePhase::ALL[rng.below(3) as usize];
    match rng.below(8) {
        0 => Slot::new(mark.height.saturating_sub(1), rng.below(4) as u32, phase),
        1 => Slot::new((mark.height + 1).min(LAST), 0, phase),
        _ => Slot::new(mark.height, mark.round + rng.below(2) as u32, phase),
    }
}

/// Nil a quarter of the time, else one of three blocks.
fn any_block(rng: &mut Rng) -> BlockId {
    match rng.below(4) {
        0 => BlockId::NIL,
        b => BlockId([b as u8; 32]),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes `text` spells, or `None` if it is not whole hex (a line the kill cut short).
fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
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
