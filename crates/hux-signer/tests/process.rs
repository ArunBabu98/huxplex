//! **G7 · S7: G6-T3 against the signer process** ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md)
//! S7, D7, D18; ADR-0027 §6).
//!
//! > G6-T3's guard tests against the process: a node SIGKILLed mid-request, the signer
//! > SIGKILLed mid-write; never two signatures for one slot.
//!
//! The signer here is the `hux-signer` binary, started with `run` on a log its `import` command
//! filled. Every check after a kill is G6-T3's own ([`common::g6t3::Known::check`]): the log
//! opens and re-verifies; no slot was ever answered with two votes; every acknowledged vote
//! survived; at most the one vote in flight is stored unacknowledged, and it is the mark; the
//! counts are exact; any other block at a signed slot is refused.
//!
//! | Test | The kill | What else must hold |
//! |---|---|---|
//! | `g7_s7_a_killed_signer_process_never_equivocates` | `SIGKILL` to the signer, mid-request (after a random number of answers, a random fraction of a request later) or while it opens and binds | the client sees `Unavailable`, never a wrong vote; the restarted signer, on the same log, answers the same slot with the same vote |
//! | `g7_s7_a_killed_node_frees_its_signer_and_gets_no_second_vote` | `SIGKILL` to the node (a child process signing through `RemoteSigner`), mid-request | the signer keeps running and is free for the next node within a second; over its socket it answers every slot as before |
//! | `the_command_line_refuses_what_it_should` | none | `import` refuses a seed for another key, a seed of the wrong length, unknown and missing options; `run` refuses a socket directory open to others |
//!
//! Kills key off progress, as G6-T3's do, so they land mid-stream on any machine.

mod common;

use std::{
    fs,
    io::{BufRead, BufReader, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use common::{g6t3::*, *};
use hux_signer::{RemoteSigner, SignRefusal, SignerError, Slot, VoteSigner};
use hux_types::{
    codec::Codec,
    consensus::{BlockId, Vote},
};

/// The binary under test.
const BIN: &str = env!("CARGO_BIN_EXE_hux-signer");
/// Requests per run.
const STEPS: u64 = 80;
/// Kill trials per test.
const TRIALS: usize = 20;
/// How long a client waits for an answer.
const TIMEOUT: Duration = Duration::from_secs(5);

// ─── The binary ──────────────────────────────────────────────────────────────────────────────

/// The files one validator's signer uses: its log, registration, seeds and socket directory.
struct Files {
    dir: PathBuf,
}

impl Files {
    /// Writes the registration and every epoch's seed into `dir`.
    fn new(dir: &Path) -> Files {
        fs::write(dir.join("registration.bin"), registration().encode()).unwrap();
        for epoch in 0..EPOCHS {
            fs::write(dir.join(format!("seed-{epoch}")), *seed(epoch)).unwrap();
        }
        Files {
            dir: dir.to_path_buf(),
        }
    }

    fn log(&self) -> PathBuf {
        self.dir.join("signer.redb")
    }

    /// The socket directory: short, as a Unix socket's path must be.
    fn sockets(&self) -> PathBuf {
        self.dir.join("s")
    }

    fn socket(&self) -> PathBuf {
        hux_signer::server::socket_path(&self.sockets())
    }

    /// `hux-signer` with `args` and this validator's common options.
    fn command(&self, name: &str, extra: &[&str]) -> Command {
        let mut command = Command::new(BIN);
        command.arg(name).args([
            "--log",
            self.log().to_str().unwrap(),
            "--network",
            "testnet",
            "--registration",
            self.dir.join("registration.bin").to_str().unwrap(),
        ]);
        command.args(extra);
        command
    }

    /// Imports every epoch's key with `hux-signer import`.
    fn import_all(&self) {
        for epoch in 0..EPOCHS {
            let seed = self.dir.join(format!("seed-{epoch}"));
            let output = self
                .command(
                    "import",
                    &[
                        "--epoch",
                        &epoch.to_string(),
                        "--seed",
                        seed.to_str().unwrap(),
                    ],
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "import {epoch}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    /// Starts `hux-signer run`, without waiting for it.
    fn spawn(&self) -> Child {
        self.command("run", &["--socket-dir", self.sockets().to_str().unwrap()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Starts `hux-signer run` and waits until it prints `ready`.
    fn start(&self) -> Child {
        let mut child = self.spawn();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        match lines.next() {
            Some(Ok(line)) if line.starts_with("ready ") => {}
            other => panic!(
                "the signer did not start: {other:?}\n{}",
                stderr(&mut child)
            ),
        }
        child
    }
}

fn stderr(child: &mut Child) -> String {
    let mut out = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut out);
    }
    out
}

/// Kills `child` with SIGKILL and reaps it. An error means it had already exited.
fn kill(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// The request `step` of a stream from `rng`, near `mark`: as G6-T3's child makes them, a
/// replay of an earlier answer a quarter of the time.
fn request(step: u64, mark: Option<Slot>, returned: &[Vote], rng: &mut Rng) -> (Slot, BlockId) {
    match mark {
        Some(mark) if step == 0 => (mark, any_block(rng)),
        _ if !returned.is_empty() && rng.below(4) == 0 => {
            let v = &returned[rng.below(returned.len() as u64) as usize];
            let block = if rng.below(2) == 0 {
                v.block_id
            } else {
                any_block(rng)
            };
            (Slot::new(v.height, v.round, v.phase), block)
        }
        _ => (near(mark, rng), any_block(rng)),
    }
}

// ─── The signer killed ───────────────────────────────────────────────────────────────────────

/// What one client run against a signer process got before the signer died or the run ended.
struct Answers {
    votes: Vec<Vote>,
    /// The run ended on `Unavailable`: the kill cut it short.
    cut: bool,
}

/// Signs up to `STEPS` requests near `mark` through `remote`, sending on `answered` the count
/// after each answer, until done or the signer stops answering.
fn sign_stream(
    remote: &mut RemoteSigner,
    mark: Option<Slot>,
    rng: &mut Rng,
    answered: &mpsc::Sender<u64>,
) -> Answers {
    let mut votes: Vec<Vote> = Vec::new();
    let mut mark = mark;
    for step in 0..STEPS {
        let (slot, block) = request(step, mark, &votes, rng);
        match remote.sign(slot, block) {
            Ok(vote) => {
                assert_eq!(
                    (
                        Slot::new(vote.height, vote.round, vote.phase),
                        vote.block_id
                    ),
                    (slot, block),
                    "the signer answered another request"
                );
                mark = mark.max(Some(slot));
                votes.push(vote);
            }
            Err(SignerError::Refused(_)) => {}
            Err(SignerError::Unavailable(_)) => return Answers { votes, cut: true },
            Err(other) => panic!("sign {slot:?}: {other}"),
        }
        let _ = answered.send(step + 1);
    }
    Answers { votes, cut: false }
}

#[test]
fn g7_s7_a_killed_signer_process_never_equivocates() {
    let dir = TempDir::new("k");
    let files = Files::new(dir.path());
    files.import_all();
    let voter = registration().validator_id();
    let mut rng = Rng(0x6773_0000_0000_0007);
    let mut known = Known::default();

    // Calibration: one uninterrupted run, to time a start and a request.
    let started = Instant::now();
    let child = files.start();
    let startup = started.elapsed();
    let mut remote = RemoteSigner::connect(files.socket(), NET, voter, TIMEOUT).unwrap();
    let (tx, _rx) = mpsc::channel();
    let timed = Instant::now();
    let full = sign_stream(&mut remote, known.high, &mut rng, &tx);
    let per_request = timed.elapsed() / STEPS as u32;
    assert!(
        !full.cut && !full.votes.is_empty(),
        "the calibration run failed"
    );
    drop(remote);
    kill(child);
    known.check(&files.log(), &full.votes, &mut rng);

    let (mut cut, mut early, mut in_flight, mut resets) = (0, 0, 0, 0);
    for trial in 0..TRIALS {
        if trial % 5 == 0 {
            // While it opens the log, verifies it and binds.
            let child = files.spawn();
            thread::sleep(startup.mul_f64(rng.unit() * 1.2));
            kill(child);
            early += 1;
            assert!(
                !known.check(&files.log(), &[], &mut rng),
                "a vote no one asked for"
            );
            continue;
        }
        let child = files.start();
        let mut remote = RemoteSigner::connect(files.socket(), NET, voter, TIMEOUT).unwrap();
        // The killer waits for a random number of answers, then a fraction of a request more,
        // so the SIGKILL lands inside the next request's sign-and-commit.
        let wait_for = rng.below(STEPS - 2) + 1;
        let delay = per_request.mul_f64(rng.unit() * 1.5);
        let (answered_tx, answered_rx) = mpsc::channel::<u64>();
        let killer = thread::spawn(move || {
            while let Ok(count) = answered_rx.recv() {
                if count >= wait_for {
                    thread::sleep(delay);
                    break;
                }
            }
            kill(child);
        });
        let answers = sign_stream(&mut remote, known.high, &mut rng, &answered_tx);
        drop(answered_tx);
        killer.join().unwrap();
        // The kill may land after the run's last request: then the run was not cut.
        if answers.cut {
            cut += 1;
        }
        drop(remote);
        if known.check(&files.log(), &answers.votes, &mut rng) {
            in_flight += 1;
        }
        // Out of heights: a new log, so kills land in creation and imports again.
        if known.high.is_some_and(|h| h.height >= LAST) {
            fs::remove_file(files.log()).unwrap();
            known = Known::default();
            files.import_all();
            resets += 1;
        }
    }
    eprintln!(
        "G7 · S7 signer process: {TRIALS} kills ({early} at start), {cut} cut a run short; the \
         vote in flight was stored unacknowledged {in_flight} times; {resets} new logs; no slot \
         ever answered twice"
    );
    assert!(
        cut >= (TRIALS - early) / 2,
        "only {cut} of {} kills cut a run short",
        TRIALS - early
    );
}

// ─── The node killed ─────────────────────────────────────────────────────────────────────────

/// Set in a child's environment to the signer's socket: "you are a node".
const NODE_ENV: &str = "HUX_SIGNER_S7_NODE";
/// The child's request-stream seed.
const NODE_SEED_ENV: &str = "HUX_SIGNER_S7_NODE_SEED";
/// The high-water mark the parent knows, `height,round,phase` or empty.
const NODE_MARK_ENV: &str = "HUX_SIGNER_S7_NODE_MARK";
const NODE_TEST: &str = "g7_s7_a_killed_node_frees_its_signer_and_gets_no_second_vote";

/// A node: connects to the signer at `socket`, then signs `STEPS` requests near `mark`,
/// printing `signed <vote>` once each `sign` returns a vote, `refused` for a refusal.
fn node(socket: &Path, seed: u64, mark: Option<Slot>) {
    let voter = registration().validator_id();
    let mut remote = RemoteSigner::connect(socket, NET, voter, TIMEOUT).expect("node: connect");
    println!("ready");
    let mut rng = Rng(seed | 1);
    let mut returned: Vec<Vote> = Vec::new();
    for step in 0..STEPS {
        let (slot, block) = request(
            step,
            mark.max(returned.last().map(slot_of)),
            &returned,
            &mut rng,
        );
        match remote.sign(slot, block) {
            Ok(vote) => {
                println!("signed {}", hex(&vote.encode()));
                returned.push(vote);
            }
            Err(SignerError::Refused(_)) => println!("refused"),
            Err(other) => panic!("node: sign {slot:?}: {other}"),
        }
    }
}

fn slot_of(vote: &Vote) -> Slot {
    Slot::new(vote.height, vote.round, vote.phase)
}

fn mark_text(mark: Option<Slot>) -> String {
    mark.map_or(String::new(), |m| {
        format!("{},{},{}", m.height, m.round, u8::from(m.phase))
    })
}

fn mark_parse(text: &str) -> Option<Slot> {
    let parts: Vec<&str> = text.split(',').collect();
    let [h, r, p] = parts[..] else { return None };
    let phase = hux_types::consensus::VotePhase::try_from(p.parse::<u8>().ok()?).ok()?;
    Some(Slot::new(h.parse().ok()?, r.parse().ok()?, phase))
}

/// A node process and what it has acknowledged.
struct NodeRun {
    process: Child,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
    votes: Vec<Vote>,
    answered: u64,
    done: bool,
}

impl NodeRun {
    fn spawn(socket: &Path, seed: u64, mark: Option<Slot>) -> NodeRun {
        let mut process = Command::new(std::env::current_exe().unwrap())
            .args([
                NODE_TEST,
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "-q",
            ])
            .env(NODE_ENV, socket)
            .env(NODE_SEED_ENV, seed.to_string())
            .env(NODE_MARK_ENV, mark_text(mark))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(process.stdout.take().unwrap()).lines();
        let mut run = NodeRun {
            process,
            lines,
            votes: Vec::new(),
            answered: 0,
            done: false,
        };
        while !run.done && run.answered == 0 && !run.read_line_is_ready() {}
        run
    }

    /// Reads one line; whether it was `ready`.
    fn read_line_is_ready(&mut self) -> bool {
        match self.lines.next() {
            Some(Ok(line)) if line == "ready" => true,
            Some(Ok(line)) => {
                if line == "refused" {
                    self.answered += 1;
                } else if let Some(text) = line.strip_prefix("signed ") {
                    self.answered += 1;
                    // A line the kill cut short decodes to nothing: never acknowledged.
                    if let Some(vote) = unhex(text).and_then(|b| Vote::decode(&b).ok()) {
                        self.votes.push(vote);
                    }
                }
                false
            }
            _ => {
                self.done = true;
                false
            }
        }
    }

    fn wait_for(&mut self, count: u64) {
        while self.answered < count && !self.done {
            self.read_line_is_ready();
        }
    }

    /// Lets the node run to its end and exit by itself, and collects what it acknowledged. Not
    /// [`NodeRun::kill`] after the last answer: the signal can land between that answer and the
    /// exit, and a node that did all its work then looks cut short (seen on an x86-64 runner).
    fn finish(mut self) -> Vec<Vote> {
        while !self.done {
            self.read_line_is_ready();
        }
        let status = self.process.wait().unwrap();
        let err = stderr(&mut self.process);
        assert!(status.success(), "the node did not finish: {status}\n{err}");
        assert_eq!(self.answered, STEPS, "every request answered");
        self.votes
    }

    /// Kills the node and collects what it acknowledged. Whether it finished first.
    fn kill(mut self) -> (Vec<Vote>, bool) {
        let _ = self.process.kill();
        while !self.done {
            self.read_line_is_ready();
        }
        let status = self.process.wait().unwrap();
        let err = stderr(&mut self.process);
        assert!(
            !err.contains("panicked"),
            "the node failed on its own:\n{err}"
        );
        (self.votes, status.success())
    }
}

/// Connects to the signer within a second: a killed node's connection must free it that fast.
fn connect_within_a_second(socket: &Path) -> RemoteSigner {
    let voter = registration().validator_id();
    let end = Instant::now() + Duration::from_secs(1);
    loop {
        match RemoteSigner::connect(socket, NET, voter, TIMEOUT) {
            Ok(remote) => return remote,
            Err(SignerError::Unavailable(_)) if Instant::now() < end => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("the killed node did not free the signer: {error}"),
        }
    }
}

/// G6-T3's checks over the socket, with the signer still running: the acknowledged votes
/// folded into `known`, every kept height read back, at most the vote in flight stored
/// unacknowledged, and any other block at a kept slot refused. Returns whether the vote in flight
/// was stored without being acknowledged.
fn check_live(
    known: &mut Known,
    remote: &mut RemoteSigner,
    acknowledged: &[Vote],
    rng: &mut Rng,
) -> bool {
    for vote in acknowledged {
        known.learn(vote.clone(), "acknowledged");
    }
    let Some(high) = known.high else {
        return false;
    };
    let mut unacknowledged = Vec::new();
    // The vote in flight may be one height above the last acknowledged one.
    for height in high.height.saturating_sub(1)..=(high.height + 1).min(LAST) {
        for vote in remote.signed_at(height).unwrap() {
            let slot = slot_of(&vote);
            match known.votes.get(&slot) {
                Some(earlier) => {
                    assert_eq!(&vote, earlier, "the signer changed the vote at {slot:?}")
                }
                None => unacknowledged.push(vote),
            }
        }
    }
    assert!(
        unacknowledged.len() <= 1,
        "votes stored but never acknowledged: {unacknowledged:?}"
    );
    let landed = !unacknowledged.is_empty();
    for vote in unacknowledged {
        assert!(
            Some(slot_of(&vote)) > known.high,
            "an unacknowledged vote below the mark"
        );
        known.learn(vote, "stored");
    }
    let high = known.high.unwrap();
    for (slot, vote) in known.votes.clone() {
        if slot.height + 1 < high.height {
            continue; // pruned: no longer kept
        }
        let other = BlockId([vote.block_id.0[0].wrapping_add(1 + rng.below(200) as u8); 32]);
        match remote.sign(slot, other) {
            Err(SignerError::Refused(
                SignRefusal::Conflicting { .. } | SignRefusal::NotAdvancing { .. },
            )) => {}
            other => panic!("a second block at {slot:?} was not refused: {other:?}"),
        }
    }
    landed
}

#[test]
fn g7_s7_a_killed_node_frees_its_signer_and_gets_no_second_vote() {
    if let Ok(socket) = std::env::var(NODE_ENV) {
        let seed = std::env::var(NODE_SEED_ENV).unwrap().parse().unwrap();
        let mark = mark_parse(&std::env::var(NODE_MARK_ENV).unwrap());
        node(Path::new(&socket), seed, mark);
        std::process::exit(0);
    }

    let dir = TempDir::new("n");
    let files = Files::new(dir.path());
    files.import_all();
    let mut signer = files.start();
    let mut rng = Rng(0x6773_0000_0000_0077);
    let mut known = Known::default();

    // Calibration: one node run to its end, timed from its `ready`. The process's start is left
    // out: it is not a request, and on a runner slow to start a process it can outweigh all
    // eighty, which would make each trial's sleep below span many requests and let most nodes
    // finish before their kill (seen on a macOS runner: 6 of 20 cut short).
    let mut run = NodeRun::spawn(&files.socket(), rng.next(), known.high);
    let started = Instant::now();
    run.wait_for(STEPS);
    let per_request = started.elapsed() / STEPS as u32;
    let votes = run.finish();
    let mut remote = connect_within_a_second(&files.socket());
    check_live(&mut known, &mut remote, &votes, &mut rng);
    drop(remote);

    let (mut cut, mut in_flight, mut kills, mut resets) = (0, 0, 0, 0);
    for _ in 0..TRIALS {
        kills += 1;
        let mut run = NodeRun::spawn(&files.socket(), rng.next(), known.high);
        run.wait_for(rng.below(STEPS - 2) + 1);
        thread::sleep(per_request.mul_f64(rng.unit() * 1.5));
        let (votes, finished) = run.kill();
        if !finished {
            cut += 1;
        }
        // The signer is still the one it was, and free at once for the next node.
        let mut remote = connect_within_a_second(&files.socket());
        if check_live(&mut known, &mut remote, &votes, &mut rng) {
            in_flight += 1;
        }
        drop(remote);
        // Near the last registered height the stream would only be refused: stop this signer
        // between requests, hold its log to every one of G6-T3's checks, and start a new one.
        if known.high.is_some_and(|h| h.height + 2 >= LAST) {
            kill(signer);
            known.check(&files.log(), &[], &mut rng);
            fs::remove_file(files.log()).unwrap();
            known = Known::default();
            files.import_all();
            signer = files.start();
            resets += 1;
        }
    }
    // The signer never stopped; stopped now, its log holds up to every one of G6-T3's checks.
    kill(signer);
    known.check(&files.log(), &[], &mut rng);
    eprintln!(
        "G7 · S7 node process: a request took {per_request:?}; {kills} kills, {cut} cut a node \
         short; the vote in flight was stored unacknowledged {in_flight} times; {resets} new logs; \
         the signer was free for the next node within a second every time; no slot ever answered \
         twice"
    );
    assert!(
        cut >= kills / 2,
        "only {cut} of {kills} kills cut a node short"
    );
}

// ─── The command line ────────────────────────────────────────────────────────────────────────

#[test]
fn the_command_line_refuses_what_it_should() {
    let dir = TempDir::new("cli");
    let files = Files::new(dir.path());
    let status = |command: &mut Command| {
        let output = command.output().unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let seed = |epoch: u64| dir.path().join(format!("seed-{epoch}"));

    // A seed for another epoch's key.
    let (code, err) = status(&mut files.command(
        "import",
        &["--epoch", "0", "--seed", seed(1).to_str().unwrap()],
    ));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("does not give the registered key"), "{err}");
    // A seed of the wrong length.
    let short = dir.path().join("short");
    fs::write(&short, [7u8; 31]).unwrap();
    let (code, err) = status(&mut files.command(
        "import",
        &["--epoch", "0", "--seed", short.to_str().unwrap()],
    ));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("31 bytes"), "{err}");
    // Usage errors: an unknown option, a missing one, a repeated one, no command.
    let (code, err) = status(&mut files.command("import", &["--epoch", "0", "--bogus", "x"]));
    assert_eq!(code, Some(2), "{err}");
    let (code, err) = status(&mut files.command("import", &["--epoch", "0"]));
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("--seed"), "{err}");
    let (code, _) = status(&mut files.command("run", &["--socket-dir", "a", "--socket-dir", "b"]));
    assert_eq!(code, Some(2));
    let (code, _) = status(&mut Command::new(BIN));
    assert_eq!(code, Some(2));
    // `run` never imports: a seed option is not one of its options.
    let (code, _) = status(&mut files.command(
        "run",
        &["--socket-dir", "s", "--seed", seed(0).to_str().unwrap()],
    ));
    assert_eq!(code, Some(2));
    // A socket directory open to others.
    let open = dir.path().join("o");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    let (code, err) = status(&mut files.command("run", &["--socket-dir", open.to_str().unwrap()]));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("0700"), "{err}");
    // The good import works, and twice is a no-op.
    files.import_all();
    files.import_all();
}
