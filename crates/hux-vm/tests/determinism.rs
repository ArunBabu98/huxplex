//! **G4-T1 — bit-identical execution across platforms**, at the VM (G4 · S9; plan D14).
//!
//! Two of D14's three ways; the third, a chain with programs replayed to a pinned root, is
//! `hux-state`'s (`tests/examples.rs`).
//!
//! | test | what is pinned |
//! |---|---|
//! | the golden corpus | every program of the hand-written corpus (the abusive ones, both Rust-built hash locks, every example) against each of the fixture's two views at two budgets: outcome, gas and verified witnesses, line by line in `tests/vectors/golden_v1.txt` |
//! | the random corpus | 1,000 programs from [`random_program_with_host`], a quarter with one bit flipped so that some are refused, each run against a seeded view and budget: the verdict, outcome, gas and verified witnesses of every one, digested into one value |
//!
//! A pinned value differs on another architecture iff execution does: CI compares them on
//! three (G4 · S10), and that comparison is G4-T1 itself. Every run goes through the
//! interpreter and the reference, which must agree, so the pins are also a differential test.
//!
//! A pinned value changes only with a deliberate change to execution, gas or validation, which
//! is a fork: the golden file is rewritten with `HUX_BLESS=1` set, and the digest by hand, only
//! for such a change, and the diff is reviewed like any consensus change.

mod common;

use std::collections::BTreeMap;

use common::{Rng, corpus, examples, random_program_with_host, tx};
use hux_crypto::{hash::domain::HashDomain, traits::state_hasher};
use hux_vm::{Execution, GasSchedule, Interpreter, Outcome, reference, validate_program};

const V1: GasSchedule = GasSchedule::V1;

/// Runs `bytes` against the fixture's view of input `view` with `gas`, on the reference and on
/// the interpreter, which must agree.
fn run(bytes: &[u8], view: usize, gas: u64, label: &str) -> Execution {
    let view = tx::view(view);
    let oracle = reference::run(bytes, view, gas, &V1);
    let fast = Interpreter::new(V1)
        .load(bytes)
        .unwrap_or_else(|r| panic!("{label}: refused: {r}"))
        .run(view, gas);
    assert_eq!(fast, oracle, "{label}: the interpreter disagrees");
    fast
}

/// An execution as a pinned line shows it.
fn line(execution: &Execution) -> String {
    format!(
        "{:?} verified {:?}",
        execution.outcome, execution.verified_witnesses
    )
}

// ── the golden corpus ───────────────────────────────────────────────────────────────────────

/// Where the golden corpus is pinned.
const GOLDEN: &str = "tests/vectors/golden_v1.txt";

/// The budgets every program runs at: one that every example and both hash locks finish within
/// and every spinning program (loop, recursion, memory growth, host calls) exhausts, and one that
/// is the per-transaction limit. (20,000 since G4 · S10 raised V1, when an example's 64 KiB stack
/// alone cost 9,152 and the earlier 5,000 ended every example at instantiation. S10a priced
/// memory warm, at 512 for that stack. The budget stays: the spinning programs still exhaust it,
/// and `maximal_memory`, which exits at once, now finishes within it too, at 10,387.)
const GOLDEN_BUDGETS: [u64; 2] = [20_000, 1_000_000];

/// The golden corpus's lines, as computed now.
fn golden_lines() -> Vec<String> {
    let mut lines = Vec::new();
    for (name, bytes) in corpus() {
        for view in [0, 1] {
            for gas in GOLDEN_BUDGETS {
                let label = format!("{name} view {view} gas {gas}");
                let execution = run(&bytes, view, gas, &label);
                lines.push(format!("{label}: {}", line(&execution)));
            }
        }
    }
    lines
}

#[test]
fn g4_t1_the_golden_corpus_is_pinned() {
    let lines = golden_lines();
    let path = format!("{}/{GOLDEN}", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("HUX_BLESS").is_some() {
        let mut text = String::from(
            "# G4-T1's golden corpus (crates/hux-vm/tests/determinism.rs): every program of the\n\
             # hand-written corpus against the fixture's two views at two budgets. A changed line\n\
             # is a change to execution or gas: a fork. Rewritten only with HUX_BLESS=1.\n",
        );
        for l in &lines {
            text.push_str(l);
            text.push('\n');
        }
        std::fs::write(&path, text).expect("the golden file is writable");
    }
    let pinned: Vec<String> = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(str::to_owned)
        .collect();
    for (i, (now, then)) in lines.iter().zip(&pinned).enumerate() {
        assert_eq!(now, then, "golden line {} differs", i + 1);
    }
    assert_eq!(lines.len(), pinned.len(), "the corpus changed size");
}

/// The pin is not only stable but right where a program's meaning is known: both hash locks,
/// the assembler one and the Rust-built one on the interface v1, accept input 0's preimage and
/// reject input 1's arguments; the always-reject example rejects; the abusive programs end as
/// G4-T2 says they do.
#[test]
fn the_golden_corpus_means_what_its_programs_say() {
    let programs: BTreeMap<&str, Vec<u8>> = corpus().into_iter().collect();
    let at_limit = |name: &str, view: usize| run(&programs[name], view, 1_000_000, name).outcome;
    for lock in ["hash_lock", "rust_hash_lock_v1"] {
        assert!(
            matches!(at_limit(lock, 0), Outcome::Accepted { .. }),
            "{lock} refuses the preimage"
        );
        assert!(
            matches!(at_limit(lock, 1), Outcome::Rejected { code: 0, .. }),
            "{lock} accepts a wrong preimage"
        );
    }
    assert!(matches!(
        at_limit("always_reject", 0),
        Outcome::Rejected { code: 0, .. }
    ));
    assert_eq!(at_limit("infinite_loop", 0), Outcome::OutOfGas);
    assert_eq!(at_limit("host_loop", 0), Outcome::OutOfGas);
    assert_eq!(at_limit("deep_recursion", 0), Outcome::StackExhausted);
    // Every example is in the corpus, and so pinned.
    for (name, _) in examples::examples() {
        assert!(programs.contains_key(name), "{name} is not in the corpus");
    }
}

// ── the random corpus ───────────────────────────────────────────────────────────────────────

/// How many random programs the digest covers.
const RANDOM_PROGRAMS: u64 = 1_000;

/// The digest of the random corpus's records. A change is a change to validation, execution or
/// gas, or to the generator.
const RANDOM_DIGEST: &str = "13d658675c4301beed19a7e7454ec9a3786bcf261b51b795239cf79d81af354c";

#[test]
fn g4_t1_the_random_corpus_digest_is_pinned() {
    let mut rng = Rng::new(0x0047_3454_3100_0001);
    let mut records = String::new();
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    for seed in 0..RANDOM_PROGRAMS {
        let mut bytes = random_program_with_host(&mut rng);
        // A quarter with one bit flipped anywhere: the header, the code or the data.
        if rng.below(4) == 0 {
            let at = rng.below(bytes.len() as u64) as usize;
            bytes[at] ^= 1 << rng.below(8);
        }
        let view = rng.below(2) as usize;
        // Mostly plenty (a run that ends needs a few thousand); a quarter run out somewhere.
        let gas = if rng.below(4) == 0 {
            rng.below(3_000)
        } else {
            100_000
        };
        let (record, kind) = match validate_program(&bytes) {
            Err(refusal) => (format!("refused {refusal:?}"), "refused".to_owned()),
            Ok(_) => {
                let execution = run(&bytes, view, gas, &format!("seed {seed}"));
                let kind = match execution.outcome {
                    Outcome::Accepted { .. } => "accepted".to_owned(),
                    Outcome::Rejected { .. } => "rejected".to_owned(),
                    Outcome::Trapped { trap } => trap.name().to_owned(),
                    Outcome::OutOfGas => "out-of-gas".to_owned(),
                    Outcome::StackExhausted => "stack-exhausted".to_owned(),
                };
                (format!("view {view} gas {gas}: {}", line(&execution)), kind)
            }
        };
        records.push_str(&format!("{seed} {record}\n"));
        *tally.entry(kind).or_default() += 1;
    }
    let digest = hex::encode(state_hasher().hash(HashDomain::PROGRAM_HASH, records.as_bytes()));
    eprintln!("G4-T1: {RANDOM_PROGRAMS} random programs, digest {digest}; {tally:?}");

    // Not vacuous: every outcome, every trap (the host functions' own included), and refusals.
    for kind in [
        "accepted",
        "rejected",
        "out-of-gas",
        "stack-exhausted",
        "refused",
        "out-of-bounds",
        "bad-jump",
        "fell-off-code",
        "unknown-host-function",
        "unknown-object",
        "no-such-item",
        "unknown-field",
        "read-out-of-range",
    ] {
        assert!(
            tally.contains_key(kind),
            "no program ended {kind}: {tally:?}"
        );
    }
    assert_eq!(digest, RANDOM_DIGEST, "the random corpus's digest moved");
}
