//! **G6 · S4** — the core under the simulator: G6-T1 and G6-T2 in simulation, liveness after GST
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) S4, D15, D23).
//!
//! Every run checks agreement, validity, the no-double-sign of honest cores and liveness after
//! GST after every event (see `sim`). The tests choose what is thrown at the core:
//!
//! | Test | What | Runs |
//! |---|---|---|
//! | `g6_t1_one_byzantine_of_four` | `n = 4`, every strategy (D15's seven and D23's two), the Byzantine position rotating | 9 × 300 |
//! | `g6_t1_two_byzantine_of_seven` | `n = 7`, two strategies at once, every pairing | 36 × 20 |
//! | `g6_t1_a_lock_breaker_cannot_fork` | the amnesia attack, with one honest node cut off at a time so a lone decision cannot spread | 300 |
//! | `line_55_a_node_many_rounds_behind_skips_ahead` | a node cut off while a nil voter keeps the others' rounds turning | 100 |
//! | `g6_t2_partitions_heal` | 1 \| 3 and 2 \| 2 splits, single and repeated, with and without a Byzantine node | 4 × 150 |
//! | `liveness_after_gst_on_a_hostile_network` | heavy drops, duplicates and delays until a late GST | 300 |
//! | `restarts_keep_safety_and_liveness` | (G7 D29) honest nodes crash and restart, on a hostile network, beside every strategy | 9 × 100 |
//! | `double_signers_are_caught_as_evidence` | each double-signing strategy produces evidence | (from the first) |
//! | `a_seed_replays_exactly` | the same seed twice gives the same run | 3 |
//! | `supplied_choices_drive_the_run` | (S10, D32) choices from bytes, as the fuzz target gives them: the same bytes replay a run, other bytes change it, and the invariants still hold | 3 |
//!
//! `HUX_SIM_SEEDS=k` multiplies every count by `k`; `HUX_SIM_SEED=0x…` replays one seed.

mod sim;

use sim::{Config, Report, Split, Strategy, run, seeds};

/// Runs `cfg` for every seed, failing on the first violation with the seed that replays it, and
/// reports how close any height came to the liveness bound (information, not a check).
fn run_all(seeds: &[u64], cfg: impl Fn(u64) -> Config) -> Vec<Report> {
    let reports: Vec<Report> = seeds
        .iter()
        .map(|&seed| run(&cfg(seed)).unwrap_or_else(|violation| panic!("{violation}")))
        .collect();
    if let Some(r) = reports
        .iter()
        .max_by_key(|r| u128::from(r.tightest.0) * 1000 / u128::from(r.tightest.1))
    {
        eprintln!(
            "TIGHTEST liveness: {} of {} ms ({}%) over {} runs",
            r.tightest.0,
            r.tightest.1,
            r.tightest.0 * 100 / r.tightest.1,
            reports.len()
        );
    }
    reports
}

#[test]
fn g6_t1_one_byzantine_of_four() {
    for strategy in Strategy::ALL {
        let reports = run_all(&seeds(300), |seed| {
            let mut cfg = Config::new(4, 8, seed);
            cfg.byzantine = vec![((seed % 4) as usize, strategy)];
            cfg
        });
        let heights: usize = reports.iter().map(|r| r.decided.len()).sum();
        assert_eq!(heights, reports.len() * 8, "{strategy:?}");
    }
}

#[test]
fn g6_t1_two_byzantine_of_seven() {
    for (i, first) in Strategy::ALL.into_iter().enumerate() {
        for second in &Strategy::ALL[i + 1..] {
            run_all(&seeds(20), |seed| {
                let mut cfg = Config::new(7, 5, seed);
                let at = (seed % 7) as usize;
                cfg.byzantine = vec![(at, first), ((at + 3) % 7, *second)];
                cfg
            });
        }
    }
}

#[test]
fn g6_t1_a_lock_breaker_cannot_fork() {
    // One honest node at a time is cut off for 1.5 s in every 4 s until a late GST, so a node that
    // decided alone on the lock-breaker's precommit cannot hand its decision to the others before
    // the lock-breaker leads again. Only the lock and the proof-of-lock check keep them safe.
    let reports = run_all(&seeds(300), |seed| {
        let mut cfg = Config::new(4, 6, seed);
        let byzantine = (seed % 4) as usize;
        cfg.byzantine = vec![(byzantine, Strategy::LockBreaker)];
        let honest: Vec<usize> = (0..4).filter(|i| *i != byzantine).collect();
        cfg.splits = (0..6u64)
            .map(|k| {
                let lone = honest[k as usize % honest.len()];
                let from = 1_000 + 4_000 * k;
                Split {
                    from,
                    to: from + 1_500,
                    groups: vec![vec![lone], (0..4).filter(|i| *i != lone).collect()],
                }
            })
            .collect();
        cfg.gst = 25_000;
        cfg
    });
    let short: usize = reports.iter().map(|r| r.short_proofs).sum();
    eprintln!("LOCK-BREAKER short proofs sent: {short}");
    assert_eq!(short, 0, "verification let a short proof-of-lock through");
}

#[test]
fn line_55_a_node_many_rounds_behind_skips_ahead() {
    // Two honest nodes and a nil voter keep rounds turning, with no decision, while the third
    // honest node is cut off. When it rejoins, the height can commit only with it, in time only
    // if it skips to their round on f + 1 of their messages rather than time out round by round.
    run_all(&seeds(100), |seed| {
        let mut cfg = Config::new(4, 2, seed);
        cfg.byzantine = vec![(3, Strategy::NilVoter)];
        cfg.splits = vec![Split {
            from: 0,
            to: 20_000,
            groups: vec![vec![0], vec![1, 2, 3]],
        }];
        cfg.gst = 20_000;
        cfg
    });
}

#[test]
fn g6_t2_partitions_heal() {
    let splits = [
        // 1 | 3: the lone node falls behind and catches up.
        vec![Split {
            from: 0,
            to: 2_500,
            groups: vec![vec![0], vec![1, 2, 3]],
        }],
        // 2 | 2: no quorum on either side, so no height commits until the heal.
        vec![Split {
            from: 500,
            to: 2_500,
            groups: vec![vec![0, 1], vec![2, 3]],
        }],
        // Repeated: 2 | 2, then 1 | 3, then 2 | 2 the other way.
        vec![
            Split {
                from: 0,
                to: 1_500,
                groups: vec![vec![0, 1], vec![2, 3]],
            },
            Split {
                from: 2_000,
                to: 3_500,
                groups: vec![vec![3], vec![0, 1, 2]],
            },
            Split {
                from: 4_000,
                to: 5_500,
                groups: vec![vec![0, 2], vec![1, 3]],
            },
        ],
    ];
    for (index, split) in splits.iter().enumerate() {
        let gst = split.iter().map(|s| s.to).max().unwrap();
        let reports = run_all(&seeds(150), |seed| {
            let mut cfg = Config::new(4, 6, seed);
            cfg.splits = split.clone();
            cfg.gst = gst;
            cfg
        });
        // During a 2 | 2 split no quorum exists, so nothing commits once the messages sent
        // before it have landed (`max_delay` after it begins).
        for (s, report) in split.iter().zip(std::iter::repeat(&reports)) {
            if s.groups.iter().all(|g| g.len() == 2) {
                let quiet = s.from + Config::new(4, 6, 0).max_delay..s.to;
                for r in report {
                    assert!(
                        r.decided.iter().all(|d| !quiet.contains(&d.at)),
                        "split {index}: a height committed during 2 | 2"
                    );
                }
            }
        }
    }
    // A partition with a Byzantine node on one side.
    run_all(&seeds(150), |seed| {
        let mut cfg = Config::new(4, 6, seed);
        cfg.byzantine = vec![(3, Strategy::ALL[(seed % 7) as usize])];
        cfg.splits = vec![Split {
            from: 0,
            to: 2_500,
            groups: vec![vec![0, 3], vec![1, 2]],
        }];
        cfg.gst = 2_500;
        cfg
    });
}

#[test]
fn liveness_after_gst_on_a_hostile_network() {
    run_all(&seeds(300), |seed| {
        let mut cfg = Config::new(4, 6, seed);
        cfg.drop = 400;
        cfg.duplicate = 200;
        cfg.max_delay = 3_000;
        cfg.gst = 8_000;
        cfg.byzantine = vec![((seed % 4) as usize, Strategy::Withholder)];
        cfg
    });
}

#[test]
fn restarts_keep_safety_and_liveness() {
    // Rounds fail often before GST, so nodes crash holding locks others do not. Each honest node
    // restarts twice, all before GST: after it, the liveness bound must hold whatever was lost.
    for strategy in Strategy::ALL {
        run_all(&seeds(100), |seed| {
            let mut cfg = Config::new(4, 6, seed);
            let byzantine = (seed % 4) as usize;
            cfg.byzantine = vec![(byzantine, strategy)];
            cfg.drop = 400;
            cfg.max_delay = 3_000;
            cfg.gst = 8_000;
            cfg.restarts = (0..4)
                .filter(|node| *node != byzantine)
                .enumerate()
                .flat_map(|(k, node)| {
                    // Spread over the time before GST, differently for each seed.
                    let first = (seed / 4 * 397 + 1_300 * k as u64) % 4_000;
                    [(first, node), (first + 4_000, node)]
                })
                .collect();
            cfg
        });
    }
}

#[test]
fn double_signers_are_caught_as_evidence() {
    for strategy in Strategy::ALL.into_iter().filter(|s| s.double_signs()) {
        let evidence: usize = run_all(&seeds(20), |seed| {
            let mut cfg = Config::new(4, 4, seed);
            cfg.byzantine = vec![((seed % 4) as usize, strategy)];
            cfg
        })
        .iter()
        .map(|r| r.evidence)
        .sum();
        assert!(evidence > 0, "{strategy:?} was never reported");
    }
}

#[test]
fn a_seed_replays_exactly() {
    for seed in [0x51, 0x52, 0x53] {
        let mut cfg = Config::new(4, 6, seed);
        cfg.byzantine = vec![(1, Strategy::EquivocatingProposer)];
        let first = run(&cfg).unwrap();
        assert_eq!(run(&cfg).unwrap(), first);
    }
}

#[test]
fn supplied_choices_drive_the_run() {
    let cfg = |choices: &[u8]| {
        let mut cfg = Config::new(4, 3, 0x5D);
        cfg.byzantine = vec![(2, Strategy::DoubleVoter)];
        cfg.choices = Some(choices.into());
        cfg
    };
    let seeded = {
        let mut seeded = cfg(&[]);
        seeded.choices = None;
        run(&seeded).unwrap()
    };
    // No bytes: every choice is the seeded generator's, as with no choices at all.
    assert_eq!(run(&cfg(&[])).unwrap(), seeded);
    let bytes: Vec<u8> = (0..4_096u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let first = run(&cfg(&bytes)).unwrap_or_else(|v| panic!("{v}"));
    assert_eq!(
        run(&cfg(&bytes)).unwrap(),
        first,
        "the same bytes replay the run"
    );
    assert_ne!(first, seeded, "the bytes, not the seed, chose the schedule");
    assert_eq!(first.decided.len(), 3);
    // Each two bytes are a choice of their own: the same first choice with different bytes
    // after it is another run.
    let mut later = bytes.clone();
    later[2..].reverse();
    assert_ne!(
        run(&cfg(&later)).unwrap_or_else(|v| panic!("{v}")),
        first,
        "only the first choice was read from the bytes"
    );
}
