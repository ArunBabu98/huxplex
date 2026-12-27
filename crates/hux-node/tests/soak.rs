//! **G6 · S10** — the adversarial soak ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D18, D32): the gate's exit, "a 4-node cluster survives an adversarial soak".
//!
//! Three honest validators on disk and one adversary ([`Adversary`]) on localhost QUIC, for
//! `HUX_SOAK_SECONDS` (default 300), in cycles of `HUX_SOAK_CYCLE_SECONDS` (default 60, at
//! least 30). Cycle `k`:
//!
//! | When (share of the cycle) | What happens |
//! |---|---|
//! | 0 | the adversary takes strategy `k mod 4` (two-faced, silent, stale replayer, `nil` voter); a payment goes to an honest node |
//! | 0.15 – 0.35 | honest validator `k mod 3` is cut off from the other two honest validators, then joined again |
//! | 0.5 – 0.6 | honest validator `k + 1 mod 3` crashes (muted, then its task and network node stopped mid-flight) and restarts from its files on a new port |
//! | 0.6 – 1 | every honest validator must commit two heights past the highest tip at the restart |
//!
//! The chain's vote-key epochs are short (sized so the run crosses many and never exhausts its
//! 256 keys), so every validator rotates its vote key many times.
//!
//! The restarted validator dials the others, and the adversary's face for its half dials it: on
//! a new port, nothing else would find it.
//!
//! **Checked throughout:** every tip an honest validator reports agrees with every other at its
//! height. **Each cycle:** the adversary played its strategy and no other, at least once per
//! four heights (from 0.15 on: double votes when two-faced, replays when replaying, `nil` rounds
//! when voting `nil`, none of these when silent). **At the end:** no validator faulted; the stopped ledgers agree block by block, and with
//! every tip seen; the chain crossed at least two epochs; no transaction was committed twice; the
//! honest validators keep evidence, all of it naming the adversary.
//!
//! The soak is `#[ignore]`d: `scripts/g6-gate.sh` runs it on every architecture (5 minutes), and
//! a 1-hour run on the reference machine is reported before G6 closes (D18).

mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use common::{
    Chain, FAST, TempDir,
    adversary::{Adversary, Strategy},
    live::{Wire, addresses, assert_agree, disk_parts, start},
    payment,
};
use hux_node::Validator;
use hux_signer::LocalSigner;
use hux_state::store::{StateStore, redb::RedbStore};
use hux_types::{
    codec::Codec,
    consensus::{BlockId, Evidence, TxId},
};
use tokio::time::Instant;

type Node = Validator<RedbStore, LocalSigner>;

/// The adversary's position in the chain.
const ADVERSARY: usize = 3;
/// The honest validators' positions.
const HONEST: [usize; 3] = [0, 1, 2];
/// Vote keys each validator registers: `MAX_VOTE_KEYS`, the most a registration holds.
const EPOCHS: u64 = 256;
/// The most heights a second the soak's timeouts allow, generously: what sizes the epochs.
const MAX_HEIGHTS_PER_SECOND: u64 = 10;

/// An environment setting in whole seconds, or `default`.
fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .map(|v| {
            v.parse()
                .unwrap_or_else(|_| panic!("{name} is a number of seconds"))
        })
        .unwrap_or(default)
}

/// The face of the adversary that may reach honest validator `i`: face 0 reaches validator 0,
/// face 1 validators 1 and 2 (as in G6-T1).
fn face_of(i: usize) -> usize {
    usize::from(i != 0)
}

/// Checks that the adversary played cycle `k`'s `strategy` over the `heights` the chain moved
/// while it was counted: its counts (double votes, two-block proposals, replays, `nil` rounds,
/// proposals read) show that strategy's attack, and none of the others'.
///
/// The attack must keep pace: at least one act per four heights. Honest leaders propose three
/// heights in four at round 0 and the adversary answers every proposal it reads (and replays
/// every message), so one in four leaves room for what it misses. A bare "more than zero" would
/// not do: an adversary the honest nodes can no longer reach still reads a stray proposal or two
/// a cycle, which leaves the soak green and the attack untested.
fn assert_acted(
    k: u64,
    strategy: Strategy,
    [double, two, replays, nil, read]: [u64; 5],
    heights: u64,
) {
    let pace = heights.div_ceil(4).max(1);
    let (acts, others) = match strategy {
        Strategy::TwoFaced => (double, replays + nil),
        Strategy::Silent => (pace, double + two + replays + nil),
        Strategy::StaleReplayer => (replays, double + two + nil),
        Strategy::NilVoter => (nil, double + two + replays),
    };
    assert!(
        acts >= pace && others == 0,
        "cycle {k} ({}): the adversary did not play its strategy alone, at least {pace} times \
         over {heights} heights: {double} double votes, {two} two-block proposals, {replays} \
         replays, {nil} nil rounds; {read} proposals read",
        strategy.name()
    );
}

/// A block id's first two bytes in hex, `nil` for nil: enough to tell blocks apart in a report.
fn short(id: BlockId) -> String {
    if id == BlockId::NIL {
        "nil".into()
    } else {
        format!("{:02x}{:02x}", id.0[0], id.0[1])
    }
}

/// What a stalled cycle reports, by honest validator: its tip, round and step; at that round,
/// the prevotes and precommits it holds (by voter) and whether it holds the proposal, its
/// pending timeouts and when each is due, its lock and valid value, its own votes, the
/// proposal's verdict and bodies it awaits; whether it holds the tip's certificate, its
/// catch-ups (whether one runs, how many started, how many moved nothing) and whether it holds
/// an undecided quorum (D37), votes it did not sign, what it refused, and how its network sees
/// each other honest validator (peer state, connection ages, GossipSub's score, subscriptions
/// and mesh).
async fn diagnose(nodes: &[Option<Node>]) -> Vec<String> {
    let mut lines = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let Some(node) = node else { continue };
        let s = node.status().borrow().clone();
        let mut peers = Vec::new();
        for (j, other) in nodes.iter().enumerate() {
            if let Some(other) = other.as_ref().filter(|_| j != i) {
                peers.push((j, node.peer_report(other.peer_id()).await.ok()));
            }
        }
        lines.push(format!(
            "{i}: tip {}, round {:?}, step {:?}, held (prevotes, precommits, proposal) {:?}, \
             prevotes {:?}, precommits {:?}, timeouts pending {} (step, round, due in ms) {:?}, \
             lock {:?}, valid {:?}, own (prevote, precommit) {:?}, \
             proposal and verdict {:?}, bodies awaited {}, \
             certified {}, catching up {} ({} started, {} empty), \
             undecided quorum {}, unsigned {}, refused {:?}, peers {peers:?}",
            s.tip.height,
            s.round,
            s.step,
            s.held,
            s.voters
                .0
                .iter()
                .map(|(v, b)| (*v, short(*b)))
                .collect::<Vec<_>>(),
            s.voters
                .1
                .iter()
                .map(|(v, b)| (*v, short(*b)))
                .collect::<Vec<_>>(),
            s.timeouts_pending,
            s.timers,
            s.lock.map(|(r, b)| (r, short(b))),
            s.valid.map(|(r, b)| (r, short(b))),
            (s.own.0.map(short), s.own.1.map(short)),
            s.proposal_verdict.map(|(b, v)| (short(b), v)),
            s.awaiting,
            s.certified,
            s.catching_up,
            s.catch_ups,
            s.catch_ups_empty,
            s.undecided_quorum,
            s.unsigned,
            s.refused_by
        ));
    }
    lines
}

/// The tips the honest validators have reported, by height.
#[derive(Default)]
struct Watch {
    seen: BTreeMap<u64, BlockId>,
}

impl Watch {
    /// Records every running node's tip, asserting it agrees with any tip seen at its height.
    fn look(&mut self, nodes: &[Option<Node>]) {
        for (i, node) in nodes.iter().enumerate() {
            let Some(node) = node else { continue };
            let tip = node.status().borrow().tip;
            let first = *self.seen.entry(tip.height).or_insert(tip.id);
            assert_eq!(
                first, tip.id,
                "validator {i} reports another block at height {}",
                tip.height
            );
        }
    }

    /// Watches until `until`, every 100 ms.
    async fn until(&mut self, nodes: &[Option<Node>], until: Instant) {
        loop {
            self.look(nodes);
            if Instant::now() >= until {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100).min(until - Instant::now())).await;
        }
    }
}

/// The highest tip among the running nodes.
fn highest(nodes: &[Option<Node>]) -> u64 {
    nodes
        .iter()
        .flatten()
        .map(|n| n.status().borrow().tip.height)
        .max()
        .unwrap_or(0)
}

fn port(node: &Option<Node>) -> u16 {
    node.as_ref().expect("a running node").listen_addr().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "minutes long: scripts/g6-gate.sh runs it on every architecture (D18)"]
async fn g6_soak_four_validators_survive_a_rotating_adversary_partitions_and_crashes() {
    let seconds = setting("HUX_SOAK_SECONDS", 300);
    let cycle = Duration::from_secs(setting("HUX_SOAK_CYCLE_SECONDS", 60).max(30));
    let cycles = (seconds / cycle.as_secs()).max(1);
    // Enough epochs never to run out, short enough to cross many.
    let epoch_heights = (seconds * MAX_HEIGHTS_PER_SECOND / EPOCHS).max(20);
    let chain = Arc::new(Chain::with_epochs(
        4,
        "devnet-g6-soak",
        epoch_heights,
        EPOCHS,
    ));
    let dirs: Vec<TempDir> = (0..4).map(|i| TempDir::new(&format!("soak-{i}"))).collect();
    let wire = Wire::new();

    let mut nodes: Vec<Option<Node>> = Vec::new();
    for i in HONEST {
        let running: Vec<&Node> = nodes.iter().flatten().collect();
        let parts = disk_parts(&chain, i, dirs[i].path());
        let node = start(
            &chain,
            i,
            parts,
            addresses(&running),
            FAST,
            Some(wire.clone()),
        )
        .await;
        nodes.push(Some(node));
    }
    let halves = {
        let n: Vec<&Node> = nodes.iter().flatten().collect();
        [addresses(&n[..1]), addresses(&n[1..])]
    };
    let peer_0 = nodes[0].as_ref().unwrap().peer_id();
    let adversary = Adversary::start(chain.clone(), ADVERSARY, halves, wire.clone(), peer_0).await;
    let faces = adversary.face_ports();

    let mut watch = Watch::default();
    let mut report = Vec::new();
    for k in 0..cycles {
        let begin = Instant::now();
        let at = |share: f64| begin + cycle.mul_f64(share);
        let strategy = Strategy::ALL[k as usize % Strategy::ALL.len()];
        adversary.set_strategy(strategy);
        let (cut, crash) = (k as usize % 3, (k as usize + 1) % 3);
        let from = highest(&nodes);
        // A warm mempool for the crash: one payment a cycle while the coins last.
        if k < 64 {
            let tx = payment(k).encode();
            let _ = nodes[cut].as_ref().unwrap().submit(tx).await;
        }

        watch.until(&nodes, at(0.15)).await;
        // Counted from here, so an event handled across the switch is not the new strategy's.
        let (before, counted_from) = (adversary.stats.snapshot(), highest(&nodes));
        let others: Vec<u16> = HONEST
            .iter()
            .filter(|&&i| i != cut)
            .map(|&i| port(&nodes[i]))
            .collect();
        let isolated = [port(&nodes[cut])];
        wire.partition(&isolated, &others);
        watch.until(&nodes, at(0.35)).await;
        wire.join(&isolated, &others);

        watch.until(&nodes, at(0.5)).await;
        // A crashed process sends nothing, not even a close: its peers keep its connections
        // until they time out (the case D28 is for).
        let old_port = port(&nodes[crash]);
        wire.mute(old_port, true);
        nodes[crash].take().unwrap().abort().await;
        watch.until(&nodes, at(0.6)).await;
        // Its network node is gone with it (D33), and the system may give its port to the next
        // node to bind, the restarted one included: the old port's rules must not apply to it.
        wire.forget(old_port);
        let running: Vec<&Node> = nodes.iter().flatten().collect();
        let parts = disk_parts(&chain, crash, dirs[crash].path());
        let node = start(
            &chain,
            crash,
            parts,
            addresses(&running),
            FAST,
            Some(wire.clone()),
        )
        .await;
        // On its new port, still out of reach of the face that was not given its half.
        wire.partition(&[faces[1 - face_of(crash)]], &[node.listen_addr().port()]);
        // And within reach of the face that was.
        adversary.reach(face_of(crash), (node.peer_id(), node.listen_addr()));
        nodes[crash] = Some(node);

        // Liveness: two heights past the highest tip at the restart, by the cycle's end.
        let target = highest(&nodes) + 2;
        let end = at(1.0);
        loop {
            watch.look(&nodes);
            let lowest = nodes
                .iter()
                .flatten()
                .map(|n| n.status().borrow().tip.height)
                .min()
                .unwrap();
            if lowest >= target {
                break;
            }
            if Instant::now() >= end {
                panic!(
                    "cycle {k} ({}): the chain did not move to {target} after validator {crash} \
                     restarted (port {old_port} → {}); by validator: {:#?}",
                    strategy.name(),
                    port(&nodes[crash]),
                    diagnose(&nodes).await
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        watch.until(&nodes, end).await;
        let after = adversary.stats.snapshot();
        let acted: [u64; 5] = std::array::from_fn(|i| after[i] - before[i]);
        assert_acted(k, strategy, acted, highest(&nodes) - counted_from);
        report.push((k, strategy, from, highest(&nodes), acted));
    }

    // Evidence: kept by the honest validators, every piece naming the adversary.
    let mut evidence = 0;
    for (i, node) in nodes.iter().flatten().enumerate() {
        let kept = node.evidence().await.unwrap();
        let offenders: BTreeSet<_> = kept.iter().map(Evidence::offender).collect();
        assert!(
            offenders.is_subset(&BTreeSet::from([adversary.id])),
            "validator {i} keeps evidence against an honest validator: {offenders:?}"
        );
        evidence += kept.len();
    }
    let stats = &adversary.stats;
    let attacked = (
        stats.double_votes.load(Ordering::Relaxed),
        stats.equivocations.load(Ordering::Relaxed),
        stats.replays.load(Ordering::Relaxed),
        stats.nil_votes.load(Ordering::Relaxed),
    );
    assert!(attacked.0 > 0, "the adversary never voted two ways");
    assert!(
        evidence > 0,
        "no honest validator kept evidence of its double votes"
    );
    adversary.stop().await;
    // What the honest validators refused, by kind (since each last started).
    let mut refused: BTreeMap<&str, u64> = BTreeMap::new();
    for node in nodes.iter().flatten() {
        for (kind, count) in &node.status().borrow().refused_by {
            *refused.entry(kind).or_default() += count;
        }
    }

    let mut ledgers = Vec::new();
    for (i, node) in nodes.into_iter().enumerate() {
        let parts = node
            .unwrap()
            .stop()
            .await
            .unwrap_or_else(|e| panic!("validator {i} faulted: {e}"));
        ledgers.push(parts.ledger);
    }
    let refs: Vec<_> = ledgers.iter().collect();
    let lowest = refs
        .iter()
        .map(|l| l.tip().unwrap().unwrap().height)
        .min()
        .unwrap();
    assert_agree(&refs, lowest);
    for (&height, id) in watch.seen.range(..=lowest) {
        let block = ledgers[0].store().block(height).unwrap().unwrap();
        assert_eq!(
            block.id(),
            *id,
            "a tip seen at height {height} is not the chain's"
        );
    }
    assert!(
        lowest >= 2 * epoch_heights,
        "the chain reached {lowest}, under two epochs of {epoch_heights}"
    );
    for ledger in &ledgers {
        let tip = ledger.tip().unwrap().unwrap().height;
        let ids: Vec<TxId> = (1..=tip)
            .flat_map(|h| ledger.store().block(h).unwrap().unwrap().body)
            .map(|tx| tx.id())
            .collect();
        let unique: BTreeSet<_> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len(), "a transaction committed twice");
    }

    println!(
        "G6 soak · {}-{} · {cycles} cycles of {}s · epochs of {epoch_heights} heights · \
         reached {lowest} ({} epochs)",
        std::env::consts::ARCH,
        std::env::consts::OS,
        cycle.as_secs(),
        lowest / epoch_heights
    );
    for (k, strategy, from, to, [double, two, replays, nil, read]) in &report {
        println!(
            "  cycle {k:>3} · {:<13} · heights {from:>6} → {to:>6} · {double} double votes, \
             {two} two-block proposals, {replays} replays, {nil} nil rounds, {read} proposals read",
            strategy.name()
        );
    }
    println!(
        "  adversary: {} double votes, {} two-block proposals, {} replays, {} nil rounds; \
         {evidence} pieces of evidence kept",
        attacked.0, attacked.1, attacked.2, attacked.3
    );
    println!("  refused by the honest validators: {refused:?}");
}
