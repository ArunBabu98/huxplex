//! **G7 · S8** — a devnet of processes ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md)
//! D9, D19): the `hux-node` and `hux-signer` binaries, started from nothing by
//! `scripts/devnet.sh`, finalize blocks with transactions.
//!
//! | What must hold | Test |
//! |---|---|
//! | from nothing (keys, registrations, genesis, signer logs, configurations), 4 validators and 4 signers as processes finalize blocks; payments posted to their HTTP routes by `hux-node load` commit, each once; a node SIGKILLed and restarted from its files catches up; a signer SIGKILLed costs its node votes, never the node, and serves again when restarted; stopped gracefully, every ledger agrees block by block; **G7 · S9**: each node's `/metrics` serves the state's growth (live resources and spent nullifiers equal to its ledger's, its file's size on disk), the payments' burn, and its block checks | `g7_s8_a_devnet_of_processes_started_from_nothing_finalizes_blocks_with_transactions` |
//! | **G7-T2** (S10, D21): a follower joins from genesis with one bootstrap peer, finds every validator by its signed record, and follows, applying payments and metering them (its `/metrics` serves its ledger's spent nullifiers and the burn); it refuses transactions and serves no snapshot; its one bootstrap validator SIGKILLed, it still follows the other three; stopped, its ledger agrees with theirs block by block from genesis | `g7_t2_a_follower_finds_the_validators_by_their_records_and_outlives_its_bootstrap` |
//! | **G7-T3** (S10, D21): `hux-node restore` refuses a validator's configuration; a follower restored from a validator's certified snapshot (`GET /snapshot`, `hux-node restore`) holds no block at or below the snapshot's and follows from it; with the chain halted it reaches the validators' tip, and its state is theirs: the same root, live resources and spent nullifiers | `g7_t3_a_follower_restored_from_a_certified_snapshot_follows_and_holds_the_same_state` |
//!
//! The test drives the launcher as an operator would, and checks through what the nodes serve
//! (`GET /status`) and, once they are stopped, their ledgers on disk. It needs both binaries:
//! `hux-node` is this package's, and `hux-signer` is taken from `HUX_SIGNER` or from beside it,
//! where a workspace build puts it (`cargo build -p hux-signer`).

mod common;

use std::{collections::BTreeSet, process::Command, time::Duration};

use common::{
    devnet::{Devnet, N},
    live::{assert_agree, included},
};
use hux_crypto::context::Network;
use hux_node::{http, snapshot::CertifiedSnapshot};
use hux_state::{
    ledger::Ledger,
    params::LedgerParams,
    store::{StateStore, redb::RedbStore},
};
use hux_types::codec::Codec;

/// Payments the load posts.
const PAYMENTS: usize = 16;

#[test]
fn g7_s8_a_devnet_of_processes_started_from_nothing_finalizes_blocks_with_transactions() {
    let devnet = Devnet::new(0);
    let all: Vec<usize> = (0..N).collect();

    // 1. From nothing: keys, registrations, genesis, signer logs, configurations; then every
    //    signer and node as a process. The chain moves.
    devnet.run("init", &[&N.to_string()]);
    devnet.run("start", &[]);
    devnet.reach(&all, 2);

    // 2. Load: payments of the genesis load coins, posted round-robin to the nodes' HTTP routes.
    //    Each is admitted; all commit, the pools empty.
    let dir = devnet.path();
    let submitted = devnet.load(&all, PAYMENTS);
    assert_eq!(
        submitted.len(),
        PAYMENTS,
        "every payment admitted, each once"
    );
    let after_load = devnet.highest(&all);
    devnet.wait("the payments committed and every pool empty", |d| {
        all.iter().all(|&i| {
            d.height(i).is_some_and(|h| h >= after_load + 2) && d.number(i, "mempool") == Some(0)
        })
    });

    // 3. A node crashes (SIGKILL) and restarts from its files: the other three go on, and it
    //    catches up with them.
    devnet.run("kill", &["node", "2"]);
    let others = [0, 1, 3];
    let crashed_at = devnet.highest(&others);
    devnet.reach(&others, crashed_at + 3);
    devnet.run("restart", &["node", "2"]);
    devnet.reach(&[2], devnet.highest(&others));

    // 4. A signer crashes: its node is not answered and counts it, yet keeps running and
    //    following the chain; restarted, the signer serves it again (D18).
    devnet.run("kill", &["signer", "1"]);
    devnet.wait("node 1 unanswered by its signer", |d| {
        d.number(1, "signer_unreachable").is_some_and(|n| n > 0)
    });
    let lost_at = devnet.highest(&all);
    devnet.reach(&all, lost_at + 3);
    devnet.run("restart", &["signer", "1"]);
    let unanswered = devnet.number(1, "signer_unreachable").unwrap();
    let back_at = devnet.highest(&all);
    devnet.reach(&all, back_at + 3);
    // Served again, its node's requests are answered: the count stops growing while the chain
    // moves on (at most one request may have been in flight across the restart).
    let later = devnet.number(1, "signer_unreachable").unwrap();
    assert!(
        later <= unanswered + 1,
        "node 1's signer is still not answering: {unanswered} then {later}"
    );

    // 5. What each node serves at `/metrics` (G7 · S9): the state's growth, its disk size among
    //    it (these ledgers are redb files), and the burn of the payments. Every payment has
    //    committed, so only empty blocks follow and the counts are the stopped ledgers', below.
    let scraped: Vec<_> = all.iter().map(|&i| devnet.metrics(i)).collect();

    // 6. Stopped gracefully: every node says so, and every ledger agrees block by block. Every
    //    payment is in the chain exactly once.
    devnet.run("stop", &[]);
    for i in all.iter() {
        let log = std::fs::read_to_string(dir.join(format!("logs/node{i}.log"))).unwrap();
        assert!(
            log.trim_end().ends_with("hux-node: stopped"),
            "node {i} did not stop gracefully:\n{log}"
        );
    }
    let ledgers: Vec<_> = all
        .iter()
        .map(|i| {
            let store = RedbStore::open(dir.join(format!("v{i}/data/ledger.redb"))).unwrap();
            Ledger::open(store, LedgerParams::devnet(Network::Testnet))
        })
        .collect();
    let refs: Vec<_> = ledgers.iter().collect();
    let tip = refs
        .iter()
        .map(|l| l.tip().unwrap().unwrap().height)
        .min()
        .unwrap();
    assert!(tip >= back_at + 3);
    assert_agree(&refs, tip);
    let committed: Vec<String> = included(&ledgers[0], tip)
        .into_iter()
        .map(|id| hex::encode(id.0))
        .collect();
    let unique: BTreeSet<_> = committed.iter().cloned().collect();
    assert_eq!(
        unique.len(),
        committed.len(),
        "a transaction committed twice"
    );
    assert_eq!(
        unique, submitted,
        "the chain holds the payments, and only them"
    );

    // 7. The served metrics, against the ledgers: live resources and spent nullifiers exactly;
    //    the disk size a positive number no larger than the file now (a store file only grows,
    //    and empty blocks were committed after the scrape); a burn on the node that saw every
    //    payment committed (node 0; node 2's meter restarted with its process), and no slash.
    for ((i, ledger), served) in all.iter().zip(&ledgers).zip(&scraped) {
        let sizes = ledger.store().sizes().unwrap();
        let file = std::fs::metadata(dir.join(format!("v{i}/data/ledger.redb")))
            .unwrap()
            .len();
        assert_eq!(
            served.get("hux_state_resources"),
            Some(&u128::from(sizes.resources)),
            "node {i}"
        );
        assert_eq!(
            served.get("hux_state_nullifiers"),
            Some(&u128::from(sizes.spent)),
            "node {i}"
        );
        assert!(
            sizes.spent >= PAYMENTS as u64,
            "node {i}: every payment spent"
        );
        let disk = served["hux_state_disk_bytes"];
        assert!(
            disk > 0 && disk <= u128::from(file),
            "node {i}: {disk} of {file}"
        );
        assert_eq!(served.get("hux_slashes_total"), Some(&0), "node {i}");
        assert!(served["hux_block_checks_total"] > 0, "node {i}");
    }
    assert!(
        scraped[0]["hux_burned_total"] > 0,
        "the payments burned their fees"
    );
}

#[test]
fn g7_t2_a_follower_finds_the_validators_by_their_records_and_outlives_its_bootstrap() {
    let devnet = Devnet::new(1);
    let all: Vec<usize> = (0..N).collect();
    devnet.run("init", &[&N.to_string()]);
    devnet.run("start", &[]);
    devnet.reach(&all, 2);

    // 1. A follower joins from genesis, with validator 0 its only bootstrap peer. Through the
    //    DHT it finds every validator's record, which only that validator's registered key
    //    could sign, and follows the chain.
    devnet.run("join", &["0"]);
    devnet.wait("the follower finding every validator by its record", |d| {
        d.follower_number(0, "validators_found") == Some(N as u64)
    });
    let ahead = devnet.highest(&all);
    devnet.wait("the follower at the validators' height", |d| {
        d.follower_height(0).is_some_and(|h| h >= ahead)
    });
    let status = Devnet::status_at(devnet.follower_http(0)).unwrap();
    assert_eq!(status.get("role").map(String::as_str), Some("follower"));

    // Payments, committed while it follows: it applies them and meters them as it goes.
    let submitted = devnet.load(&all, 4);
    assert_eq!(submitted.len(), 4);
    let after_load = devnet.highest(&all);
    devnet.wait("the payments committed and followed", |d| {
        all.iter().all(|&i| d.number(i, "mempool") == Some(0))
            && d.follower_height(0).is_some_and(|h| h >= after_load + 2)
    });

    // 2. It holds no mempool and keeps no certificate: a transaction and a snapshot asked of
    //    it are refused, saying so.
    let (code, body) =
        http::request(devnet.follower_http(0), "POST", "/transactions", b"x").unwrap();
    assert_eq!(code, 503, "{body}");
    assert!(body.contains("no mempool"), "{body}");
    let (code, body) = http::request(devnet.follower_http(0), "GET", "/snapshot", b"").unwrap();
    assert_eq!(code, 503, "{body}");

    // 3. Its only bootstrap validator crashes. The other three go on, and the follower with
    //    them: it asks the validators it found, not the peer it was given.
    devnet.run("kill", &["node", "0"]);
    let others = [1, 2, 3];
    let crashed_at = devnet.highest(&others);
    devnet.reach(&others, crashed_at + 3);
    let moved_to = devnet.highest(&others);
    devnet.wait("the follower following without its bootstrap peer", |d| {
        d.follower_height(0).is_some_and(|h| h >= moved_to)
    });
    let metrics = {
        let (code, body) = http::request(devnet.follower_http(0), "GET", "/metrics", b"").unwrap();
        assert_eq!(code, 200, "{body}");
        body
    };
    assert!(metrics.ends_with("# EOF\n"), "{metrics}");
    let sample = |name: &str| -> u128 {
        metrics
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
            .unwrap_or_else(|| panic!("no {name} in {metrics}"))
    };

    // 4. Stopped gracefully, its ledger agrees with the validators' block by block, from
    //    genesis: a full node, with the whole history.
    devnet.run("stop", &[]);
    devnet.assert_stopped("follower0");
    let ledgers: Vec<_> = ["v1", "v2", "v3", "f0"]
        .iter()
        .map(|node| devnet.ledger(&format!("{node}/data/ledger.redb")))
        .collect();
    let refs: Vec<_> = ledgers.iter().collect();
    let tip = refs
        .iter()
        .map(|l| l.tip().unwrap().unwrap().height)
        .min()
        .unwrap();
    assert!(tip >= moved_to, "{tip} < {moved_to}");
    assert_agree(&refs, tip);
    // What it served, against its own ledger: the payments committed before the scrape, and
    // only empty blocks after, so the spent nullifiers are the stopped ledger's.
    let spent = ledgers[3].store().sizes().unwrap().spent;
    assert!(spent >= 4, "the payments spent their coins");
    assert_eq!(sample("hux_state_nullifiers"), u128::from(spent));
    assert!(sample("hux_burned_total") > 0, "the payments' fees metered");
}

#[test]
fn g7_t3_a_follower_restored_from_a_certified_snapshot_follows_and_holds_the_same_state() {
    let devnet = Devnet::new(2);
    let all: Vec<usize> = (0..N).collect();
    devnet.run("init", &[&N.to_string()]);
    devnet.run("start", &[]);
    devnet.reach(&all, 2);
    // Payments, so the state is more than genesis: coins spent and made.
    let submitted = devnet.load(&all, 4);
    assert_eq!(submitted.len(), 4);
    let after_load = devnet.highest(&all);
    devnet.wait("the payments committed", |d| {
        all.iter().all(|&i| {
            d.height(i).is_some_and(|h| h >= after_load + 2) && d.number(i, "mempool") == Some(0)
        })
    });

    // 1. A follower joins from validator 2's certified snapshot: fetched, verified against the
    //    chain spec's set by `hux-node restore`, restored; then it follows from that block.
    devnet.run("join", &["0", "2"]);
    let snapshot_file = devnet.path().join("f0/snapshot.bin");
    let bytes = std::fs::read(&snapshot_file).unwrap();
    // A validator's ledger is never restored: its history starts at genesis.
    let refused = Command::new(&devnet.node)
        .arg("restore")
        .arg("--config")
        .arg(devnet.path().join("v3/node.toml"))
        .arg("--snapshot")
        .arg(&snapshot_file)
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    let why = String::from_utf8_lossy(&refused.stderr);
    assert!(
        why.contains("a validator's history starts at genesis"),
        "{why}"
    );
    let snapshot = CertifiedSnapshot::decode(&bytes).unwrap();
    let restored_at = snapshot.header().height;
    assert!(restored_at >= after_load, "{restored_at} < {after_load}");
    // Following, not only restored: three blocks applied past the snapshot's.
    devnet.wait(
        "the restored follower three blocks past its snapshot",
        |d| d.follower_height(0).is_some_and(|h| h >= restored_at + 3),
    );

    // 2. The chain halts: two validators crash, and no quorum is left. The follower reaches
    //    the higher tip of the two that remain (one may have decided a block the other never
    //    heard of, with no one left to tell it).
    devnet.run("kill", &["node", "0"]);
    devnet.run("kill", &["node", "1"]);
    let halted = |d: &Devnet| match (d.height(2), d.height(3), d.follower_height(0)) {
        (Some(two), Some(three), Some(follower)) => follower == two.max(three),
        _ => false,
    };
    devnet.wait("the follower at the halted chain's tip", halted);
    std::thread::sleep(Duration::from_secs(2));
    devnet.wait("the halted chain still at its tip", halted);

    // 3. Stopped gracefully. Below and at the snapshot's block the follower holds no block, and
    //    above it the validators' blocks; at the tip, the same state as a validator with the
    //    whole history: its root, its live resources, its spent nullifiers.
    devnet.run("stop", &[]);
    devnet.assert_stopped("follower0");
    let follower = devnet.ledger("f0/data/ledger.redb");
    let followed = follower.tip().unwrap().unwrap();
    let validator = ["v2", "v3"]
        .iter()
        .map(|node| devnet.ledger(&format!("{node}/data/ledger.redb")))
        .find(|l| l.tip().unwrap().unwrap().height == followed.height)
        .expect("a validator at the follower's tip");
    let tip = validator.tip().unwrap().unwrap();
    assert_eq!(followed, tip, "the follower stopped at the validator's tip");
    assert!(tip.height >= restored_at + 3);
    for h in 0..=restored_at {
        assert!(
            follower.store().block(h).unwrap().is_none(),
            "a block at {h}, at or below the snapshot's {restored_at}"
        );
    }
    for h in restored_at + 1..=tip.height {
        let theirs = validator.store().block(h).unwrap().unwrap().id();
        let ours = follower
            .store()
            .block(h)
            .unwrap()
            .expect("a block above the snapshot");
        assert_eq!(ours.id(), theirs, "height {h}");
    }
    let (ours, theirs) = (
        follower.store().sizes().unwrap(),
        validator.store().sizes().unwrap(),
    );
    assert_eq!(ours.resources, theirs.resources, "live resources");
    assert_eq!(ours.spent, theirs.spent, "spent nullifiers");
    assert!(theirs.spent >= 4, "the payments spent their coins");
}
