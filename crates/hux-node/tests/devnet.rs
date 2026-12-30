//! **G7 · S8** — a devnet of processes ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md)
//! D9, D19): the `hux-node` and `hux-signer` binaries, started from nothing by
//! `scripts/devnet.sh`, finalize blocks with transactions.
//!
//! | What must hold | Test |
//! |---|---|
//! | from nothing (keys, registrations, genesis, signer logs, configurations), 4 validators and 4 signers as processes finalize blocks; payments posted to their HTTP routes by `hux-node load` commit, each once; a node SIGKILLed and restarted from its files catches up; a signer SIGKILLed costs its node votes, never the node, and serves again when restarted; stopped gracefully, every ledger agrees block by block; **G7 · S9**: each node's `/metrics` serves the state's growth (live resources and spent nullifiers equal to its ledger's, its file's size on disk), the payments' burn, and its block checks | `g7_s8_a_devnet_of_processes_started_from_nothing_finalizes_blocks_with_transactions` |
//!
//! The test drives the launcher as an operator would, and checks through what the nodes serve
//! (`GET /status`) and, once they are stopped, their ledgers on disk. It needs both binaries:
//! `hux-node` is this package's, and `hux-signer` is taken from `HUX_SIGNER` or from beside it,
//! where a workspace build puts it (`cargo build -p hux-signer`).

mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use common::{
    TempDir,
    live::{assert_agree, included},
};
use hux_crypto::context::Network;
use hux_node::http;
use hux_state::{
    ledger::Ledger,
    params::LedgerParams,
    store::{StateStore, redb::RedbStore},
};

/// Validators in the devnet.
const N: usize = 4;
/// Payments the load posts.
const PAYMENTS: usize = 16;
/// The most any one wait may take: generous, for a loaded runner.
const DEADLINE: Duration = Duration::from_secs(120);

/// A devnet in a scratch directory, driven through the launcher. Dropped, it stops every process
/// it started, gracefully if it can and by SIGKILL if not, so a failed test leaves none behind.
struct Devnet {
    dir: TempDir,
    port: u16,
    node: PathBuf,
    signer: PathBuf,
}

impl Devnet {
    fn new() -> Devnet {
        let node = PathBuf::from(env!("CARGO_BIN_EXE_hux-node"));
        let signer = std::env::var_os("HUX_SIGNER")
            .map_or_else(|| node.with_file_name("hux-signer"), PathBuf::from);
        assert!(
            signer.exists(),
            "no hux-signer at {}: build it (cargo build -p hux-signer) or set HUX_SIGNER",
            signer.display()
        );
        // A port range of its own per test process: QUIC on port + i, HTTP on port + 100 + i.
        let port = 20_000 + u16::try_from(std::process::id() % 200).unwrap() * 200;
        Devnet {
            dir: TempDir::new("devnet"),
            port,
            node,
            signer,
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Runs `scripts/devnet.sh` with `args`; whether it succeeded, its output printed if not.
    fn try_launcher(&self, args: &[&str]) -> bool {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/devnet.sh");
        let output = Command::new("bash")
            .arg(script)
            .args(args)
            .env("HUX_NODE", &self.node)
            .env("HUX_SIGNER", &self.signer)
            .env("HUX_DEVNET_PORT", self.port.to_string())
            .output()
            .expect("bash runs");
        if !output.status.success() {
            eprintln!(
                "devnet.sh {args:?} failed:\n{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        output.status.success()
    }

    /// Runs `scripts/devnet.sh` with `args`, which must succeed.
    fn launcher(&self, args: &[&str]) {
        assert!(self.try_launcher(args), "devnet.sh {args:?} failed");
    }

    /// Runs `scripts/devnet.sh <command> <dir> <rest>`.
    fn run(&self, command: &str, rest: &[&str]) {
        let dir = self.path().to_str().unwrap().to_string();
        let mut args = vec![command, dir.as_str()];
        args.extend_from_slice(rest);
        self.launcher(&args);
    }

    fn http(&self, i: usize) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port + 100 + u16::try_from(i).unwrap()))
    }

    /// Node `i`'s status, `key value` lines read into a map; `None` if it does not answer.
    fn status(&self, i: usize) -> Option<BTreeMap<String, String>> {
        let (code, body) = http::request(self.http(i), "GET", "/status", b"").ok()?;
        assert_eq!(code, 200, "node {i}: {body}");
        Some(
            body.lines()
                .filter_map(|line| line.split_once(' '))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }

    /// Node `i`'s `GET /metrics`: each sample without labels, by name (G7 · S9).
    fn metrics(&self, i: usize) -> BTreeMap<String, u128> {
        let (code, body) = http::request(self.http(i), "GET", "/metrics", b"").unwrap();
        assert_eq!(code, 200, "node {i}: {body}");
        assert!(body.ends_with("# EOF\n"), "node {i}: {body}");
        body.lines()
            .filter(|line| !line.starts_with('#') && !line.contains('{'))
            .filter_map(|line| line.split_once(' '))
            .filter_map(|(name, value)| Some((name.to_string(), value.parse().ok()?)))
            .collect()
    }

    /// A number from node `i`'s status, if it answers.
    fn number(&self, i: usize, key: &str) -> Option<u64> {
        self.status(i)?.get(key)?.parse().ok()
    }

    fn height(&self, i: usize) -> Option<u64> {
        self.number(i, "height")
    }

    /// The highest height among `nodes`.
    fn highest(&self, nodes: &[usize]) -> u64 {
        nodes
            .iter()
            .filter_map(|&i| self.height(i))
            .max()
            .unwrap_or(0)
    }

    /// Waits until `check` holds, at most [`DEADLINE`]; fails naming `what`, with every node's
    /// status.
    fn wait(&self, what: &str, check: impl Fn(&Devnet) -> bool) {
        let end = Instant::now() + DEADLINE;
        while !check(self) {
            if Instant::now() > end {
                let statuses: Vec<_> = (0..N).map(|i| self.status(i)).collect();
                panic!("never {what}: {statuses:#?}");
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Waits until each of `nodes` reaches `height`.
    fn reach(&self, nodes: &[usize], height: u64) {
        self.wait(&format!("{nodes:?} at height {height}"), |d| {
            nodes
                .iter()
                .all(|&i| d.height(i).is_some_and(|h| h >= height))
        });
    }
}

impl Drop for Devnet {
    fn drop(&mut self) {
        let dir = self.path().to_str().unwrap().to_string();
        if self.path().join("run/count").exists() && !self.try_launcher(&["stop", &dir]) {
            // A process that would not stop gracefully is killed: none outlives the test.
            for entry in std::fs::read_dir(self.path().join("run"))
                .into_iter()
                .flatten()
            {
                let path = entry.unwrap().path();
                if path.extension().is_some_and(|e| e == "pid")
                    && let Ok(pid) = std::fs::read_to_string(&path)
                {
                    let _ = Command::new("kill").args(["-9", pid.trim()]).status();
                }
            }
        }
    }
}

#[test]
fn g7_s8_a_devnet_of_processes_started_from_nothing_finalizes_blocks_with_transactions() {
    let devnet = Devnet::new();
    let all: Vec<usize> = (0..N).collect();

    // 1. From nothing: keys, registrations, genesis, signer logs, configurations; then every
    //    signer and node as a process. The chain moves.
    devnet.run("init", &[&N.to_string()]);
    devnet.run("start", &[]);
    devnet.reach(&all, 2);

    // 2. Load: payments of the genesis load coins, posted round-robin to the nodes' HTTP routes.
    //    Each is admitted; all commit, the pools empty.
    let addresses: Vec<String> = all.iter().map(|&i| devnet.http(i).to_string()).collect();
    let dir = devnet.path();
    let load = Command::new(&devnet.node)
        .args([
            "load",
            "--network",
            "testnet",
            "--count",
            &PAYMENTS.to_string(),
        ])
        .arg("--genesis")
        .arg(dir.join("chain/genesis.bin"))
        .arg("--key")
        .arg(dir.join("offline/load.seed"))
        .args(["--to", &addresses.join(",")])
        .output()
        .expect("hux-node load runs");
    assert!(
        load.status.success(),
        "load: {}",
        String::from_utf8_lossy(&load.stderr)
    );
    let submitted: BTreeSet<String> = String::from_utf8(load.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("submitted ").map(str::to_string))
        .collect();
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
