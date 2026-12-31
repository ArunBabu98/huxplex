//! A devnet of processes, driven as an operator would (G7 · S8, moved here by S13): the
//! `hux-node` and `hux-signer` binaries under `scripts/devnet.sh`, watched through what each node
//! serves. Shared by the devnet's tests (`devnet.rs`) and the soak (`devnet_soak.rs`).

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use hux_crypto::context::Network;
use hux_node::http;
use hux_state::{ledger::Ledger, params::LedgerParams, store::redb::RedbStore};

use super::TempDir;

/// Validators in the devnet.
pub const N: usize = 4;
/// The most any one wait may take: generous, for a loaded runner.
pub const DEADLINE: Duration = Duration::from_secs(120);

/// A devnet in a directory of its own, driven through the launcher. Dropped, it stops every process
/// it started, gracefully if it can and by SIGKILL if not, so a failed test leaves none behind.
pub struct Devnet {
    dir: PathBuf,
    /// The scratch directory `dir` is, if it is one: removed once the processes are stopped.
    _scratch: Option<TempDir>,
    pub port: u16,
    pub node: PathBuf,
    signer: PathBuf,
    /// The launcher's settings (`HUX_DEVNET_…`), besides the binaries and the port.
    settings: Vec<(&'static str, String)>,
}

impl Devnet {
    /// A devnet on the ports of `slot`: each test of this file its own, so they may run at once.
    pub fn new(slot: u16) -> Devnet {
        let scratch = TempDir::new("devnet");
        let dir = scratch.path().to_path_buf();
        Devnet::at(dir, Some(scratch), slot, Vec::new())
    }

    /// A devnet in `dir`, on the ports of `slot`, made with the launcher's `settings`. Kept when
    /// dropped, its processes stopped, unless `scratch` is the directory's owner.
    pub fn at(
        dir: PathBuf,
        scratch: Option<TempDir>,
        slot: u16,
        settings: Vec<(&'static str, String)>,
    ) -> Devnet {
        let node = PathBuf::from(env!("CARGO_BIN_EXE_hux-node"));
        let signer = std::env::var_os("HUX_SIGNER")
            .map_or_else(|| node.with_file_name("hux-signer"), PathBuf::from);
        assert!(
            signer.exists(),
            "no hux-signer at {}: build it (cargo build -p hux-signer) or set HUX_SIGNER",
            signer.display()
        );
        // A port range of its own per test process and test: QUIC on port + i, HTTP on
        // port + 100 + i; a follower's on port + 20 + k and port + 120 + k (the launcher's).
        assert!(slot < 3, "three slots of 200 ports in a process's 600");
        let process = u16::try_from(std::process::id() % 60).unwrap();
        let port = 20_000 + process * 600 + slot * 200;
        Devnet {
            dir,
            _scratch: scratch,
            port,
            node,
            signer,
            settings,
        }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Runs `scripts/devnet.sh` with `args`; whether it succeeded, its output printed if not.
    pub fn try_launcher(&self, args: &[&str]) -> bool {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/devnet.sh");
        let output = Command::new("bash")
            .arg(script)
            .args(args)
            .env("HUX_NODE", &self.node)
            .env("HUX_SIGNER", &self.signer)
            .env("HUX_DEVNET_PORT", self.port.to_string())
            .envs(self.settings.iter().map(|(name, value)| (*name, value)))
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
    pub fn launcher(&self, args: &[&str]) {
        assert!(self.try_launcher(args), "devnet.sh {args:?} failed");
    }

    /// Runs `scripts/devnet.sh <command> <dir> <rest>`.
    pub fn run(&self, command: &str, rest: &[&str]) {
        let dir = self.path().to_str().unwrap().to_string();
        let mut args = vec![command, dir.as_str()];
        args.extend_from_slice(rest);
        self.launcher(&args);
    }

    pub fn http(&self, i: usize) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port + 100 + u16::try_from(i).unwrap()))
    }

    /// Follower `k`'s HTTP address.
    pub fn follower_http(&self, k: usize) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port + 120 + u16::try_from(k).unwrap()))
    }

    /// The status served at `address`, `key value` lines read into a map; `None` if nothing
    /// answers there.
    pub fn status_at(address: SocketAddr) -> Option<BTreeMap<String, String>> {
        let (code, body) = http::request(address, "GET", "/status", b"").ok()?;
        assert_eq!(code, 200, "{address}: {body}");
        Some(
            body.lines()
                .filter_map(|line| line.split_once(' '))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }

    /// Node `i`'s status; `None` if it does not answer.
    pub fn status(&self, i: usize) -> Option<BTreeMap<String, String>> {
        Self::status_at(self.http(i))
    }

    /// A number from follower `k`'s status, if it answers.
    pub fn follower_number(&self, k: usize, key: &str) -> Option<u64> {
        Self::status_at(self.follower_http(k))?
            .get(key)?
            .parse()
            .ok()
    }

    /// Follower `k`'s height, if it answers.
    pub fn follower_height(&self, k: usize) -> Option<u64> {
        self.follower_number(k, "height")
    }

    /// Node `i`'s `GET /metrics`: each sample without labels, by name (G7 · S9).
    pub fn metrics(&self, i: usize) -> BTreeMap<String, u128> {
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
    pub fn number(&self, i: usize, key: &str) -> Option<u64> {
        self.status(i)?.get(key)?.parse().ok()
    }

    pub fn height(&self, i: usize) -> Option<u64> {
        self.number(i, "height")
    }

    /// The highest height among `nodes`.
    pub fn highest(&self, nodes: &[usize]) -> u64 {
        nodes
            .iter()
            .filter_map(|&i| self.height(i))
            .max()
            .unwrap_or(0)
    }

    /// Posts `count` payments of the genesis load coins with `hux-node load`, round-robin to
    /// `nodes`' HTTP routes; returns the ids it printed, each admitted.
    pub fn load(&self, nodes: &[usize], count: usize) -> BTreeSet<String> {
        let addresses: Vec<String> = nodes.iter().map(|&i| self.http(i).to_string()).collect();
        let dir = self.path();
        let load = Command::new(&self.node)
            .args([
                "load",
                "--network",
                "testnet",
                "--count",
                &count.to_string(),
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
        String::from_utf8(load.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix("submitted ").map(str::to_string))
            .collect()
    }

    /// The ledger at `relative` in the devnet's directory, which its node must have stopped.
    pub fn ledger(&self, relative: &str) -> Ledger<RedbStore> {
        let store = RedbStore::open(self.path().join(relative)).unwrap();
        Ledger::open(store, LedgerParams::devnet(Network::Testnet))
    }

    /// Asserts that the process whose log is `logs/<name>.log` stopped gracefully.
    pub fn assert_stopped(&self, name: &str) {
        let log = std::fs::read_to_string(self.path().join(format!("logs/{name}.log"))).unwrap();
        assert!(
            log.trim_end().ends_with("hux-node: stopped"),
            "{name} did not stop gracefully:\n{log}"
        );
    }

    /// Waits until `check` holds, at most [`DEADLINE`]; fails naming `what`, with every node's
    /// status.
    pub fn wait(&self, what: &str, check: impl Fn(&Devnet) -> bool) {
        let end = Instant::now() + DEADLINE;
        while !check(self) {
            if Instant::now() > end {
                let statuses: Vec<_> = (0..N).map(|i| self.status(i)).collect();
                let followers: Vec<_> = (0..2)
                    .map(|k| Self::status_at(self.follower_http(k)))
                    .collect();
                panic!("never {what}: {statuses:#?}\nfollowers: {followers:#?}");
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Waits until each of `nodes` reaches `height`.
    pub fn reach(&self, nodes: &[usize], height: u64) {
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
