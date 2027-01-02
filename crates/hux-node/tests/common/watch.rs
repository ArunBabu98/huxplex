//! What the soak watches while it runs (G7 · S13, D26): every node's tip each second, and every
//! 10 s each node's metrics, each process's memory and each store's size, into CSV files.
//!
//! | File | A row |
//! |---|---|
//! | `metrics.csv` | one node's `GET /metrics`, every sample a column. A process's counters start at 0, so a restarted one's fall: `pid` tells its rows apart |
//! | `processes.csv` | one process's memory, and its store files' sizes |
//! | `events.csv` | what the soak did, and how long it took to recover |
//!
//! **Memory** is what the process costs the machine, compressed and swapped pages included: the
//! physical footprint on macOS (`footprint`), `VmRSS + VmSwap` on Linux. The resident size alone
//! falls when the system compresses idle pages, which is what leaked memory is.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufWriter, Write},
    path::Path,
    process::Command,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use hux_node::http;

use super::devnet::{Devnet, N};

/// The longest the chain may go without a new block, outside a planned halt.
pub const STALL: Duration = Duration::from_secs(60);
/// The most memory any one process may take: past it the soak stops, before the machine suffers.
pub const MEMORY_CEILING: u64 = 1024 * 1024 * 1024;
/// How often the nodes' tips are read.
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// How often metrics, memory and sizes are sampled (D12).
const SAMPLE_EVERY: Duration = Duration::from_secs(10);

/// One node's status, as the watcher last read it.
#[derive(Clone, Debug)]
pub struct Seen {
    pub height: u64,
    pub catching_up: bool,
    pub mempool: u64,
}

/// A process's memory at one moment.
#[derive(Clone, Debug)]
pub struct Memory {
    pub at: f64,
    pub pid: u32,
    pub bytes: u64,
}

/// What the soak's threads share.
pub struct Shared {
    pub begin: Instant,
    /// Every thread ends once set.
    pub stop: AtomicBool,
    /// The load ends once set.
    pub load_off: AtomicBool,
    /// Set while the soak has stopped the chain itself.
    pub halted: AtomicBool,
    /// Payments to send at once, besides the steady ones.
    pub burst: AtomicU64,
    /// The gas price payments are built at.
    pub price: AtomicU64,
    /// Followers that have joined.
    pub followers: AtomicUsize,
    /// The highest tip any node has reported.
    pub highest: AtomicU64,
    /// Each node's last status, validators then followers; `None` while one does not answer.
    pub nodes: Mutex<Vec<Option<Seen>>>,
    /// Every process's memory samples, by name.
    pub memory: Mutex<BTreeMap<String, Vec<Memory>>>,
    /// The longest the chain went without a new block, planned halts apart.
    pub longest_gap: Mutex<Duration>,
    /// Metrics requests that were not answered while the node's process ran: a validator behind
    /// serves none until its catch-up ends (D24).
    pub scrapes_missed: AtomicU64,
    failure: Mutex<Option<String>>,
}

impl Shared {
    pub fn new(gas_price: u64) -> Shared {
        Shared {
            begin: Instant::now(),
            stop: AtomicBool::new(false),
            load_off: AtomicBool::new(false),
            halted: AtomicBool::new(false),
            burst: AtomicU64::new(0),
            price: AtomicU64::new(gas_price),
            followers: AtomicUsize::new(0),
            highest: AtomicU64::new(0),
            nodes: Mutex::new(vec![None; N]),
            memory: Mutex::new(BTreeMap::new()),
            longest_gap: Mutex::new(Duration::ZERO),
            scrapes_missed: AtomicU64::new(0),
            failure: Mutex::new(None),
        }
    }

    /// Seconds since the soak began.
    pub fn at(&self) -> f64 {
        self.begin.elapsed().as_secs_f64()
    }

    /// Records why the soak has failed; the first reason stands.
    pub fn fail(&self, why: String) {
        self.failure
            .lock()
            .unwrap()
            .get_or_insert(format!("at {:.0} s: {why}", self.at()));
    }

    pub fn failure(&self) -> Option<String> {
        self.failure.lock().unwrap().clone()
    }

    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Sleeps until `until`, or the soak stops.
    pub fn sleep_until(&self, until: Instant) {
        while !self.stopping() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            std::thread::sleep(left.min(Duration::from_millis(200)));
        }
    }
}

/// Held by each thread: a thread that panics fails the soak at once, not when it is joined.
pub struct Alarm<'a>(pub &'a Shared, pub &'static str);

impl Drop for Alarm<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.fail(format!("the {} thread panicked", self.1));
        }
    }
}

/// Node `i`'s HTTP address: validators first, then followers.
fn address(devnet: &Devnet, i: usize) -> std::net::SocketAddr {
    if i < N {
        devnet.http(i)
    } else {
        devnet.follower_http(i - N)
    }
}

/// **Safety and liveness.** Reads every node's tip each second. Fails the soak if two nodes ever
/// report different blocks at one height, or the chain goes [`STALL`] without a new block outside
/// a planned halt.
pub fn tips(devnet: &Devnet, shared: &Shared) {
    let _alarm = Alarm(shared, "tips");
    let mut blocks: BTreeMap<u64, String> = BTreeMap::new();
    let mut moved = Instant::now();
    while !shared.stopping() {
        let next = Instant::now() + LOOK_EVERY;
        let count = N + shared.followers.load(Ordering::SeqCst);
        let mut seen = Vec::with_capacity(count);
        for i in 0..count {
            let status = Devnet::status_at(address(devnet, i));
            seen.push(status.map(|s| {
                let height: u64 = s["height"].parse().unwrap();
                let first = blocks.entry(height).or_insert_with(|| s["block"].clone());
                if *first != s["block"] {
                    shared.fail(format!(
                        "SAFETY: node {i} reports block {} at height {height}, another reported {first}",
                        s["block"]
                    ));
                }
                Seen {
                    height,
                    catching_up: s.get("catching_up").is_some_and(|c| c == "true"),
                    mempool: s.get("mempool").map_or(0, |m| m.parse().unwrap()),
                }
            }));
        }
        let top = seen.iter().flatten().map(|s| s.height).max().unwrap_or(0);
        *shared.nodes.lock().unwrap() = seen;
        let halted = shared.halted.load(Ordering::SeqCst);
        if halted || top > shared.highest.load(Ordering::SeqCst) {
            shared.highest.fetch_max(top, Ordering::SeqCst);
            moved = Instant::now();
        }
        let gap = moved.elapsed();
        let mut longest = shared.longest_gap.lock().unwrap();
        *longest = gap.max(*longest);
        drop(longest);
        if gap > STALL {
            shared.fail(format!(
                "LIVENESS: no block after height {top} for {gap:?}: {:?}",
                shared.nodes.lock().unwrap()
            ));
            return;
        }
        shared.sleep_until(next);
    }
}

/// The memory of process `pid` in bytes (see the module documentation), if it is running.
fn memory_of(pid: u32) -> Option<u64> {
    if cfg!(target_os = "macos") {
        let output = Command::new("/usr/bin/footprint")
            .args(["-p", &pid.to_string()])
            .output()
            .ok()?;
        parse_footprint(&String::from_utf8_lossy(&output.stdout))
    } else {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let kib = |name: &str| -> Option<u64> {
            let line = status.lines().find_map(|l| l.strip_prefix(name))?;
            line.trim().strip_suffix("kB")?.trim().parse().ok()
        };
        Some((kib("VmRSS:")? + kib("VmSwap:").unwrap_or(0)) * 1024)
    }
}

/// The bytes in `footprint`'s first line: `… Footprint: 1888 KB (16384 bytes per page)`.
pub fn parse_footprint(text: &str) -> Option<u64> {
    let mut words = text.split_once("Footprint: ")?.1.split_whitespace();
    let number: f64 = words.next()?.parse().ok()?;
    let unit = match words.next()? {
        "B" | "bytes" => 1.0,
        "KB" => 1024.0,
        "MB" => 1024.0 * 1024.0,
        "GB" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((number * unit) as u64)
}

/// The pid of the process the launcher calls `name`, while it runs.
fn pid(devnet: &Devnet, name: &str) -> Option<u32> {
    std::fs::read_to_string(devnet.path().join(format!("run/{name}.pid")))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The samples of an OpenMetrics text: `(name with its labels, value)`, in the order served.
pub fn samples(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.rsplit_once(' '))
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

/// A CSV field: quoted if it holds a comma or a quote, as a label does.
pub fn field(text: &str) -> String {
    if text.contains([',', '"']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

/// Opens `name` in `out` with `header` as its first line.
pub fn csv(out: &Path, name: &str, header: &str) -> BufWriter<File> {
    let mut file = BufWriter::new(File::create(out.join(name)).unwrap());
    writeln!(file, "{header}").unwrap();
    file
}

/// **The data, and the memory ceiling.** Every 10 s, each node's metrics, each process's memory
/// and each store's size, flushed each round so a run cut short keeps what it gathered.
pub fn sample(devnet: &Devnet, shared: &Shared, out: &Path) {
    let _alarm = Alarm(shared, "sampling");
    let mut metrics: Option<(Vec<String>, BufWriter<File>)> = None;
    let mut processes = csv(
        out,
        "processes.csv",
        "seconds,process,pid,memory_bytes,ledger_bytes,consensus_bytes,signer_bytes",
    );
    while !shared.stopping() {
        let next = Instant::now() + SAMPLE_EVERY;
        let followers = shared.followers.load(Ordering::SeqCst);
        for i in 0..N + followers {
            let (name, dir) = if i < N {
                (format!("node{i}"), format!("v{i}"))
            } else {
                (format!("follower{}", i - N), format!("f{}", i - N))
            };
            let size = |file: &str| {
                std::fs::metadata(devnet.path().join(&dir).join(file))
                    .map(|m| m.len().to_string())
                    .unwrap_or_default()
            };
            let signer = format!("signer{i}");
            let mut names = vec![name.as_str()];
            if i < N {
                names.push(&signer);
            }
            for process in names {
                let Some(pid) = pid(devnet, process) else {
                    continue;
                };
                let Some(bytes) = memory_of(pid) else {
                    continue;
                };
                let sizes = if process == signer {
                    [String::new(), String::new(), size("signer.redb")]
                } else {
                    [
                        size("data/ledger.redb"),
                        size("data/consensus.redb"),
                        String::new(),
                    ]
                };
                let at = shared.at();
                writeln!(
                    processes,
                    "{at:.1},{process},{pid},{bytes},{}",
                    sizes.join(",")
                )
                .unwrap();
                if bytes > MEMORY_CEILING {
                    shared.fail(format!("MEMORY: {process} takes {bytes} bytes"));
                }
                let sample = Memory { at, pid, bytes };
                let mut memory = shared.memory.lock().unwrap();
                memory.entry(process.to_string()).or_default().push(sample);
            }
            let Some(running) = pid(devnet, &name) else {
                continue;
            };
            let Ok((200, text)) = http::request(address(devnet, i), "GET", "/metrics", b"") else {
                shared.scrapes_missed.fetch_add(1, Ordering::SeqCst);
                continue;
            };
            let served = samples(&text);
            // The first scrape names the columns: every node serves the same samples.
            let (columns, file) = metrics.get_or_insert_with(|| {
                let columns: Vec<String> = served.iter().map(|(name, _)| name.clone()).collect();
                let header: Vec<String> = columns.iter().map(|c| field(c)).collect();
                let header = format!("seconds,node,pid,{}", header.join(","));
                (columns, csv(out, "metrics.csv", &header))
            });
            let served: BTreeMap<_, _> = served.into_iter().collect();
            let row: Vec<&str> = columns
                .iter()
                .map(|c| served.get(c).map_or("", String::as_str))
                .collect();
            writeln!(
                file,
                "{:.1},{name},{running},{}",
                shared.at(),
                row.join(",")
            )
            .unwrap();
        }
        processes.flush().unwrap();
        if let Some((_, file)) = &mut metrics {
            file.flush().unwrap();
        }
        shared.sleep_until(next);
    }
}
