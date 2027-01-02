//! Live validators on localhost QUIC (G6 · S7, S8): starting them on memory or disk stores,
//! waiting on their statuses, checking their ledgers, and one datagram filter for every fault a
//! test injects (plan D16, D27). A validator may sign through a signer served on a thread
//! ([`Custody`], G7 · S7, plan D18), as it would through a signer process.

use std::{
    collections::{BTreeSet, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread::JoinHandle,
    time::Duration,
};

use hux_network::{peer::PeerId, transport::socket::DatagramFilter};
use hux_node::Timeouts;
use hux_node::{ConsensusStore, Parts, Status, Validator, ValidatorConfig};
use hux_signer::{LocalSigner, Server, ServerError, Stopper, VoteSigner};
use hux_state::{
    ledger::Ledger,
    store::{StateStore, memory::MemoryStore, redb::RedbStore},
};
use hux_types::consensus::{BlockId, TxId};

use super::{Chain, NET, memory_ledger, params};

/// Validator `i`'s parts on memory stores, its signer in `dir`.
pub fn memory_parts(chain: &Chain, i: usize, dir: &Path) -> Parts<MemoryStore, LocalSigner> {
    Parts {
        ledger: memory_ledger(),
        signer: chain.signer(i, dir),
        store: chain.memory_store(),
    }
}

/// Validator `i`'s parts on files in `dir`: what a process restarted on that directory opens.
pub fn disk_parts(chain: &Chain, i: usize, dir: &Path) -> Parts<RedbStore, LocalSigner> {
    Parts {
        ledger: Ledger::open(RedbStore::open(dir.join("ledger.redb")).unwrap(), params()),
        signer: chain.signer(i, dir),
        store: ConsensusStore::open(dir.join("consensus.redb"), NET, chain.set.spec_id()).unwrap(),
    }
}

/// Starts validator `i` of `chain` on `parts`, dialling `bootstrap`, its datagrams through
/// `wire` if given. Its signer is any: a log of its own, or a client of a served one.
pub async fn start<S: StateStore + Send + 'static, V: VoteSigner + Send + 'static>(
    chain: &Chain,
    i: usize,
    parts: Parts<S, V>,
    bootstrap: Vec<(PeerId, SocketAddr)>,
    timeouts: Timeouts,
    wire: Option<Arc<Wire>>,
) -> Validator<S, V> {
    let mut config = ValidatorConfig::new(
        chain.config(i, timeouts),
        chain.keys[i].transport_seed.clone(),
        "127.0.0.1:0".parse().unwrap(),
    );
    config.bootstrap = bootstrap;
    config.heartbeat = Duration::from_millis(200);
    config.datagram_filter = wire.map(|w| w as Arc<dyn DatagramFilter>);
    Validator::start(config, parts.ledger, parts.signer, parts.store)
        .await
        .unwrap()
}

/// A signer served on a socket by a thread of the test, as `hux-signer run` serves one from a
/// process of its own (G7 · S7, plan D18): what a [`hux_signer::RemoteSigner`] connects to.
pub struct Custody {
    stopper: Stopper,
    socket: PathBuf,
    thread: JoinHandle<Result<LocalSigner, ServerError>>,
}

impl Custody {
    /// Serves `signer` on a socket in `dir`, an owner-only directory (created if absent).
    pub fn start(dir: &Path, signer: LocalSigner) -> Custody {
        let server = Server::bind(dir, signer).unwrap();
        Custody {
            stopper: server.stopper(),
            socket: server.socket().to_path_buf(),
            thread: std::thread::spawn(move || server.serve()),
        }
    }

    /// The socket the signer is served on.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Stops serving, its client cut off where it stands, and gives the signer back: its log
    /// is what was signed, to read or to serve again.
    pub fn stop(self) -> LocalSigner {
        self.stopper.stop();
        self.thread.join().unwrap().unwrap()
    }
}

/// Every running node's identity and address, for a new node's bootstrap.
pub fn addresses<S: StateStore + Send + 'static, V: VoteSigner + Send + 'static>(
    nodes: &[&Validator<S, V>],
) -> Vec<(PeerId, SocketAddr)> {
    nodes
        .iter()
        .map(|n| (n.peer_id(), n.listen_addr()))
        .collect()
}

/// Waits until `node`'s tip reaches `height`, at most `deadline`; a failure prints the node's
/// whole status (round, catch-ups, an undecided quorum, refusals), not only its tip.
pub async fn reach<S: StateStore + Send + 'static, V: VoteSigner + Send + 'static>(
    node: &Validator<S, V>,
    height: u64,
    deadline: Duration,
) {
    let mut status = node.status();
    let reached = tokio::time::timeout(deadline, status.wait_for(|s| s.tip.height >= height)).await;
    assert!(
        matches!(reached, Ok(Ok(_))),
        "stuck at {:?}, waiting for height {height}: {:#?}",
        node.status().borrow().tip,
        node.status().borrow().clone()
    );
}

/// Waits until `check` holds of `node`'s status, at most `deadline`; `what` names it.
pub async fn until<S: StateStore + Send + 'static, V: VoteSigner + Send + 'static>(
    node: &Validator<S, V>,
    deadline: Duration,
    what: &str,
    check: impl FnMut(&hux_node::Status) -> bool,
) {
    let mut status = node.status();
    let reached = tokio::time::timeout(deadline, status.wait_for(check)).await;
    assert!(
        matches!(reached, Ok(Ok(_))),
        "never {what}: {:?}",
        node.status().borrow()
    );
}

/// The highest tip among `nodes`.
pub fn highest<S: StateStore + Send + 'static, V: VoteSigner + Send + 'static>(
    nodes: &[&Validator<S, V>],
) -> u64 {
    nodes
        .iter()
        .map(|n| n.status().borrow().tip.height)
        .max()
        .unwrap_or(0)
}

/// A block id's first two bytes in hex, or `nil`: enough to tell a round's blocks apart in a
/// stall report.
pub fn short(id: BlockId) -> String {
    if id == BlockId::NIL {
        "nil".into()
    } else {
        format!("{:02x}{:02x}", id.0[0], id.0[1])
    }
}

/// One line on why a validator's round may not end: its tip, round and step; at that round,
/// the prevotes and precommits it holds (by voter) and whether it holds the proposal, its
/// pending timeouts and when each is due, its lock and valid value, its own votes, the
/// proposal's verdict and bodies it awaits; whether it holds the tip's certificate, its
/// catch-ups (whether one runs, how many started, how many moved nothing) and whether it holds
/// an undecided quorum (D37), votes it did not sign, and what it refused, by reason.
pub fn brief(s: &Status) -> String {
    let votes = |held: &[(usize, BlockId)]| -> Vec<(usize, String)> {
        held.iter().map(|(v, b)| (*v, short(*b))).collect()
    };
    format!(
        "tip {}, round {:?}, step {:?}, held (prevotes, precommits, proposal) {:?}, \
         prevotes {:?}, precommits {:?}, timeouts pending {} (step, round, due in ms) {:?}, \
         lock {:?}, valid {:?}, own (prevote, precommit) {:?}, proposal and verdict {:?}, \
         bodies awaited {}, certified {}, catching up {} ({} started, {} empty), \
         undecided quorum {}, unsigned {}, refused {:?}",
        s.tip.height,
        s.round,
        s.step,
        s.held,
        votes(&s.voters.0),
        votes(&s.voters.1),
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
    )
}

/// [`brief`] for every node of a cluster, one line each, prefixed by its index: what a test
/// prints when the chain stops, so a failure shows every validator's side of the round.
pub fn briefs<S: StateStore + Send + 'static, V: VoteSigner + Send + 'static>(
    nodes: &[&Validator<S, V>],
) -> String {
    nodes
        .iter()
        .enumerate()
        .map(|(i, n)| format!("\n  {i}: {}", brief(&n.status().borrow())))
        .collect()
}

/// Every transaction in a ledger up to `height`, in order.
pub fn included<S: StateStore>(ledger: &Ledger<S>, height: u64) -> Vec<TxId> {
    (1..=height)
        .flat_map(|h| ledger.store().block(h).unwrap().unwrap().body)
        .map(|tx| tx.id())
        .collect()
}

/// Asserts that every ledger holds the same blocks up to `height`.
pub fn assert_agree<S: StateStore>(ledgers: &[&Ledger<S>], height: u64) {
    for h in 0..=height {
        let ids: BTreeSet<_> = ledgers
            .iter()
            .map(|l| l.store().block(h).unwrap().expect("a block").id())
            .collect();
        assert_eq!(ids.len(), 1, "the validators disagree at height {h}");
    }
}

/// The lowest tip among stopped validators' ledgers.
pub fn lowest_tip<S: StateStore>(ledgers: &[&Ledger<S>]) -> u64 {
    ledgers
        .iter()
        .map(|l| l.tip().unwrap().unwrap().height)
        .min()
        .unwrap()
}

/// The faults a test injects, by port: pairs that cannot reach each other (a partition, or an
/// adversary's face confined to its half) and ports whose sends are dropped (a muted node).
/// One `Wire` is shared by every node of a test, so a pair blocked here is blocked both ways.
#[derive(Debug, Default)]
pub struct Wire {
    blocked: Mutex<HashSet<(u16, u16)>>,
    muted: Mutex<HashSet<u16>>,
}

impl Wire {
    pub fn new() -> Arc<Wire> {
        Arc::new(Wire::default())
    }

    /// Blocks every pair across `a` and `b`, both ways.
    pub fn partition(&self, a: &[u16], b: &[u16]) {
        let mut blocked = self.blocked.lock().unwrap();
        for &x in a {
            for &y in b {
                blocked.insert((x, y));
                blocked.insert((y, x));
            }
        }
    }

    /// Lifts the partition between `a` and `b` only, both ways: other blocked pairs (an
    /// adversary's faces kept to their halves) stay blocked.
    pub fn join(&self, a: &[u16], b: &[u16]) {
        let mut blocked = self.blocked.lock().unwrap();
        for &x in a {
            for &y in b {
                blocked.remove(&(x, y));
                blocked.remove(&(y, x));
            }
        }
    }

    /// Forgets every rule naming `port`, muted or partitioned: what a test does once the process
    /// that had it is gone, since the system may give the port to the next process to bind.
    pub fn forget(&self, port: u16) {
        self.blocked
            .lock()
            .unwrap()
            .retain(|&(x, y)| x != port && y != port);
        self.muted.lock().unwrap().remove(&port);
    }

    /// Lifts every partition.
    pub fn heal(&self) {
        self.blocked.lock().unwrap().clear();
    }

    /// Drops everything `port` sends, or stops dropping it.
    pub fn mute(&self, port: u16, muted: bool) {
        let mut set = self.muted.lock().unwrap();
        if muted {
            set.insert(port);
        } else {
            set.remove(&port);
        }
    }
}

impl DatagramFilter for Wire {
    fn deliver(&self, from: SocketAddr, to: SocketAddr, _: &[u8]) -> bool {
        !self.muted.lock().unwrap().contains(&from.port())
            && !self
                .blocked
                .lock()
                .unwrap()
                .contains(&(from.port(), to.port()))
    }
}
