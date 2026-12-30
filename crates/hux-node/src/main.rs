//! `hux-node`: a Huxplex validator or follower, and its offline tools — **G7 · S8, S10**
//! ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D9, D10, D19, D21; ADR-0027
//! §6, §7).
//!
//! ```text
//! hux-node keys new  --dir DIR
//! hux-node keys peer --dir DIR
//! hux-node keys vote --dir DIR --epoch N --out FILE
//! hux-node keys load --out FILE
//! hux-node register  --dir DIR --network NET --chain NAME --epoch-heights H --epochs K --out FILE
//! hux-node record    --dir DIR --network NET --address ADDR --out FILE
//! hux-node genesis   --network NET --chain NAME --epoch-heights H --registrations FILE,…
//!                    --load-key FILE --out DIR [--bond HUX] [--gas-price P] [--coins N]
//!                    [--coin-value HUX] [--time-ms MS]
//! hux-node run       --config FILE
//! hux-node restore   --config FILE --snapshot FILE
//! hux-node load      --genesis FILE --network NET --key FILE --count N --to ADDR,…
//! ```
//!
//! **Offline**, where the master seed lives ([`hux_node::tool`]):
//!
//! - `keys new` makes a validator's key directory, owner-only: a fresh master seed and transport
//!   seed. It prints the node's `PeerId`, which `keys peer` prints again from the transport seed
//!   alone, for the other nodes' bootstrap lists.
//! - `keys vote` writes the seed of one epoch's vote key, for `hux-signer import`.
//! - `keys load` writes a fresh load key's seed: the key a devnet's load coins belong to.
//! - `register` writes the validator's registration (its canonical bytes), signed with the
//!   identity key, for `genesis` and for `hux-signer`.
//! - `record` writes the validator's record (G7 · S10, D21): its transport identity and ADDR,
//!   the QUIC address it listens on, signed with its `Transaction` key, which never leaves this
//!   machine. The node publishes it (`record` in its configuration), so a node joining finds it.
//!   Its sequence number is the time in microseconds, so a record written later supersedes it.
//! - `genesis` writes `spec.bin` (the chain spec) and `genesis.bin` (the genesis file) into
//!   DIR from the registrations: every validator bonded, the parameters in state pricing gas,
//!   and the load key's coins ([`hux_node::tool::genesis`]).
//!
//! **Online:**
//!
//! - `run` runs a validator from its configuration file ([`hux_node::config`]): the chain spec
//!   and genesis, the stores in its data directory, its transport seed, and the socket of its
//!   `hux-signer`, which it need not find up: an absent signer costs votes, never the node
//!   (D18). It prints `ready peer <id> listen <addr> http <addr>` on stdout once it serves, a
//!   status line on stderr every 10 s, and stops gracefully on SIGTERM or SIGINT. With
//!   `role = "follower"` it runs a follower instead ([`hux_node::follower`], D21): the same
//!   ledger, routes and lines, no signer, no vote.
//! - `restore` fills a follower's empty data directory from a certified snapshot
//!   (`GET /snapshot` of a running validator; [`hux_node::snapshot`]), offline: the snapshot's
//!   certificate must verify against the chain spec's validators and its state must be its
//!   block's, or nothing is restored. `run` then follows from that block. A validator's ledger
//!   is not restored: its history starts at genesis.
//! - `load` builds `--count` payments of the load key's genesis coins and posts each to the
//!   next of the nodes' HTTP addresses in turn, printing each id. It fails if any is refused.
//!
//! `NET` is `testnet` or `mainnet`. Arguments are parsed by hand (D9). Exit status: 0 on
//! success, 1 when the command fails, 2 for a usage error.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    net::SocketAddr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use hux_consensus::ValidatorSet;
use hux_crypto::{context::Network, entropy::fresh_secret};
use hux_network::message::DhtEntry;
use hux_node::{
    Caps, ConsensusStore, EngineConfig, Timeouts, Validator, ValidatorConfig,
    config::{NodeConfig, Role},
    follower::{FollowTiming, Follower, FollowerConfig},
    http,
    snapshot::{CertifiedSnapshot, MAX_CERTIFIED_SNAPSHOT_LEN},
    tool::{
        self, ToolError,
        genesis::{self as genesis_tool, Recipe},
        keys, load as load_tool,
    },
};
use hux_signer::RemoteSigner;
use hux_state::{
    ledger::{GenesisConfig, Ledger},
    params::LedgerParams,
    store::redb::RedbStore,
};
use hux_types::{
    codec::Codec,
    consensus::{ChainName, ChainSpec, ValidatorRegistration},
};
use zeroize::Zeroizing;

const USAGE: &str = "usage:
  hux-node keys new  --dir DIR
  hux-node keys peer --dir DIR
  hux-node keys vote --dir DIR --epoch N --out FILE
  hux-node keys load --out FILE
  hux-node register  --dir DIR --network NET --chain NAME --epoch-heights H --epochs K --out FILE
  hux-node record    --dir DIR --network NET --address ADDR --out FILE
  hux-node genesis   --network NET --chain NAME --epoch-heights H --registrations FILE,...
                     --load-key FILE --out DIR [--bond HUX] [--gas-price P] [--coins N]
                     [--coin-value HUX] [--time-ms MS]
  hux-node run       --config FILE
  hux-node restore   --config FILE --snapshot FILE
  hux-node load      --genesis FILE --network NET --key FILE --count N --to ADDR,...";

/// The devnet's defaults for `genesis`'s optional options.
const DEFAULT_BOND: u128 = 1_000_000;
const DEFAULT_GAS_PRICE: u64 = 1;
const DEFAULT_COINS: u64 = 256;
const DEFAULT_COIN_VALUE: u128 = 1_000_000;

/// How often `run` reports its status on stderr.
const REPORT_EVERY: Duration = Duration::from_secs(10);

/// A failure, and the exit status it calls for.
enum Failure {
    /// The command line is wrong: status 2, with the usage.
    Usage(String),
    /// The command failed: status 1.
    Failed(String),
}

impl From<ToolError> for Failure {
    fn from(error: ToolError) -> Failure {
        Failure::Failed(error.to_string())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match command(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(why)) => {
            eprintln!("hux-node: {why}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Failed(why)) => {
            eprintln!("hux-node: {why}");
            ExitCode::from(1)
        }
    }
}

fn command(args: &[String]) -> Result<(), Failure> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["keys", "new", rest @ ..] => keys_new(&Options::parse(rest, &["dir"], &[])?),
        ["keys", "peer", rest @ ..] => keys_peer(&Options::parse(rest, &["dir"], &[])?),
        ["keys", "vote", rest @ ..] => {
            keys_vote(&Options::parse(rest, &["dir", "epoch", "out"], &[])?)
        }
        ["keys", "load", rest @ ..] => keys_load(&Options::parse(rest, &["out"], &[])?),
        ["register", rest @ ..] => register(&Options::parse(
            rest,
            &["dir", "network", "chain", "epoch-heights", "epochs", "out"],
            &[],
        )?),
        ["genesis", rest @ ..] => genesis(&Options::parse(
            rest,
            &[
                "network",
                "chain",
                "epoch-heights",
                "registrations",
                "load-key",
                "out",
            ],
            &["bond", "gas-price", "coins", "coin-value", "time-ms"],
        )?),
        ["record", rest @ ..] => record(&Options::parse(
            rest,
            &["dir", "network", "address", "out"],
            &[],
        )?),
        ["run", rest @ ..] => run(&Options::parse(rest, &["config"], &[])?),
        ["restore", rest @ ..] => restore(&Options::parse(rest, &["config", "snapshot"], &[])?),
        ["load", rest @ ..] => load(&Options::parse(
            rest,
            &["genesis", "network", "key", "count", "to"],
            &[],
        )?),
        [] => Err(Failure::Usage("no command".into())),
        [other, ..] => Err(Failure::Usage(format!("unknown command `{other}`"))),
    }
}

/// A command's `--name value` options: each required one given exactly once, each optional one
/// at most once, nothing else.
struct Options(BTreeMap<String, String>);

impl Options {
    fn parse(args: &[&str], required: &[&str], optional: &[&str]) -> Result<Options, Failure> {
        let mut options = BTreeMap::new();
        let mut rest = args.iter();
        while let Some(flag) = rest.next() {
            let name = flag
                .strip_prefix("--")
                .filter(|name| required.contains(name) || optional.contains(name))
                .ok_or_else(|| Failure::Usage(format!("unexpected argument `{flag}`")))?;
            let value = rest
                .next()
                .ok_or_else(|| Failure::Usage(format!("`{flag}` needs a value")))?;
            if options
                .insert(name.to_string(), value.to_string())
                .is_some()
            {
                return Err(Failure::Usage(format!("`{flag}` given twice")));
            }
        }
        if let Some(missing) = required.iter().find(|name| !options.contains_key(**name)) {
            return Err(Failure::Usage(format!("`--{missing}` is required")));
        }
        Ok(Options(options))
    }

    fn get(&self, name: &str) -> &str {
        &self.0[name]
    }

    fn path(&self, name: &str) -> PathBuf {
        PathBuf::from(self.get(name))
    }

    /// The option `name` as a number, or `default` if it was not given.
    fn number<T: std::str::FromStr>(&self, name: &str, default: Option<T>) -> Result<T, Failure> {
        match (self.0.get(name), default) {
            (Some(value), _) => value
                .parse()
                .map_err(|_| Failure::Usage(format!("`--{name} {value}`: a number"))),
            (None, Some(default)) => Ok(default),
            (None, None) => Err(Failure::Usage(format!("`--{name}` is required"))),
        }
    }

    fn network(&self) -> Result<Network, Failure> {
        Network::parse(self.get("network")).ok_or_else(|| {
            Failure::Usage(format!(
                "`--network {}`: testnet or mainnet",
                self.get("network")
            ))
        })
    }

    fn chain(&self) -> Result<ChainName, Failure> {
        ChainName::new(self.get("chain"))
            .map_err(|e| Failure::Usage(format!("`--chain {}`: {e}", self.get("chain"))))
    }
}

/// Prints `line` on stdout and flushes it: what a launcher reads.
fn say(line: &str) -> Result<(), Failure> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|e| Failure::Failed(format!("stdout: {e}")))
}

// ─── Offline: keys, registration, genesis ────────────────────────────────────────────────────

fn keys_new(options: &Options) -> Result<(), Failure> {
    let dir = options.path("dir");
    keys::create(&dir)?;
    let peer = keys::peer_id(&keys::read_secret(&dir.join(keys::TRANSPORT))?)?;
    say(&format!("peer {}", peer.to_hex()))
}

fn keys_peer(options: &Options) -> Result<(), Failure> {
    let seed = keys::read_secret(&options.path("dir").join(keys::TRANSPORT))?;
    say(&keys::peer_id(&seed)?.to_hex())
}

fn keys_vote(options: &Options) -> Result<(), Failure> {
    let epoch = options.number("epoch", None)?;
    let seed = keys::vote_seed(&keys::master(&options.path("dir"))?, epoch)?;
    tool::write_new(&options.path("out"), seed.as_slice(), true)?;
    Ok(())
}

fn keys_load(options: &Options) -> Result<(), Failure> {
    tool::write_new(&options.path("out"), fresh_secret::<32>().as_slice(), true)?;
    Ok(())
}

fn register(options: &Options) -> Result<(), Failure> {
    let chain = options.chain()?;
    let terms = keys::Terms {
        network: options.network()?,
        chain: &chain,
        epoch_heights: options.number("epoch-heights", None)?,
        epochs: options.number("epochs", None)?,
    };
    let registration = keys::registration(&options.path("dir"), &terms)?;
    tool::write_new(&options.path("out"), &registration.encode(), false)?;
    say(&format!(
        "validator {}",
        hex::encode(registration.validator_id().0)
    ))
}

fn record(options: &Options) -> Result<(), Failure> {
    let address: SocketAddr = options.get("address").parse().map_err(|_| {
        Failure::Usage(format!(
            "`--address {}`: not an address",
            options.get("address")
        ))
    })?;
    // Microseconds since the epoch: a record written later has the higher sequence number,
    // which is the one every node keeps.
    let seq = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX));
    let (entry, id) = keys::record(&options.path("dir"), options.network()?, address, seq)?;
    tool::write_new(&options.path("out"), &entry.encode(), false)?;
    say(&format!("record validator {} seq {seq}", hex::encode(id.0)))
}

fn genesis(options: &Options) -> Result<(), Failure> {
    let registrations = options
        .get("registrations")
        .split(',')
        .map(|path| {
            let path = Path::new(path);
            ValidatorRegistration::decode(&tool::read(path)?)
                .map_err(|e| Failure::Failed(format!("{}: {e}", path.display())))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let load_key = keys::load_keypair(&keys::read_secret(&options.path("load-key"))?)?;
    let now_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let recipe = Recipe {
        network: options.network()?,
        chain: options.chain()?,
        epoch_heights: options.number("epoch-heights", None)?,
        registrations,
        bond: options.number("bond", Some(DEFAULT_BOND))?,
        gas_price: options.number("gas-price", Some(DEFAULT_GAS_PRICE))?,
        load_key: load_key.public_key().clone(),
        coins: options.number("coins", Some(DEFAULT_COINS))?,
        coin_value: options.number("coin-value", Some(DEFAULT_COIN_VALUE))?,
        time_ms: options.number("time-ms", Some(now_ms))?,
    };
    let (spec, genesis) = genesis_tool::make(recipe)?;
    let out = options.path("out");
    fs::DirBuilder::new()
        .recursive(true)
        .create(&out)
        .map_err(|e| Failure::Failed(format!("{}: {e}", out.display())))?;
    tool::write_new(&out.join("spec.bin"), &spec.encode(), false)?;
    tool::write_new(
        &out.join("genesis.bin"),
        &genesis_tool::encode(&genesis),
        false,
    )?;
    say(&format!("chain spec {}", hex::encode(spec.id())))
}

// ─── Online: run, load ───────────────────────────────────────────────────────────────────────

/// What every node of the chain reads: its validators and its genesis, checked against each
/// other and the configuration.
struct Chain {
    set: Arc<ValidatorSet>,
    genesis: GenesisConfig,
    params: LedgerParams,
}

/// Formats a failure of `what`.
fn failed(what: &str, e: &dyn std::fmt::Display) -> Failure {
    Failure::Failed(format!("{what}: {e}"))
}

/// Reads the chain spec and genesis the configuration names, refusing either if it is for
/// another network or chain.
fn chain(config: &NodeConfig) -> Result<Chain, Failure> {
    let spec = ChainSpec::decode(&tool::read(&config.spec)?)
        .map_err(|e| failed(&config.spec.display().to_string(), &e))?;
    if spec.network() != config.network {
        return Err(Failure::Failed(format!(
            "the chain spec is for {}, the configuration for {}",
            spec.network(),
            config.network
        )));
    }
    let genesis = genesis_tool::decode(&tool::read(&config.genesis)?)
        .map_err(|e| failed(&config.genesis.display().to_string(), &e))?;
    if genesis.chain_spec != Some(spec.id()) {
        return Err(Failure::Failed(
            "the genesis is for another chain spec".into(),
        ));
    }
    let set = Arc::new(ValidatorSet::from_spec(spec).map_err(|e| failed("the chain spec", &e))?);
    Ok(Chain {
        set,
        genesis,
        params: LedgerParams::devnet(config.network),
    })
}

/// Opens the ledger's store in the configuration's data directory, creating the directory,
/// owner-only, if it is not there.
fn open_store(config: &NodeConfig) -> Result<RedbStore, Failure> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&config.data)
        .map_err(|e| failed(&config.data.display().to_string(), &e))?;
    RedbStore::open(config.data.join("ledger.redb")).map_err(|e| failed("the ledger", &e))
}

/// Opens the ledger in the configuration's data directory ([`open_store`]).
fn open_ledger(config: &NodeConfig, params: LedgerParams) -> Result<Ledger<RedbStore>, Failure> {
    Ok(Ledger::open(open_store(config)?, params))
}

/// A multi-threaded runtime for `run`.
fn runtime() -> Result<tokio::runtime::Runtime, Failure> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| failed("the runtime", &e))
}

fn run(options: &Options) -> Result<(), Failure> {
    let config = NodeConfig::read(&options.path("config")).map_err(|e| failed("config", &e))?;
    let chain = chain(&config)?;
    let transport_seed = keys::read_secret::<32>(&config.transport_seed)?;
    match config.role.clone() {
        Role::Validator {
            signer_socket,
            signer_timeout,
            record,
        } => run_validator(
            config,
            chain,
            transport_seed,
            signer_socket,
            signer_timeout,
            record,
        ),
        Role::Follower => run_follower(config, chain, transport_seed),
    }
}

fn run_validator(
    config: NodeConfig,
    chain: Chain,
    transport_seed: Zeroizing<[u8; 32]>,
    signer_socket: PathBuf,
    signer_timeout: Duration,
    record: Option<PathBuf>,
) -> Result<(), Failure> {
    let Chain {
        set,
        genesis,
        params,
    } = chain;
    let peer = keys::peer_id(&transport_seed)?;
    // The validator is the one whose registration binds this transport identity.
    let me = *set
        .ids()
        .iter()
        .find(|id| {
            set.registration(id)
                .is_some_and(|r| r.terms().transport == peer.id)
        })
        .ok_or_else(|| {
            Failure::Failed(format!(
                "no validator of the chain spec is registered with peer {}",
                peer.to_hex()
            ))
        })?;
    // Read here, checked by `Validator::start` against the registration (D21).
    let record = match record {
        Some(path) => Some(
            DhtEntry::decode(&tool::read(&path)?)
                .map_err(|e| failed(&path.display().to_string(), &e))?,
        ),
        None => None,
    };

    let ledger = open_ledger(&config, params)?;
    let store = ConsensusStore::open(
        config.data.join("consensus.redb"),
        config.network,
        set.spec_id(),
    )
    .map_err(|e| failed("the consensus store", &e))?;
    let signer = RemoteSigner::new(signer_socket, config.network, me, signer_timeout);
    let engine = EngineConfig {
        set,
        me,
        genesis,
        params,
        timeouts: Timeouts::DEVNET,
        caps: Caps::DEVNET,
    };
    let mut validator_config = ValidatorConfig::new(engine, transport_seed, config.listen);
    validator_config.bootstrap = config.bootstrap.clone();
    validator_config.record = record;
    runtime()?.block_on(serve(config, validator_config, ledger, signer, store))
}

fn run_follower(
    config: NodeConfig,
    chain: Chain,
    transport_seed: Zeroizing<[u8; 32]>,
) -> Result<(), Failure> {
    let ledger = open_ledger(&config, chain.params)?;
    let follower_config = FollowerConfig {
        set: chain.set,
        genesis: chain.genesis,
        params: chain.params,
        transport_seed,
        listen: config.listen,
        bootstrap: config.bootstrap.clone(),
        heartbeat: Duration::from_secs(1),
        timing: FollowTiming::DEVNET,
    };
    runtime()?.block_on(follow(config, follower_config, ledger))
}

/// Runs the follower and its HTTP routes until a signal or a fault stops it.
async fn follow(
    config: NodeConfig,
    follower_config: FollowerConfig,
    ledger: Ledger<RedbStore>,
) -> Result<(), Failure> {
    let follower = Follower::start(follower_config, ledger)
        .await
        .map_err(|e| failed("starting", &e))?;
    let listener = tokio::net::TcpListener::bind(config.http)
        .await
        .map_err(|e| failed(&format!("http {}", config.http), &e))?;
    let http_addr = listener.local_addr().map_err(|e| failed("http", &e))?;
    let routes = tokio::spawn(http::serve(listener, follower.client()));
    say(&format!(
        "ready peer {} listen {} http {http_addr}",
        follower.peer_id().to_hex(),
        follower.listen_addr()
    ))?;
    let mut status = follower.status();
    let started = Instant::now();
    until_stopped(&mut status, || {
        let s = status_line(&follower.client().status());
        eprintln!("hux-node: {:>7.0}s {s}", started.elapsed().as_secs_f64());
    })
    .await?;
    routes.abort();
    follower
        .stop()
        .await
        .map_err(|e| failed("the follower", &e))?;
    eprintln!("hux-node: stopped");
    Ok(())
}

/// A follower's status line on stderr.
fn status_line(s: &hux_node::follower::FollowerStatus) -> String {
    format!(
        "follower height {} validators_found {} catch_ups {} applied {}",
        s.tip.height, s.validators_found, s.catch_ups, s.applied
    )
}

/// Waits for SIGTERM, SIGINT, or the node's task to end (its status channel closed, which only
/// a fault does), calling `report` every [`REPORT_EVERY`] meanwhile.
async fn until_stopped<T>(
    status: &mut tokio::sync::watch::Receiver<T>,
    mut report: impl FnMut(),
) -> Result<(), Failure> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate()).map_err(|e| failed("SIGTERM", &e))?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| failed("SIGINT", &e))?;
    let mut every = tokio::time::interval(REPORT_EVERY);
    loop {
        tokio::select! {
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
            changed = status.changed() => if changed.is_err() { return Ok(()) },
            _ = every.tick() => report(),
        }
    }
}

fn restore(options: &Options) -> Result<(), Failure> {
    let config = NodeConfig::read(&options.path("config")).map_err(|e| failed("config", &e))?;
    if config.role != Role::Follower {
        return Err(Failure::Failed(
            "restore fills a follower's ledger; a validator's history starts at genesis".into(),
        ));
    }
    let chain = chain(&config)?;
    let path = options.path("snapshot");
    let name = path.display().to_string();
    // Bounded before it is read: a file past the bound is refused, not loaded.
    let len = fs::metadata(&path).map_err(|e| failed(&name, &e))?.len();
    if len > MAX_CERTIFIED_SNAPSHOT_LEN as u64 {
        return Err(Failure::Failed(format!(
            "{name} is {len} bytes; a certified snapshot holds at most {MAX_CERTIFIED_SNAPSHOT_LEN}"
        )));
    }
    let snapshot = CertifiedSnapshot::decode(&tool::read(&path)?).map_err(|e| failed(&name, &e))?;
    // G3's restore refuses a store that holds anything: a ledger is never overwritten.
    let mut store = open_store(&config)?;
    let header = snapshot
        .restore(&chain.set, &mut store)
        .map_err(|e| failed(&name, &e))?;
    say(&format!(
        "restored height {} block {} state_root {}",
        header.height,
        hex::encode(header.id().0),
        hex::encode(header.state_root)
    ))
}

/// Runs the validator and its HTTP routes until a signal or a fault stops it.
async fn serve(
    config: NodeConfig,
    validator_config: ValidatorConfig,
    ledger: Ledger<RedbStore>,
    signer: RemoteSigner,
    store: ConsensusStore,
) -> Result<(), Failure> {
    let validator = Validator::start(validator_config, ledger, signer, store)
        .await
        .map_err(|e| failed("starting", &e))?;
    let listener = tokio::net::TcpListener::bind(config.http)
        .await
        .map_err(|e| failed(&format!("http {}", config.http), &e))?;
    let http_addr = listener.local_addr().map_err(|e| failed("http", &e))?;
    let routes = tokio::spawn(http::serve(listener, validator.client()));
    say(&format!(
        "ready peer {} listen {} http {http_addr}",
        validator.peer_id().to_hex(),
        validator.listen_addr()
    ))?;

    let mut status = validator.status();
    let started = Instant::now();
    let client = validator.client();
    until_stopped(&mut status, || {
        let s = client.status();
        eprintln!(
            "hux-node: {:>7.0}s height {} round {} mempool {} evidence {} \
             signer_unreachable {} unsigned {} catch_ups {}",
            started.elapsed().as_secs_f64(),
            s.tip.height,
            s.round.map_or("none".to_string(), |r| r.to_string()),
            s.mempool,
            s.evidence,
            s.signer_unreachable,
            s.unsigned,
            s.catch_ups,
        );
    })
    .await?;
    routes.abort();
    validator
        .stop()
        .await
        .map_err(|e| failed("the validator", &e))?;
    eprintln!("hux-node: stopped");
    Ok(())
}

fn load(options: &Options) -> Result<(), Failure> {
    let network = options.network()?;
    let genesis_path = options.path("genesis");
    let genesis = genesis_tool::decode(&tool::read(&genesis_path)?)
        .map_err(|e| Failure::Failed(format!("{}: {e}", genesis_path.display())))?;
    let key = keys::load_keypair(&keys::read_secret(&options.path("key"))?)?;
    let count: usize = options.number("count", None)?;
    let nodes = options
        .get("to")
        .split(',')
        .map(|a| {
            a.parse::<SocketAddr>()
                .map_err(|_| Failure::Usage(format!("`--to`: `{a}` is not an address")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let payments = load_tool::payments(&genesis, network, &key, count)?;
    let mut refused = 0;
    for (k, payment) in payments.iter().enumerate() {
        let node = nodes[k % nodes.len()];
        match http::request(node, "POST", "/transactions", &payment.encode()) {
            Ok((200, id)) => say(&format!("submitted {}", id.trim()))?,
            Ok((code, why)) => {
                refused += 1;
                eprintln!("hux-node: payment {k} to {node}: {code} {}", why.trim());
            }
            Err(e) => {
                refused += 1;
                eprintln!("hux-node: payment {k} to {node}: {e}");
            }
        }
    }
    if refused > 0 {
        return Err(Failure::Failed(format!(
            "{refused} of {count} payments were not admitted"
        )));
    }
    Ok(())
}
