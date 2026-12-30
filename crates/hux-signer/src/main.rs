//! `hux-signer`: the consensus signer as a process of its own — **G7 · S7**
//! ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D7, D9, D18; ADR-0027 §6).
//!
//! ```text
//! hux-signer import --log PATH --network NET --registration FILE --epoch N --seed FILE
//! hux-signer run    --log PATH --network NET --registration FILE --socket-dir DIR
//! ```
//!
//! - `import` opens (or creates) the log for the registration, checks the 32-byte seed in FILE
//!   against the vote key the registration lists for epoch N, and writes it into the log. Run it
//!   before `run`, once per epoch; the seed file may then be deleted. A running signer never
//!   reads key files (the owner's decision, D18), and redb's lock refuses an import while one
//!   runs on the log.
//! - `run` serves the log on `DIR/signer.sock` ([`hux_signer::server`]) and prints
//!   `ready <socket>` on stdout once it listens, for a launcher to wait on. It runs until it is
//!   killed, or until its log fails; it needs no graceful stop, because every vote is durable
//!   before it is sent.
//!
//! `NET` is `testnet` or `mainnet`; the registration FILE holds the registration's canonical
//! encoding. Arguments are parsed by hand, with std alone (D9). Exit status: 0 on success, 1 when
//! the signer fails, 2 for a usage error.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use hux_crypto::context::Network;
use hux_signer::{LocalSigner, Server};
use hux_types::{codec::Codec, consensus::ValidatorRegistration};
use zeroize::Zeroizing;

const USAGE: &str = "usage:
  hux-signer import --log PATH --network NET --registration FILE --epoch N --seed FILE
  hux-signer run    --log PATH --network NET --registration FILE --socket-dir DIR";

/// A failure, and the exit status it calls for.
enum Failure {
    /// The command line is wrong: status 2, with the usage.
    Usage(String),
    /// The signer failed: status 1.
    Signer(String),
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match command(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(why)) => {
            eprintln!("hux-signer: {why}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Signer(why)) => {
            eprintln!("hux-signer: {why}");
            ExitCode::from(1)
        }
    }
}

fn command(args: &[String]) -> Result<(), Failure> {
    let (name, rest) = args
        .split_first()
        .ok_or_else(|| Failure::Usage("no command".into()))?;
    match name.as_str() {
        "import" => import(&Options::parse(
            rest,
            &["log", "network", "registration", "epoch", "seed"],
        )?),
        "run" => run(&Options::parse(
            rest,
            &["log", "network", "registration", "socket-dir"],
        )?),
        other => Err(Failure::Usage(format!("unknown command `{other}`"))),
    }
}

/// A command's `--name value` options: each one it takes given exactly once, nothing else.
struct Options(BTreeMap<String, String>);

impl Options {
    fn parse(args: &[String], names: &[&str]) -> Result<Options, Failure> {
        let mut options = BTreeMap::new();
        let mut rest = args.iter();
        while let Some(flag) = rest.next() {
            let name = flag
                .strip_prefix("--")
                .filter(|name| names.contains(name))
                .ok_or_else(|| Failure::Usage(format!("unexpected argument `{flag}`")))?;
            let value = rest
                .next()
                .ok_or_else(|| Failure::Usage(format!("`{flag}` needs a value")))?;
            if options.insert(name.to_string(), value.clone()).is_some() {
                return Err(Failure::Usage(format!("`{flag}` given twice")));
            }
        }
        if let Some(missing) = names.iter().find(|name| !options.contains_key(**name)) {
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

    fn network(&self) -> Result<Network, Failure> {
        Network::parse(self.get("network")).ok_or_else(|| {
            Failure::Usage(format!(
                "`--network {}`: testnet or mainnet",
                self.get("network")
            ))
        })
    }
}

/// The registration in `path`, in its canonical encoding.
fn registration(path: &Path) -> Result<ValidatorRegistration, Failure> {
    let bytes = fs::read(path)
        .map_err(|e| Failure::Signer(format!("the registration {}: {e}", path.display())))?;
    ValidatorRegistration::decode(&bytes)
        .map_err(|e| Failure::Signer(format!("the registration {}: {e}", path.display())))
}

/// Opens the log the options name.
fn open(options: &Options) -> Result<LocalSigner, Failure> {
    let network = options.network()?;
    let registration = registration(&options.path("registration"))?;
    LocalSigner::open(options.path("log"), network, registration)
        .map_err(|e| Failure::Signer(format!("the log {}: {e}", options.get("log"))))
}

fn import(options: &Options) -> Result<(), Failure> {
    let epoch: u64 = options
        .get("epoch")
        .parse()
        .map_err(|_| Failure::Usage(format!("`--epoch {}`: a number", options.get("epoch"))))?;
    let seed_path = options.path("seed");
    let bytes = Zeroizing::new(
        fs::read(&seed_path)
            .map_err(|e| Failure::Signer(format!("the seed {}: {e}", seed_path.display())))?,
    );
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(bytes.as_slice().try_into().map_err(|_| {
        Failure::Signer(format!(
            "the seed {} holds {} bytes, not 32",
            seed_path.display(),
            bytes.len()
        ))
    })?);
    let mut signer = open(options)?;
    signer
        .import_key(epoch, &seed)
        .map_err(|e| Failure::Signer(format!("importing epoch {epoch}: {e}")))?;
    println!("imported epoch {epoch}");
    Ok(())
}

fn run(options: &Options) -> Result<(), Failure> {
    let signer = open(options)?;
    let server = Server::bind(&options.path("socket-dir"), signer)
        .map_err(|e| Failure::Signer(e.to_string()))?;
    {
        let mut out = std::io::stdout().lock();
        let ready = writeln!(out, "ready {}", server.socket().display()).and_then(|()| out.flush());
        ready.map_err(|e| Failure::Signer(format!("stdout: {e}")))?;
    }
    server
        .serve()
        .map(drop)
        .map_err(|e| Failure::Signer(e.to_string()))
}
