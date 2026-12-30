//! The node's configuration file (G7 · S8, plan D9, D19): a strict subset of TOML, read by
//! [`subset`], with no dependency (the owner's decision).
//!
//! ```toml
//! role = "validator"                     # optional: validator (the default) or follower
//! network = "testnet"                    # testnet or mainnet
//! spec = "../chain/spec.bin"             # the chain spec, canonical bytes
//! genesis = "../chain/genesis.bin"       # the genesis file (tool::genesis)
//! data = "data"                          # ledger.redb and consensus.redb live here
//! transport_seed = "keys/transport.seed" # 32 bytes: the node's network identity
//! signer_socket = "sock/signer.sock"     # where `hux-signer run` serves the vote keys
//! listen = "127.0.0.1:7100"              # the QUIC socket
//! http = "127.0.0.1:7200"                # the HTTP routes: loopback only
//! bootstrap = ["<peer id hex>@127.0.0.1:7101"]
//! signer_timeout_ms = 2000               # optional: how long a signer request waits
//! record = "record.bin"                  # optional: the validator's signed record (D21)
//! ```
//!
//! **A follower** (`role = "follower"`; G7 · S10, D21) is a full node that is no validator
//! ([`crate::follower`]): it has no signer, so `signer_socket`, `signer_timeout_ms` and `record`
//! are refused in its configuration, by name, and its transport seed need not be registered. A
//! validator's `signer_socket` is required. The role is never inferred: a validator whose
//! configuration lost its signer is refused, not started as a follower.
//!
//! Relative paths are taken from the configuration file's directory, so a node's directory can
//! be moved whole. Unknown keys are refused, so a misspelt key is an error and not a default;
//! each key must have its type (a string, a list of strings, or a number), and every error names
//! its line.
//! The validator is not named: it is the registration in the chain spec whose transport
//! identity is the transport seed's (see `hux-node run`).
//!
//! **The HTTP address must be a loopback address** (D19): the routes submit transactions and
//! report status to the machine's own launcher and operator. Submitting grants nothing gossip
//! does not (anyone may publish a transaction), but nothing is served beyond the machine.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use hux_crypto::context::Network;
use hux_network::peer::PeerId;

pub mod subset;

use subset::{Entries, Value};

/// The default for `signer_timeout_ms`: the signer client's own default.
pub const DEFAULT_SIGNER_TIMEOUT: Duration = hux_signer::client::DEFAULT_TIMEOUT;

/// The most bytes a configuration file may hold.
pub const MAX_CONFIG_LEN: usize = 64 * 1024;

/// The keys a configuration may hold, and whether each is required.
const KEYS: [(&str, bool); 12] = [
    ("role", false),
    ("network", true),
    ("spec", true),
    ("genesis", true),
    ("data", true),
    ("transport_seed", true),
    // Required of a validator, refused of a follower: see [`Role`].
    ("signer_socket", false),
    ("listen", true),
    ("http", true),
    ("bootstrap", false),
    ("signer_timeout_ms", false),
    ("record", false),
];

/// The keys only a validator's configuration may hold.
const VALIDATOR_KEYS: [&str; 3] = ["signer_socket", "signer_timeout_ms", "record"];

/// What the node is, and what only a validator has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// A validator: it votes with the keys its `hux-signer` holds.
    Validator {
        signer_socket: PathBuf,
        signer_timeout: Duration,
        /// Its record to publish ([`crate::node::ValidatorConfig::record`]), if given.
        record: Option<PathBuf>,
    },
    /// A follower ([`crate::follower`]): no keys but its transport seed.
    Follower,
}

/// A node's configuration, its paths resolved and its addresses parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    pub network: Network,
    pub spec: PathBuf,
    pub genesis: PathBuf,
    pub data: PathBuf,
    pub transport_seed: PathBuf,
    pub listen: SocketAddr,
    pub http: SocketAddr,
    pub bootstrap: Vec<(PeerId, SocketAddr)>,
    pub role: Role,
}

/// Why a configuration is refused.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0}: {1}")]
    Read(String, std::io::Error),
    #[error("{0} is {1} bytes; a configuration holds at most {MAX_CONFIG_LEN}")]
    TooLarge(String, usize),
    #[error("{0}: {1}")]
    Syntax(String, subset::SubsetError),
    #[error("{0}")]
    Invalid(String),
}

impl NodeConfig {
    /// Reads the configuration at `path`; relative paths in it are taken from its directory.
    pub fn read(path: &Path) -> Result<NodeConfig, ConfigError> {
        let name = path.display().to_string();
        let bytes = std::fs::read(path).map_err(|e| ConfigError::Read(name.clone(), e))?;
        if bytes.len() > MAX_CONFIG_LEN {
            return Err(ConfigError::TooLarge(name, bytes.len()));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| ConfigError::Invalid(format!("{name}: not UTF-8")))?;
        let base = path.parent().unwrap_or(Path::new("."));
        Self::parse(&text, base).map_err(|e| match e {
            ConfigError::Syntax(_, why) => ConfigError::Syntax(name, why),
            other => other,
        })
    }

    /// Parses a configuration's text; relative paths are taken from `base`.
    pub fn parse(text: &str, base: &Path) -> Result<NodeConfig, ConfigError> {
        let entries = subset::parse(text).map_err(|e| ConfigError::Syntax(String::new(), e))?;
        for (key, (line, _)) in &entries {
            if !KEYS.iter().any(|(known, _)| known == key) {
                return Err(ConfigError::Invalid(format!(
                    "line {line}: unknown key `{key}`"
                )));
            }
        }
        if let Some((missing, _)) = KEYS
            .iter()
            .find(|(key, required)| *required && !entries.contains_key(*key))
        {
            return Err(ConfigError::Invalid(format!("missing key `{missing}`")));
        }
        let string = |key: &str| text_of(&entries, key);
        let network = Network::parse(string("network")?).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "network `{}`: testnet or mainnet",
                string("network").unwrap_or_default()
            ))
        })?;
        let address = |key: &str| -> Result<SocketAddr, ConfigError> {
            let value = string(key)?;
            value
                .parse()
                .map_err(|_| ConfigError::Invalid(format!("{key} `{value}`: not an address")))
        };
        let http = address("http")?;
        if !http.ip().is_loopback() {
            return Err(ConfigError::Invalid(format!(
                "http `{http}`: the HTTP routes are served on a loopback address only"
            )));
        }
        let bootstrap = match entries.get("bootstrap") {
            None => Vec::new(),
            Some((_, Value::Strings(list))) => list
                .iter()
                .map(|entry| peer(entry))
                .collect::<Result<_, _>>()?,
            Some((line, _)) => return Err(wrong_type(*line, "bootstrap", "a list of strings")),
        };
        let resolve = |key: &str| string(key).map(|p| base.join(p));
        let role = match entries.get("role").map(|_| string("role")).transpose()? {
            None | Some("validator") => {
                let signer_timeout = match entries.get("signer_timeout_ms") {
                    None => DEFAULT_SIGNER_TIMEOUT,
                    Some((_, Value::Integer(ms))) => Duration::from_millis(*ms),
                    Some((line, _)) => {
                        return Err(wrong_type(*line, "signer_timeout_ms", "a number"));
                    }
                };
                if !entries.contains_key("signer_socket") {
                    return Err(ConfigError::Invalid(
                        "missing key `signer_socket`: a validator votes through its signer".into(),
                    ));
                }
                let record = match entries.contains_key("record") {
                    true => Some(resolve("record")?),
                    false => None,
                };
                Role::Validator {
                    signer_socket: resolve("signer_socket")?,
                    signer_timeout,
                    record,
                }
            }
            Some("follower") => {
                if let Some((key, (line, _))) = VALIDATOR_KEYS
                    .iter()
                    .find_map(|key| entries.get(*key).map(|entry| (key, entry)))
                {
                    return Err(ConfigError::Invalid(format!(
                        "line {line}: `{key}` is a validator's; a follower has no signer"
                    )));
                }
                Role::Follower
            }
            Some(other) => {
                return Err(ConfigError::Invalid(format!(
                    "role `{other}`: validator or follower"
                )));
            }
        };
        Ok(NodeConfig {
            network,
            spec: resolve("spec")?,
            genesis: resolve("genesis")?,
            data: resolve("data")?,
            transport_seed: resolve("transport_seed")?,
            listen: address("listen")?,
            http,
            bootstrap,
            role,
        })
    }
}

/// The string at `key`, which must be one.
fn text_of<'a>(entries: &'a Entries, key: &str) -> Result<&'a str, ConfigError> {
    match entries.get(key) {
        Some((_, Value::String(text))) => Ok(text),
        Some((line, _)) => Err(wrong_type(*line, key, "a string")),
        None => Err(ConfigError::Invalid(format!("missing key `{key}`"))),
    }
}

fn wrong_type(line: usize, key: &str, what: &str) -> ConfigError {
    ConfigError::Invalid(format!("line {line}: `{key}` must be {what}"))
}

/// A bootstrap entry, `<peer id hex>@<address>`.
fn peer(entry: &str) -> Result<(PeerId, SocketAddr), ConfigError> {
    let invalid = |why: &str| ConfigError::Invalid(format!("bootstrap `{entry}`: {why}"));
    let (id, address) = entry
        .split_once('@')
        .ok_or_else(|| invalid("not <peer id hex>@<address>"))?;
    let bytes: [u8; 32] = hex::decode(id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| invalid("the peer id is not 32 bytes of hex"))?;
    let address = address.parse().map_err(|_| invalid("not an address"))?;
    Ok((PeerId { id: bytes }, address))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
network = "testnet"
spec = "../chain/spec.bin"
genesis = "/abs/genesis.bin"
data = "data"
transport_seed = "keys/transport.seed"
signer_socket = "sock/signer.sock"
listen = "127.0.0.1:7100"
http = "127.0.0.1:7200"
bootstrap = ["0101010101010101010101010101010101010101010101010101010101010101@127.0.0.1:7101"]
"#;

    #[test]
    fn a_configuration_is_read_with_its_paths_resolved() {
        let config = NodeConfig::parse(GOOD, Path::new("/devnet/v0")).unwrap();
        assert_eq!(config.network, Network::Testnet);
        assert_eq!(config.spec, Path::new("/devnet/v0/../chain/spec.bin"));
        assert_eq!(
            config.genesis,
            Path::new("/abs/genesis.bin"),
            "absolute paths stay"
        );
        // The signer's keys are a validator's, the role it is without `role` (S10, D21).
        assert_eq!(
            config.role,
            Role::Validator {
                signer_socket: PathBuf::from("/devnet/v0/sock/signer.sock"),
                signer_timeout: DEFAULT_SIGNER_TIMEOUT,
                record: None,
            }
        );
        assert_eq!(config.listen, "127.0.0.1:7100".parse().unwrap());
        assert_eq!(
            config.bootstrap,
            vec![(PeerId { id: [1; 32] }, "127.0.0.1:7101".parse().unwrap())]
        );
        let timed = format!("{GOOD}signer_timeout_ms = 500\nrecord = \"record.bin\"\n");
        assert_eq!(
            NodeConfig::parse(&timed, Path::new("/v")).unwrap().role,
            Role::Validator {
                signer_socket: PathBuf::from("/v/sock/signer.sock"),
                signer_timeout: Duration::from_millis(500),
                record: Some(PathBuf::from("/v/record.bin")),
            }
        );
    }

    /// The configuration without what only a validator has.
    fn follower() -> String {
        let kept: String = GOOD
            .lines()
            .filter(|line| !line.starts_with("signer_socket"))
            .map(|line| format!("{line}\n"))
            .collect();
        format!("role = \"follower\"\n{kept}")
    }

    #[test]
    fn a_role_is_said_and_never_inferred() {
        let config = NodeConfig::parse(&follower(), Path::new("/f")).unwrap();
        assert_eq!(config.role, Role::Follower);
        assert_eq!(config.data, Path::new("/f/data"));
        let validator = format!("role = \"validator\"\n{GOOD}");
        assert!(matches!(
            NodeConfig::parse(&validator, Path::new("/")).unwrap().role,
            Role::Validator { .. }
        ));
        let refused = |text: String, what: &str| {
            let error = NodeConfig::parse(&text, Path::new("/")).expect_err(what);
            assert!(error.to_string().contains(what), "{what}: {error}");
        };
        // A validator that lost its signer is refused, not made a follower.
        refused(
            GOOD.replace("signer_socket = \"sock/signer.sock\"\n", ""),
            "missing key `signer_socket`: a validator votes through its signer",
        );
        // A follower holds nothing of a validator's, each refused by name and line.
        refused(
            format!("{}signer_socket = \"s\"\n", follower()),
            "line 11: `signer_socket` is a validator's",
        );
        refused(
            format!("{}signer_timeout_ms = 5\n", follower()),
            "`signer_timeout_ms` is a validator's",
        );
        refused(
            format!("{}record = \"r.bin\"\n", follower()),
            "`record` is a validator's",
        );
        refused(
            GOOD.replace("network", "role = \"observer\"\nnetwork"),
            "role `observer`: validator or follower",
        );
        refused(format!("role = 1\n{GOOD}"), "`role` must be a string");
    }

    #[test]
    fn what_a_configuration_may_not_say() {
        let refused = |text: String, what: &str| {
            let error = NodeConfig::parse(&text, Path::new("/")).expect_err(what);
            assert!(error.to_string().contains(what), "{what}: {error}");
        };
        refused(
            format!("{GOOD}colour = \"blue\"\n"),
            "line 11: unknown key `colour`",
        );
        refused(
            GOOD.replace("network = \"testnet\"", "network = \"devnet\""),
            "testnet or mainnet",
        );
        refused(
            GOOD.replace("http = \"127.0.0.1:7200\"", "http = \"0.0.0.0:7200\""),
            "loopback",
        );
        refused(
            GOOD.replace("listen = \"127.0.0.1:7100\"", "listen = \"here\""),
            "not an address",
        );
        refused(
            GOOD.replace("@127.0.0.1:7101", "127.0.0.1:7101"),
            "<peer id hex>@<address>",
        );
        refused(GOOD.replace("0101010101@", "01@"), "32 bytes of hex");
        refused(GOOD.replace("data = \"data\"\n", ""), "missing key `data`");
        refused(
            GOOD.replace("data = \"data\"", "data = 7"),
            "line 5: `data` must be a string",
        );
        refused(
            format!("{GOOD}signer_timeout_ms = \"soon\"\n"),
            "`signer_timeout_ms` must be a number",
        );
        let without_bootstrap: String = GOOD
            .lines()
            .filter(|line| !line.starts_with("bootstrap"))
            .map(|line| format!("{line}\n"))
            .collect();
        refused(
            format!("{without_bootstrap}bootstrap = \"x\"\n"),
            "`bootstrap` must be a list of strings",
        );
        refused(format!("{GOOD}[table]\n"), "line 11: tables");
    }
}
