//! The binary's offline tools (G7 · S8, plan D9, D19): what a validator's operator, or the
//! devnet launcher, makes before any node runs.
//!
//! | Module | What it makes |
//! |---|---|
//! | [`keys`] | a validator's secrets on disk (its master and transport seeds), the vote-key seeds a signer imports, its registration |
//! | [`genesis`] | a devnet's chain spec and genesis, and the genesis file the nodes read |
//! | [`load`] | payments of a devnet's load coins, each paying its fee, for a running devnet to commit |
//!
//! Keys are made where the master seed lives, which on a real chain is an offline machine
//! (ADR-0014 rule 4, ADR-0027 §6): the master seed never reaches a node or a signer. On the
//! devnet the "offline machine" is a directory of its own.

pub mod genesis;
pub mod keys;
pub mod load;

use std::{fs, io, path::Path};

/// Why a tool failed.
#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    File { path: String, source: io::Error },
    /// A file holds something other than what it should.
    #[error("{path}: {why}")]
    Malformed { path: String, why: String },
    /// A file the tool would create is already there: secrets are never overwritten.
    #[error("{0} exists; it is never overwritten")]
    Exists(String),
    /// The inputs cannot make what was asked.
    #[error("{0}")]
    Invalid(String),
}

impl ToolError {
    fn file(path: &Path, source: io::Error) -> ToolError {
        ToolError::File {
            path: path.display().to_string(),
            source,
        }
    }

    fn malformed(path: &Path, why: impl std::fmt::Display) -> ToolError {
        ToolError::Malformed {
            path: path.display().to_string(),
            why: why.to_string(),
        }
    }
}

/// Reads `path` whole.
pub fn read(path: &Path) -> Result<Vec<u8>, ToolError> {
    fs::read(path).map_err(|e| ToolError::file(path, e))
}

/// Writes `bytes` to a new file at `path`, readable by its owner alone if `secret`. Refuses a
/// path that exists: nothing a tool writes replaces what is there.
pub fn write_new(path: &Path, bytes: &[u8], secret: bool) -> Result<(), ToolError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(if secret { 0o600 } else { 0o644 })
        .open(path)
        .map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => ToolError::Exists(path.display().to_string()),
            _ => ToolError::file(path, e),
        })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| ToolError::file(path, e))
}
