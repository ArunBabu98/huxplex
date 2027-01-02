//! [`LocalSigner`]: the signer on its own redb log (plan D21, ADR-0026 §4).
//!
//! # Write-ahead, and what that buys
//!
//! A new vote is signed **in memory**, then recorded in one redb write transaction (the vote,
//! its key's new signature count, the pruning of old heights, the deletion of retired seeds),
//! committed with [`Durability::Immediate`] and two-phase commit, and only **then** returned.
//! A crash before the commit loses a signature that never left the process. A crash after it
//! leaves the vote in the log, so the restarted signer answers the same slot with the same vote,
//! and refuses any other block there. At no instant can two different signatures for one slot
//! exist outside the signer. That is G6-T3's signer half, and `tests/crash.rs` tests it by
//! killing a process at random instants.
//!
//! # One store, one validator
//!
//! A store is created for one registration on one network, and records both. Opening it for
//! another is refused ([`SignerError::WrongStore`]): a guard's history means nothing for another
//! key set, and reusing it would let a validator start over at a lower mark. redb locks the file,
//! so a second process (or a second open in this one) cannot share it.
//!
//! # On-disk format, version 1 ([`FORMAT`])
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | `votes` | slot: `(height u64, round u32, phase u8)` | the signed vote, in the canonical `Codec` |
//! | `counts` | key epoch, `u64` | signatures made under that epoch's key, `u64` |
//! | `keys` | key epoch, `u64` | the epoch's ML-DSA keygen seed, 32 B (**secret**) |
//! | `meta` | `"format"`, `"network"`, `"registration"` | [`FORMAT`]; the network's wire code, 1 B; the registration, in the canonical `Codec` |
//!
//! `votes` holds the last two heights signed; its last row is the high-water mark. A seed is
//! deleted in the transaction that first signs in a later epoch. Like the ledger's format, this
//! one is local: never hashed, never sent. The votes it embeds are canonical, so a stored vote is
//! exactly the vote that was sent.
//!
//! # Secrets
//!
//! Seeds live in the `keys` table until retired, as ADR-0026 §3's custody model says: a host
//! compromise exposes the imported batch, never the identity key. In memory, a seed is held in
//! [`Zeroizing`] and a keypair's private half zeroizes itself on drop. Only the current epoch's
//! keypair is cached.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use hux_crypto::{context::Network, signature::Keypair, signaturescheme::SignatureSchemeId};
use hux_types::{
    codec::Codec,
    consensus::{BlockId, ValidatorId, ValidatorRegistration, Vote, VotePhase},
};
use redb::{Database, Durability, ReadableTable};
use zeroize::Zeroizing;

use crate::{
    VoteSigner,
    guard::{Decision, Guard, SignRefusal, Slot},
};

/// The format this build reads and writes, stored under `meta["format"]`.
pub const FORMAT: &[u8] = b"huxplex-signer/1";

/// The most memory redb's page cache may take for the signer's log: 8 MiB, not redb's default of
/// 1 GiB (G7 · S13, D27). The log holds two heights' votes, a count per key epoch, the unretired
/// seeds and the registration: a few megabytes at most, whatever the chain's length.
pub const CACHE_BYTES: usize = 8 * 1024 * 1024;

/// The tables of format version 1, public as the format's documentation.
pub mod tables {
    use redb::TableDefinition;

    /// Signed votes by slot: `(height, round, phase code)`.
    pub const VOTES: TableDefinition<(u64, u32, u8), &[u8]> = TableDefinition::new("votes");
    /// Signatures made per key epoch.
    pub const COUNTS: TableDefinition<u64, u64> = TableDefinition::new("counts");
    /// Imported, unretired key seeds per epoch. Secret.
    pub const KEYS: TableDefinition<u64, [u8; 32]> = TableDefinition::new("keys");
    /// The format, the network and the registration.
    pub const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
}

use tables::{COUNTS, KEYS, META, VOTES};

const META_FORMAT: &str = "format";
const META_NETWORK: &str = "network";
const META_REGISTRATION: &str = "registration";

/// Why the signer did not return a vote.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SignerError {
    /// The guard refused: the answer to a request, not a fault.
    #[error(transparent)]
    Refused(#[from] SignRefusal),
    #[error("the registration does not verify on {0}")]
    BadRegistration(Network),
    #[error("this log belongs to another validator or network: {0}")]
    WrongStore(String),
    #[error("epoch {epoch} is not registered")]
    NotRegistered { epoch: u64 },
    #[error("epoch {epoch}'s key is retired: the signer has signed in a later epoch")]
    KeyRetired { epoch: u64 },
    #[error("the seed offered for epoch {epoch} does not give the registered key")]
    KeyMismatch { epoch: u64 },
    #[error("the signer's log is corrupt: {0}")]
    Corrupt(String),
    #[error("the signer's log: {0}")]
    Backend(String),
    #[error("signing failed: {0}")]
    Crypto(String),
    /// The signer process could not be reached, did not answer in time, or stopped (G7 · S7,
    /// [`crate::client::RemoteSigner`]). Whether the request was recorded is unknown, and asking
    /// again is safe: the identical request is answered with the vote already stored, never a
    /// second one. The node skips the vote and asks again later (plan D18).
    #[error("the signer is unreachable: {0}")]
    Unavailable(String),
}

fn backend(error: impl std::fmt::Display) -> SignerError {
    SignerError::Backend(error.to_string())
}

fn slot_key(slot: &Slot) -> (u64, u32, u8) {
    (slot.height, slot.round, u8::from(slot.phase))
}

fn slot_of(key: (u64, u32, u8)) -> Result<Slot, SignerError> {
    let phase = VotePhase::try_from(key.2)
        .map_err(|_| SignerError::Corrupt(format!("a vote under phase code {}", key.2)))?;
    Ok(Slot::new(key.0, key.1, phase))
}

/// The signer, in this process, on its own log.
pub struct LocalSigner {
    db: Database,
    network: Network,
    registration: ValidatorRegistration,
    voter: ValidatorId,
    scheme: SignatureSchemeId,
    guard: Guard,
    /// The kept votes, as stored: what [`Decision::Resend`] and `signed_at` return.
    votes: BTreeMap<Slot, Vote>,
    /// The keypair of the epoch last signed in.
    cached: Option<(u64, Keypair)>,
}

impl LocalSigner {
    /// Opens the log at `path` for `registration` on `network`, creating it if absent.
    ///
    /// The registration must verify on `network`. An existing log must be for exactly this
    /// registration and network ([`SignerError::WrongStore`]), and its kept votes must be this
    /// validator's, under their slots, and verify under its keys ([`SignerError::Corrupt`]).
    /// After a crash redb returns the file to its last committed transaction here.
    pub fn open(
        path: impl AsRef<Path>,
        network: Network,
        registration: ValidatorRegistration,
    ) -> Result<Self, SignerError> {
        if !registration.verify(network).unwrap_or(false) {
            return Err(SignerError::BadRegistration(network));
        }
        let scheme = registration
            .terms()
            .vote_suite
            .signature_scheme()
            .map_err(|e| SignerError::Crypto(e.to_string()))?;
        let path = path.as_ref();
        if !path.exists() {
            create(path, network, &registration)?;
        }
        let db = Database::builder()
            .set_cache_size(CACHE_BYTES)
            .open(path)
            .map_err(backend)?;
        let voter = registration.validator_id();
        let (votes, counts, imported) = {
            let txn = db.begin_read().map_err(backend)?;
            let meta = txn.open_table(META).map_err(missing)?;
            let read = |key: &str| -> Result<Vec<u8>, SignerError> {
                meta.get(key)
                    .map_err(backend)?
                    .map(|v| v.value().to_vec())
                    .ok_or_else(|| SignerError::Corrupt(format!("no `{key}` in meta")))
            };
            if read(META_FORMAT)? != FORMAT {
                return Err(SignerError::Corrupt(
                    "not a signer log of this format".into(),
                ));
            }
            if read(META_NETWORK)? != [network.code()] {
                return Err(SignerError::WrongStore(format!("not a {network} log")));
            }
            if read(META_REGISTRATION)? != registration.encode() {
                return Err(SignerError::WrongStore(
                    "the log is for another registration".into(),
                ));
            }

            let mut votes = BTreeMap::new();
            for row in txn
                .open_table(VOTES)
                .map_err(missing)?
                .iter()
                .map_err(backend)?
            {
                let (key, value) = row.map_err(backend)?;
                let slot = slot_of(key.value())?;
                let vote = Vote::decode(value.value())
                    .map_err(|e| SignerError::Corrupt(format!("a stored vote: {e}")))?;
                let key = registration.vote_key(slot.height);
                let genuine = vote.voter == voter
                    && Slot::new(vote.height, vote.round, vote.phase) == slot
                    && key.is_some_and(|k| vote.verify(k, network).unwrap_or(false));
                if !genuine {
                    return Err(SignerError::Corrupt(format!(
                        "the vote stored at {slot:?} is not this validator's signed vote there"
                    )));
                }
                votes.insert(slot, vote);
            }
            let mut counts = BTreeMap::new();
            for row in txn
                .open_table(COUNTS)
                .map_err(missing)?
                .iter()
                .map_err(backend)?
            {
                let (epoch, count) = row.map_err(backend)?;
                counts.insert(epoch.value(), count.value());
            }
            let mut imported = BTreeSet::new();
            for row in txn
                .open_table(KEYS)
                .map_err(missing)?
                .iter()
                .map_err(backend)?
            {
                imported.insert(row.map_err(backend)?.0.value());
            }
            (votes, counts, imported)
        };
        let signed = votes.iter().map(|(slot, v)| (*slot, v.block_id)).collect();
        let guard = Guard::new(
            registration.terms().epoch_heights,
            registration.terms().vote_keys.len() as u64,
            signed,
            counts,
            imported,
        );
        // A seed below the live epoch is deleted in the transaction that signed past it.
        if let Some(stale) = (0..guard.first_live_epoch()).find(|&e| guard.has_key(e)) {
            return Err(SignerError::Corrupt(format!(
                "epoch {stale}'s seed survived its retirement"
            )));
        }
        Ok(LocalSigner {
            db,
            network,
            registration,
            voter,
            scheme,
            guard,
            votes,
            cached: None,
        })
    }

    /// Imports the seed of `epoch`'s vote key. It must give exactly the key the registration
    /// lists for that epoch, and the epoch must not be retired. Importing a key already held is
    /// a no-op, so an operator can re-run an import.
    pub fn import_key(
        &mut self,
        epoch: u64,
        seed: &Zeroizing<[u8; 32]>,
    ) -> Result<(), SignerError> {
        let registered = self.registration.terms().vote_keys.len() as u64;
        if epoch >= registered {
            return Err(SignerError::NotRegistered { epoch });
        }
        if epoch < self.guard.first_live_epoch() {
            return Err(SignerError::KeyRetired { epoch });
        }
        let keypair = Keypair::generate(self.scheme, **seed)
            .map_err(|e| SignerError::Crypto(e.to_string()))?;
        if keypair.public_key() != &self.registration.terms().vote_keys[epoch as usize] {
            return Err(SignerError::KeyMismatch { epoch });
        }
        if self.guard.has_key(epoch) {
            return Ok(());
        }
        let txn = self.begin_write()?;
        {
            let mut keys = txn.open_table(KEYS).map_err(backend)?;
            keys.insert(epoch, **seed).map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
        self.guard.import(epoch);
        Ok(())
    }

    /// The validator this signer signs for.
    pub fn voter(&self) -> ValidatorId {
        self.voter
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn registration(&self) -> &ValidatorRegistration {
        &self.registration
    }

    /// The newest slot signed.
    pub fn high_water(&self) -> Option<Slot> {
        self.guard.high_water()
    }

    /// Signatures made under `epoch`'s key.
    pub fn signatures(&self, epoch: u64) -> u64 {
        self.guard.count(epoch)
    }

    /// Whether `epoch`'s key is imported and not retired.
    pub fn has_key(&self, epoch: u64) -> bool {
        self.guard.has_key(epoch)
    }

    fn begin_write(&self) -> Result<redb::WriteTransaction, SignerError> {
        let mut txn = self.db.begin_write().map_err(backend)?;
        txn.set_durability(Durability::Immediate);
        txn.set_two_phase_commit(true);
        Ok(txn)
    }

    /// `epoch`'s keypair, from the cache or the stored seed.
    fn keypair(&mut self, epoch: u64) -> Result<&Keypair, SignerError> {
        if self
            .cached
            .as_ref()
            .is_none_or(|(cached, _)| *cached != epoch)
        {
            let seed = {
                let txn = self.db.begin_read().map_err(backend)?;
                let keys = txn.open_table(KEYS).map_err(backend)?;
                let stored = keys
                    .get(epoch)
                    .map_err(backend)?
                    .ok_or_else(|| SignerError::Corrupt(format!("epoch {epoch}'s seed is gone")))?;
                Zeroizing::new(stored.value())
            };
            let keypair = Keypair::generate(self.scheme, *seed)
                .map_err(|e| SignerError::Crypto(e.to_string()))?;
            self.cached = Some((epoch, keypair));
        }
        Ok(&self.cached.as_ref().expect("cached above").1)
    }

    /// Signs a new vote and makes it durable; returns it only once it is.
    fn sign_new(&mut self, slot: Slot, block_id: BlockId, epoch: u64) -> Result<Vote, SignerError> {
        let (suite, network, voter) = (
            self.registration.terms().vote_suite,
            self.network,
            self.voter,
        );
        let vote = Vote::sign(
            self.keypair(epoch)?,
            suite,
            network,
            slot.height,
            slot.round,
            slot.phase,
            block_id,
            voter,
        )
        .map_err(|e| SignerError::Crypto(e.to_string()))?;

        let plan = self.guard.plan_record(slot);
        let txn = self.begin_write()?;
        {
            let mut votes = txn.open_table(VOTES).map_err(backend)?;
            votes
                .insert(slot_key(&slot), vote.encode().as_slice())
                .map_err(backend)?;
            for pruned in &plan.pruned {
                votes.remove(slot_key(pruned)).map_err(backend)?;
            }
            let mut counts = txn.open_table(COUNTS).map_err(backend)?;
            counts
                .insert(epoch, self.guard.count(epoch) + 1)
                .map_err(backend)?;
            let mut keys = txn.open_table(KEYS).map_err(backend)?;
            for retired in &plan.retired {
                keys.remove(retired).map_err(backend)?;
            }
        }
        // The signature has not left the signer. If this fails, it never will.
        txn.commit().map_err(backend)?;

        let recorded = self.guard.record(slot, block_id, epoch);
        debug_assert_eq!(recorded, plan);
        for pruned in &recorded.pruned {
            self.votes.remove(pruned);
        }
        self.votes.insert(slot, vote.clone());
        Ok(vote)
    }
}

impl VoteSigner for LocalSigner {
    fn sign(&mut self, slot: Slot, block_id: BlockId) -> Result<Vote, SignerError> {
        match self.guard.decide(slot, block_id)? {
            Decision::Resend => Ok(self.votes[&slot].clone()),
            Decision::Sign { epoch } => self.sign_new(slot, block_id, epoch),
        }
    }

    fn signed_at(&self, height: u64) -> Result<Vec<Vote>, SignerError> {
        Ok(self
            .guard
            .slots_at(height)
            .map(|slot| self.votes[&slot].clone())
            .collect())
    }
}

/// A missing table means the file is not a signer log.
fn missing(error: redb::TableError) -> SignerError {
    match error {
        redb::TableError::TableDoesNotExist(table) => {
            SignerError::Corrupt(format!("not a signer log: it has no `{table}` table"))
        }
        other => backend(other),
    }
}

/// Creates an empty log at `path` for `registration` on `network`, **atomically**: built under a
/// staging name, committed, then renamed into place, as the ledger's store does. A process killed
/// while creating leaves no file at `path`.
fn create(
    path: &Path,
    network: Network,
    registration: &ValidatorRegistration,
) -> Result<(), SignerError> {
    let mut staging = path.as_os_str().to_owned();
    staging.push(".creating");
    let staging = std::path::PathBuf::from(staging);
    let _ = std::fs::remove_file(&staging);
    {
        let db = Database::create(&staging).map_err(backend)?;
        let mut txn = db.begin_write().map_err(backend)?;
        txn.set_durability(Durability::Immediate);
        txn.set_two_phase_commit(true);
        {
            txn.open_table(VOTES).map_err(backend)?;
            txn.open_table(COUNTS).map_err(backend)?;
            txn.open_table(KEYS).map_err(backend)?;
            let mut meta = txn.open_table(META).map_err(backend)?;
            meta.insert(META_FORMAT, FORMAT).map_err(backend)?;
            meta.insert(META_NETWORK, [network.code()].as_slice())
                .map_err(backend)?;
            meta.insert(META_REGISTRATION, registration.encode().as_slice())
                .map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
    }
    std::fs::rename(&staging, path).map_err(backend)?;
    sync_directory_of(path)
}

/// Makes the rename durable: on Unix a rename reaches the disk when its directory is synced.
fn sync_directory_of(path: &Path) -> Result<(), SignerError> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        std::fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(backend)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
