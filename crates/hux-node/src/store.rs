//! The consensus store — **G6 · S7** ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D13, D26).
//!
//! What a validator must not forget across a crash, besides what the ledger's store and the
//! signer's log keep: the last decision, the proposals it made, and the evidence it saw. Its own
//! redb file beside the ledger's (D13), so neither store's format changes for the other.
//!
//! # What is written when (D26)
//!
//! | Moment | Write | Why it is enough |
//! |---|---|---|
//! | the core decides height `h` | [`ConsensusStore::set_tip`]: the block and its `Commit` certificate, **before** the ledger applies the block; own blocks and proposals at or below `h` dropped in the same transaction | at start-up a tip one height above the ledger's is applied first, so a crash between the two writes loses nothing |
//! | before the signer signs an own `PrePrepare` | [`ConsensusStore::save_block`]: the proposed block | a restarted proposer still holds the block its signature names |
//! | after it signs | [`ConsensusStore::save_proposal`]: the envelope | a restarted proposer re-broadcasts the **same** proposal (G6-T3) |
//! | evidence detected or received | [`ConsensusStore::save_evidence`] | evidence is persisted and exported (D5) |
//!
//! Blocks fetched from other validators are not kept: they can be fetched again, and losing
//! them costs liveness only.
//!
//! Every write is one redb transaction, committed with [`Durability::Immediate`] and two-phase
//! commit before the call returns, as the signer's log is (plan D21).
//!
//! # On-disk format, version 1 ([`FORMAT`])
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | `tip` | `"tip"` | the last decided block and its `Commit` certificate, each in the canonical `Codec` |
//! | `blocks` | `(height u64, block id [u8; 32])` | an own proposed block, canonical |
//! | `proposals` | `(height u64, round u32)` | an own proposal envelope, as its canonical `ConsensusMessage` |
//! | `evidence` | `(height u64, round u32, phase u8, offender [u8; 32])` | the evidence, canonical |
//! | `meta` | `"format"`, `"network"`, `"chain_spec"` | [`FORMAT`]; the network's wire code, 1 B; the chain spec's id, 32 B |
//!
//! A store belongs to one network and one chain spec, and opening it for another is refused
//! ([`ConsensusStoreError::WrongStore`]). The format is local, like the ledger's and the
//! signer's: never hashed, never sent. What it embeds is canonical, so a stored value is exactly
//! what was signed or decided.

use std::path::Path;

use hux_crypto::context::Network;
use hux_types::{
    codec::Codec,
    consensus::{
        Block, BlockId, CommittedBlock, ConsensusMessage, Evidence, Hash32, ProposalEnvelope,
        QuorumCertificate,
    },
};
use redb::{Database, Durability, ReadableTable, backends::InMemoryBackend};

/// The format this build reads and writes, stored under `meta["format"]`.
pub const FORMAT: &[u8] = b"huxplex-consensus/1";

/// The tables of format version 1, public as the format's documentation.
pub mod tables {
    use redb::TableDefinition;

    /// The last decision: the block, then its `Commit` certificate.
    pub const TIP: TableDefinition<&str, (&[u8], &[u8])> = TableDefinition::new("tip");
    /// Own proposed blocks by `(height, block id)`.
    pub const BLOCKS: TableDefinition<(u64, [u8; 32]), &[u8]> = TableDefinition::new("blocks");
    /// Own proposal envelopes by `(height, round)`.
    pub const PROPOSALS: TableDefinition<(u64, u32), &[u8]> = TableDefinition::new("proposals");
    /// Evidence by the offender's slot: `(height, round, phase code, offender)`.
    pub const EVIDENCE: TableDefinition<(u64, u32, u8, [u8; 32]), &[u8]> =
        TableDefinition::new("evidence");
    /// The format, the network and the chain spec.
    pub const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
}

use tables::{BLOCKS, EVIDENCE, META, PROPOSALS, TIP};

const TIP_KEY: &str = "tip";
const META_FORMAT: &str = "format";
const META_NETWORK: &str = "network";
const META_CHAIN_SPEC: &str = "chain_spec";

/// Why the consensus store failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConsensusStoreError {
    /// redb failed: the disk, the file, a lock held by another process.
    #[error("the consensus store's backend: {0}")]
    Backend(String),
    /// The file holds something this build did not write.
    #[error("the consensus store is corrupt: {0}")]
    Corrupt(String),
    /// The store is another network's or another chain's.
    #[error("this consensus store belongs to another network or chain: {0}")]
    WrongStore(String),
}

fn backend(e: impl std::fmt::Display) -> ConsensusStoreError {
    ConsensusStoreError::Backend(e.to_string())
}

/// The consensus store. See the module documentation.
pub struct ConsensusStore {
    db: Database,
}

impl std::fmt::Debug for ConsensusStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsensusStore").finish_non_exhaustive()
    }
}

impl ConsensusStore {
    /// Opens the store at `path` for `network` and the chain spec `chain_spec`, creating it if
    /// it does not exist. After a crash redb returns the file to its last committed transaction.
    pub fn open(
        path: impl AsRef<Path>,
        network: Network,
        chain_spec: Hash32,
    ) -> Result<Self, ConsensusStoreError> {
        let db = Database::create(path).map_err(backend)?;
        Self::init(db, network, chain_spec)
    }

    /// A store in memory, for tests and the deterministic harness: the same tables and checks,
    /// with nothing on disk.
    pub fn in_memory(network: Network, chain_spec: Hash32) -> Result<Self, ConsensusStoreError> {
        let db = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(backend)?;
        Self::init(db, network, chain_spec)
    }

    /// Writes the meta rows into a new store, or checks them in an existing one.
    fn init(
        db: Database,
        network: Network,
        chain_spec: Hash32,
    ) -> Result<Self, ConsensusStoreError> {
        let store = ConsensusStore { db };
        let format = store.meta(META_FORMAT)?;
        match format {
            None => {
                let txn = store.begin_write()?;
                {
                    let mut meta = txn.open_table(META).map_err(backend)?;
                    meta.insert(META_FORMAT, FORMAT).map_err(backend)?;
                    meta.insert(META_NETWORK, [network.code()].as_slice())
                        .map_err(backend)?;
                    meta.insert(META_CHAIN_SPEC, chain_spec.as_slice())
                        .map_err(backend)?;
                    // Every table exists from the start, so a reader never meets a missing one.
                    txn.open_table(TIP).map_err(backend)?;
                    txn.open_table(BLOCKS).map_err(backend)?;
                    txn.open_table(PROPOSALS).map_err(backend)?;
                    txn.open_table(EVIDENCE).map_err(backend)?;
                }
                txn.commit().map_err(backend)?;
            }
            Some(format) if format != FORMAT => {
                return Err(ConsensusStoreError::Corrupt(
                    "not a consensus store of this format".into(),
                ));
            }
            Some(_) => {
                if store.meta(META_NETWORK)?.as_deref() != Some([network.code()].as_slice()) {
                    return Err(ConsensusStoreError::WrongStore(format!(
                        "not a {network} store"
                    )));
                }
                if store.meta(META_CHAIN_SPEC)?.as_deref() != Some(chain_spec.as_slice()) {
                    return Err(ConsensusStoreError::WrongStore(
                        "the store is for another chain spec".into(),
                    ));
                }
            }
        }
        Ok(store)
    }

    /// A meta row, `None` if the table or the row is absent (a new file).
    fn meta(&self, key: &str) -> Result<Option<Vec<u8>>, ConsensusStoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let meta = match txn.open_table(META) {
            Ok(meta) => meta,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(backend(e)),
        };
        Ok(meta.get(key).map_err(backend)?.map(|v| v.value().to_vec()))
    }

    fn begin_write(&self) -> Result<redb::WriteTransaction, ConsensusStoreError> {
        let mut txn = self.db.begin_write().map_err(backend)?;
        txn.set_durability(Durability::Immediate);
        txn.set_two_phase_commit(true);
        Ok(txn)
    }

    /// The last decision, `None` before the first (the genesis certificate included).
    pub fn tip(&self) -> Result<Option<CommittedBlock>, ConsensusStoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(TIP).map_err(backend)?;
        let Some(row) = table.get(TIP_KEY).map_err(backend)? else {
            return Ok(None);
        };
        let (block, commit) = row.value();
        let block = Block::decode(block)
            .map_err(|e| ConsensusStoreError::Corrupt(format!("the tip's block: {e}")))?;
        let commit = QuorumCertificate::decode(commit)
            .map_err(|e| ConsensusStoreError::Corrupt(format!("the tip's certificate: {e}")))?;
        Ok(Some(CommittedBlock { block, commit }))
    }

    /// Records a decision as the tip, and drops own blocks and proposals at or below its height,
    /// in one transaction. Written before the ledger applies the block (D26).
    pub fn set_tip(&mut self, decided: &CommittedBlock) -> Result<(), ConsensusStoreError> {
        let height = decided.block.header.height;
        let txn = self.begin_write()?;
        {
            let mut tip = txn.open_table(TIP).map_err(backend)?;
            let (block, commit) = (decided.block.encode(), decided.commit.encode());
            tip.insert(TIP_KEY, (block.as_slice(), commit.as_slice()))
                .map_err(backend)?;
            let mut blocks = txn.open_table(BLOCKS).map_err(backend)?;
            blocks
                .retain_in((0, [0; 32])..=(height, [0xFF; 32]), |_, _| false)
                .map_err(backend)?;
            let mut proposals = txn.open_table(PROPOSALS).map_err(backend)?;
            proposals
                .retain_in((0, 0)..=(height, u32::MAX), |_, _| false)
                .map_err(backend)?;
        }
        txn.commit().map_err(backend)
    }

    /// Keeps an own proposed block, before the signer signs the `PrePrepare` that names it.
    pub fn save_block(&mut self, block: &Block) -> Result<(), ConsensusStoreError> {
        let txn = self.begin_write()?;
        {
            let mut blocks = txn.open_table(BLOCKS).map_err(backend)?;
            blocks
                .insert(
                    (block.header.height, block.id().0),
                    block.encode().as_slice(),
                )
                .map_err(backend)?;
        }
        txn.commit().map_err(backend)
    }

    /// An own proposed block at `height`, if kept.
    pub fn own_block(
        &self,
        height: u64,
        id: BlockId,
    ) -> Result<Option<Block>, ConsensusStoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let blocks = txn.open_table(BLOCKS).map_err(backend)?;
        let Some(row) = blocks.get((height, id.0)).map_err(backend)? else {
            return Ok(None);
        };
        let block = Block::decode(row.value())
            .map_err(|e| ConsensusStoreError::Corrupt(format!("an own block: {e}")))?;
        if block.id() != id || block.header.height != height {
            return Err(ConsensusStoreError::Corrupt(format!(
                "the block stored under {id:?} at height {height} is another"
            )));
        }
        Ok(Some(block))
    }

    /// Keeps an own proposal envelope, after the signer signed it.
    pub fn save_proposal(
        &mut self,
        envelope: &ProposalEnvelope,
    ) -> Result<(), ConsensusStoreError> {
        let vote = envelope.pre_prepare();
        let message = ConsensusMessage::Proposal(envelope.clone()).encode();
        let txn = self.begin_write()?;
        {
            let mut proposals = txn.open_table(PROPOSALS).map_err(backend)?;
            proposals
                .insert((vote.height, vote.round), message.as_slice())
                .map_err(backend)?;
        }
        txn.commit().map_err(backend)
    }

    /// The own proposal envelopes kept at `height`, in round order.
    pub fn proposals(&self, height: u64) -> Result<Vec<ProposalEnvelope>, ConsensusStoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let proposals = txn.open_table(PROPOSALS).map_err(backend)?;
        let mut kept = Vec::new();
        for row in proposals
            .range((height, 0)..=(height, u32::MAX))
            .map_err(backend)?
        {
            let (key, value) = row.map_err(backend)?;
            let (h, round) = key.value();
            let envelope = match ConsensusMessage::decode(value.value()) {
                Ok(ConsensusMessage::Proposal(envelope)) => envelope,
                Ok(_) => {
                    return Err(ConsensusStoreError::Corrupt(
                        "a stored proposal is another kind of message".into(),
                    ));
                }
                Err(e) => {
                    return Err(ConsensusStoreError::Corrupt(format!(
                        "a stored proposal: {e}"
                    )));
                }
            };
            let vote = envelope.pre_prepare();
            if (vote.height, vote.round) != (h, round) {
                return Err(ConsensusStoreError::Corrupt(format!(
                    "the proposal stored at ({h}, {round}) is for another slot"
                )));
            }
            kept.push(envelope);
        }
        Ok(kept)
    }

    /// Keeps `evidence` under its offender's slot. Returns whether it is new: one piece per
    /// slot is kept, as the core reports one per slot.
    pub fn save_evidence(&mut self, evidence: &Evidence) -> Result<bool, ConsensusStoreError> {
        let Evidence::DoubleSign(d) = evidence;
        let key = (d.height(), d.round(), u8::from(d.phase()), d.voter().0);
        let txn = self.begin_write()?;
        let new = {
            let mut table = txn.open_table(EVIDENCE).map_err(backend)?;
            if table.get(key).map_err(backend)?.is_some() {
                false
            } else {
                table
                    .insert(key, evidence.encode().as_slice())
                    .map_err(backend)?;
                true
            }
        };
        if new {
            txn.commit().map_err(backend)?;
        } else {
            txn.abort().map_err(backend)?;
        }
        Ok(new)
    }

    /// Every piece of evidence kept, in slot order.
    pub fn evidence(&self) -> Result<Vec<Evidence>, ConsensusStoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(EVIDENCE).map_err(backend)?;
        let mut kept = Vec::new();
        for row in table.iter().map_err(backend)? {
            let (_, value) = row.map_err(backend)?;
            kept.push(
                Evidence::decode(value.value())
                    .map_err(|e| ConsensusStoreError::Corrupt(format!("stored evidence: {e}")))?,
            );
        }
        Ok(kept)
    }
}
