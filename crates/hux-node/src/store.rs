//! The consensus store — **G6 · S7** ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D13, D26).
//!
//! What a validator must not forget across a crash, besides what the ledger's store and the
//! signer's log keep: the last decision, the proposals it made, the evidence it saw, and the
//! invalid proposals it refused (D34). Its own
//! redb file beside the ledger's (D13), so neither store's format changes for the other.
//!
//! # What is written when (D26)
//!
//! | Moment | Write | Why it is enough |
//! |---|---|---|
//! | the core decides height `h` | [`ConsensusStore::set_tip`]: the block and its `Commit` certificate, **before** the ledger applies the block; own blocks and proposals at or below `h` dropped in the same transaction | at start-up a tip one height above the ledger's is applied first, so a crash between the two writes loses nothing |
//! | before the signer signs an own `PrePrepare` | [`ConsensusStore::save_block`]: the proposed block | a restarted proposer still holds the block its signature names |
//! | after it signs | [`ConsensusStore::save_proposal`]: the envelope | a restarted proposer re-broadcasts the **same** proposal (G6-T3) |
//! | a quorum prevoted a valid block, **before** the signer signs the precommit that locks it | [`ConsensusStore::save_valid`]: the block and the prevotes | a restarted validator can still re-propose the block it is locked on (G7 D29). Without the proof its lock could stop the height for good |
//! | evidence detected or received | [`ConsensusStore::save_evidence`] | evidence is persisted and exported (D5) |
//! | a proposed block judged invalid | [`ConsensusStore::save_invalid_proposal`]: the leader's `PrePrepare`, the header and why | invalid proposals are recorded locally (D5, D34) |
//!
//! Other blocks fetched from validators are not kept: they can be fetched again, and losing
//! them only costs time.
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
//! | `valid` | `"valid"` | the newest block a quorum prevoted at the height being decided, and that `Prepare` certificate, each canonical; absent once the height is decided |
//! | `evidence` | `(height u64, round u32, phase u8, offender [u8; 32])` | the evidence, canonical |
//! | `invalid_proposals` | `(height u64, round u32)`, the leader's slot | the `PrePrepare` and the header, each canonical, and the reason as UTF-8 |
//! | `meta` | `"format"`, `"network"`, `"chain_spec"` | [`FORMAT`]; the network's wire code, 1 B; the chain spec's id, 32 B |
//!
//! `valid` was added to version 1 by G7 D29. Opening a store written before creates the table,
//! empty, and a build from before ignores it, so neither direction needs a migration.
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
        Block, BlockHeader, BlockId, CommittedBlock, ConsensusMessage, Evidence, Hash32,
        ProposalEnvelope, QuorumCertificate, Vote, VotePhase,
    },
};
use redb::{Database, Durability, ReadableTable, backends::InMemoryBackend};

/// The format this build reads and writes, stored under `meta["format"]`.
pub const FORMAT: &[u8] = b"huxplex-consensus/1";

/// The most memory redb's page cache may take for the consensus store: 16 MiB, not redb's
/// default of 1 GiB (G7 · S13, D27). The store holds the last decision, this node's proposals at
/// the current height and the evidence; the largest value is one block, itself bounded by the
/// block limits (16 MiB at the devnet's).
pub const CACHE_BYTES: usize = 16 * 1024 * 1024;

/// The tables of format version 1, public as the format's documentation.
pub mod tables {
    use redb::TableDefinition;

    /// The last decision: the block, then its `Commit` certificate.
    pub const TIP: TableDefinition<&str, (&[u8], &[u8])> = TableDefinition::new("tip");
    /// Own proposed blocks by `(height, block id)`.
    pub const BLOCKS: TableDefinition<(u64, [u8; 32]), &[u8]> = TableDefinition::new("blocks");
    /// Own proposal envelopes by `(height, round)`.
    pub const PROPOSALS: TableDefinition<(u64, u32), &[u8]> = TableDefinition::new("proposals");
    /// The newest valid value: the block, then the `Prepare` certificate that proves it.
    pub const VALID: TableDefinition<&str, (&[u8], &[u8])> = TableDefinition::new("valid");
    /// Evidence by the offender's slot: `(height, round, phase code, offender)`.
    pub const EVIDENCE: TableDefinition<(u64, u32, u8, [u8; 32]), &[u8]> =
        TableDefinition::new("evidence");
    /// A row of [`INVALID_PROPOSALS`]: the canonical `PrePrepare`, the canonical header, and the
    /// reason as UTF-8.
    pub type InvalidProposalRow = (&'static [u8], &'static [u8], &'static str);
    /// Invalid proposals by the leader's slot, `(height, round)`: the `PrePrepare`, the header
    /// and the reason (D34).
    pub const INVALID_PROPOSALS: TableDefinition<(u64, u32), InvalidProposalRow> =
        TableDefinition::new("invalid_proposals");
    /// The format, the network and the chain spec.
    pub const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
}

use tables::{BLOCKS, EVIDENCE, INVALID_PROPOSALS, META, PROPOSALS, TIP, VALID};

/// A proposal this validator refused as invalid, recorded locally (D5, D34).
///
/// The leader's signed `PrePrepare` makes the record attributable: it proves that the leader of
/// `(height, round)` proposed the block the header describes. It is **not** evidence another node
/// can check with the validator set alone, as a double sign is: whether a block is valid depends
/// on the ledger's state at its height, so the record is kept for this operator and the research
/// data, never gossiped and never slashed (ADR-0026 §5). The body is not kept: a block may be
/// 16 MiB, and the header names it by `BlockId` and `tx_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidProposal {
    /// The leader's signed `PrePrepare` for the block.
    pub pre_prepare: Vote,
    /// The proposed block's header: its id is the `PrePrepare`'s block.
    pub header: BlockHeader,
    /// Why the block was judged invalid, as the engine described it.
    pub reason: String,
}

const TIP_KEY: &str = "tip";
const VALID_KEY: &str = "valid";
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

/// A row of [`tables::VALID`], decoded: a block, and a certificate that names it.
fn valid_row(
    (block, proof): (&[u8], &[u8]),
) -> Result<(Block, QuorumCertificate), ConsensusStoreError> {
    let corrupt = |why: String| ConsensusStoreError::Corrupt(format!("the valid value: {why}"));
    let block = Block::decode(block).map_err(|e| corrupt(e.to_string()))?;
    let proof = QuorumCertificate::decode(proof).map_err(|e| corrupt(e.to_string()))?;
    if proof.block_id != block.id() || proof.height != block.header.height {
        return Err(corrupt("its proof is for another block".into()));
    }
    Ok((block, proof))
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
        let db = Database::builder()
            .set_cache_size(CACHE_BYTES)
            .create(path)
            .map_err(backend)?;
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
                    txn.open_table(INVALID_PROPOSALS).map_err(backend)?;
                    txn.open_table(VALID).map_err(backend)?;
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
                store.add_valid_table()?;
            }
        }
        Ok(store)
    }

    /// Creates the `valid` table in a store written before G7 D29, if it is missing. A store that
    /// has it is not written to.
    fn add_valid_table(&self) -> Result<(), ConsensusStoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        match txn.open_table(VALID) {
            Ok(_) => return Ok(()),
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(error) => return Err(backend(error)),
        }
        let txn = self.begin_write()?;
        txn.open_table(VALID).map_err(backend)?;
        txn.commit().map_err(backend)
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
            // The valid value of a height this decides is done with. One above it stays: the tip
            // is also written again when its certificate arrives, with the next height begun.
            let mut valid = txn.open_table(VALID).map_err(backend)?;
            let kept = match valid.get(VALID_KEY).map_err(backend)? {
                Some(row) => Some(valid_row(row.value())?.0.header.height),
                None => None,
            };
            if kept.is_some_and(|kept| kept <= height) {
                valid.remove(VALID_KEY).map_err(backend)?;
            }
        }
        txn.commit().map_err(backend)
    }

    /// Keeps the newest valid value, in place of the one before: `block`, and `proof`, the quorum
    /// of prevotes for it. Durable before the signer signs the precommit that locks the block.
    pub fn save_valid(
        &mut self,
        block: &Block,
        proof: &QuorumCertificate,
    ) -> Result<(), ConsensusStoreError> {
        let txn = self.begin_write()?;
        {
            let mut valid = txn.open_table(VALID).map_err(backend)?;
            let (block, proof) = (block.encode(), proof.encode());
            valid
                .insert(VALID_KEY, (block.as_slice(), proof.as_slice()))
                .map_err(backend)?;
        }
        txn.commit().map_err(backend)
    }

    /// The valid value kept at `height`, if any: the block and the prevotes that prove it. The
    /// certificate's signatures are the caller's to verify (`hux_consensus::Core::new` does); that
    /// it names the block is checked here.
    pub fn valid(
        &self,
        height: u64,
    ) -> Result<Option<(Block, QuorumCertificate)>, ConsensusStoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(VALID).map_err(backend)?;
        let Some(row) = table.get(VALID_KEY).map_err(backend)? else {
            return Ok(None);
        };
        let (block, proof) = valid_row(row.value())?;
        Ok((block.header.height == height).then_some((block, proof)))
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

    /// Keeps `evidence` under its offender's slot ([`Evidence::slot`]). Returns whether it is
    /// new: one piece per slot is kept, as the core reports one per slot. A double-sign's slot is
    /// keyed by its phase code and a causal regression's by a tag above every phase code, so the
    /// rows kept before G7 keep their keys. How many are kept against one validator is the
    /// pipeline's to bound (`hux_consensus::EVIDENCE_CAP`, G7 D32), before this is called.
    pub fn save_evidence(&mut self, evidence: &Evidence) -> Result<bool, ConsensusStoreError> {
        let slot = evidence.slot();
        let key = (slot.height, slot.round, slot.tag, slot.offender.0);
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

    /// Records `proposal` under its leader's slot, `(height, round)`. Returns whether it is
    /// new: the first record per slot is kept, so a leader that equivocates with many invalid
    /// blocks in one round costs one row, and the rows grow only with rounds actually held.
    ///
    /// Refuses, as [`ConsensusStoreError::Corrupt`], a record that is not what the engine
    /// records: a `PrePrepare` whose block is the header's.
    pub fn save_invalid_proposal(
        &mut self,
        proposal: &InvalidProposal,
    ) -> Result<bool, ConsensusStoreError> {
        check_invalid_proposal(proposal)?;
        let vote = &proposal.pre_prepare;
        let key = (vote.height, vote.round);
        let (pre_prepare, header) = (vote.encode(), proposal.header.encode());
        let txn = self.begin_write()?;
        let new = {
            let mut table = txn.open_table(INVALID_PROPOSALS).map_err(backend)?;
            if table.get(key).map_err(backend)?.is_some() {
                false
            } else {
                table
                    .insert(
                        key,
                        (
                            pre_prepare.as_slice(),
                            header.as_slice(),
                            proposal.reason.as_str(),
                        ),
                    )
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

    /// Every invalid proposal recorded, in slot order. A row that does not decode, or whose
    /// `PrePrepare` is not for its slot or its header, is refused as corrupt.
    pub fn invalid_proposals(&self) -> Result<Vec<InvalidProposal>, ConsensusStoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(INVALID_PROPOSALS).map_err(backend)?;
        let mut kept = Vec::new();
        for row in table.iter().map_err(backend)? {
            let (key, value) = row.map_err(backend)?;
            let (height, round) = key.value();
            let (pre_prepare, header, reason) = value.value();
            let corrupt = |what: &str| {
                ConsensusStoreError::Corrupt(format!(
                    "the invalid proposal at ({height}, {round}): {what}"
                ))
            };
            let proposal = InvalidProposal {
                pre_prepare: Vote::decode(pre_prepare).map_err(|e| corrupt(&e.to_string()))?,
                header: BlockHeader::decode(header).map_err(|e| corrupt(&e.to_string()))?,
                reason: reason.to_owned(),
            };
            check_invalid_proposal(&proposal).map_err(|e| corrupt(&e.to_string()))?;
            if (proposal.pre_prepare.height, proposal.pre_prepare.round) != (height, round) {
                return Err(corrupt("stored under another slot"));
            }
            kept.push(proposal);
        }
        Ok(kept)
    }
}

/// What every recorded invalid proposal is: a `PrePrepare` for the block its header describes.
fn check_invalid_proposal(proposal: &InvalidProposal) -> Result<(), ConsensusStoreError> {
    let vote = &proposal.pre_prepare;
    if vote.phase != VotePhase::PrePrepare {
        return Err(ConsensusStoreError::Corrupt(
            "an invalid proposal's vote is not a PrePrepare".into(),
        ));
    }
    if vote.block_id != proposal.header.id() || vote.height != proposal.header.height {
        return Err(ConsensusStoreError::Corrupt(
            "an invalid proposal's PrePrepare is not for its header".into(),
        ));
    }
    Ok(())
}
