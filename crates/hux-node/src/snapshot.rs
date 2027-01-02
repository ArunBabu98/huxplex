//! A certified snapshot (G7 · S10, plan D21, the owner's decision): G3's snapshot of a ledger and
//! the `Commit` certificate of the block it is the state after.
//!
//! G3's [`Snapshot::restore`] trusts nothing it is not told to: it takes the id of a block the
//! caller already trusts, and checks that the snapshot is that block's state. Consensus says
//! which block to trust: one a quorum of the chain's validators committed. So a running
//! validator serves its ledger's snapshot with its tip's certificate (`GET /snapshot`), and
//! [`CertifiedSnapshot::restore`] verifies the certificate against the chain spec's set before
//! letting G3 restore: no hash is copied by hand, and a snapshot of a block no quorum committed,
//! or of another chain, is refused.
//!
//! **The chain is checked in the state as well as in the certificate.** A vote signs its network,
//! height, round, phase, block and validator, but not the chain spec, so a certificate binds a
//! block to validator keys, and a chain whose set holds the same keys would accept it (an open
//! finding, kept for the owner). Every consensus chain's state holds its chain-spec marker from
//! genesis (G6 · S1), and G3's restore binds that state to the certified header by its root; so
//! [`CertifiedSnapshot::verify`] also requires exactly one marker, naming this set's chain spec.
//!
//! ```text
//! CertifiedSnapshot = version: u8 (= 1)
//!                   ‖ snapshot: bytes     // G3's canonical Snapshot encoding
//!                   ‖ commit: bytes       // the block's Commit QuorumCertificate, canonical
//! ```
//!
//! in the canonical codec; anything else is refused at decode, another version by name. Pinned by
//! `tests/golden/certified_snapshot_v1.hex`; fuzzed by `decode_certified_snapshot`.

use hux_consensus::{ValidatorSet, verify_qc};
use hux_crypto::suite::{AlgoSuite, SigRole};
use hux_state::{
    logic::{chain_spec_logic, chain_spec_marker},
    snapshot::{MAX_SNAPSHOT_LEN, RestoreError, Snapshot},
    store::StateStore,
};
use hux_types::{
    codec::{Codec, CodecError, from_canonical, to_canonical},
    consensus::{BlockHeader, BlockId, MAX_QC_LEN, QuorumCertificate, VotePhase},
};
use serde::{Deserialize, Serialize};

/// The format this build writes and reads.
pub const CERTIFIED_SNAPSHOT_VERSION: u8 = 1;

/// The most bytes a certified snapshot may take: a snapshot, a certificate, and their framing.
pub const MAX_CERTIFIED_SNAPSHOT_LEN: usize = MAX_SNAPSHOT_LEN + MAX_QC_LEN + 64;

/// A snapshot and the certificate of its block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedSnapshot {
    pub snapshot: Snapshot,
    pub commit: QuorumCertificate,
}

/// Why a certified snapshot was refused.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    #[error("the certificate does not verify against the chain's validators: {0}")]
    Certificate(String),
    #[error("the certificate is for block {certified:?} at height {height}, not the snapshot's")]
    NotItsBlock { certified: BlockId, height: u64 },
    #[error("the snapshot's state does not commit this chain spec, by exactly one marker")]
    OtherChain,
    #[error("the restore: {0}")]
    Restore(#[from] RestoreError),
}

#[derive(Serialize, Deserialize)]
struct Wire {
    version: u8,
    snapshot: Vec<u8>,
    commit: Vec<u8>,
}

impl Codec for CertifiedSnapshot {
    /// The canonical encoding.
    fn encode(&self) -> Vec<u8> {
        to_canonical(&Wire {
            version: CERTIFIED_SNAPSHOT_VERSION,
            snapshot: self.snapshot.encode(),
            commit: self.commit.encode(),
        })
    }

    /// Decodes a certified snapshot, refusing any other version, by name, and any encoding but
    /// the canonical one. Nothing is verified here: see [`CertifiedSnapshot::verify`].
    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let wire: Wire = from_canonical(bytes, MAX_CERTIFIED_SNAPSHOT_LEN)?;
        if wire.version != CERTIFIED_SNAPSHOT_VERSION {
            return Err(CodecError::Malformed(format!(
                "certified snapshot format version {}, this build reads {CERTIFIED_SNAPSHOT_VERSION}",
                wire.version
            )));
        }
        Ok(CertifiedSnapshot {
            snapshot: Snapshot::decode(&wire.snapshot)?,
            commit: QuorumCertificate::decode(&wire.commit)?,
        })
    }
}

impl CertifiedSnapshot {
    /// The block the snapshot is the state after.
    pub fn header(&self) -> &BlockHeader {
        self.snapshot.header()
    }

    /// The id of the snapshot's block, if a quorum of `set` committed it: the certificate
    /// verifies as a `Commit` certificate of `set` and names that block at its height, and the
    /// state holds one chain-spec marker, `set`'s (the module documentation). That the state is
    /// the block's is G3's restore to check.
    pub fn verify(&self, set: &ValidatorSet) -> Result<BlockId, SnapshotError> {
        let verified = verify_qc(set, self.commit.clone(), VotePhase::Commit)
            .map_err(|e| SnapshotError::Certificate(e.to_string()))?;
        let header = self.header();
        let id = header.id();
        if verified.block_id() != id || verified.qc().height != header.height {
            return Err(SnapshotError::NotItsBlock {
                certified: verified.block_id(),
                height: verified.qc().height,
            });
        }
        // A resource's descriptor is a Transaction-role one of the header's version, as the
        // ledger makes the marker at genesis.
        let suite = AlgoSuite::new(SigRole::Transaction, header.suite.version);
        let ours = chain_spec_marker(suite, set.spec_id());
        let mut markers = self
            .snapshot
            .resources()
            .iter()
            .filter(|r| r.logic_ref == chain_spec_logic());
        if markers.next() != Some(&ours) || markers.next().is_some() {
            return Err(SnapshotError::OtherChain);
        }
        Ok(id)
    }

    /// Restores the snapshot into `store`, which must be empty, once [`Self::verify`] says a
    /// quorum of `set` committed its block; G3's restore then checks the state is that block's.
    /// Returns the restored tip's header.
    pub fn restore(
        &self,
        set: &ValidatorSet,
        store: &mut (impl StateStore + ?Sized),
    ) -> Result<BlockHeader, SnapshotError> {
        let trusted = self.verify(set)?;
        self.snapshot.restore(store, &trusted)?;
        Ok(self.header().clone())
    }
}
