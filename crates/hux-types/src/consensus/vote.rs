//! `Vote` and `QuorumCertificate` — [consensus spec §3](../../../../docs/15-specifications/04-consensus-spec.md).
//! **G2b · E6.**
//!
//! A vote's signature is made under the context of **its own phase** —
//! `huxplex-{network}:block:{preprepare|prepare|commit}:v1` — over a body that also names the
//! phase. Relabelling a `Prepare` vote as `Commit` therefore changes both the signed bytes and
//! the context; it cannot verify (G1-T2 and G1-T6 for votes).
//!
//! # Layout — frozen at G2b
//!
//! ```text
//! VotePhase         = code: u8 (1 PrePrepare, 2 Prepare, 3 Commit; 0 never)
//! Vote              = suite: (u32 role = QuorumCert, u16 version) ‖ height: varint u64
//!                   ‖ round: varint u32 ‖ phase ‖ block_id: [u8; 32] ‖ voter: [u8; 32]
//!                   ‖ sig: (scheme: u16 ‖ len ‖ bytes)
//!                     └─ every field but `sig` is the signed body
//! QuorumCertificate = suite ‖ height ‖ round ‖ phase ‖ block_id
//!                   ‖ signers: len ‖ [u8; 32]…   (strictly ascending)
//!                   ‖ sigs: len ‖ sig…           (same length; sigs[i] is signers[i]'s)
//! ```
//!
//! Signers are sorted so a certificate over one set of votes has one encoding, and ascending
//! *strictly* so no signer counts twice. Aggregation is future work (consensus spec, open
//! question); a QC is `(2f + 1) × 2,420 B` of signatures until then.

use hux_crypto::{
    context::{self, Network, Purpose},
    error::{CryptoError, CryptoResult},
    publickey::PublicKey,
    signature::{Keypair, Signature},
    suite::AlgoSuite,
};
use serde::{Deserialize, Serialize};

use super::{BlockId, MAX_QC_LEN, MAX_VOTE_LEN, ValidatorId};
use crate::{
    codec::{Codec, CodecError, from_canonical, to_canonical},
    wire,
};

/// The three signed phases of Q-BFT (consensus spec §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum VotePhase {
    PrePrepare,
    Prepare,
    Commit,
}

impl VotePhase {
    pub const ALL: [VotePhase; 3] = [VotePhase::PrePrepare, VotePhase::Prepare, VotePhase::Commit];

    /// The signing context this phase's votes are made under.
    pub fn purpose(self) -> Purpose {
        match self {
            VotePhase::PrePrepare => Purpose::BlockPrePrepare,
            VotePhase::Prepare => Purpose::BlockPrepare,
            VotePhase::Commit => Purpose::BlockCommit,
        }
    }
}

impl From<VotePhase> for u8 {
    fn from(phase: VotePhase) -> u8 {
        match phase {
            VotePhase::PrePrepare => 1,
            VotePhase::Prepare => 2,
            VotePhase::Commit => 3,
        }
    }
}

impl TryFrom<u8> for VotePhase {
    type Error = String;

    fn try_from(code: u8) -> Result<Self, String> {
        match code {
            1 => Ok(VotePhase::PrePrepare),
            2 => Ok(VotePhase::Prepare),
            3 => Ok(VotePhase::Commit),
            _ => Err(format!("unknown vote phase {code}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vote {
    #[serde(
        serialize_with = "wire::suite::serialize",
        deserialize_with = "wire::suite::quorum_cert"
    )]
    pub suite: AlgoSuite,
    pub height: u64,
    pub round: u32,
    pub phase: VotePhase,
    pub block_id: BlockId,
    pub voter: ValidatorId,
    #[serde(with = "wire::signature")]
    pub sig: Signature,
}

/// Everything in a vote but its signature — the signed bytes.
#[derive(Serialize)]
struct VoteBody<'a> {
    #[serde(with = "wire::suite")]
    suite: &'a AlgoSuite,
    height: u64,
    round: u32,
    phase: VotePhase,
    block_id: BlockId,
    voter: ValidatorId,
}

fn vote_body(
    suite: &AlgoSuite,
    height: u64,
    round: u32,
    phase: VotePhase,
    block_id: BlockId,
    voter: ValidatorId,
) -> Vec<u8> {
    to_canonical(&VoteBody {
        suite,
        height,
        round,
        phase,
        block_id,
        voter,
    })
}

fn check_scheme(suite: &AlgoSuite, key: &PublicKey) -> CryptoResult<()> {
    let scheme = suite.signature_scheme()?;
    if key.scheme != scheme {
        return Err(CryptoError::SchemeMismatch {
            expected: scheme,
            actual: key.scheme,
        });
    }
    Ok(())
}

impl Vote {
    /// Signs a vote with `keypair` — a `QuorumCert`-role key — as `voter`, under the phase's
    /// context on `network`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        keypair: &Keypair,
        suite: AlgoSuite,
        network: Network,
        height: u64,
        round: u32,
        phase: VotePhase,
        block_id: BlockId,
        voter: ValidatorId,
    ) -> CryptoResult<Self> {
        check_scheme(&suite, keypair.public_key())?;
        let body = vote_body(&suite, height, round, phase, block_id, voter);
        let sig = keypair.sign(&body, Some(&context::context(network, phase.purpose())))?;
        Ok(Vote {
            suite,
            height,
            round,
            phase,
            block_id,
            voter,
            sig,
        })
    }

    /// The bytes [`Vote::sig`] covers.
    pub fn signing_bytes(&self) -> Vec<u8> {
        vote_body(
            &self.suite,
            self.height,
            self.round,
            self.phase,
            self.block_id,
            self.voter,
        )
    }

    /// Whether `key` signed this vote on `network`. That `key` is `voter`'s current key is the
    /// validator set's question (G6).
    pub fn verify(&self, key: &PublicKey, network: Network) -> CryptoResult<bool> {
        check_scheme(&self.suite, key)?;
        key.verify(
            &self.signing_bytes(),
            &self.sig,
            Some(&context::context(network, self.phase.purpose())),
        )
    }
}

impl Codec for Vote {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_VOTE_LEN)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "QcWire", try_from = "QcWire")]
pub struct QuorumCertificate {
    pub suite: AlgoSuite,
    pub height: u64,
    pub round: u32,
    pub phase: VotePhase,
    pub block_id: BlockId,
    /// Strictly ascending.
    signers: Vec<ValidatorId>,
    /// `sigs[i]` is `signers[i]`'s vote signature.
    sigs: Vec<Signature>,
}

#[derive(Clone, Serialize, Deserialize)]
struct QcWire {
    #[serde(
        serialize_with = "wire::suite::serialize",
        deserialize_with = "wire::suite::quorum_cert"
    )]
    suite: AlgoSuite,
    height: u64,
    round: u32,
    phase: VotePhase,
    block_id: BlockId,
    signers: Vec<ValidatorId>,
    #[serde(with = "wire::signatures")]
    sigs: Vec<Signature>,
}

impl From<QuorumCertificate> for QcWire {
    fn from(qc: QuorumCertificate) -> Self {
        QcWire {
            suite: qc.suite,
            height: qc.height,
            round: qc.round,
            phase: qc.phase,
            block_id: qc.block_id,
            signers: qc.signers,
            sigs: qc.sigs,
        }
    }
}

/// Why votes or bytes do not form a certificate.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum QcError {
    #[error("{signers} signers but {sigs} signatures")]
    LengthMismatch { signers: usize, sigs: usize },
    #[error("signers are not strictly ascending — unsorted, or one signer twice")]
    NotStrictlyAscending,
    #[error("votes disagree on suite, height, round, phase or block")]
    Disagreement,
    #[error("no votes")]
    Empty,
}

impl TryFrom<QcWire> for QuorumCertificate {
    type Error = QcError;

    fn try_from(w: QcWire) -> Result<Self, QcError> {
        if w.signers.len() != w.sigs.len() {
            return Err(QcError::LengthMismatch {
                signers: w.signers.len(),
                sigs: w.sigs.len(),
            });
        }
        if !w.signers.windows(2).all(|p| p[0] < p[1]) {
            return Err(QcError::NotStrictlyAscending);
        }
        Ok(QuorumCertificate {
            suite: w.suite,
            height: w.height,
            round: w.round,
            phase: w.phase,
            block_id: w.block_id,
            signers: w.signers,
            sigs: w.sigs,
        })
    }
}

impl QuorumCertificate {
    /// Assembles a certificate from votes that agree on everything but the voter. Sorts by
    /// voter; refuses a voter twice. Whether there are *enough* is consensus's question (G6).
    pub fn from_votes(votes: &[Vote]) -> Result<Self, QcError> {
        let first = votes.first().ok_or(QcError::Empty)?;
        if votes.iter().any(|v| {
            (v.suite, v.height, v.round, v.phase, v.block_id)
                != (
                    first.suite,
                    first.height,
                    first.round,
                    first.phase,
                    first.block_id,
                )
        }) {
            return Err(QcError::Disagreement);
        }
        let mut sorted: Vec<&Vote> = votes.iter().collect();
        sorted.sort_by_key(|v| v.voter);
        QcWire {
            suite: first.suite,
            height: first.height,
            round: first.round,
            phase: first.phase,
            block_id: first.block_id,
            signers: sorted.iter().map(|v| v.voter).collect(),
            sigs: sorted.iter().map(|v| v.sig.clone()).collect(),
        }
        .try_into()
    }

    pub fn signers(&self) -> &[ValidatorId] {
        &self.signers
    }

    pub fn sigs(&self) -> &[Signature] {
        &self.sigs
    }

    /// The vote each signer cast, reconstructed — what each signature is checked against.
    pub fn votes(&self) -> impl Iterator<Item = Vote> + '_ {
        self.signers
            .iter()
            .zip(&self.sigs)
            .map(|(voter, sig)| Vote {
                suite: self.suite,
                height: self.height,
                round: self.round,
                phase: self.phase,
                block_id: self.block_id,
                voter: *voter,
                sig: sig.clone(),
            })
    }

    /// Whether every signature verifies under the key `key_of` gives its signer. `false` if any
    /// signer has no key.
    pub fn verify(
        &self,
        network: Network,
        key_of: impl Fn(&ValidatorId) -> Option<PublicKey>,
    ) -> CryptoResult<bool> {
        for vote in self.votes() {
            let Some(key) = key_of(&vote.voter) else {
                return Ok(false);
            };
            if !vote.verify(&key, network)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl Codec for QuorumCertificate {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_QC_LEN)
    }
}
