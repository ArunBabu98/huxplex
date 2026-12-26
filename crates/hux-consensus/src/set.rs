//! The validator set — **G6 · S1** ([ADR-0026](../../../../docs/adr/0026-g6-consensus-foundations.md)
//! §3, §6; [plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D3, D6).
//!
//! A [`ValidatorSet`] is a [`ChainSpec`] whose every registration has been **verified**: each
//! identity key signed its own terms on the spec's network. Building one is the only place an
//! SLH-DSA signature is checked in consensus, once, at startup. After that the set answers four
//! questions, all pure functions of the spec:
//!
//! - **who** is a validator: membership by `ValidatorId`;
//! - **which key** may sign for a validator at a height: the key of epoch
//!   `height / epoch_heights`, and none after the last registered epoch;
//! - **how many** make a quorum: `⌊2n/3⌋ + 1` by count, with no weights in v1;
//! - **who leads** round `r` of height `h`: `validators[(h + r) mod n]`, in `ValidatorId` order.
//!
//! # The quorum
//!
//! With `n` validators of which at most `f = ⌊(n − 1)/3⌋` are Byzantine, any two quorums of
//! `q = ⌊2n/3⌋ + 1` overlap in `2q − n ≥ f + 1` validators, so in at least one honest one. That
//! overlap is Tendermint's safety argument, and the test suite checks it for every `n` up to the
//! codec's bound rather than assuming it.

use hux_crypto::{context::Network, publickey::PublicKey, suite::AlgoSuite};
use hux_types::consensus::{ChainSpec, Hash32, ValidatorId, ValidatorRegistration};

/// Why a chain spec does not make a validator set.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetError {
    /// The registration's identity signature does not verify on the spec's network: forged,
    /// altered, or signed for another network.
    #[error("validator {index} ({validator:?}): its registration's signature does not verify")]
    BadRegistrationSignature {
        index: usize,
        validator: ValidatorId,
    },
}

/// Why the set names no key for a validator at a height.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyRefusal {
    #[error("{0:?} is not in the validator set")]
    NotMember(ValidatorId),
    /// The validator registered fewer epochs than this. It can no longer vote, by design: a key
    /// is never reused past its epoch (ADR-0026 §3).
    #[error("{validator:?} registered no key for epoch {epoch}")]
    NoKeyForEpoch { validator: ValidatorId, epoch: u64 },
}

/// A verified, static validator set (ADR-0026 §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorSet {
    spec: ChainSpec,
    spec_id: Hash32,
    /// `spec.validators()`' ids, in the same (ascending) order, for binary search.
    ids: Vec<ValidatorId>,
}

impl ValidatorSet {
    /// Verifies every registration in `spec` on the spec's own network, and builds the set.
    /// The spec's structure (order, one chain, one epoch length, no shared key) is already
    /// guaranteed by its type.
    pub fn from_spec(spec: ChainSpec) -> Result<Self, SetError> {
        for (index, registration) in spec.validators().iter().enumerate() {
            // A malformed signature is an error from `verify`, a wrong one is `Ok(false)`; both
            // are the same refusal here. Verification fails closed.
            if !registration.verify(spec.network()).unwrap_or(false) {
                return Err(SetError::BadRegistrationSignature {
                    index,
                    validator: registration.validator_id(),
                });
            }
        }
        let ids = spec
            .validators()
            .iter()
            .map(ValidatorRegistration::validator_id)
            .collect();
        Ok(ValidatorSet {
            spec_id: spec.id(),
            spec,
            ids,
        })
    }

    /// The chain spec this set was built from.
    pub fn spec(&self) -> &ChainSpec {
        &self.spec
    }

    /// The chain spec's id: what genesis commits.
    pub fn spec_id(&self) -> Hash32 {
        self.spec_id
    }

    /// The network every vote must be signed on.
    pub fn network(&self) -> Network {
        self.spec.network()
    }

    /// `n`, the number of validators. At least 1, by the spec's type.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Always `false`: a chain spec has at least one validator. Present because a `len` without
    /// it is a lint, and to say so.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// The validators, ascending by id: the order `leader` rotates through.
    pub fn ids(&self) -> &[ValidatorId] {
        &self.ids
    }

    /// `q = ⌊2n/3⌋ + 1`: how many distinct validators' votes make a certificate.
    pub fn quorum(&self) -> usize {
        quorum(self.len())
    }

    /// `f = ⌊(n − 1)/3⌋`: the most Byzantine validators the set tolerates.
    pub fn max_faulty(&self) -> usize {
        max_faulty(self.len())
    }

    /// `validator`'s position in [`Self::ids`], or `None` if it is not a member.
    pub fn position(&self, validator: &ValidatorId) -> Option<usize> {
        self.ids.binary_search(validator).ok()
    }

    pub fn contains(&self, validator: &ValidatorId) -> bool {
        self.position(validator).is_some()
    }

    /// `validator`'s registration, if it is a member.
    pub fn registration(&self, validator: &ValidatorId) -> Option<&ValidatorRegistration> {
        self.position(validator).map(|i| &self.spec.validators()[i])
    }

    /// The key epoch of `height`: `height / epoch_heights`, the same for every validator.
    pub fn epoch(&self, height: u64) -> u64 {
        height / self.spec.epoch_heights()
    }

    /// The suite `validator`'s votes are signed under, if it is a member.
    pub fn vote_suite(&self, validator: &ValidatorId) -> Option<AlgoSuite> {
        self.registration(validator).map(|r| r.terms().vote_suite)
    }

    /// The one key that may sign `validator`'s votes at `height`: its key for `epoch(height)`.
    pub fn vote_key(&self, validator: &ValidatorId, height: u64) -> Result<&PublicKey, KeyRefusal> {
        let registration = self
            .registration(validator)
            .ok_or(KeyRefusal::NotMember(*validator))?;
        registration
            .vote_key(height)
            .ok_or(KeyRefusal::NoKeyForEpoch {
                validator: *validator,
                epoch: self.epoch(height),
            })
    }

    /// The proposer of round `round` at height `height`: `validators[(h + r) mod n]`
    /// (ADR-0026 §6). Computed as `((h mod n) + (r mod n)) mod n`, which is the same number
    /// and cannot overflow for any `h` or `r`.
    pub fn leader(&self, height: u64, round: u32) -> ValidatorId {
        let n = self.len() as u64;
        let index = ((height % n) + (u64::from(round) % n)) % n;
        self.ids[index as usize]
    }
}

/// `⌊2n/3⌋ + 1` for `n ≥ 1`.
pub fn quorum(n: usize) -> usize {
    2 * n / 3 + 1
}

/// `⌊(n − 1)/3⌋` for `n ≥ 1`.
pub fn max_faulty(n: usize) -> usize {
    n.saturating_sub(1) / 3
}
