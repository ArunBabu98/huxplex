//! Validator identity, registration and the chain spec — **G6 · S1**
//! ([ADR-0026](../../../../docs/adr/0026-g6-consensus-foundations.md) §3, §6 and its first
//! amendment; [plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D3, D6), and
//! the registration's `Transaction` key, **G7 · S1**
//! ([ADR-0027](../../../../docs/adr/0027-g7-economy-and-devnet-foundations.md) §6;
//! [plan](../../../../docs/18-implementation-plan/09-g7-devnet.md) D7).
//!
//! # Who a validator is
//!
//! **`ValidatorId = SHAKE-256(identity_pk)[..32]`**, over the validator's long-lived SLH-DSA-128s
//! `Identity` key, as `PeerId` is derived from the transport key. It never changes when vote
//! keys rotate. This closes the G2b plan's open item 2 and supersedes its decision D5, which had
//! hashed the hot `QuorumCert` key and so would have renamed a validator at every rotation.
//!
//! # Which key signs a vote
//!
//! A vote carries no key index (frozen at G2b), so the key must follow from chain data and the
//! vote's height alone. The identity key signs, once and offline, a [`ValidatorRegistration`]
//! naming one ML-DSA-44 `QuorumCert` key per **key epoch** `e = height / epoch_heights`. Key `e`
//! may sign heights `e · epoch_heights ..= (e + 1) · epoch_heights − 1` and no others. When the
//! registered keys run out, the validator can no longer vote: by design, rather than reuse a
//! key past its signature budget (ADR-0014's cadence).
//!
//! The registration also names its **chain** and its `epoch_heights` (ADR-0026, first
//! amendment). Votes are signed under a per-network context and name no chain, so a vote key
//! must sign for one chain only, or its `nil` votes (the all-zero `BlockId` on every chain) would
//! replay onto another chain sharing the network. Naming the chain keeps a registration from
//! being moved into another chain's spec. The [`ChainSpec`] refuses a vote key that appears twice.
//!
//! # The `Transaction` key (G7)
//!
//! A registration also binds one ML-DSA-44 **`Transaction` key** (ADR-0027 §6; open item 1 of
//! the outstanding work). It is the validator's key for its own transactions: its witness on a
//! parameter change, which a quorum of registered `Transaction` keys must sign (ADR-0027 §4).
//! It is not a vote key, and the structural checks keep it apart from them: a registration whose
//! `Transaction` key is also one of its vote keys is refused, and a chain spec refuses any key
//! that two validators register, whatever role each gives it. Otherwise one signature could count
//! for two validators, or one key sign under two roles.
//!
//! Adding the key changed the registration's layout (G7 · S1). The signing context stays
//! `validator:registration:v1`: no registration was ever deployed under the G6 layout, and a G6
//! registration cannot decode as a G7 one, because its vote suite stands where the `Transaction`
//! suite must be (pinned by `a_g6_registration_does_not_decode`).
//!
//! # The chain spec
//!
//! The v1 validator set is static (ADR-0026 §6): a [`ChainSpec`] lists every registration, in
//! `ValidatorId` order. Its id, [`ChainSpec::id`], is committed in the genesis state through the
//! chain-spec marker resource, so two specs give two genesis blocks and a node with the wrong
//! set cannot join.
//!
//! # What is checked where
//!
//! Everything structural is checked when a value is **built or decoded**, by one function each
//! ([`ValidatorRegistration::sign`] and its decoder share [`check_registration`]; [`ChainSpec::new`]
//! and its decoder share [`check_spec`]). So a registration or spec that exists is well-formed,
//! nested or not, and every value built here encodes and decodes back to itself. **Signatures are
//! not checked at decode**: verifying an SLH-DSA signature is the validator set's step
//! (`hux-consensus`), with a named refusal, as a transaction's witnesses are the ledger's.
//!
//! # Layout — new at G6, the `Transaction` key added at G7; pinned by golden vectors in `tests/consensus/`
//!
//! ```text
//! ChainName             = len ‖ bytes                          ([a-z0-9-], 1..=64 bytes)
//! ValidatorRegistration = suite: (u32 role = Identity, u16 version)
//!                       ‖ identity: (scheme: u16 ‖ len ‖ bytes)        (the suite's scheme)
//!                       ‖ chain: ChainName ‖ epoch_heights: varint u64 (≥ 1)
//!                       ‖ transport: [u8; 32]                          (the validator's PeerId)
//!                       ‖ tx_suite: (u32 role = Transaction, u16 version)
//!                       ‖ tx_key: (scheme: u16 ‖ len ‖ bytes)          (the tx suite's scheme;
//!                                                                       none of the vote keys)
//!                       ‖ vote_suite: (u32 role = QuorumCert, u16 version)
//!                       ‖ vote_keys: len ‖ (scheme: u16 ‖ len ‖ bytes)…
//!                                       (1..=256 keys, each the vote suite's scheme, none twice)
//!                       ‖ sig: (scheme: u16 ‖ len ‖ bytes)             (the suite's scheme)
//!                         └─ every field but `sig` is the signed body, signed under
//!                            huxplex-{network}:validator:registration:v1
//! ChainSpec             = network: u8 ‖ chain: ChainName ‖ epoch_heights: varint u64
//!                       ‖ validators: len ‖ ValidatorRegistration…
//!                                       (1..=256, strictly ascending by ValidatorId)
//! ```

use std::collections::{BTreeMap, BTreeSet};

use hux_crypto::{
    context::{self, Network, Purpose},
    error::{CryptoError, CryptoResult},
    hash::{domain::HashDomain, shake::shake256_32},
    publickey::PublicKey,
    signature::{Keypair, Signature},
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole},
    traits::{self, state_hasher},
};
use serde::{Deserialize, Serialize};

use super::{Hash32, ValidatorId};
use crate::{
    codec::{Codec, CodecError, from_canonical, to_canonical},
    wire,
};

/// The longest chain name, in bytes.
pub const MAX_CHAIN_NAME_LEN: usize = 64;
/// The most vote keys one registration may carry: 256 epochs, about 30 days at the devnet's
/// 10,000 heights per epoch and one-second blocks. A codec bound, not a policy.
pub const MAX_VOTE_KEYS: usize = 256;
/// The most validators a chain spec may list. ADR-0004 bounds the set at 100–150 for
/// all-to-all voting; this is the codec's sanity bound above that, not a policy.
pub const MAX_VALIDATORS: usize = 256;
/// The largest registration encoding: a full [`MAX_VOTE_KEYS`] registration is about 345 KB
/// (pinned by a test), so this leaves headroom without admitting an unbounded one.
pub const MAX_REGISTRATION_LEN: usize = 512 * 1024;
/// The largest chain-spec encoding: [`MAX_VALIDATORS`] maximal registrations and the header.
pub const MAX_CHAIN_SPEC_LEN: usize = MAX_VALIDATORS * MAX_REGISTRATION_LEN + 1024;

impl ValidatorId {
    /// **`ValidatorId = SHAKE-256(identity_pk)[..32]`** (ADR-0026 §3): the id of the validator
    /// whose long-lived `Identity` key is `identity`. The same construction as `PeerId`, over a
    /// different key, so the two can never be confused for the same input: a transport key is
    /// an ML-DSA-44 key of 1,312 bytes, an identity key an SLH-DSA-128s key of 32.
    pub fn from_identity_key(identity: &PublicKey) -> Self {
        ValidatorId(shake256_32(&identity.bytes))
    }
}

/// A chain's name: what a registration binds its vote keys to (ADR-0026, first amendment).
///
/// 1 to [`MAX_CHAIN_NAME_LEN`] bytes of lowercase ASCII letters, digits and `-`. The alphabet is
/// narrow on purpose: no case folding, no Unicode confusables, so two names that look alike are
/// the same name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct ChainName(String);

impl ChainName {
    /// Checks `name` against the alphabet and the length bound.
    pub fn new(name: impl Into<String>) -> Result<Self, RegistrationFault> {
        let name = name.into();
        let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if name.is_empty() || name.len() > MAX_CHAIN_NAME_LEN || !name.bytes().all(allowed) {
            return Err(RegistrationFault::BadChainName);
        }
        Ok(ChainName(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ChainName {
    type Error = RegistrationFault;

    fn try_from(name: String) -> Result<Self, RegistrationFault> {
        ChainName::new(name)
    }
}

impl From<ChainName> for String {
    fn from(name: ChainName) -> String {
        name.0
    }
}

impl core::fmt::Display for ChainName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a registration is malformed. Each is a distinct refusal, so a test can name the one it
/// expects (plan S1: "each refused by name").
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationFault {
    #[error("a chain name is 1..={MAX_CHAIN_NAME_LEN} bytes of [a-z0-9-]")]
    BadChainName,
    #[error("epoch_heights is 0; an epoch is at least one height")]
    ZeroEpochHeights,
    #[error("the suite has role {0:?}; a registration is signed under Identity")]
    WrongSuiteRole(SigRole),
    #[error("the vote suite has role {0:?}; vote keys are QuorumCert keys")]
    WrongVoteSuiteRole(SigRole),
    #[error("the suite resolves to no signature scheme")]
    UnsupportedSuite,
    #[error("the vote suite resolves to no signature scheme")]
    UnsupportedVoteSuite,
    #[error("the identity key is {actual:?}; the suite signs with {expected:?}")]
    IdentitySchemeMismatch {
        expected: SignatureSchemeId,
        actual: SignatureSchemeId,
    },
    #[error("the identity key is {actual} bytes; {expected} expected")]
    IdentityKeyLength { expected: usize, actual: usize },
    #[error("the signature is {actual:?}; the suite signs with {expected:?}")]
    SignatureSchemeMismatch {
        expected: SignatureSchemeId,
        actual: SignatureSchemeId,
    },
    #[error("no vote keys")]
    NoVoteKeys,
    #[error("{0} vote keys; at most {MAX_VOTE_KEYS}")]
    TooManyVoteKeys(usize),
    #[error("vote key {index} is {actual:?}; the vote suite signs with {expected:?}")]
    VoteKeySchemeMismatch {
        index: usize,
        expected: SignatureSchemeId,
        actual: SignatureSchemeId,
    },
    #[error("vote key {index} is {actual} bytes; {expected} expected")]
    VoteKeyLength {
        index: usize,
        expected: usize,
        actual: usize,
    },
    #[error("vote key {index} repeats vote key {first}")]
    DuplicateVoteKey { first: usize, index: usize },
    #[error("the transaction suite has role {0:?}; the bound key is a Transaction key")]
    WrongTxSuiteRole(SigRole),
    #[error("the transaction suite resolves to no signature scheme")]
    UnsupportedTxSuite,
    #[error("the Transaction key is {actual:?}; the transaction suite signs with {expected:?}")]
    TxKeySchemeMismatch {
        expected: SignatureSchemeId,
        actual: SignatureSchemeId,
    },
    #[error("the Transaction key is {actual} bytes; {expected} expected")]
    TxKeyLength { expected: usize, actual: usize },
    #[error("the Transaction key is also vote key {index}; one key signs under one role")]
    TxKeyIsVoteKey { index: usize },
}

/// Why a registration could not be signed: it is malformed, or signing failed.
#[derive(Debug, thiserror::Error)]
pub enum RegistrationError {
    #[error("malformed registration: {0}")]
    Fault(#[from] RegistrationFault),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// What an identity key authorizes: everything in a registration but the key and the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationTerms {
    /// The identity signature's descriptor: `(Identity, version)`.
    pub suite: AlgoSuite,
    /// The one chain these vote keys sign for.
    pub chain: ChainName,
    /// Heights per key epoch; key `e` signs heights `e · epoch_heights ..`.
    pub epoch_heights: u64,
    /// The validator's transport `PeerId` (`SHAKE-256(transport_pk)[..32]`), the peer it gossips
    /// as. Raw bytes here, because `hux-network`, which defines `PeerId`, sits above this crate.
    pub transport: Hash32,
    /// The `Transaction` key's descriptor: `(Transaction, version)` (ADR-0027 §6).
    pub tx_suite: AlgoSuite,
    /// The validator's public `Transaction` key: its witness on a parameter change (ADR-0027 §4).
    pub tx_key: PublicKey,
    /// The vote keys' descriptor: `(QuorumCert, version)`. A vote verifies only under this suite.
    pub vote_suite: AlgoSuite,
    /// `vote_keys[e]` is the public `QuorumCert` key for key epoch `e`.
    pub vote_keys: Vec<PublicKey>,
}

/// One validator's identity and its pre-authorized vote keys, signed by its identity key
/// (ADR-0026 §3). Fields are private: a value exists only if it passed [`check_registration`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "RegistrationWire", try_from = "RegistrationWire")]
pub struct ValidatorRegistration {
    identity: PublicKey,
    terms: RegistrationTerms,
    sig: Signature,
}

/// The registration on the wire, in layout order.
#[derive(Clone, Serialize, Deserialize)]
struct RegistrationWire {
    #[serde(
        serialize_with = "wire::suite::serialize",
        deserialize_with = "wire::suite::identity"
    )]
    suite: AlgoSuite,
    #[serde(with = "wire::public_key")]
    identity: PublicKey,
    chain: ChainName,
    epoch_heights: u64,
    transport: Hash32,
    #[serde(
        serialize_with = "wire::suite::serialize",
        deserialize_with = "wire::suite::transaction"
    )]
    tx_suite: AlgoSuite,
    #[serde(with = "wire::public_key")]
    tx_key: PublicKey,
    #[serde(
        serialize_with = "wire::suite::serialize",
        deserialize_with = "wire::suite::quorum_cert"
    )]
    vote_suite: AlgoSuite,
    #[serde(with = "wire::public_keys")]
    vote_keys: Vec<PublicKey>,
    #[serde(with = "wire::signature")]
    sig: Signature,
}

/// Everything in a registration but its signature — the signed bytes, in layout order.
#[derive(Serialize)]
struct RegistrationBody<'a> {
    #[serde(serialize_with = "wire::suite::serialize")]
    suite: &'a AlgoSuite,
    #[serde(serialize_with = "wire::public_key::serialize")]
    identity: &'a PublicKey,
    chain: &'a ChainName,
    epoch_heights: u64,
    transport: Hash32,
    #[serde(serialize_with = "wire::suite::serialize")]
    tx_suite: &'a AlgoSuite,
    #[serde(serialize_with = "wire::public_key::serialize")]
    tx_key: &'a PublicKey,
    #[serde(serialize_with = "wire::suite::serialize")]
    vote_suite: &'a AlgoSuite,
    #[serde(serialize_with = "wire::public_keys::serialize")]
    vote_keys: &'a [PublicKey],
}

fn body_bytes(identity: &PublicKey, terms: &RegistrationTerms) -> Vec<u8> {
    to_canonical(&RegistrationBody {
        suite: &terms.suite,
        identity,
        chain: &terms.chain,
        epoch_heights: terms.epoch_heights,
        transport: terms.transport,
        tx_suite: &terms.tx_suite,
        tx_key: &terms.tx_key,
        vote_suite: &terms.vote_suite,
        vote_keys: &terms.vote_keys,
    })
}

/// The public-key length `scheme` declares.
fn key_len(scheme: SignatureSchemeId) -> Option<usize> {
    traits::verifier(scheme).ok().map(|v| v.sizes().public_key)
}

/// Every structural rule of a registration, in layout order; the first broken one is returned.
/// The one check for both [`ValidatorRegistration::sign`] and the decoder, so the two cannot
/// disagree on what a registration is.
pub fn check_registration(
    identity: &PublicKey,
    terms: &RegistrationTerms,
    sig_scheme: SignatureSchemeId,
) -> Result<(), RegistrationFault> {
    use RegistrationFault as F;
    if terms.suite.role != SigRole::Identity {
        return Err(F::WrongSuiteRole(terms.suite.role));
    }
    let scheme = terms
        .suite
        .signature_scheme()
        .map_err(|_| F::UnsupportedSuite)?;
    if identity.scheme != scheme {
        return Err(F::IdentitySchemeMismatch {
            expected: scheme,
            actual: identity.scheme,
        });
    }
    let expected = key_len(scheme).ok_or(F::UnsupportedSuite)?;
    if identity.bytes.len() != expected {
        return Err(F::IdentityKeyLength {
            expected,
            actual: identity.bytes.len(),
        });
    }
    // `chain` needs no check here: a `ChainName` is valid by construction. `transport` is any
    // 32 bytes: whether it is the validator's real `PeerId` is the transport handshake's to show.
    if terms.epoch_heights == 0 {
        return Err(F::ZeroEpochHeights);
    }
    if terms.tx_suite.role != SigRole::Transaction {
        return Err(F::WrongTxSuiteRole(terms.tx_suite.role));
    }
    let tx_scheme = terms
        .tx_suite
        .signature_scheme()
        .map_err(|_| F::UnsupportedTxSuite)?;
    if terms.tx_key.scheme != tx_scheme {
        return Err(F::TxKeySchemeMismatch {
            expected: tx_scheme,
            actual: terms.tx_key.scheme,
        });
    }
    let tx_key_len = key_len(tx_scheme).ok_or(F::UnsupportedTxSuite)?;
    if terms.tx_key.bytes.len() != tx_key_len {
        return Err(F::TxKeyLength {
            expected: tx_key_len,
            actual: terms.tx_key.bytes.len(),
        });
    }
    if terms.vote_suite.role != SigRole::QuorumCert {
        return Err(F::WrongVoteSuiteRole(terms.vote_suite.role));
    }
    let vote_scheme = terms
        .vote_suite
        .signature_scheme()
        .map_err(|_| F::UnsupportedVoteSuite)?;
    let vote_key_len = key_len(vote_scheme).ok_or(F::UnsupportedVoteSuite)?;
    if terms.vote_keys.is_empty() {
        return Err(F::NoVoteKeys);
    }
    if terms.vote_keys.len() > MAX_VOTE_KEYS {
        return Err(F::TooManyVoteKeys(terms.vote_keys.len()));
    }
    let mut seen: BTreeMap<&[u8], usize> = BTreeMap::new();
    for (index, key) in terms.vote_keys.iter().enumerate() {
        if key.scheme != vote_scheme {
            return Err(F::VoteKeySchemeMismatch {
                index,
                expected: vote_scheme,
                actual: key.scheme,
            });
        }
        if key.bytes.len() != vote_key_len {
            return Err(F::VoteKeyLength {
                index,
                expected: vote_key_len,
                actual: key.bytes.len(),
            });
        }
        if let Some(&first) = seen.get(key.bytes.as_slice()) {
            return Err(F::DuplicateVoteKey { first, index });
        }
        seen.insert(&key.bytes, index);
    }
    // After the vote keys, so a duplicate among them is named as such first. Compared by bytes, as
    // the chain spec compares keys: one byte string is one key, whatever scheme it is labelled.
    if let Some(&index) = seen.get(terms.tx_key.bytes.as_slice()) {
        return Err(F::TxKeyIsVoteKey { index });
    }
    if sig_scheme != scheme {
        return Err(F::SignatureSchemeMismatch {
            expected: scheme,
            actual: sig_scheme,
        });
    }
    Ok(())
}

impl ValidatorRegistration {
    /// Signs `terms` with the validator's `Identity` keypair, on `network`. Refuses malformed
    /// terms before signing, so nothing malformed is ever signed.
    ///
    /// This is the **cold** operation of ADR-0014 rule 2: one per `K` vote-key epochs.
    pub fn sign(
        identity: &Keypair,
        network: Network,
        terms: RegistrationTerms,
    ) -> Result<Self, RegistrationError> {
        let key = identity.public_key();
        let scheme = terms
            .suite
            .signature_scheme()
            .map_err(|_| RegistrationFault::UnsupportedSuite)?;
        check_registration(key, &terms, scheme)?;
        let sig = identity.sign(
            &body_bytes(key, &terms),
            Some(&context::context(network, Purpose::ValidatorRegistration)),
        )?;
        Ok(ValidatorRegistration {
            identity: key.clone(),
            terms,
            sig,
        })
    }

    /// The bytes [`Self::sig`] covers.
    pub fn signing_bytes(&self) -> Vec<u8> {
        body_bytes(&self.identity, &self.terms)
    }

    /// Whether the identity key signed this registration on `network`. Self-certifying: the
    /// key is in the registration, and the id is the key's hash, so no outside table is needed.
    pub fn verify(&self, network: Network) -> CryptoResult<bool> {
        self.identity.verify(
            &self.signing_bytes(),
            &self.sig,
            Some(&context::context(network, Purpose::ValidatorRegistration)),
        )
    }

    /// `SHAKE-256(identity_pk)[..32]`.
    pub fn validator_id(&self) -> ValidatorId {
        ValidatorId::from_identity_key(&self.identity)
    }

    pub fn identity(&self) -> &PublicKey {
        &self.identity
    }

    pub fn terms(&self) -> &RegistrationTerms {
        &self.terms
    }

    pub fn sig(&self) -> &Signature {
        &self.sig
    }

    /// The key epoch `height` falls in: `height / epoch_heights`.
    pub fn epoch(&self, height: u64) -> u64 {
        height / self.terms.epoch_heights
    }

    /// The vote key that may sign at `height`, or `None` once the registered epochs have run
    /// out. Never another epoch's key.
    pub fn vote_key(&self, height: u64) -> Option<&PublicKey> {
        usize::try_from(self.epoch(height))
            .ok()
            .and_then(|epoch| self.terms.vote_keys.get(epoch))
    }
}

impl From<ValidatorRegistration> for RegistrationWire {
    fn from(r: ValidatorRegistration) -> Self {
        RegistrationWire {
            suite: r.terms.suite,
            identity: r.identity,
            chain: r.terms.chain,
            epoch_heights: r.terms.epoch_heights,
            transport: r.terms.transport,
            tx_suite: r.terms.tx_suite,
            tx_key: r.terms.tx_key,
            vote_suite: r.terms.vote_suite,
            vote_keys: r.terms.vote_keys,
            sig: r.sig,
        }
    }
}

impl TryFrom<RegistrationWire> for ValidatorRegistration {
    type Error = RegistrationFault;

    fn try_from(w: RegistrationWire) -> Result<Self, RegistrationFault> {
        let terms = RegistrationTerms {
            suite: w.suite,
            chain: w.chain,
            epoch_heights: w.epoch_heights,
            transport: w.transport,
            tx_suite: w.tx_suite,
            tx_key: w.tx_key,
            vote_suite: w.vote_suite,
            vote_keys: w.vote_keys,
        };
        check_registration(&w.identity, &terms, w.sig.scheme)?;
        Ok(ValidatorRegistration {
            identity: w.identity,
            terms,
            sig: w.sig,
        })
    }
}

impl Codec for ValidatorRegistration {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_REGISTRATION_LEN)
    }
}

/// Why a chain spec is malformed. Indices are positions in `validators`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChainSpecFault {
    #[error("epoch_heights is 0; an epoch is at least one height")]
    ZeroEpochHeights,
    #[error("no validators")]
    NoValidators,
    #[error("{0} validators; at most {MAX_VALIDATORS}")]
    TooManyValidators(usize),
    #[error(
        "validator {index} does not strictly follow the one before it: unsorted, or one identity twice"
    )]
    NotAscending { index: usize },
    #[error("validator {index} registered for another chain")]
    WrongChain { index: usize },
    #[error("validator {index} registered another epoch length")]
    WrongEpochHeights { index: usize },
    #[error("validator {index} shares validator {first}'s transport PeerId")]
    SharedTransport { first: usize, index: usize },
    #[error("validator {index} registers a vote key validator {first} also registers")]
    SharedVoteKey { first: usize, index: usize },
    #[error("validator {index}'s Transaction key is a key validator {first} also registers")]
    SharedTransactionKey { first: usize, index: usize },
}

/// The chain spec: the network, the chain's name, its key epochs and its static validator set
/// (ADR-0026 §6). Fields are private: a value exists only if it passed [`check_spec`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "ChainSpecWire", try_from = "ChainSpecWire")]
pub struct ChainSpec {
    network: Network,
    chain: ChainName,
    epoch_heights: u64,
    validators: Vec<ValidatorRegistration>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ChainSpecWire {
    #[serde(with = "wire::network")]
    network: Network,
    chain: ChainName,
    epoch_heights: u64,
    validators: Vec<ValidatorRegistration>,
}

/// Every structural rule of a chain spec; the first broken one is returned. Each registration
/// is already well-formed by its type. Signatures are the validator set's to verify.
pub fn check_spec(
    chain: &ChainName,
    epoch_heights: u64,
    validators: &[ValidatorRegistration],
) -> Result<(), ChainSpecFault> {
    use ChainSpecFault as F;
    if epoch_heights == 0 {
        return Err(F::ZeroEpochHeights);
    }
    if validators.is_empty() {
        return Err(F::NoValidators);
    }
    if validators.len() > MAX_VALIDATORS {
        return Err(F::TooManyValidators(validators.len()));
    }
    let ids: Vec<ValidatorId> = validators.iter().map(|v| v.validator_id()).collect();
    if let Some(index) = (1..ids.len()).find(|&i| ids[i - 1] >= ids[i]) {
        return Err(F::NotAscending { index });
    }
    let mut transports: BTreeMap<Hash32, usize> = BTreeMap::new();
    // Every key any validator registers, vote or Transaction, and who registered it first. One
    // map for both roles: a key registered twice under any roles lets one signature count for
    // two validators (a vote key), or two validators in one quorum (a Transaction key).
    let mut keys: BTreeMap<&[u8], usize> = BTreeMap::new();
    for (index, v) in validators.iter().enumerate() {
        let terms = v.terms();
        if terms.chain != *chain {
            return Err(F::WrongChain { index });
        }
        if terms.epoch_heights != epoch_heights {
            return Err(F::WrongEpochHeights { index });
        }
        if let Some(&first) = transports.get(&terms.transport) {
            return Err(F::SharedTransport { first, index });
        }
        transports.insert(terms.transport, index);
        // A registration has no key twice (its own check), so any repeat here is across two.
        if let Some(&first) = keys.get(terms.tx_key.bytes.as_slice()) {
            return Err(F::SharedTransactionKey { first, index });
        }
        let own: BTreeSet<&[u8]> = terms.vote_keys.iter().map(|k| k.bytes.as_slice()).collect();
        for key in own {
            if let Some(&first) = keys.get(key) {
                return Err(F::SharedVoteKey { first, index });
            }
            keys.insert(key, index);
        }
        keys.insert(&terms.tx_key.bytes, index);
    }
    Ok(())
}

impl ChainSpec {
    /// A chain spec over `validators`, sorted into `ValidatorId` order here, so the caller's
    /// order cannot change the spec's id.
    pub fn new(
        network: Network,
        chain: ChainName,
        epoch_heights: u64,
        mut validators: Vec<ValidatorRegistration>,
    ) -> Result<Self, ChainSpecFault> {
        validators.sort_by_key(ValidatorRegistration::validator_id);
        check_spec(&chain, epoch_heights, &validators)?;
        Ok(ChainSpec {
            network,
            chain,
            epoch_heights,
            validators,
        })
    }

    /// `H(chain-spec, Codec(self))`, BLAKE3: what genesis commits (ADR-0026, first amendment).
    pub fn id(&self) -> Hash32 {
        state_hasher().hash(HashDomain::CHAIN_SPEC, &self.encode())
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn chain(&self) -> &ChainName {
        &self.chain
    }

    pub fn epoch_heights(&self) -> u64 {
        self.epoch_heights
    }

    /// The registrations, strictly ascending by `ValidatorId`.
    pub fn validators(&self) -> &[ValidatorRegistration] {
        &self.validators
    }
}

impl From<ChainSpec> for ChainSpecWire {
    fn from(s: ChainSpec) -> Self {
        ChainSpecWire {
            network: s.network,
            chain: s.chain,
            epoch_heights: s.epoch_heights,
            validators: s.validators,
        }
    }
}

impl TryFrom<ChainSpecWire> for ChainSpec {
    type Error = ChainSpecFault;

    /// Decoding does **not** sort: a spec on the wire must already be in order, or it would have
    /// two encodings.
    fn try_from(w: ChainSpecWire) -> Result<Self, ChainSpecFault> {
        check_spec(&w.chain, w.epoch_heights, &w.validators)?;
        Ok(ChainSpec {
            network: w.network,
            chain: w.chain,
            epoch_heights: w.epoch_heights,
            validators: w.validators,
        })
    }
}

impl Codec for ChainSpec {
    fn encode(&self) -> Vec<u8> {
        to_canonical(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        from_canonical(bytes, MAX_CHAIN_SPEC_LEN)
    }
}
