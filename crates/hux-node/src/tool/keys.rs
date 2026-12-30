//! A validator's secrets on disk, and what is made from them (G7 · S8, plan D7, D9).
//!
//! A validator's key directory holds two files, each readable by its owner alone:
//!
//! | File | Bytes | What it is | Where it goes |
//! |---|---|---|---|
//! | [`MASTER`] | 64 | the master seed: every vote key, the identity key and the `Transaction` key are derived from it ([`hux_signer::keygen`]) | stays offline |
//! | [`TRANSPORT`] | 32 | the transport seed: the node's network identity, its `PeerId` | the node |
//!
//! From the master seed come the vote-key seeds the signer imports ([`vote_seed`]), one per
//! epoch, and the registration ([`registration`]), signed with the identity key. Both are made
//! offline; the node holds neither.

use std::{fs, os::unix::fs::DirBuilderExt, path::Path};

use hux_crypto::{
    context::Network,
    entropy::fresh_secret,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_network::{
    message::DhtEntry,
    peer::PeerId,
    record::{ValidatorAddress, sign_validator_record},
};
use hux_signer::keygen;
use hux_types::consensus::{ChainName, RegistrationTerms, ValidatorId, ValidatorRegistration};
use zeroize::Zeroizing;

use super::{ToolError, read, write_new};

/// The master seed's file name in a key directory.
pub const MASTER: &str = "master.seed";
/// The transport seed's file name in a key directory.
pub const TRANSPORT: &str = "transport.seed";
/// The chain index every key of a v1 validator is derived at: one chain (ADR-0014's path
/// `m/44'/931931'/{role}'/{chain}'/…`).
pub const CHAIN_INDEX: u32 = 0;

/// Makes a validator's key directory `dir`: created owner-only (0700), with a fresh master seed
/// and transport seed. Refuses a directory that already holds either: secrets are never
/// overwritten.
pub fn create(dir: &Path) -> Result<(), ToolError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| ToolError::file(dir, e))?;
    for name in [MASTER, TRANSPORT] {
        if dir.join(name).exists() {
            return Err(ToolError::Exists(dir.join(name).display().to_string()));
        }
    }
    write_new(&dir.join(MASTER), fresh_secret::<64>().as_slice(), true)?;
    write_new(&dir.join(TRANSPORT), fresh_secret::<32>().as_slice(), true)
}

/// The `N`-byte secret in `path`, refusing a file of any other length.
pub fn read_secret<const N: usize>(path: &Path) -> Result<Zeroizing<[u8; N]>, ToolError> {
    let bytes = Zeroizing::new(read(path)?);
    let secret: [u8; N] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| ToolError::malformed(path, format!("{} bytes, not {N}", bytes.len())))?;
    Ok(Zeroizing::new(secret))
}

/// The master seed of the key directory `dir`.
pub fn master(dir: &Path) -> Result<Zeroizing<[u8; 64]>, ToolError> {
    read_secret(&dir.join(MASTER))
}

/// The transport keypair a transport seed gives: ML-DSA-44, as the node signs with.
pub fn transport_keypair(seed: &Zeroizing<[u8; 32]>) -> Result<Keypair, ToolError> {
    Keypair::generate(SignatureSchemeId::Dilithium2, **seed)
        .map_err(|e| ToolError::Invalid(format!("the transport key: {e}")))
}

/// The load key a load seed gives (`hux-node keys load`): ML-DSA-44, the scheme of the
/// `Transaction` role its payments are signed in. A devnet's load coins belong to it.
pub fn load_keypair(seed: &Zeroizing<[u8; 32]>) -> Result<Keypair, ToolError> {
    Keypair::generate(SignatureSchemeId::Dilithium2, **seed)
        .map_err(|e| ToolError::Invalid(format!("the load key: {e}")))
}

/// The `PeerId` a transport seed gives: what other nodes dial, and what the registration binds.
pub fn peer_id(seed: &Zeroizing<[u8; 32]>) -> Result<PeerId, ToolError> {
    Ok(PeerId::from_ml_dsa_pk(
        transport_keypair(seed)?.public_key().clone(),
    ))
}

/// The seed of the vote key for `epoch`: what `hux-signer import` takes.
pub fn vote_seed(
    master: &Zeroizing<[u8; 64]>,
    epoch: u64,
) -> Result<Zeroizing<[u8; 32]>, ToolError> {
    keygen::vote_seed(master, CHAIN_INDEX, epoch)
        .map_err(|e| ToolError::Invalid(format!("the vote key of epoch {epoch}: {e}")))
}

/// What a registration commits a validator to.
pub struct Terms<'a> {
    pub network: Network,
    pub chain: &'a ChainName,
    /// Heights per vote-key epoch.
    pub epoch_heights: u64,
    /// Vote keys registered, for epochs `0..epochs`.
    pub epochs: u64,
}

/// The registration of the validator whose key directory is `dir`: its transport identity, its
/// `Transaction` key and its vote keys for `terms`, signed with its identity key.
pub fn registration(dir: &Path, terms: &Terms<'_>) -> Result<ValidatorRegistration, ToolError> {
    let master = master(dir)?;
    let transport = read_secret::<32>(&dir.join(TRANSPORT))?;
    let invalid =
        |what: &str, e: &dyn std::fmt::Display| ToolError::Invalid(format!("{what}: {e}"));
    let identity = keygen::identity_keypair(&keygen::identity_seed(&master))
        .map_err(|e| invalid("the identity key", &e))?;
    let tx_key = transaction_keypair(&master)?;
    let registered = RegistrationTerms {
        suite: AlgoSuite::new(SigRole::Identity, SuiteVersion::V1),
        chain: terms.chain.clone(),
        epoch_heights: terms.epoch_heights,
        transport: peer_id(&transport)?.id,
        tx_suite: AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1),
        tx_key: tx_key.public_key().clone(),
        vote_suite: AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
        vote_keys: keygen::vote_public_keys(&master, CHAIN_INDEX, terms.epochs)
            .map_err(|e| invalid("the vote keys", &e))?,
    };
    ValidatorRegistration::sign(&identity, terms.network, registered)
        .map_err(|e| invalid("the registration", &e))
}

/// The validator's `Transaction` key, `m/44'/931931'/0'/{CHAIN_INDEX}'/0'`: the key its
/// registration binds, which signs its record (D21) as it signs its slashes and votes on
/// parameters.
fn transaction_keypair(master: &Zeroizing<[u8; 64]>) -> Result<Keypair, ToolError> {
    let invalid =
        |e: &dyn std::fmt::Display| ToolError::Invalid(format!("the Transaction key: {e}"));
    let seed = keygen::transaction_seed(master, CHAIN_INDEX).map_err(|e| invalid(&e))?;
    keygen::transaction_keypair(&seed).map_err(|e| invalid(&e))
}

/// The record of the validator whose key directory is `dir` (G7 · S10, D21): its transport
/// identity and `address`, filed under its `ValidatorId` and signed with its `Transaction` key,
/// here where the master seed is, since that key never reaches the node. `seq` orders it after
/// any earlier record: a node holds the record with the highest. Returns the record and the
/// validator's id.
pub fn record(
    dir: &Path,
    network: Network,
    address: std::net::SocketAddr,
    seq: u64,
) -> Result<(DhtEntry, ValidatorId), ToolError> {
    let master = master(dir)?;
    let transport = read_secret::<32>(&dir.join(TRANSPORT))?;
    let identity = keygen::identity_keypair(&keygen::identity_seed(&master))
        .map_err(|e| ToolError::Invalid(format!("the identity key: {e}")))?;
    let id = ValidatorId::from_identity_key(identity.public_key());
    let address = ValidatorAddress {
        peer: peer_id(&transport)?,
        address,
    };
    let entry = sign_validator_record(
        &transaction_keypair(&master)?,
        &id,
        &address,
        seq,
        network.as_str(),
    )
    .map_err(|e| ToolError::Invalid(format!("the record: {e}")))?;
    Ok((entry, id))
}
