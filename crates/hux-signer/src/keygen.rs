//! A validator's keys, derived on the **offline** machine from its master seed (ADR-0014 rules 2
//! and 4; ADR-0026 §3 and its first amendment; ADR-0027 §6).
//!
//! One master seed is one validator. Every key it holds is derived at its own hardened path
//! (crypto spec §4.1):
//!
//! | Key | Path | Scheme | Held by |
//! |---|---|---|---|
//! | `Identity` | `m/44'/931931'/2'/0'/0'` | SLH-DSA-SHAKE-128s, seed expanded by HKDF | the offline machine only |
//! | `QuorumCert`, chain `c`, epoch `e` | `m/44'/931931'/1'/{c}'/{e}'` | ML-DSA-44 | the signer, a batch of epochs at a time |
//! | `Transaction`, chain `c` | `m/44'/931931'/0'/{c}'/0'` | ML-DSA-44 | the validator's operator |
//!
//! - **The identity key** signs registrations, once per batch of vote-key epochs, and never
//!   reaches a validator host ([`identity_seed`]). Its hash is the `ValidatorId`.
//! - **Vote keys** are derived per chain and epoch ([`vote_public_keys`], [`vote_seed`]). The
//!   offline machine exports the seeds of a batch of epochs to the signer, which checks each
//!   against the registration's public key before it keeps it. A chain index of its own per chain
//!   means one master seed never registers the same vote key on two chains, which is the replay
//!   the first amendment closes.
//! - **The `Transaction` key** is the one a registration binds for the validator's own
//!   transactions (ADR-0027 §6): its witness on a parameter change (`LogicProof` kind 5).
//!   One per chain, at index 0: it changes only with a new registration.
//!
//! Because a validator's `Transaction` key for chain 0 sits at the first wallet path of its master
//! seed (`m/44'/931931'/0'/0'/0'`, crypto spec §4.1 rule 3), a validator's master seed is its own
//! and is never also a wallet's: ADR-0014's cold tier.
//!
//! Every seed is returned in [`Zeroizing`], so it is wiped when dropped.

use hux_crypto::{
    bip32::{
        KeyPurpose, MAX_HARDENED_INDEX, SLH_DSA_SEED_LEN, derive_mldsa_seed_at,
        derive_slh_dsa_seed_at,
    },
    error::CryptoResult,
    publickey::PublicKey,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
};
use zeroize::Zeroizing;

/// Why a key cannot be derived.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeygenError {
    #[error("chain index {0} is past the hardened range (at most 2^31 - 1)")]
    ChainIndex(u32),
    #[error("epoch {0} is past the hardened range (at most 2^31 - 1)")]
    Epoch(u64),
}

/// The ML-DSA keygen seed of the vote key for `chain` and `epoch`.
pub fn vote_seed(
    master: &Zeroizing<[u8; 64]>,
    chain: u32,
    epoch: u64,
) -> Result<Zeroizing<[u8; 32]>, KeygenError> {
    if chain > MAX_HARDENED_INDEX {
        return Err(KeygenError::ChainIndex(chain));
    }
    let index = u32::try_from(epoch)
        .ok()
        .filter(|&e| e <= MAX_HARDENED_INDEX)
        .ok_or(KeygenError::Epoch(epoch))?;
    Ok(Zeroizing::new(derive_mldsa_seed_at(
        **master,
        KeyPurpose::QuorumCert,
        chain,
        index,
    )))
}

/// The vote keypair a seed gives: ML-DSA-44, suite V1's `QuorumCert` scheme.
pub fn vote_keypair(seed: &Zeroizing<[u8; 32]>) -> CryptoResult<Keypair> {
    Keypair::generate(SignatureSchemeId::Dilithium2, **seed)
}

/// The public vote keys for epochs `0..epochs` on `chain`: what a registration lists.
pub fn vote_public_keys(
    master: &Zeroizing<[u8; 64]>,
    chain: u32,
    epochs: u64,
) -> Result<Vec<PublicKey>, KeygenError> {
    (0..epochs)
        .map(|epoch| {
            let seed = vote_seed(master, chain, epoch)?;
            Ok(vote_keypair(&seed)
                .expect("ML-DSA-44 keygen takes any 32-byte seed")
                .public_key()
                .clone())
        })
        .collect()
}

/// The SLH-DSA keygen seed of the validator's `Identity` key, at `m/44'/931931'/2'/0'/0'`.
///
/// Derived, used and dropped on the offline machine: the identity key never reaches a validator
/// host (ADR-0014 rule 4).
pub fn identity_seed(master: &Zeroizing<[u8; 64]>) -> Zeroizing<[u8; SLH_DSA_SEED_LEN]> {
    derive_slh_dsa_seed_at(**master, KeyPurpose::Identity, 0, 0)
}

/// The identity keypair a seed gives: SLH-DSA-SHAKE-128s, suite V1's `Identity` scheme.
pub fn identity_keypair(seed: &Zeroizing<[u8; SLH_DSA_SEED_LEN]>) -> CryptoResult<Keypair> {
    Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, seed.as_slice())
}

/// The ML-DSA keygen seed of the validator's `Transaction` key for `chain`, at
/// `m/44'/931931'/0'/{chain}'/0'`: the key its registration binds (ADR-0027 §6).
pub fn transaction_seed(
    master: &Zeroizing<[u8; 64]>,
    chain: u32,
) -> Result<Zeroizing<[u8; 32]>, KeygenError> {
    if chain > MAX_HARDENED_INDEX {
        return Err(KeygenError::ChainIndex(chain));
    }
    Ok(Zeroizing::new(derive_mldsa_seed_at(
        **master,
        KeyPurpose::Transaction,
        chain,
        0,
    )))
}

/// The `Transaction` keypair a seed gives: ML-DSA-44, suite V1's `Transaction` scheme.
pub fn transaction_keypair(seed: &Zeroizing<[u8; 32]>) -> CryptoResult<Keypair> {
    Keypair::generate(SignatureSchemeId::Dilithium2, **seed)
}
