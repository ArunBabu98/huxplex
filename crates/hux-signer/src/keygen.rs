//! Vote keys per chain and epoch — for the **offline** machine (ADR-0026 §3 and its first
//! amendment; ADR-0014 rule 2).
//!
//! A validator's `QuorumCert` key for chain `c` and key epoch `e` is derived from its master seed
//! at **`m/44'/931931'/1'/{c}'/{e}'`**, hardened at every level. The offline machine derives the
//! public keys for a registration ([`vote_public_keys`]) and exports the seeds of a batch of epochs
//! to the signer ([`vote_seed`]); the signer checks each seed against the registration's public key
//! before it keeps it. A chain index of its own per chain means one master seed never registers the
//! same vote key on two chains, which is the replay the first amendment closes.
//!
//! Every seed is returned in [`Zeroizing`], so it is wiped when dropped.

use hux_crypto::{
    bip32::{KeyPurpose, MAX_HARDENED_INDEX, derive_mldsa_seed_at},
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
