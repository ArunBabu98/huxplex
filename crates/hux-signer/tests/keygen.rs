//! **G7 · S1** — a validator's keys from its master seed, on the offline machine
//! ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D7; ADR-0027 §6; crypto spec
//! §4.1).
//!
//! | Property | Tests |
//! |---|---|
//! | the identity key is at `m/44'/931931'/2'/0'/0'`, reproducibly, as the independent vector | `the_identity_key_is_derived_at_its_path` |
//! | the `Transaction` key is at `m/44'/931931'/0'/{c}'/0'`, one per chain | `the_transaction_key_is_derived_per_chain` |
//! | no key of one validator repeats another of its keys | `a_validators_keys_are_all_distinct` |
//! | a chain index past the hardened range is refused, not wrapped | `a_chain_index_past_the_hardened_range_is_refused` |

use std::collections::HashSet;

use hux_crypto::{
    bip32::{KeyPurpose, MAX_HARDENED_INDEX, derive_mldsa_seed, derive_mldsa_seed_at},
    signaturescheme::SignatureSchemeId,
};
use hux_signer::keygen::{self, KeygenError};
use zeroize::Zeroizing;

/// The crypto spec's §7.1 master seed.
const HEXSEED: &str = "75ca70e0863b97e3e5cde1bc9b6eae8101158802cf7e916e7afc03f241941996dd0d391e42f36345af6079f35003270390a4a958492b5f9563fa629e89262177";

/// The identity seed at `m/44'/931931'/2'/0'/0'` of [`HEXSEED`], as computed by an independent
/// implementation; the same vector `hux-crypto` pins in `tests/vectors/hd_identity_slh_dsa_seed.hex`.
const IDENTITY_SEED: &str = "27c7b123406e588629552b93664c4efaf8d225332d1ffc62059cec375e2fe94a6b48a0437c0999cc49017d8e8d1065f3";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn master() -> Zeroizing<[u8; 64]> {
    Zeroizing::new(unhex(HEXSEED).try_into().unwrap())
}

#[test]
fn the_identity_key_is_derived_at_its_path() {
    let seed = keygen::identity_seed(&master());
    assert_eq!(seed.as_slice(), unhex(IDENTITY_SEED).as_slice());

    let identity = keygen::identity_keypair(&seed).unwrap();
    assert_eq!(identity.public_key().scheme, SignatureSchemeId::SlhDsa128s);
    // Reproducible: an operator re-deriving the key offline gets the same validator.
    let again = keygen::identity_keypair(&keygen::identity_seed(&master())).unwrap();
    assert_eq!(identity.public_key(), again.public_key());
    // Another master seed is another validator.
    let other = keygen::identity_keypair(&keygen::identity_seed(&Zeroizing::new([7; 64]))).unwrap();
    assert_ne!(identity.public_key(), other.public_key());
}

#[test]
fn the_transaction_key_is_derived_per_chain() {
    let master = master();
    for chain in [0, 1, 5] {
        let seed = keygen::transaction_seed(&master, chain).unwrap();
        assert_eq!(
            *seed,
            derive_mldsa_seed_at(*master, KeyPurpose::Transaction, chain, 0),
            "chain {chain}"
        );
        let key = keygen::transaction_keypair(&seed).unwrap();
        assert_eq!(key.public_key().scheme, SignatureSchemeId::Dilithium2);
    }
    // Chain 0's key is the first wallet path of the seed, which is why a validator's master seed
    // is never also a wallet's (the module's documentation says so).
    assert_eq!(
        *keygen::transaction_seed(&master, 0).unwrap(),
        derive_mldsa_seed(*master, 0)
    );
    assert_ne!(
        *keygen::transaction_seed(&master, 0).unwrap(),
        *keygen::transaction_seed(&master, 1).unwrap()
    );
}

#[test]
fn a_validators_keys_are_all_distinct() {
    // Across two chains: the identity seed's first 32 bytes, the Transaction seeds and the first
    // vote seeds. A repeat would put one key under two roles, which the chain spec refuses.
    let master = master();
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let identity = keygen::identity_seed(&master);
    assert!(seen.insert(identity[..32].try_into().unwrap()));
    for chain in 0..2 {
        assert!(seen.insert(*keygen::transaction_seed(&master, chain).unwrap()));
        for epoch in 0..4 {
            assert!(seen.insert(*keygen::vote_seed(&master, chain, epoch).unwrap()));
        }
    }
}

#[test]
fn a_chain_index_past_the_hardened_range_is_refused() {
    assert_eq!(
        keygen::transaction_seed(&master(), MAX_HARDENED_INDEX + 1).unwrap_err(),
        KeygenError::ChainIndex(MAX_HARDENED_INDEX + 1)
    );
    assert!(keygen::transaction_seed(&master(), MAX_HARDENED_INDEX).is_ok());
}
