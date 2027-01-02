//! BIP32 hierarchical derivation of keygen seeds, by key purpose ([crypto spec
//! §4.1](../../../docs/15-specifications/02-cryptography-spec.md); ADR-0014, ADR-0018).
//!
//! One 64-byte master seed gives every key a validator or a wallet holds, each at its own
//! hardened path `m/44'/931931'/{purpose}'/{account}'/{index}'`:
//! - **ML-DSA-44** keys take the 32-byte BIP32 child private key as their keygen seed, unchanged
//!   ([`derive_mldsa_seed_at`]).
//! - **SLH-DSA-SHAKE-128s** keys need a 48-byte seed (`SK.seed ‖ SK.prf ‖ PK.seed`, FIPS 205), so
//!   the same 32-byte child is expanded by HKDF-SHA-256 under a label of its own
//!   ([`derive_slh_dsa_seed_at`]; G7 plan D7, ADR-0027 §6). This closes open item 3: the `Identity`
//!   key has an HD path.

use bip32::{DerivationPath, XPrv};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// The BIP44 `account'` level of the Huxplex derivation path, repurposed as a **key purpose**.
///
/// Derivation path: `m/44'/931931'/{purpose}'/0'/{index}'`
///
/// The discriminants are deliberately identical to the signature roles of ADR-0018, so a key's
/// purpose and the role it may sign under cannot drift apart. Per ADR-0018 rule V2, purposes are
/// **added, never removed or renumbered** — an existing discriminant is part of the derivation
/// path of every key already issued under it.
///
/// `Transaction` is `0`, which reproduces the original single-purpose path byte-for-byte; every
/// key and test vector derived before purposes existed is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyPurpose {
    /// Hot per-block / per-vote signing and user transactions (ML-DSA-44).
    Transaction = 0,
    /// Quorum-certificate signing. Reserved so a future synchronized/aggregating scheme
    /// (ADR-0021) can own a key tree of its own without colliding with session keys.
    QuorumCert = 1,
    /// Long-lived validator identity / root of trust (SLH-DSA-128s).
    Identity = 2,
    /// Governance: credential issuance, constitutional records, registry updates.
    Governance = 3,
    /// Transport / TLS certificate key (ADR-0019). `PeerId = SHAKE-256(pk)[..32]` is derived
    /// from this key. Held separately from `Transaction` because the TLS stack requires the
    /// raw private key, which would defeat the remote-signer isolation ADR-0014 rule 3
    /// mandates for the consensus signer.
    Transport = 4,
}

impl KeyPurpose {
    pub fn index(self) -> u32 {
        self as u32
    }
}

/// Derives a 32-byte ML-DSA keygen seed at `m/44'/931931'/{purpose}'/0'/{index}'`.
///
/// `index` is the key epoch (ADR-0014). Hardened at every level, so a leaked child key never
/// exposes a sibling or the parent. The same as [`derive_mldsa_seed_at`] with `account = 0`.
pub fn derive_mldsa_seed_for_purpose(bytes: [u8; 64], purpose: KeyPurpose, index: u32) -> [u8; 32] {
    derive_mldsa_seed_at(bytes, purpose, 0, index)
}

/// The largest index a hardened BIP32 level takes: indices are 31 bits, the top bit marking
/// hardening.
pub const MAX_HARDENED_INDEX: u32 = (1 << 31) - 1;

/// Derives a 32-byte ML-DSA keygen seed at `m/44'/931931'/{purpose}'/{account}'/{index}'`.
///
/// The fourth level, `0'` in every path before G6, is an **account**. `QuorumCert` vote keys use
/// it for the chain: `m/44'/931931'/1'/{c}'/{e}'`, chain `c`, key epoch `e`, so one seed never
/// gives two chains the same vote key ([ADR-0026], first amendment). `account = 0` is the
/// original path, byte for byte.
///
/// # Panics
///
/// If `account` or `index` exceeds [`MAX_HARDENED_INDEX`]: such a path does not exist, and
/// deriving a different one silently would hand out a key nobody asked for.
///
/// [ADR-0026]: ../../../docs/adr/0026-g6-consensus-foundations.md
pub fn derive_mldsa_seed_at(
    bytes: [u8; 64],
    purpose: KeyPurpose,
    account: u32,
    index: u32,
) -> [u8; 32] {
    // The child private key is the ML-DSA keygen seed, byte for byte, as it has been since G0.
    *child_key(bytes, purpose, account, index)
}

/// The label HKDF expands an SLH-DSA seed under (crypto spec §4.1). Its own string, so no other
/// HKDF use in the protocol (the KEM's `ML-KEM-768-v1-DERIVE`, the hybrid combiner's
/// `X25519-MLKEM768-v1-COMBINE`) can produce the same bytes from the same input.
pub const SLH_DSA_SEED_INFO: &[u8] = b"huxplex:bip32:slh-dsa-seed:v1";

/// The length of an SLH-DSA-SHAKE-128s keygen seed: `3n` with `n = 16` (FIPS 205, Algorithm 18).
pub const SLH_DSA_SEED_LEN: usize = 48;

/// Derives a 48-byte SLH-DSA-SHAKE-128s keygen seed at
/// `m/44'/931931'/{purpose}'/{account}'/{index}'` (G7 plan D7; ADR-0027 §6).
///
/// The path is walked exactly as for ML-DSA ([`derive_mldsa_seed_at`]), hardened at every level.
/// Its 32-byte child private key is then **expanded**, never truncated or padded:
///
/// ```text
/// seed = HKDF-SHA-256(salt = none, IKM = child private key, info = SLH_DSA_SEED_INFO, L = 48)
/// ```
///
/// Why this construction:
/// - **No new primitive.** HKDF-SHA-256 is already the protocol's key-derivation function (crypto
///   spec §2), used by the KEM; BIP32 itself is HMAC-SHA-512.
/// - **Full strength.** The child key carries up to 256 bits of the master seed's entropy, and
///   SLH-DSA-128s targets 128-bit security, so the expansion loses nothing that matters.
/// - **Separated from ML-DSA.** An ML-DSA key at the same path uses the child key raw; this seed
///   is its HKDF image under a label of its own, so the two keys share no seed bytes, and neither
///   reveals the other.
///
/// The `Identity` key, the one SLH-DSA key a validator holds, is derived at
/// `m/44'/931931'/2'/0'/0'` (`hux_signer::keygen::identity_seed`).
///
/// # Panics
///
/// As [`derive_mldsa_seed_at`]: if `account` or `index` exceeds [`MAX_HARDENED_INDEX`].
pub fn derive_slh_dsa_seed_at(
    bytes: [u8; 64],
    purpose: KeyPurpose,
    account: u32,
    index: u32,
) -> Zeroizing<[u8; SLH_DSA_SEED_LEN]> {
    let child = child_key(bytes, purpose, account, index);
    let mut seed = Zeroizing::new([0u8; SLH_DSA_SEED_LEN]);
    Hkdf::<Sha256>::new(None, child.as_slice())
        .expand(SLH_DSA_SEED_INFO, seed.as_mut_slice())
        .expect("48 bytes is far below HKDF-SHA-256's 255 × 32-byte limit");
    seed
}

/// The 32-byte BIP32 child private key at `m/44'/931931'/{purpose}'/{account}'/{index}'`: the one
/// walk both seed derivations share, so they can never disagree on a path.
fn child_key(
    bytes: [u8; 64],
    purpose: KeyPurpose,
    account: u32,
    index: u32,
) -> Zeroizing<[u8; 32]> {
    assert!(
        account <= MAX_HARDENED_INDEX && index <= MAX_HARDENED_INDEX,
        "a hardened BIP32 index is at most 2^31 - 1"
    );
    let path_str = format!("m/44'/931931'/{}'/{account}'/{index}'", purpose.index());
    let path: DerivationPath = path_str.parse().expect("Invalid path string");
    let child_xprv = XPrv::derive_from_path(&bytes, &path).expect("BIP32 derivation failed");

    let mut child = Zeroizing::new([0u8; 32]);
    child.copy_from_slice(&child_xprv.private_key().to_bytes());
    child
}

/// Derives a transaction-purpose ML-DSA seed — `m/44'/931931'/0'/0'/{index}'`.
///
/// Equivalent to [`derive_mldsa_seed_for_purpose`] with [`KeyPurpose::Transaction`], and
/// identical to the pre-ADR-0018 derivation.
pub fn derive_mldsa_seed(bytes: [u8; 64], index: u32) -> [u8; 32] {
    derive_mldsa_seed_for_purpose(bytes, KeyPurpose::Transaction, index)
}
