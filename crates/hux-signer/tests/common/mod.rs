//! The signer tests' shared fixture: one validator, its registration and its vote-key seeds.
//!
//! The vote keys come from [`hux_signer::keygen`] on chain 0, exactly as the offline machine
//! derives them, so every test also exercises that path.

#![allow(dead_code)] // Each test binary uses its own part of the fixture.

/// G6-T3's checks and request stream, shared by the in-process and the process crash tests.
pub mod g6t3;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_signer::{LocalSigner, keygen};
use hux_types::consensus::{ChainName, RegistrationTerms, ValidatorRegistration};
use zeroize::Zeroizing;

/// The network every fixture signs on.
pub const NET: Network = Network::Testnet;
/// Heights per key epoch: small, so tests cross epochs.
pub const EPOCH_HEIGHTS: u64 = 5;
/// Epochs registered: heights `0 ..= 19`.
pub const EPOCHS: u64 = 4;

/// The validator's master seed, from which its vote keys derive.
pub fn master() -> Zeroizing<[u8; 64]> {
    Zeroizing::new([0x42; 64])
}

/// The seed of the vote key for `epoch` on chain 0.
pub fn seed(epoch: u64) -> Zeroizing<[u8; 32]> {
    keygen::vote_seed(&master(), 0, epoch).unwrap()
}

/// A registration on `network` for the fixture's identity and vote keys. `n` picks the identity.
pub fn register(n: u8, network: Network) -> ValidatorRegistration {
    let identity = Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, &[n; 48]).unwrap();
    let terms = RegistrationTerms {
        suite: AlgoSuite::new(SigRole::Identity, SuiteVersion::V1),
        chain: ChainName::new("devnet-signer").unwrap(),
        epoch_heights: EPOCH_HEIGHTS,
        transport: [n; 32],
        tx_suite: AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1),
        tx_key: keygen::transaction_keypair(&keygen::transaction_seed(&master(), 0).unwrap())
            .unwrap()
            .public_key()
            .clone(),
        vote_suite: AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
        vote_keys: keygen::vote_public_keys(&master(), 0, EPOCHS).unwrap(),
    };
    ValidatorRegistration::sign(&identity, network, terms).unwrap()
}

/// The fixture's registration, signed once per test binary (SLH-DSA signing is the slow step).
pub fn registration() -> ValidatorRegistration {
    static CACHE: OnceLock<ValidatorRegistration> = OnceLock::new();
    CACHE.get_or_init(|| register(7, NET)).clone()
}

/// A signer on a fresh log in `dir`, with the keys of `epochs` imported.
pub fn signer_with(dir: &Path, epochs: std::ops::Range<u64>) -> LocalSigner {
    let mut signer = LocalSigner::open(dir.join("signer.redb"), NET, registration()).unwrap();
    for epoch in epochs {
        signer.import_key(epoch, &seed(epoch)).unwrap();
    }
    signer
}

/// A scratch directory, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let scratch =
            option_env!("CARGO_TARGET_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let path = scratch.join(format!(
            "hux-signer-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// xorshift64*: deterministic, so a failing sequence replays from its seed.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}
