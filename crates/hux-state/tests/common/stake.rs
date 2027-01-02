//! G7 · S4's fixtures: a chain with a validator set, bonds, and evidence against its validators.
//!
//! The validator set is consensus's, which `hux-state` does not depend on, so [`TestAuthority`]
//! stands in for `hux-node`'s: it names four validators and convicts by verifying each vote in a
//! piece of evidence under its voter's key, exactly the signature step `verify_evidence` takes
//! (one key per validator here, so no epochs). It also names each validator's `Transaction` key,
//! which signs its quorum votes (G7 · S5). `hux-node`'s tests exercise the real one.

use std::{collections::BTreeMap, sync::Arc};

use hux_crypto::{
    publickey::PublicKey,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_state::{
    authority::Authority,
    ledger::{GenesisConfig, Ledger},
    logic::bond,
    params::LedgerParams,
    store::memory::MemoryStore,
};
use hux_types::consensus::{
    BlockHeader, BlockId, CausalRegression, CausalStamp, DoubleSign, Evidence, Hash32, Resource,
    ValidatorId, Vote, VotePhase,
};

use super::{NET, config, suite};

/// The validators of the staked chain.
pub const VALIDATORS: u8 = 4;
/// Each validator's bond. (Above the largest fee at [`PRICE`], 2,000,000 × 1, which S4 required
/// and S5 no longer does: a slash owes no fee.)
pub const BOND: u128 = 10_000_000;
/// The staked chain's `min_bond`.
pub const MIN_BOND: u128 = 1_000_000;
/// The staked chain's `gas_price`: a real fee for every transaction but a slash or a parameter
/// change, which owe none.
pub const PRICE: u64 = 1;
/// The chain spec id the staked chain commits.
pub const SPEC: Hash32 = [0x5C; 32];

/// Validator `i`'s id.
pub fn validator(i: u8) -> ValidatorId {
    ValidatorId([0x50 + i; 32])
}

/// Validator `i`'s vote key.
pub fn vote_key(i: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [0x90 + i; 32]).unwrap()
}

/// Validator `i`'s `Transaction` key: its quorum votes' signer (G7 · S5).
pub fn tx_key(i: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [0xB0 + i; 32]).unwrap()
}

/// The suite votes are signed under.
pub fn vote_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

/// The staked chain's parameters.
pub fn staked_params() -> LedgerParams {
    LedgerParams {
        gas_price: PRICE,
        min_bond: MIN_BOND,
        ..super::params()
    }
}

/// Validator `i`'s bond.
pub fn bond_of(i: u8) -> Resource {
    bond(suite(), validator(i), BOND, u64::from(i))
}

/// The stand-in for `hux-node`'s authority (see the module documentation).
#[derive(Debug)]
pub struct TestAuthority {
    pub spec: Option<Hash32>,
    pub validators: Vec<ValidatorId>,
    pub keys: BTreeMap<ValidatorId, PublicKey>,
    pub tx_keys: BTreeMap<ValidatorId, PublicKey>,
}

impl TestAuthority {
    /// The staked chain's four validators.
    pub fn staked() -> Self {
        TestAuthority {
            spec: Some(SPEC),
            validators: (0..VALIDATORS).map(validator).collect(),
            keys: (0..VALIDATORS)
                .map(|i| (validator(i), vote_key(i).public_key().clone()))
                .collect(),
            tx_keys: (0..VALIDATORS)
                .map(|i| (validator(i), tx_key(i).public_key().clone()))
                .collect(),
        }
    }
}

impl Authority for TestAuthority {
    fn chain_spec(&self) -> Option<Hash32> {
        self.spec
    }

    fn validators(&self) -> &[ValidatorId] {
        &self.validators
    }

    fn verify_evidence(&self, evidence: &Evidence) -> Result<(), String> {
        let key = self
            .keys
            .get(&evidence.offender())
            .ok_or("the offender is not a validator")?;
        let votes = match evidence {
            Evidence::DoubleSign(double) => {
                let (first, second) = double.votes();
                vec![first, second]
            }
            Evidence::CausalRegression(regression) => vec![regression.pre_prepare()],
        };
        for vote in votes {
            if !vote.verify(key, NET).unwrap_or(false) {
                return Err("a signature does not verify".into());
            }
        }
        Ok(())
    }

    fn transaction_key(&self, validator: &ValidatorId) -> Option<&PublicKey> {
        self.tx_keys.get(validator)
    }
}

/// The staked chain's genesis: each validator's bond, `extra` allocations besides.
pub fn staked_config(extra: Vec<Resource>) -> GenesisConfig {
    let mut allocations: Vec<Resource> = (0..VALIDATORS).map(bond_of).collect();
    allocations.extend(extra);
    GenesisConfig {
        chain_spec: Some(SPEC),
        ..config(allocations)
    }
}

/// A ledger on the staked chain at genesis, under [`TestAuthority::staked`].
pub fn staked_ledger(extra: Vec<Resource>) -> Ledger<MemoryStore> {
    let mut ledger = Ledger::open(MemoryStore::new(), staked_params());
    ledger.set_authority(Arc::new(TestAuthority::staked()));
    ledger.init_genesis(&staked_config(extra)).unwrap();
    ledger
}

/// `signer`'s `phase` vote, as validator `voter`, for `block` at `height`, round 0.
pub fn vote_by(signer: u8, voter: u8, height: u64, phase: VotePhase, block: BlockId) -> Vote {
    Vote::sign(
        &vote_key(signer),
        vote_suite(),
        NET,
        height,
        0,
        phase,
        block,
        validator(voter),
    )
    .unwrap()
}

/// Validator `i`'s double-sign at `height`: two `Prepare` votes for two blocks, signed by
/// `signer` (`i` itself for genuine evidence, another key for a forgery).
pub fn double_sign_by(signer: u8, i: u8, height: u64) -> Evidence {
    let a = vote_by(signer, i, height, VotePhase::Prepare, BlockId([0xA0; 32]));
    let b = vote_by(signer, i, height, VotePhase::Prepare, BlockId([0xB0; 32]));
    Evidence::DoubleSign(DoubleSign::new(a, b).unwrap())
}

/// Validator `i`'s genuine double-sign at `height`.
pub fn double_sign(i: u8, height: u64) -> Evidence {
    double_sign_by(i, i, height)
}

/// Validator `i`'s causal regression: its signed `PrePrepare` of a block at height 8 whose
/// stamp repeats its parent's counter. The parent is a header no ledger here ever held, so the
/// evidence is judged from the two headers alone (G7-E3).
pub fn causal_regression(i: u8) -> Evidence {
    let stamp = |counter, hlc| CausalStamp {
        vclock: BTreeMap::from([(0, counter)]),
        hlc,
    };
    let header = |height, parent, causal_stamp| BlockHeader {
        suite: vote_suite(),
        height,
        shard_id: 0,
        parent,
        state_root: [0x77; 32],
        tx_root: [0; 32],
        causal_stamp,
        proposer: validator(i),
        timestamp: 1_800_000_000 + height,
    };
    let parent = header(7, BlockId([0x0E; 32]), stamp(7, 7_000));
    let proposed = header(8, parent.id(), stamp(7, 8_000));
    let pre_prepare = vote_by(i, i, 8, VotePhase::PrePrepare, proposed.id());
    Evidence::CausalRegression(Box::new(
        CausalRegression::new(pre_prepare, proposed, parent).unwrap(),
    ))
}
