//! The S3 and S5 tests' shared fixture: four validators (`n = 4`, `f = 1`, quorum 3) with real
//! SLH-DSA registrations and ML-DSA vote keys for two epochs (heights `0 ..= 99` and
//! `100 ..= 199`), and helpers that sign and verify their messages.
//!
//! Validators are named by their **position** in the set (`ValidatorId` order, D6), so
//! `leader(h, r)` is position `(h + r) mod 4`.

#![allow(dead_code)] // Each test binary uses its own part of the fixture.

use std::sync::{Arc, OnceLock};

use hux_consensus::{
    Core, Input, Output, Step, Timeout, ValidatorSet, VerifiedProposal, VerifiedVote, VoteRequest,
    verify_proposal, verify_vote,
};
use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_types::consensus::{
    BlockId, ChainName, ChainSpec, QuorumCertificate, RegistrationTerms, ValidatorId,
    ValidatorRegistration, Vote, VotePhase,
};

/// Heights per key epoch.
pub const EPOCH: u64 = 100;
/// Validators.
pub const N: usize = 4;
/// The network every fixture message is signed on.
pub const NET: Network = Network::Testnet;

pub const A: BlockId = BlockId([0xAA; 32]);
pub const B: BlockId = BlockId([0xBB; 32]);
pub const C: BlockId = BlockId([0xCC; 32]);
pub const NIL: BlockId = BlockId::NIL;

#[allow(unused_imports)] // Each test binary uses its own part of the fixture.
pub use VotePhase::{Commit as PRECOMMIT, Prepare as PREVOTE};

pub fn vote_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

fn identity(seed: u8) -> Keypair {
    Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, &[seed; 48]).unwrap()
}

/// The vote key validator `seed` registered for `epoch` (0 or 1).
fn vote_keypair(seed: u8, epoch: u64) -> Keypair {
    let tweak = if epoch == 0 { 0x5A } else { 0xA5 };
    Keypair::generate(SignatureSchemeId::Dilithium2, [seed ^ tweak; 32]).unwrap()
}

/// Key epochs each validator registers.
pub const EPOCHS: u64 = 2;

struct Fixture {
    set: Arc<ValidatorSet>,
    /// The identity seed of the validator at each position.
    seeds: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let registrations: Vec<ValidatorRegistration> = (1..=N as u8)
            .map(|seed| {
                let terms = RegistrationTerms {
                    suite: AlgoSuite::new(SigRole::Identity, SuiteVersion::V1),
                    chain: ChainName::new("devnet-s3").unwrap(),
                    epoch_heights: EPOCH,
                    transport: [seed; 32],
                    tx_suite: AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1),
                    tx_key: Keypair::generate(SignatureSchemeId::Dilithium2, [0xE0 ^ seed; 32])
                        .unwrap()
                        .public_key()
                        .clone(),
                    vote_suite: vote_suite(),
                    vote_keys: (0..EPOCHS)
                        .map(|e| vote_keypair(seed, e).public_key().clone())
                        .collect(),
                };
                ValidatorRegistration::sign(&identity(seed), NET, terms).unwrap()
            })
            .collect();
        let spec = ChainSpec::new(
            NET,
            ChainName::new("devnet-s3").unwrap(),
            EPOCH,
            registrations,
        )
        .unwrap();
        let set = ValidatorSet::from_spec(spec).unwrap();
        let seeds = set
            .ids()
            .iter()
            .map(|id| {
                (1..=N as u8)
                    .find(|seed| {
                        ValidatorId::from_identity_key(identity(*seed).public_key()) == *id
                    })
                    .unwrap()
            })
            .collect();
        Fixture {
            set: Arc::new(set),
            seeds,
        }
    })
}

pub fn set() -> Arc<ValidatorSet> {
    fixture().set.clone()
}

/// The validator at position `i`.
pub fn v(i: usize) -> ValidatorId {
    fixture().set.ids()[i]
}

/// The position of round `r`'s leader at height `h`.
pub fn leader(h: u64, r: u32) -> usize {
    (h as usize + r as usize) % N
}

/// Validator `i`'s signed vote.
pub fn signed(i: usize, h: u64, r: u32, phase: VotePhase, block: BlockId) -> Vote {
    signed_on(NET, i, h, r, phase, block)
}

/// Validator `i`'s vote, signed on `network` with its key for the height's epoch.
pub fn signed_on(
    network: Network,
    i: usize,
    h: u64,
    r: u32,
    phase: VotePhase,
    block: BlockId,
) -> Vote {
    signed_with(network, (h / EPOCH).min(EPOCHS - 1), i, h, r, phase, block)
}

/// Validator `i`'s vote, signed on `network` with the key it registered for `epoch`, whatever
/// the height: a vote replayed into another epoch.
pub fn signed_with(
    network: Network,
    epoch: u64,
    i: usize,
    h: u64,
    r: u32,
    phase: VotePhase,
    block: BlockId,
) -> Vote {
    Vote::sign(
        &vote_keypair(fixture().seeds[i], epoch),
        vote_suite(),
        network,
        h,
        r,
        phase,
        block,
        v(i),
    )
    .unwrap()
}

/// Validator `i`'s vote, verified: what the node hands the core.
pub fn vote(i: usize, h: u64, r: u32, phase: VotePhase, block: BlockId) -> Input {
    Input::Vote(verified(i, h, r, phase, block))
}

pub fn verified(i: usize, h: u64, r: u32, phase: VotePhase, block: BlockId) -> VerifiedVote {
    verify_vote(&fixture().set, signed(i, h, r, phase, block)).unwrap()
}

/// A quorum certificate of `phase` votes for `block` by the validators at `signers`.
pub fn certificate(
    signers: &[usize],
    h: u64,
    r: u32,
    phase: VotePhase,
    block: BlockId,
) -> QuorumCertificate {
    let votes: Vec<Vote> = signers
        .iter()
        .map(|i| signed(*i, h, r, phase, block))
        .collect();
    QuorumCertificate::from_votes(&votes).unwrap()
}

/// Round `r`'s leader proposes `block`, fresh, or re-proposed from `valid_round` with a proof of
/// prevotes by positions 0, 1 and 2.
pub fn proposal(h: u64, r: u32, block: BlockId, valid_round: Option<u32>) -> VerifiedProposal {
    let proof = valid_round.map(|vr| certificate(&[0, 1, 2], h, vr, PREVOTE, block));
    verify_proposal(
        &fixture().set,
        signed(leader(h, r), h, r, VotePhase::PrePrepare, block),
        valid_round,
        proof,
    )
    .unwrap()
}

pub fn propose(h: u64, r: u32, block: BlockId, valid_round: Option<u32>) -> Input {
    Input::Proposal(proposal(h, r, block, valid_round))
}

/// A fresh core for validator `i` at height `h`, and its first outputs.
pub fn core(i: usize, h: u64) -> (Core, Vec<Output>) {
    Core::new(set(), v(i), h, Vec::new(), None).unwrap()
}

/// A core for validator `i` at height `h`, resumed from the votes it signed there, with no valid
/// value kept.
pub fn resumed(i: usize, h: u64, votes: &[(u32, VotePhase, BlockId)]) -> (Core, Vec<Output>) {
    resumed_with(i, h, votes, None)
}

/// [`resumed`], with the valid value's proof it had kept.
pub fn resumed_with(
    i: usize,
    h: u64,
    votes: &[(u32, VotePhase, BlockId)],
    valid: Option<QuorumCertificate>,
) -> (Core, Vec<Output>) {
    let signed = votes
        .iter()
        .map(|(r, phase, block)| signed(i, h, *r, *phase, *block))
        .collect();
    Core::new(set(), v(i), h, signed, valid).unwrap()
}

pub fn verdict(block: BlockId, valid: bool) -> Input {
    Input::Verdict {
        block_id: block,
        valid,
    }
}

pub fn timeout(h: u64, r: u32, step: Step) -> Input {
    Input::Timeout(Timeout {
        height: h,
        round: r,
        step,
    })
}

/// The vote request the core emits for this slot.
pub fn ask(h: u64, r: u32, phase: VotePhase, block: BlockId) -> Output {
    Output::Vote(VoteRequest {
        height: h,
        round: r,
        phase,
        block_id: block,
    })
}

pub fn schedule(h: u64, r: u32, step: Step) -> Output {
    Output::Schedule(Timeout {
        height: h,
        round: r,
        step,
    })
}

/// Feeds every input, panicking on any the core ignores, and returns all outputs.
pub fn feed(core: &mut Core, inputs: impl IntoIterator<Item = Input>) -> Vec<Output> {
    inputs
        .into_iter()
        .flat_map(|input| {
            let shown = format!("{input:?}").chars().take(120).collect::<String>();
            core.handle(input)
                .unwrap_or_else(|why| panic!("ignored ({why}): {shown}"))
        })
        .collect()
}
