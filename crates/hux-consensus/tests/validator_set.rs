//! **G6 · S1** — the validator set, and verification against it
//! ([ADR-0026](../../../docs/adr/0026-g6-consensus-foundations.md) §1, §3, §5, §6;
//! [plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D3, D6, D10).
//!
//! The plan's "done when" for S1, row by row:
//!
//! | Refused by name | Test |
//! |---|---|
//! | a wrong-epoch key | `a_vote_verifies_only_under_its_epochs_key` |
//! | a non-member | `a_non_member_is_refused_everywhere` |
//! | a duplicate signer | `a_duplicate_signer_cannot_be_counted` |
//! | a short quorum | `a_certificate_needs_a_quorum_of_members` |
//! | a mixed-phase QC | `a_certificate_verifies_only_in_its_own_phase` |
//! | a wrong network | `a_vote_verifies_only_on_the_sets_network` |
//! | registration signed and checked with SLH-DSA | `the_set_verifies_every_registration` |
//! | causal-regression evidence convicts on the proposer's own signature, and only that (G7 · S2) | `a_causal_regression_convicts_on_the_proposers_signature` |
//!
//! And the set's arithmetic: `quorums_intersect_in_an_honest_validator` (for every `n` up to the
//! codec's bound) and `the_leader_rotates_round_robin`.

use std::sync::OnceLock;

use hux_consensus::{
    EvidenceRefusal, KeyRefusal, QcRefusal, SetError, ValidatorSet, VoteRefusal,
    set::{max_faulty, quorum},
    verify_evidence, verify_qc, verify_vote,
};
use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_types::{
    codec::Codec,
    consensus::{
        BlockHeader, BlockId, CausalRegression, CausalStamp, ChainName, ChainSpec, DoubleSign,
        Evidence, MAX_VALIDATORS, QuorumCertificate, RegistrationTerms, ValidatorId,
        ValidatorRegistration, Vote, VotePhase, vote::QcError,
    },
};

/// Heights per key epoch in the fixture: small, so tests cross epochs.
const EPOCH: u64 = 10;
/// Key epochs each fixture validator registers: heights `0 ..= 29`.
const EPOCHS: u8 = 3;
/// Validators in the fixture: `n = 4`, `f = 1`, quorum 3.
const N: u8 = 4;

fn vote_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

fn identity(n: u8) -> Keypair {
    Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, &[n; 48]).unwrap()
}

/// Validator `n`'s vote keypair for epoch `e`.
fn vote_keypair(n: u8, e: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [n.wrapping_mul(16) ^ e; 32]).unwrap()
}

fn id(n: u8) -> ValidatorId {
    ValidatorId::from_identity_key(identity(n).public_key())
}

fn register(n: u8, network: Network) -> ValidatorRegistration {
    let terms = RegistrationTerms {
        suite: AlgoSuite::new(SigRole::Identity, SuiteVersion::V1),
        chain: ChainName::new("devnet-s1").unwrap(),
        epoch_heights: EPOCH,
        transport: [0xC0 ^ n; 32],
        tx_suite: AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1),
        tx_key: Keypair::generate(SignatureSchemeId::Dilithium2, [0xE0 ^ n; 32])
            .unwrap()
            .public_key()
            .clone(),
        vote_suite: vote_suite(),
        vote_keys: (0..EPOCHS)
            .map(|e| vote_keypair(n, e).public_key().clone())
            .collect(),
    };
    ValidatorRegistration::sign(&identity(n), network, terms).unwrap()
}

/// The fixture's registrations, signed once per run: SLH-DSA-128s signing is the slow step.
fn registrations() -> &'static [ValidatorRegistration] {
    static CACHE: OnceLock<Vec<ValidatorRegistration>> = OnceLock::new();
    CACHE.get_or_init(|| (1..=N).map(|n| register(n, Network::Testnet)).collect())
}

fn spec_of(registrations: Vec<ValidatorRegistration>) -> ChainSpec {
    ChainSpec::new(
        Network::Testnet,
        ChainName::new("devnet-s1").unwrap(),
        EPOCH,
        registrations,
    )
    .unwrap()
}

fn set() -> &'static ValidatorSet {
    static SET: OnceLock<ValidatorSet> = OnceLock::new();
    SET.get_or_init(|| ValidatorSet::from_spec(spec_of(registrations().to_vec())).unwrap())
}

/// Validator `n` votes, signing with the key it registered for `key_epoch`, on `network`.
#[allow(clippy::too_many_arguments)]
fn vote_with(
    n: u8,
    key_epoch: u8,
    network: Network,
    height: u64,
    round: u32,
    phase: VotePhase,
    block: BlockId,
) -> Vote {
    Vote::sign(
        &vote_keypair(n, key_epoch),
        vote_suite(),
        network,
        height,
        round,
        phase,
        block,
        id(n),
    )
    .unwrap()
}

/// Validator `n`'s honest vote: the right key for the height, on the set's network.
fn vote(n: u8, height: u64, round: u32, phase: VotePhase, block: BlockId) -> Vote {
    let epoch = u8::try_from(height / EPOCH).unwrap();
    vote_with(n, epoch, Network::Testnet, height, round, phase, block)
}

fn block(b: u8) -> BlockId {
    BlockId([b; 32])
}

fn qc(voters: &[u8], height: u64, phase: VotePhase, b: BlockId) -> QuorumCertificate {
    let votes: Vec<Vote> = voters
        .iter()
        .map(|&n| vote(n, height, 0, phase, b))
        .collect();
    QuorumCertificate::from_votes(&votes).unwrap()
}

// ─── The set ─────────────────────────────────────────────────────────────────────────────────

#[test]
fn the_set_verifies_every_registration() {
    let s = set();
    assert_eq!(s.len(), usize::from(N));
    assert_eq!(s.network(), Network::Testnet);
    assert_eq!(s.spec_id(), s.spec().id());
    for n in 1..=N {
        assert!(s.contains(&id(n)));
    }

    // A registration signed for mainnet does not verify in a testnet spec: the network is in
    // the identity signature's context. Structure alone cannot tell; the set's check does.
    let mut regs = registrations().to_vec();
    regs[2] = register(3, Network::Mainnet);
    let spec = spec_of(regs);
    let index = spec
        .validators()
        .iter()
        .position(|r| r.validator_id() == id(3))
        .unwrap();
    assert_eq!(
        ValidatorSet::from_spec(spec),
        Err(SetError::BadRegistrationSignature {
            index,
            validator: id(3)
        })
    );
}

#[test]
fn quorums_intersect_in_an_honest_validator() {
    // Tendermint's safety argument, checked rather than assumed: two quorums overlap in more
    // than f validators, and the honest ones alone can form a quorum (liveness).
    for n in 1..=MAX_VALIDATORS {
        let (q, f) = (quorum(n), max_faulty(n));
        assert!(
            2 * q > n + f,
            "n = {n}: quorums of {q} overlap in only {} ≤ f = {f}",
            2 * q - n
        );
        assert!(
            q <= n - f,
            "n = {n}: the {} honest validators cannot form a quorum of {q}",
            n - f
        );
        assert!(3 * f < n, "n = {n}: f = {f} breaks n ≥ 3f + 1");
    }
    assert_eq!((quorum(4), max_faulty(4)), (3, 1));
    assert_eq!((quorum(7), max_faulty(7)), (5, 2));
    assert_eq!(set().quorum(), 3);
    assert_eq!(set().max_faulty(), 1);
}

#[test]
fn the_leader_rotates_round_robin() {
    let s = set();
    let ids = s.ids();
    assert!(ids.windows(2).all(|p| p[0] < p[1]), "ValidatorId order");
    for height in [0u64, 1, 7, 1_000_003] {
        for round in 0..12u32 {
            let expected = ids[((height + u64::from(round)) % ids.len() as u64) as usize];
            assert_eq!(s.leader(height, round), expected, "h {height}, r {round}");
        }
        // Every validator leads exactly once in any n consecutive rounds.
        let mut led: Vec<ValidatorId> = (0..N as u32).map(|r| s.leader(height, r)).collect();
        led.sort();
        assert_eq!(led, ids);
    }
    // No overflow at the extremes: (h mod n + r mod n) mod n.
    let n = ids.len() as u64;
    let expected = ids[(((u64::MAX % n) + (u64::from(u32::MAX) % n)) % n) as usize];
    assert_eq!(s.leader(u64::MAX, u32::MAX), expected);
}

#[test]
fn the_set_names_each_heights_key() {
    let s = set();
    for (height, e) in [(0, 0u8), (EPOCH - 1, 0), (EPOCH, 1), (3 * EPOCH - 1, 2)] {
        assert_eq!(s.epoch(height), u64::from(e));
        assert_eq!(
            s.vote_key(&id(2), height),
            Ok(vote_keypair(2, e).public_key())
        );
    }
    assert_eq!(
        s.vote_key(&id(2), 3 * EPOCH),
        Err(KeyRefusal::NoKeyForEpoch {
            validator: id(2),
            epoch: 3
        })
    );
    let stranger = ValidatorId([0xEE; 32]);
    assert_eq!(
        s.vote_key(&stranger, 0),
        Err(KeyRefusal::NotMember(stranger))
    );
}

// ─── Votes ───────────────────────────────────────────────────────────────────────────────────

#[test]
fn an_honest_vote_verifies() {
    for phase in VotePhase::ALL {
        let v = vote(1, 12, 3, phase, block(0xAB));
        assert_eq!(verify_vote(set(), v.clone()).unwrap().vote(), &v);
    }
    // nil prevotes and precommits are votes too.
    for phase in [VotePhase::Prepare, VotePhase::Commit] {
        assert!(verify_vote(set(), vote(1, 12, 3, phase, BlockId::NIL)).is_ok());
    }
}

#[test]
fn a_vote_verifies_only_under_its_epochs_key() {
    // Height 12 is epoch 1. Epoch 0's key and epoch 2's key are the validator's own, registered
    // keys, and still refused: a key signs its epoch's heights and no others.
    for wrong in [0u8, 2] {
        let v = vote_with(
            1,
            wrong,
            Network::Testnet,
            12,
            0,
            VotePhase::Prepare,
            block(1),
        );
        assert_eq!(
            verify_vote(set(), v),
            Err(VoteRefusal::BadSignature { voter: id(1) }),
            "epoch {wrong}'s key at height 12"
        );
    }
    // Past the last registered epoch there is no key at all.
    let late = vote_with(
        1,
        2,
        Network::Testnet,
        3 * EPOCH,
        0,
        VotePhase::Prepare,
        block(1),
    );
    assert_eq!(
        verify_vote(set(), late),
        Err(VoteRefusal::NoKeyForEpoch {
            voter: id(1),
            epoch: 3
        })
    );
}

#[test]
fn a_vote_verifies_only_on_the_sets_network() {
    let v = vote_with(1, 0, Network::Mainnet, 5, 0, VotePhase::Commit, block(1));
    assert_eq!(
        verify_vote(set(), v),
        Err(VoteRefusal::BadSignature { voter: id(1) })
    );
}

#[test]
fn a_vote_verifies_only_as_its_own_phase() {
    // Relabelling a prevote as a precommit changes the context and the signed bytes (G1-T2).
    let mut v = vote(1, 5, 0, VotePhase::Prepare, block(1));
    v.phase = VotePhase::Commit;
    assert_eq!(
        verify_vote(set(), v),
        Err(VoteRefusal::BadSignature { voter: id(1) })
    );
    // And another voter's signature cannot be claimed.
    let mut v = vote(1, 5, 0, VotePhase::Prepare, block(1));
    v.voter = id(2);
    assert_eq!(
        verify_vote(set(), v),
        Err(VoteRefusal::BadSignature { voter: id(2) })
    );
}

#[test]
fn a_malformed_signature_fails_closed() {
    // A signature of the wrong length cannot be decoded, but a vote built in memory can hold
    // one. Verification then errors rather than answering `false`, and the error is a refusal,
    // never a pass. The same in a certificate.
    let mut v = vote(1, 5, 0, VotePhase::Commit, block(1));
    v.sig.bytes.truncate(100);
    assert_eq!(
        verify_vote(set(), v.clone()),
        Err(VoteRefusal::BadSignature { voter: id(1) })
    );
    let votes = [
        v,
        vote(2, 5, 0, VotePhase::Commit, block(1)),
        vote(3, 5, 0, VotePhase::Commit, block(1)),
    ];
    let c = QuorumCertificate::from_votes(&votes).unwrap();
    let index = c.signers().iter().position(|s| *s == id(1)).unwrap();
    assert_eq!(
        verify_qc(set(), c, VotePhase::Commit),
        Err(QcRefusal::Signer {
            index,
            refusal: VoteRefusal::BadSignature { voter: id(1) }
        })
    );
}

#[test]
fn a_proposal_is_never_for_nil() {
    let v = vote(1, 5, 0, VotePhase::PrePrepare, BlockId::NIL);
    assert_eq!(verify_vote(set(), v), Err(VoteRefusal::NilProposal));
}

#[test]
fn a_non_member_is_refused_everywhere() {
    let outsider = 9u8;
    let v = vote(outsider, 5, 0, VotePhase::Commit, block(1));
    assert_eq!(
        verify_vote(set(), v),
        Err(VoteRefusal::NotMember(id(outsider)))
    );

    // In a certificate: three members and the outsider, so the count passes and the outsider is
    // found by its signature check.
    let qc = qc(&[1, 2, 3, outsider], 5, VotePhase::Commit, block(1));
    let index = qc
        .signers()
        .iter()
        .position(|s| *s == id(outsider))
        .unwrap();
    assert_eq!(
        verify_qc(set(), qc, VotePhase::Commit),
        Err(QcRefusal::Signer {
            index,
            refusal: VoteRefusal::NotMember(id(outsider))
        })
    );
}

// ─── Certificates ────────────────────────────────────────────────────────────────────────────

#[test]
fn a_quorum_certificate_verifies() {
    for phase in [VotePhase::Prepare, VotePhase::Commit] {
        let c = qc(&[3, 1, 4], 21, phase, block(7));
        let verified = verify_qc(set(), c.clone(), phase).unwrap();
        assert_eq!((verified.qc(), verified.block_id()), (&c, block(7)));
        // All four is a quorum too.
        assert!(verify_qc(set(), qc(&[1, 2, 3, 4], 21, phase, block(7)), phase).is_ok());
    }
}

#[test]
fn a_certificate_needs_a_quorum_of_members() {
    let short = qc(&[1, 2], 5, VotePhase::Commit, block(1));
    assert_eq!(
        verify_qc(set(), short, VotePhase::Commit),
        Err(QcRefusal::ShortQuorum {
            signers: 2,
            quorum: 3
        })
    );
}

#[test]
fn a_duplicate_signer_cannot_be_counted() {
    // One validator's vote twice cannot be assembled...
    let v = vote(1, 5, 0, VotePhase::Commit, block(1));
    let w = vote(2, 5, 0, VotePhase::Commit, block(1));
    assert_eq!(
        QuorumCertificate::from_votes(&[v.clone(), w, v]),
        Err(QcError::NotStrictlyAscending)
    );
    // ...nor decoded: splice a signer list with a repeat into a valid certificate's encoding.
    let good = qc(&[1, 2, 3], 5, VotePhase::Commit, block(1));
    let mut bytes = good.encode();
    let (first, second) = (good.signers()[0].0, good.signers()[1].0);
    let at = bytes.windows(32).position(|w| w == second).unwrap();
    bytes[at..at + 32].copy_from_slice(&first);
    assert!(QuorumCertificate::decode(&bytes).is_err());
}

#[test]
fn a_certificate_verifies_only_in_its_own_phase() {
    // Asked for the wrong phase.
    let prepare = qc(&[1, 2, 3], 5, VotePhase::Prepare, block(1));
    assert_eq!(
        verify_qc(set(), prepare.clone(), VotePhase::Commit),
        Err(QcRefusal::WrongPhase {
            expected: VotePhase::Commit,
            actual: VotePhase::Prepare
        })
    );
    // Mixed phase: prevote signatures under a certificate that claims Commit. Each signature
    // is checked under the Commit context, so the first fails.
    let mixed = {
        let votes: Vec<Vote> = prepare
            .votes()
            .map(|mut v| {
                v.phase = VotePhase::Commit;
                v
            })
            .collect();
        QuorumCertificate::from_votes(&votes).unwrap()
    };
    assert_eq!(
        verify_qc(set(), mixed, VotePhase::Commit),
        Err(QcRefusal::Signer {
            index: 0,
            refusal: VoteRefusal::BadSignature {
                voter: prepare.signers()[0]
            }
        })
    );
    // A proposal is never certified, asked for or presented.
    assert_eq!(
        verify_qc(
            set(),
            qc(&[1, 2, 3], 5, VotePhase::PrePrepare, block(1)),
            VotePhase::PrePrepare
        ),
        Err(QcRefusal::PrePrepareCertificate)
    );
    assert_eq!(
        verify_qc(set(), prepare, VotePhase::PrePrepare),
        Err(QcRefusal::PrePrepareCertificate)
    );
}

#[test]
fn a_certificate_is_never_for_nil() {
    let nil = qc(&[1, 2, 3], 5, VotePhase::Commit, BlockId::NIL);
    assert_eq!(
        verify_qc(set(), nil, VotePhase::Commit),
        Err(QcRefusal::NilCertificate)
    );
}

#[test]
fn a_certificate_crossing_an_epoch_uses_its_heights_keys() {
    // Height 10 is epoch 1: a certificate signed with epoch 0's keys is refused at its first
    // signer, and one signed with epoch 1's verifies.
    let stale: Vec<Vote> = [1u8, 2, 3]
        .iter()
        .map(|&n| vote_with(n, 0, Network::Testnet, 10, 0, VotePhase::Commit, block(1)))
        .collect();
    assert!(matches!(
        verify_qc(
            set(),
            QuorumCertificate::from_votes(&stale).unwrap(),
            VotePhase::Commit
        ),
        Err(QcRefusal::Signer {
            index: 0,
            refusal: VoteRefusal::BadSignature { .. }
        })
    ));
    assert!(
        verify_qc(
            set(),
            qc(&[1, 2, 3], 10, VotePhase::Commit, block(1)),
            VotePhase::Commit
        )
        .is_ok()
    );
}

// ─── Evidence ────────────────────────────────────────────────────────────────────────────────

#[test]
fn evidence_convicts_only_with_both_signatures() {
    let double = |a: Vote, b: Vote| Evidence::DoubleSign(DoubleSign::new(a, b).unwrap());

    // A nil prevote and a value prevote in one slot.
    let e = double(
        vote(2, 5, 1, VotePhase::Prepare, BlockId::NIL),
        vote(2, 5, 1, VotePhase::Prepare, block(9)),
    );
    let verified = verify_evidence(set(), e.clone()).unwrap();
    assert_eq!(verified.evidence(), &e);
    assert_eq!(e.offender(), id(2));

    // A leader's equivocating proposals convict, even one for nil: evidence needs signatures,
    // not validity.
    let e = double(
        vote(2, 5, 1, VotePhase::PrePrepare, BlockId::NIL),
        vote(2, 5, 1, VotePhase::PrePrepare, block(9)),
    );
    assert!(verify_evidence(set(), e).is_ok());

    // One vote signed with another epoch's key: no conviction. Neither does a forgery.
    let e = double(
        vote(2, 5, 1, VotePhase::Commit, block(8)),
        vote_with(2, 1, Network::Testnet, 5, 1, VotePhase::Commit, block(9)),
    );
    assert!(matches!(
        verify_evidence(set(), e),
        Err(EvidenceRefusal::Vote {
            refusal: VoteRefusal::BadSignature { .. },
            ..
        })
    ));
    let mut forged = vote(2, 5, 1, VotePhase::Commit, block(9));
    forged.sig = vote(3, 5, 1, VotePhase::Commit, block(9)).sig;
    let e = double(vote(2, 5, 1, VotePhase::Commit, block(8)), forged);
    assert_eq!(
        verify_evidence(set(), e),
        Err(EvidenceRefusal::Vote {
            vote: 1,
            refusal: VoteRefusal::BadSignature { voter: id(2) }
        })
    );

    // A non-member's double-sign is not evidence against anyone in the set.
    let e = double(
        vote(9, 5, 1, VotePhase::Commit, block(8)),
        vote(9, 5, 1, VotePhase::Commit, block(9)),
    );
    assert_eq!(
        verify_evidence(set(), e),
        Err(EvidenceRefusal::Vote {
            vote: 0,
            refusal: VoteRefusal::NotMember(id(9))
        })
    );
}

// ─── Causal regression (G7 · S2) ─────────────────────────────────────────────────────────────

/// A header at `height` on `parent`, proposed by validator `proposer`, its shard-0 counter
/// `counter`.
fn header_on(parent: BlockId, height: u64, counter: u64, proposer: u8) -> BlockHeader {
    BlockHeader {
        suite: vote_suite(),
        height,
        shard_id: 0,
        parent,
        state_root: [0x51; 32],
        tx_root: [0; 32],
        causal_stamp: CausalStamp {
            vclock: std::collections::BTreeMap::from([(0, counter)]),
            hlc: 1_800_000_000_000 + height,
        },
        proposer: ValidatorId::from_identity_key(identity(proposer).public_key()),
        timestamp: 1_800_000_000 + height,
    }
}

#[test]
fn a_causal_regression_convicts_on_the_proposers_signature() {
    // Validator 1 proposes at height 15 (key epoch 1) on the block at 14, repeating its counter.
    let parent = header_on(block(0x0F), 14, 14, 2);
    let proposed = header_on(parent.id(), 15, 14, 1);
    let regression = |pre_prepare: Vote, proposed: &BlockHeader| {
        Evidence::CausalRegression(Box::new(
            CausalRegression::new(pre_prepare, proposed.clone(), parent.clone()).unwrap(),
        ))
    };
    let honest_signature = vote(1, 15, 0, VotePhase::PrePrepare, proposed.id());
    let e = regression(honest_signature.clone(), &proposed);
    let verified = verify_evidence(set(), e.clone()).unwrap();
    assert_eq!(verified.evidence(), &e);
    assert_eq!(e.offender(), id(1));

    // Another validator's signature under validator 1's name, or validator 1's key of another
    // epoch, or its signature on another network: no conviction.
    let mut forged = honest_signature.clone();
    forged.sig = vote(2, 15, 0, VotePhase::PrePrepare, proposed.id()).sig;
    assert_eq!(
        verify_evidence(set(), regression(forged, &proposed)),
        Err(EvidenceRefusal::PrePrepare(VoteRefusal::BadSignature {
            voter: id(1)
        }))
    );
    let other_epoch = vote_with(
        1,
        0,
        Network::Testnet,
        15,
        0,
        VotePhase::PrePrepare,
        proposed.id(),
    );
    assert_eq!(
        verify_evidence(set(), regression(other_epoch, &proposed)),
        Err(EvidenceRefusal::PrePrepare(VoteRefusal::BadSignature {
            voter: id(1)
        }))
    );
    let elsewhere = vote_with(
        1,
        1,
        Network::Mainnet,
        15,
        0,
        VotePhase::PrePrepare,
        proposed.id(),
    );
    assert_eq!(
        verify_evidence(set(), regression(elsewhere, &proposed)),
        Err(EvidenceRefusal::PrePrepare(VoteRefusal::BadSignature {
            voter: id(1)
        }))
    );

    // A non-member's regressing proposal is not evidence against anyone in the set.
    let outsider = 9;
    let theirs = header_on(parent.id(), 15, 14, outsider);
    let signed = vote_with(
        outsider,
        1,
        Network::Testnet,
        15,
        0,
        VotePhase::PrePrepare,
        theirs.id(),
    );
    assert_eq!(
        verify_evidence(set(), regression(signed, &theirs)),
        Err(EvidenceRefusal::PrePrepare(VoteRefusal::NotMember(id(
            outsider
        ))))
    );
}
