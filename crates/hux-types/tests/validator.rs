//! **G6 · S1** — validator identity, registration and the chain spec
//! ([ADR-0026](../../../docs/adr/0026-g6-consensus-foundations.md) §3, §6 and its first amendment;
//! [plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D3, D6, D20); and **G7 ·
//! S1**, the registration's `Transaction` key
//! ([ADR-0027](../../../docs/adr/0027-g7-economy-and-devnet-foundations.md) §6;
//! [plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D7).
//!
//! | Property | Tests |
//! |---|---|
//! | `ValidatorId = SHAKE-256(identity_pk)[..32]` | `validator_id_is_shake256_of_the_identity_key` |
//! | a registration verifies only on its network, and every field is signed | `a_registration_verifies_only_as_signed` |
//! | every structural fault is refused by name, at signing **and** at decode | `each_registration_fault_is_refused_by_name`, `decode_refuses_what_sign_refuses` |
//! | key `e` signs exactly epoch `e`'s heights, and none after the last | `vote_keys_follow_the_height_schedule` |
//! | a full registration fits its codec bound | `a_maximal_registration_fits_its_bound` |
//! | a chain spec's order and id do not depend on the caller | `a_chain_spec_sorts_and_its_id_is_order_free` |
//! | every chain-spec fault is refused by name | `each_chain_spec_fault_is_refused_by_name` |
//! | the `Transaction` key: refused by name if malformed or a vote key, and no key in two registrations | `each_transaction_key_fault_is_refused_by_name`, `a_key_in_two_registrations_is_refused_whatever_its_role` |
//! | a G6-layout registration does not decode as a G7 one | `a_g6_registration_does_not_decode` |
//! | the id moves with every field | `the_chain_spec_id_moves_with_every_field` |
//! | encodings are canonical and decoders do not panic | `round_trip_and_canonical`, `random_bytes_never_panic` |
//! | freeze (D20), re-pinned at G7 · S1 for the `Transaction` key | `registration_and_chain_spec_golden_encodings` |

use std::sync::OnceLock;

use hux_crypto::{
    context::Network,
    hash::shake::shake256_32,
    publickey::PublicKey,
    signature::{Keypair, Signature},
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_types::{
    codec::{Codec, CodecError, to_canonical},
    consensus::{
        ChainName, ChainSpec, ChainSpecFault, MAX_REGISTRATION_LEN, MAX_VOTE_KEYS,
        RegistrationError, RegistrationFault, RegistrationTerms, ValidatorId,
        ValidatorRegistration,
        validator::{check_registration, check_spec},
    },
    wire,
};
use serde::Serialize;

const EPOCH: u64 = 10;

fn identity_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::Identity, SuiteVersion::V1)
}

fn vote_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

fn tx_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1)
}

/// Validator `n`'s SLH-DSA identity keypair, from a fixed seed.
fn identity(n: u8) -> Keypair {
    Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, &[n; 48]).unwrap()
}

/// Validator `n`'s vote key for epoch `e`, from a fixed seed.
fn vote_key(n: u8, e: u8) -> PublicKey {
    Keypair::generate(SignatureSchemeId::Dilithium2, [n.wrapping_mul(16) ^ e; 32])
        .unwrap()
        .public_key()
        .clone()
}

/// Validator `n`'s `Transaction` key, from a fixed seed no vote key here uses (vote seeds are
/// `n·16 ⊕ e`, all below `0xA0` for the validators these tests build).
fn tx_key(n: u8) -> PublicKey {
    Keypair::generate(SignatureSchemeId::Dilithium2, [0xE0 ^ n; 32])
        .unwrap()
        .public_key()
        .clone()
}

fn chain() -> ChainName {
    ChainName::new("devnet-1").unwrap()
}

fn terms(n: u8, keys: u8) -> RegistrationTerms {
    RegistrationTerms {
        suite: identity_suite(),
        chain: chain(),
        epoch_heights: EPOCH,
        transport: [0xA0 ^ n; 32],
        tx_suite: tx_suite(),
        tx_key: tx_key(n),
        vote_suite: vote_suite(),
        vote_keys: (0..keys).map(|e| vote_key(n, e)).collect(),
    }
}

/// SLH-DSA-128s signing is the slow step, so each test registration is signed once per run.
fn registration(n: u8) -> &'static ValidatorRegistration {
    static CACHE: OnceLock<Vec<ValidatorRegistration>> = OnceLock::new();
    &CACHE.get_or_init(|| {
        (1..=4)
            .map(|n| {
                ValidatorRegistration::sign(&identity(n), Network::Testnet, terms(n, 3)).unwrap()
            })
            .collect()
    })[usize::from(n - 1)]
}

fn spec() -> ChainSpec {
    ChainSpec::new(
        Network::Testnet,
        chain(),
        EPOCH,
        (1..=4).map(|n| registration(n).clone()).collect(),
    )
    .unwrap()
}

fn fault(result: Result<ValidatorRegistration, RegistrationError>) -> RegistrationFault {
    match result {
        Err(RegistrationError::Fault(f)) => f,
        other => panic!("expected a fault, got {other:?}"),
    }
}

// ─── Identity ────────────────────────────────────────────────────────────────────────────────

#[test]
fn validator_id_is_shake256_of_the_identity_key() {
    let key = identity(1).public_key().clone();
    assert_eq!(key.bytes.len(), 32, "an SLH-DSA-128s public key");
    assert_eq!(
        ValidatorId::from_identity_key(&key),
        ValidatorId(shake256_32(&key.bytes))
    );
    assert_eq!(
        registration(1).validator_id(),
        ValidatorId::from_identity_key(&key)
    );
    // The vote keys play no part: a rotation cannot rename a validator.
    let mut other = terms(1, 3);
    other.vote_keys = vec![vote_key(9, 0)];
    let rotated = ValidatorRegistration::sign(&identity(1), Network::Testnet, other).unwrap();
    assert_eq!(rotated.validator_id(), registration(1).validator_id());
}

// ─── Registration ────────────────────────────────────────────────────────────────────────────

#[test]
fn a_registration_verifies_only_as_signed() {
    let r = registration(1);
    assert!(r.verify(Network::Testnet).unwrap());
    assert!(
        !r.verify(Network::Mainnet).unwrap(),
        "the network is in the signing context"
    );

    // Every field of the terms is inside the signed bytes: changing any one moves them.
    let base = r.signing_bytes();
    let changed: Vec<RegistrationTerms> = vec![
        RegistrationTerms {
            chain: ChainName::new("devnet-2").unwrap(),
            ..terms(1, 3)
        },
        RegistrationTerms {
            epoch_heights: EPOCH + 1,
            ..terms(1, 3)
        },
        RegistrationTerms {
            transport: [0xFF; 32],
            ..terms(1, 3)
        },
        RegistrationTerms {
            tx_key: tx_key(9),
            ..terms(1, 3)
        },
        RegistrationTerms {
            vote_keys: terms(1, 2).vote_keys,
            ..terms(1, 3)
        },
    ];
    for t in changed {
        let other = ValidatorRegistration::sign(&identity(1), Network::Testnet, t).unwrap();
        assert_ne!(other.signing_bytes(), base);
        // Grafting the original signature onto the changed terms does not verify.
        let grafted = graft(&other, r.sig().clone());
        assert!(!grafted.verify(Network::Testnet).unwrap());
    }

    // Another identity's signature over the same terms does not verify as this one.
    let grafted = graft(registration(2), r.sig().clone());
    assert!(!grafted.verify(Network::Testnet).unwrap());
}

/// `r` with its signature replaced, through the wire form (no constructor allows it).
fn graft(r: &ValidatorRegistration, sig: Signature) -> ValidatorRegistration {
    let w = Shadow::of(r);
    ValidatorRegistration::decode(&to_canonical(&Shadow { sig, ..w })).unwrap()
}

#[test]
fn each_registration_fault_is_refused_by_name() {
    use RegistrationFault as F;
    let id = identity(1);
    let sign = |t: RegistrationTerms| ValidatorRegistration::sign(&id, Network::Testnet, t);

    assert_eq!(ChainName::new(""), Err(F::BadChainName));
    assert_eq!(ChainName::new("Devnet"), Err(F::BadChainName), "uppercase");
    assert_eq!(ChainName::new("dev net"), Err(F::BadChainName), "space");
    assert_eq!(ChainName::new("dévnet"), Err(F::BadChainName), "non-ASCII");
    assert_eq!(
        ChainName::new("a".repeat(65)),
        Err(F::BadChainName),
        "too long"
    );
    assert!(ChainName::new("a".repeat(64)).is_ok());

    assert_eq!(
        fault(sign(RegistrationTerms {
            epoch_heights: 0,
            ..terms(1, 1)
        })),
        F::ZeroEpochHeights
    );
    assert_eq!(
        fault(sign(RegistrationTerms {
            suite: vote_suite(),
            ..terms(1, 1)
        })),
        F::WrongSuiteRole(SigRole::QuorumCert)
    );
    assert_eq!(
        fault(sign(RegistrationTerms {
            vote_suite: identity_suite(),
            ..terms(1, 1)
        })),
        F::WrongVoteSuiteRole(SigRole::Identity)
    );
    assert_eq!(
        fault(sign(RegistrationTerms {
            vote_keys: vec![],
            ..terms(1, 1)
        })),
        F::NoVoteKeys
    );
    let too_many = vec![vote_key(1, 0); MAX_VOTE_KEYS + 1];
    assert_eq!(
        fault(sign(RegistrationTerms {
            vote_keys: too_many,
            ..terms(1, 1)
        })),
        F::TooManyVoteKeys(MAX_VOTE_KEYS + 1)
    );
    let mut keys = terms(1, 3).vote_keys;
    keys[1] = identity(2).public_key().clone();
    assert!(matches!(
        fault(sign(RegistrationTerms {
            vote_keys: keys,
            ..terms(1, 1)
        })),
        F::VoteKeySchemeMismatch { index: 1, .. }
    ));
    let mut keys = terms(1, 3).vote_keys;
    keys[2].bytes.pop();
    assert!(matches!(
        fault(sign(RegistrationTerms {
            vote_keys: keys,
            ..terms(1, 1)
        })),
        F::VoteKeyLength { index: 2, .. }
    ));
    let mut keys = terms(1, 3).vote_keys;
    keys[2] = keys[0].clone();
    assert_eq!(
        fault(sign(RegistrationTerms {
            vote_keys: keys,
            ..terms(1, 1)
        })),
        F::DuplicateVoteKey { first: 0, index: 2 }
    );
    // An ML-DSA key cannot be an identity key.
    let ml_dsa = Keypair::generate(SignatureSchemeId::Dilithium2, [1; 32]).unwrap();
    assert!(matches!(
        fault(ValidatorRegistration::sign(
            &ml_dsa,
            Network::Testnet,
            terms(1, 1)
        )),
        F::IdentitySchemeMismatch { .. }
    ));
}

/// The registration's wire layout, field for field, through the crate's own adapters: how a
/// test writes encodings no constructor would produce.
#[derive(Clone, Serialize)]
struct Shadow {
    #[serde(serialize_with = "wire::suite::serialize")]
    suite: AlgoSuite,
    #[serde(serialize_with = "wire::public_key::serialize")]
    identity: PublicKey,
    chain: String,
    epoch_heights: u64,
    transport: [u8; 32],
    #[serde(serialize_with = "wire::suite::serialize")]
    tx_suite: AlgoSuite,
    #[serde(serialize_with = "wire::public_key::serialize")]
    tx_key: PublicKey,
    #[serde(serialize_with = "wire::suite::serialize")]
    vote_suite: AlgoSuite,
    #[serde(serialize_with = "wire::public_keys::serialize")]
    vote_keys: Vec<PublicKey>,
    #[serde(serialize_with = "wire::signature::serialize")]
    sig: Signature,
}

impl Shadow {
    fn of(r: &ValidatorRegistration) -> Self {
        let t = r.terms();
        Shadow {
            suite: t.suite,
            identity: r.identity().clone(),
            chain: t.chain.as_str().to_owned(),
            epoch_heights: t.epoch_heights,
            transport: t.transport,
            tx_suite: t.tx_suite,
            tx_key: t.tx_key.clone(),
            vote_suite: t.vote_suite,
            vote_keys: t.vote_keys.clone(),
            sig: r.sig().clone(),
        }
    }
}

/// The fault the decoder's own check names for `shadow`. postcard keeps no custom error text,
/// so a refused decode is a bare `Malformed`; which rule refused it is read here, from the same
/// public functions the decoder calls.
fn named_fault(shadow: &Shadow) -> RegistrationFault {
    let chain = match ChainName::new(shadow.chain.clone()) {
        Ok(chain) => chain,
        Err(fault) => return fault,
    };
    let terms = RegistrationTerms {
        suite: shadow.suite,
        chain,
        epoch_heights: shadow.epoch_heights,
        transport: shadow.transport,
        tx_suite: shadow.tx_suite,
        tx_key: shadow.tx_key.clone(),
        vote_suite: shadow.vote_suite,
        vote_keys: shadow.vote_keys.clone(),
    };
    check_registration(&shadow.identity, &terms, shadow.sig.scheme).unwrap_err()
}

#[test]
fn decode_refuses_what_sign_refuses() {
    use RegistrationFault as F;
    let good = Shadow::of(registration(1));
    assert!(ValidatorRegistration::decode(&to_canonical(&good)).is_ok());

    // Each case differs from `good` in one field, so the decoder's refusal is that field's.
    let key = good.vote_keys[0].clone();
    let cases: Vec<(Shadow, RegistrationFault)> = vec![
        (
            Shadow {
                chain: "Bad".into(),
                ..good.clone()
            },
            F::BadChainName,
        ),
        (
            Shadow {
                epoch_heights: 0,
                ..good.clone()
            },
            F::ZeroEpochHeights,
        ),
        (
            Shadow {
                suite: vote_suite(),
                ..good.clone()
            },
            F::WrongSuiteRole(SigRole::QuorumCert),
        ),
        (
            Shadow {
                vote_suite: identity_suite(),
                ..good.clone()
            },
            F::WrongVoteSuiteRole(SigRole::Identity),
        ),
        (
            Shadow {
                vote_keys: vec![],
                ..good.clone()
            },
            F::NoVoteKeys,
        ),
        (
            Shadow {
                vote_keys: vec![key.clone(), key],
                ..good.clone()
            },
            F::DuplicateVoteKey { first: 0, index: 1 },
        ),
        (
            Shadow {
                tx_suite: vote_suite(),
                ..good.clone()
            },
            F::WrongTxSuiteRole(SigRole::QuorumCert),
        ),
        (
            Shadow {
                tx_key: identity(2).public_key().clone(),
                ..good.clone()
            },
            F::TxKeySchemeMismatch {
                expected: SignatureSchemeId::Dilithium2,
                actual: SignatureSchemeId::SlhDsa128s,
            },
        ),
        (
            Shadow {
                tx_key: good.vote_keys[0].clone(),
                ..good.clone()
            },
            F::TxKeyIsVoteKey { index: 0 },
        ),
        (
            Shadow {
                identity: vote_key(1, 0),
                ..good.clone()
            },
            F::IdentitySchemeMismatch {
                expected: SignatureSchemeId::SlhDsa128s,
                actual: SignatureSchemeId::Dilithium2,
            },
        ),
        (
            Shadow {
                sig: Signature {
                    scheme: SignatureSchemeId::Dilithium2,
                    bytes: vec![0; 2420],
                },
                ..good.clone()
            },
            F::SignatureSchemeMismatch {
                expected: SignatureSchemeId::SlhDsa128s,
                actual: SignatureSchemeId::Dilithium2,
            },
        ),
    ];
    for (shadow, expected) in cases {
        assert!(
            matches!(
                ValidatorRegistration::decode(&to_canonical(&shadow)),
                Err(CodecError::Malformed(_))
            ),
            "{expected:?} decoded"
        );
        assert_eq!(named_fault(&shadow), expected);
    }
}

#[test]
fn each_transaction_key_fault_is_refused_by_name() {
    use RegistrationFault as F;
    let id = identity(1);
    let sign = |t: RegistrationTerms| ValidatorRegistration::sign(&id, Network::Testnet, t);

    // The descriptor must be a Transaction one: a vote or identity descriptor binds no
    // Transaction key, whatever the key is.
    for role in [SigRole::QuorumCert, SigRole::Identity, SigRole::Governance] {
        assert_eq!(
            fault(sign(RegistrationTerms {
                tx_suite: AlgoSuite::new(role, SuiteVersion::V1),
                ..terms(1, 2)
            })),
            F::WrongTxSuiteRole(role)
        );
    }
    // The key must be the suite's scheme, at its length.
    assert_eq!(
        fault(sign(RegistrationTerms {
            tx_key: identity(2).public_key().clone(),
            ..terms(1, 2)
        })),
        F::TxKeySchemeMismatch {
            expected: SignatureSchemeId::Dilithium2,
            actual: SignatureSchemeId::SlhDsa128s,
        }
    );
    let mut short = tx_key(1);
    short.bytes.pop();
    assert_eq!(
        fault(sign(RegistrationTerms {
            tx_key: short,
            ..terms(1, 2)
        })),
        F::TxKeyLength {
            expected: 1312,
            actual: 1311,
        }
    );
    // And it must not be one of the registration's own vote keys: one key, one role.
    for index in 0..2 {
        let t = terms(1, 2);
        assert_eq!(
            fault(sign(RegistrationTerms {
                tx_key: t.vote_keys[index].clone(),
                ..t
            })),
            F::TxKeyIsVoteKey { index }
        );
    }
    // A duplicate among the vote keys is named as that, even when the Transaction key repeats too.
    let mut t = terms(1, 3);
    t.vote_keys[2] = t.vote_keys[0].clone();
    t.tx_key = t.vote_keys[0].clone();
    assert_eq!(fault(sign(t)), F::DuplicateVoteKey { first: 0, index: 2 });

    // The bound key is the one in the terms, readable back from the registration.
    assert_eq!(registration(1).terms().tx_key, tx_key(1));
    assert_eq!(registration(1).terms().tx_suite, tx_suite());
}

#[test]
fn a_key_in_two_registrations_is_refused_whatever_its_role() {
    use ChainSpecFault as F;
    let new = |v: Vec<ValidatorRegistration>| ChainSpec::new(Network::Testnet, chain(), EPOCH, v);
    let sign = |n: u8, t: RegistrationTerms| {
        ValidatorRegistration::sign(&identity(n), Network::Testnet, t).unwrap()
    };
    // Positions are by ValidatorId, so find where each validator lands before naming indices.
    let position = |regs: &[ValidatorRegistration], n: u8| {
        let mut ids: Vec<ValidatorId> = regs.iter().map(|r| r.validator_id()).collect();
        ids.sort();
        ids.iter()
            .position(|id| *id == ValidatorId::from_identity_key(identity(n).public_key()))
            .unwrap()
    };
    let expect = |regs: Vec<ValidatorRegistration>, make: fn(usize, usize) -> ChainSpecFault| {
        let (p1, p2) = (position(&regs, 1), position(&regs, 2));
        let (first, index) = (p1.min(p2), p1.max(p2));
        assert_eq!(new(regs), Err(make(first, index)));
    };

    // Two validators binding one Transaction key: one witness would count twice in a quorum.
    let same_tx = sign(
        2,
        RegistrationTerms {
            tx_key: tx_key(1),
            ..terms(2, 1)
        },
    );
    expect(vec![registration(1).clone(), same_tx], |first, index| {
        F::SharedTransactionKey { first, index }
    });

    // One validator's Transaction key as another's vote key, in either order of the two: the
    // later one in the spec is named, by the role it gives the key.
    let tx_as_vote = sign(
        2,
        RegistrationTerms {
            vote_keys: vec![tx_key(1)],
            ..terms(2, 1)
        },
    );
    let regs = vec![registration(1).clone(), tx_as_vote];
    let (p1, p2) = (position(&regs, 1), position(&regs, 2));
    let expected = if p1 < p2 {
        F::SharedVoteKey {
            first: p1,
            index: p2,
        }
    } else {
        F::SharedTransactionKey {
            first: p2,
            index: p1,
        }
    };
    assert_eq!(new(regs), Err(expected));

    let vote_as_tx = sign(
        2,
        RegistrationTerms {
            tx_key: vote_key(1, 0),
            ..terms(2, 1)
        },
    );
    let regs = vec![registration(1).clone(), vote_as_tx];
    let (p1, p2) = (position(&regs, 1), position(&regs, 2));
    let expected = if p1 < p2 {
        F::SharedTransactionKey {
            first: p1,
            index: p2,
        }
    } else {
        F::SharedVoteKey {
            first: p2,
            index: p1,
        }
    };
    assert_eq!(new(regs), Err(expected));

    // The honest four, each with its own keys, are a spec.
    assert!(new((1..=4).map(|n| registration(n).clone()).collect()).is_ok());
}

#[test]
fn a_g6_registration_does_not_decode() {
    // The registration as G6 pinned it, before the Transaction key: its vote suite (role
    // QuorumCert) stands where the Transaction suite must be, so it is refused at decode, and no
    // G6 registration can be read as a G7 one with a different meaning.
    let g6 = golden("registration_g6.hex");
    assert!(matches!(
        ValidatorRegistration::decode(&g6),
        Err(CodecError::Malformed(_))
    ));
}

#[test]
fn vote_keys_follow_the_height_schedule() {
    let r = registration(1);
    let keys = &r.terms().vote_keys;
    for (height, epoch) in [
        (0, 0),
        (EPOCH - 1, 0),
        (EPOCH, 1),
        (2 * EPOCH - 1, 1),
        (2 * EPOCH, 2),
        (3 * EPOCH - 1, 2),
    ] {
        assert_eq!(r.epoch(height), epoch, "height {height}");
        assert_eq!(
            r.vote_key(height),
            Some(&keys[epoch as usize]),
            "height {height}"
        );
    }
    // After the last registered epoch there is no key: the validator stops, it never reuses one.
    assert_eq!(r.vote_key(3 * EPOCH), None);
    assert_eq!(r.vote_key(u64::MAX), None);
}

#[test]
fn a_maximal_registration_fits_its_bound() {
    let keys: Vec<PublicKey> = (0..MAX_VOTE_KEYS)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[..2].copy_from_slice(&(i as u16).to_be_bytes());
            Keypair::generate(SignatureSchemeId::Dilithium2, seed)
                .unwrap()
                .public_key()
                .clone()
        })
        .collect();
    let mut shadow = Shadow::of(registration(1));
    shadow.chain = "a".repeat(64);
    shadow.epoch_heights = u64::MAX;
    shadow.vote_keys = keys;
    let bytes = to_canonical(&shadow);
    assert!(
        bytes.len() <= MAX_REGISTRATION_LEN,
        "{} bytes, bound {MAX_REGISTRATION_LEN}",
        bytes.len()
    );
    assert!(ValidatorRegistration::decode(&bytes).is_ok());
}

// ─── The chain spec ──────────────────────────────────────────────────────────────────────────

#[test]
fn a_chain_spec_sorts_and_its_id_is_order_free() {
    let s = spec();
    let ids: Vec<ValidatorId> = s.validators().iter().map(|v| v.validator_id()).collect();
    assert!(ids.windows(2).all(|p| p[0] < p[1]), "strictly ascending");
    let reversed = ChainSpec::new(
        Network::Testnet,
        chain(),
        EPOCH,
        (1..=4).rev().map(|n| registration(n).clone()).collect(),
    )
    .unwrap();
    assert_eq!(reversed, s);
    assert_eq!(reversed.id(), s.id());

    // Decoding does not sort: an unsorted spec on the wire is refused, not repaired.
    let mut unsorted = s.validators().to_vec();
    unsorted.swap(0, 1);
    assert!(matches!(
        ChainSpec::decode(&to_canonical(&SpecShadow::new(
            Network::Testnet,
            unsorted.clone()
        ))),
        Err(CodecError::Malformed(_))
    ));
    assert_eq!(
        check_spec(&chain(), EPOCH, &unsorted),
        Err(ChainSpecFault::NotAscending { index: 1 })
    );
}

/// The chain spec's wire layout, for encodings [`ChainSpec::new`] would not produce.
#[derive(Serialize)]
struct SpecShadow {
    #[serde(serialize_with = "wire::network::serialize")]
    network: Network,
    chain: String,
    epoch_heights: u64,
    validators: Vec<ValidatorRegistration>,
}

impl SpecShadow {
    fn new(network: Network, validators: Vec<ValidatorRegistration>) -> Self {
        SpecShadow {
            network,
            chain: "devnet-1".into(),
            epoch_heights: EPOCH,
            validators,
        }
    }
}

#[test]
fn each_chain_spec_fault_is_refused_by_name() {
    use ChainSpecFault as F;
    let new = |epoch: u64, v: Vec<ValidatorRegistration>| {
        ChainSpec::new(Network::Testnet, chain(), epoch, v)
    };
    let all = || (1..=4).map(|n| registration(n).clone()).collect::<Vec<_>>();

    assert_eq!(new(0, all()), Err(F::ZeroEpochHeights));
    assert_eq!(new(EPOCH, vec![]), Err(F::NoValidators));
    let twice = vec![registration(1).clone(), registration(1).clone()];
    assert_eq!(
        new(EPOCH, twice),
        Err(F::NotAscending { index: 1 }),
        "one identity twice"
    );

    let sign = |n: u8, t: RegistrationTerms| {
        ValidatorRegistration::sign(&identity(n), Network::Testnet, t).unwrap()
    };
    let elsewhere = sign(
        2,
        RegistrationTerms {
            chain: ChainName::new("devnet-2").unwrap(),
            ..terms(2, 1)
        },
    );
    assert!(matches!(
        new(EPOCH, vec![registration(1).clone(), elsewhere]),
        Err(F::WrongChain { .. })
    ));
    let other_epoch = sign(
        2,
        RegistrationTerms {
            epoch_heights: EPOCH * 2,
            ..terms(2, 1)
        },
    );
    assert!(matches!(
        new(EPOCH, vec![registration(1).clone(), other_epoch]),
        Err(F::WrongEpochHeights { .. })
    ));
    let same_peer = sign(
        2,
        RegistrationTerms {
            transport: registration(1).terms().transport,
            ..terms(2, 1)
        },
    );
    assert!(matches!(
        new(EPOCH, vec![registration(1).clone(), same_peer]),
        Err(F::SharedTransport { .. })
    ));
    // A vote key in two registrations: one validator's signature would count as another's key.
    let shared = sign(
        2,
        RegistrationTerms {
            vote_keys: vec![vote_key(1, 2)],
            ..terms(2, 1)
        },
    );
    assert!(matches!(
        new(EPOCH, vec![registration(1).clone(), shared]),
        Err(F::SharedVoteKey { .. })
    ));
}

#[test]
fn the_chain_spec_id_moves_with_every_field() {
    let s = spec();
    let all = || (1..=4).map(|n| registration(n).clone()).collect::<Vec<_>>();
    let ids = [
        s.id(),
        ChainSpec::new(Network::Mainnet, chain(), EPOCH, all())
            .unwrap()
            .id(),
        ChainSpec::new(Network::Testnet, chain(), EPOCH, all()[..3].to_vec())
            .unwrap()
            .id(),
    ];
    assert_ne!(ids[0], ids[1], "the network");
    assert_ne!(ids[0], ids[2], "the set");
    // The chain and the epoch length are bound twice: in the spec, and in every registration,
    // so a spec cannot change them without new signatures (checked in the fault test above).
}

// ─── Encoding ────────────────────────────────────────────────────────────────────────────────

#[test]
fn round_trip_and_canonical() {
    let r = registration(1);
    let bytes = r.encode();
    assert_eq!(&ValidatorRegistration::decode(&bytes).unwrap(), r);
    let s = spec();
    let bytes = s.encode();
    let decoded = ChainSpec::decode(&bytes).unwrap();
    assert_eq!(decoded, s);
    assert_eq!(decoded.encode(), bytes);

    // Trailing bytes and truncation are refused, as for every canonical type (G2-T2).
    let mut long = bytes.clone();
    long.push(0);
    assert!(ChainSpec::decode(&long).is_err());
    assert!(ChainSpec::decode(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn random_bytes_never_panic() {
    // A small xorshift, so the run is reproducible without a dependency.
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let registration = registration(1).encode();
    for _ in 0..20_000 {
        let len = (next() % 512) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let _ = ValidatorRegistration::decode(&bytes);
        let _ = ChainSpec::decode(&bytes);
        // And mutations of a valid encoding, which reach deeper than random bytes.
        let mut mutated = registration.clone();
        let at = (next() as usize) % mutated.len();
        mutated[at] ^= (next() as u8) | 1;
        if let Ok(r) = ValidatorRegistration::decode(&mutated) {
            assert_eq!(
                r.encode(),
                mutated,
                "a decoded mutation re-encodes to itself"
            );
        }
    }
}

// ─── The freeze (D20) ────────────────────────────────────────────────────────────────────────

fn golden_path(name: &str) -> String {
    format!("{}/tests/consensus/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn golden(name: &str) -> Vec<u8> {
    let text =
        std::fs::read_to_string(golden_path(name)).unwrap_or_else(|_| panic!("missing {name}"));
    hex::decode(text.split_whitespace().collect::<String>()).unwrap()
}

/// The pinned spec: two validators with two vote keys each, kept small so the file stays
/// readable. Signatures are hedged, so the bytes are pinned from one signing, not recomputed.
fn golden_spec() -> ChainSpec {
    let sign =
        |n: u8| ValidatorRegistration::sign(&identity(n), Network::Testnet, terms(n, 2)).unwrap();
    ChainSpec::new(Network::Testnet, chain(), EPOCH, vec![sign(1), sign(2)]).unwrap()
}

#[test]
fn registration_and_chain_spec_golden_encodings() {
    // New at G6 · S1; re-pinned at G7 · S1, when the registration gained its Transaction key
    // (ADR-0027 §6), with the G6 bytes kept as `registration_g6.hex` for the refusal above. A
    // failure means what a validator signs, or what genesis commits, changed: every registration
    // must be re-signed and every chain re-created — never a refactor.
    let registration = golden("registration_v1.hex");
    let r = ValidatorRegistration::decode(&registration).unwrap();
    assert_eq!(r.encode(), registration);
    assert!(r.verify(Network::Testnet).unwrap());
    assert_eq!(r.identity(), identity(1).public_key());
    assert_eq!(r.terms(), &terms(1, 2));

    let bytes = golden("chain_spec_v1.hex");
    let s = ChainSpec::decode(&bytes).unwrap();
    assert_eq!(s.encode(), bytes);
    assert!(
        s.validators()
            .iter()
            .all(|v| v.verify(Network::Testnet).unwrap())
    );
    assert_eq!(
        hex::encode(s.id()),
        include_str!("consensus/chain_spec_v1.id").trim()
    );
    assert_eq!(
        hex::encode(ValidatorId::from_identity_key(identity(1).public_key()).0),
        include_str!("consensus/validator_v1.id").trim()
    );
}

/// Writes the golden files. Run once with `HUX_WRITE_GOLDEN=1`; otherwise inert.
#[test]
fn write_golden_when_asked() {
    if std::env::var("HUX_WRITE_GOLDEN").as_deref() != Ok("1") {
        return;
    }
    let wrap = |bytes: &[u8]| {
        hex::encode(bytes)
            .as_bytes()
            .chunks(96)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    };
    let s = golden_spec();
    let first = s
        .validators()
        .iter()
        .find(|v| v.identity() == identity(1).public_key())
        .unwrap();
    std::fs::write(golden_path("registration_v1.hex"), wrap(&first.encode())).unwrap();
    std::fs::write(golden_path("chain_spec_v1.hex"), wrap(&s.encode())).unwrap();
    std::fs::write(golden_path("chain_spec_v1.id"), hex::encode(s.id()) + "\n").unwrap();
    std::fs::write(
        golden_path("validator_v1.id"),
        hex::encode(ValidatorId::from_identity_key(identity(1).public_key()).0) + "\n",
    )
    .unwrap();
}
