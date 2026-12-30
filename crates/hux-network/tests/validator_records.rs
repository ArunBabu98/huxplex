//! **G7 · S10** — validators' DHT records ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md)
//! D21; ADR-0027 §6; wire spec §4): a validator's record is keyed by its `ValidatorId`, names its
//! node's transport identity and address, and is signed by the `Transaction` key its
//! registration binds. Any other is refused by name.
//!
//! | What must hold | Test |
//! |---|---|
//! | the rule, rule by rule: a genuine validator record is accepted with the address it gives; one from a non-validator, under another key, naming another peer, with no valid address, for another network, misfiled, tampered or malformed is refused, each by its own name; a node that knows no set holds none; peers' own records are judged as before | `every_validator_record_rule_refuses_by_name` |
//! | a validator record's value has one encoding: a non-canonical address is refused | `a_validator_address_has_one_encoding` |
//! | freeze: the committed value still decodes to what it says and re-encodes byte for byte | `wire_v1_golden_validator_address` |
//! | **live**: a validator's record published through its node is found by the others; its node will not publish one under another key, naming the refusal; a node holding the set with other registered keys refuses the genuine record when it is stored with it (penalising its sender) and when it fetches it | `g7_s10_validator_records_are_found_and_any_other_key_refused_by_name` |

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use hux_consensus::ValidatorSet;
use hux_crypto::{
    bip32::{KeyPurpose, derive_mldsa_seed_for_purpose},
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_network::{
    message::DhtEntry,
    node::{Node, NodeConfig, NodeError, NodeEvent, NodeHandle},
    peer::PeerId,
    peers::Offence,
    record::{
        RecordKind, RecordRefusal, VALIDATOR_RECORD_PREFIX, ValidatorAddress, check_record,
        sign_validator_record, validator_record_key,
    },
};
use hux_types::{
    codec::Codec,
    consensus::{ChainName, ChainSpec, RegistrationTerms, ValidatorId, ValidatorRegistration},
};
use tokio::sync::mpsc::Receiver;

const NET: Network = Network::Testnet;
const SEQ: u64 = 7;

/// Node `i`'s transport key, as the G5 tests make them.
fn transport_key(i: u8) -> Keypair {
    let seed = derive_mldsa_seed_for_purpose([i; 64], KeyPurpose::Transport, 0);
    Keypair::generate(SignatureSchemeId::Dilithium2, seed).unwrap()
}

fn peer(i: u8) -> PeerId {
    PeerId::from_ml_dsa_pk(transport_key(i).public_key().clone())
}

/// Validator `i`'s `Transaction` key in the chain `variant` makes: two variants give the same
/// validators (the same identity keys, so the same ids) other registered keys.
fn tx_key(variant: u8, i: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [variant ^ i; 32]).unwrap()
}

/// Four validators; validator `i`'s node is the one with transport key `i`.
fn chain(variant: u8) -> Arc<ValidatorSet> {
    let registrations: Vec<ValidatorRegistration> = (0..4u8)
        .map(|i| {
            let identity =
                Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, &[i + 1; 48]).unwrap();
            let terms = RegistrationTerms {
                suite: AlgoSuite::new(SigRole::Identity, SuiteVersion::V1),
                chain: ChainName::new("devnet-s10").unwrap(),
                epoch_heights: 1_000,
                transport: peer(i).id,
                tx_suite: AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1),
                tx_key: tx_key(variant, i).public_key().clone(),
                vote_suite: AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
                vote_keys: vec![
                    Keypair::generate(SignatureSchemeId::Dilithium2, [0x5C ^ i; 32])
                        .unwrap()
                        .public_key()
                        .clone(),
                ],
            };
            ValidatorRegistration::sign(&identity, NET, terms).unwrap()
        })
        .collect();
    let spec = ChainSpec::new(
        NET,
        ChainName::new("devnet-s10").unwrap(),
        1_000,
        registrations,
    )
    .unwrap();
    Arc::new(ValidatorSet::from_spec(spec).unwrap())
}

/// The id of validator `i`, the identity order aside: the registration naming transport `i`.
fn id_of(set: &ValidatorSet, i: u8) -> ValidatorId {
    *set.ids()
        .iter()
        .find(|id| set.registration(id).unwrap().terms().transport == peer(i).id)
        .unwrap()
}

fn address(i: u8, at: &str) -> ValidatorAddress {
    ValidatorAddress {
        peer: peer(i),
        address: at.parse().unwrap(),
    }
}

/// `entry` checked under its own key.
fn check(
    entry: &DhtEntry,
    set: Option<&ValidatorSet>,
) -> Result<(DhtEntry, RecordKind), RecordRefusal> {
    check_record(&entry.key, &entry.encode(), NET, set)
}

#[test]
fn every_validator_record_rule_refuses_by_name() {
    let set = chain(0xE0);
    let (v0, v1) = (id_of(&set, 0), id_of(&set, 1));
    let here = address(0, "127.0.0.1:7100");
    let genuine = sign_validator_record(&tx_key(0xE0, 0), &v0, &here, SEQ, NET.as_str()).unwrap();
    assert_eq!(
        check(&genuine, Some(&set)).unwrap(),
        (genuine.clone(), RecordKind::Validator(v0, here.clone()))
    );

    let refused = |entry: &DhtEntry| check(entry, Some(&set)).unwrap_err();
    // Another validator's registered key, speaking for validator 0.
    let other_key = sign_validator_record(&tx_key(0xE0, 1), &v0, &here, SEQ, NET.as_str()).unwrap();
    assert_eq!(refused(&other_key), RecordRefusal::NotTheRegisteredKey);
    // A key no registration names.
    let stranger = sign_validator_record(&tx_key(0x11, 0), &v0, &here, SEQ, NET.as_str()).unwrap();
    assert_eq!(refused(&stranger), RecordRefusal::NotTheRegisteredKey);
    // An id no validator has.
    let nobody = sign_validator_record(
        &tx_key(0xE0, 0),
        &ValidatorId([9; 32]),
        &here,
        SEQ,
        "testnet",
    )
    .unwrap();
    assert_eq!(refused(&nobody), RecordRefusal::NotAValidator);
    // Validator 1's own key and id, naming validator 0's node.
    let elsewhere = sign_validator_record(&tx_key(0xE0, 1), &v1, &here, SEQ, NET.as_str()).unwrap();
    assert_eq!(refused(&elsewhere), RecordRefusal::NotTheRegisteredPeer);
    // The registered key, signing something that is not an address.
    let junk = DhtEntry::sign_with_seq(
        &tx_key(0xE0, 0),
        validator_record_key(&v0),
        b"junk".to_vec(),
        SEQ,
        NET.as_str(),
    )
    .unwrap();
    assert_eq!(refused(&junk), RecordRefusal::BadAddress);
    // Another network's record.
    let mainnet = sign_validator_record(&tx_key(0xE0, 0), &v0, &here, SEQ, "mainnet").unwrap();
    assert_eq!(refused(&mainnet), RecordRefusal::WrongNetwork);
    // The genuine record, altered after signing.
    let mut tampered = genuine.clone();
    tampered.seq += 1;
    assert_eq!(refused(&tampered), RecordRefusal::BadSignature);
    // The genuine record, stored under validator 1's key.
    assert_eq!(
        check_record(
            &validator_record_key(&v1),
            &genuine.encode(),
            NET,
            Some(&set)
        )
        .unwrap_err(),
        RecordRefusal::Misfiled
    );
    // Bytes that are no record, and a validator key cut short.
    assert_eq!(
        check_record(b"anything", b"\x00\x01", NET, Some(&set)).unwrap_err(),
        RecordRefusal::Malformed
    );
    let short = DhtEntry::sign_with_seq(
        &tx_key(0xE0, 0),
        [VALIDATOR_RECORD_PREFIX, &[1; 31]].concat(),
        here.encode(),
        SEQ,
        NET.as_str(),
    )
    .unwrap();
    assert_eq!(refused(&short), RecordRefusal::Malformed);
    // A node that knows no validator set holds no validator record.
    assert_eq!(
        check(&genuine, None).unwrap_err(),
        RecordRefusal::NoValidatorSet
    );

    // Peers' own records: keyed by the signer's PeerId, as before, with or without a set.
    let own = DhtEntry::sign_with_seq(
        &transport_key(2),
        peer(2).id.to_vec(),
        b"/ip4/10.0.0.2/udp/9000/quic-v1".to_vec(),
        SEQ,
        NET.as_str(),
    )
    .unwrap();
    assert_eq!(check(&own, None).unwrap().1, RecordKind::Peer(peer(2)));
    assert_eq!(
        check(&own, Some(&set)).unwrap().1,
        RecordKind::Peer(peer(2))
    );
    let squat = DhtEntry::sign_with_seq(
        &transport_key(2),
        peer(3).id.to_vec(),
        b"x".to_vec(),
        SEQ,
        NET.as_str(),
    )
    .unwrap();
    assert_eq!(
        check(&squat, Some(&set)).unwrap_err(),
        RecordRefusal::NotTheSignersPeerId
    );
}

#[test]
fn a_validator_address_has_one_encoding() {
    let here = address(0, "[::1]:7100");
    assert_eq!(ValidatorAddress::decode(&here.encode()).unwrap(), here);
    // The same address written with a leading zero in its port: not the one text an address
    // has, so refused (as non-canonical if the parser reads it, as malformed if not).
    let mut bytes = here.encode();
    let text = b"[::1]:7100";
    let at = bytes
        .windows(text.len())
        .position(|w| w == text)
        .expect("the address in text");
    bytes.splice(at - 1..at + text.len(), {
        let longer = b"[::1]:07100";
        let mut framed = vec![longer.len() as u8];
        framed.extend_from_slice(longer);
        framed
    });
    assert!(ValidatorAddress::decode(&bytes).is_err());
    assert!(ValidatorAddress::decode(b"").is_err());
}

// ─── Live ────────────────────────────────────────────────────────────────────────────────────

async fn start(
    i: u8,
    set: Arc<ValidatorSet>,
    bootstrap: &[(PeerId, SocketAddr)],
) -> (NodeHandle, Receiver<NodeEvent>) {
    let mut config = NodeConfig::new(NET, transport_key(i), "127.0.0.1:0".parse().unwrap());
    config.heartbeat = Duration::from_millis(200);
    config.bootstrap = bootstrap.to_vec();
    config.validators = Some(set);
    Node::start(config).await.unwrap().split()
}

async fn eventually<F, Fut>(within: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// Every event `events` delivers, kept in the background.
fn collect(mut events: Receiver<NodeEvent>) -> Arc<Mutex<Vec<NodeEvent>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            sink.lock().unwrap().push(event);
        }
    });
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g7_s10_validator_records_are_found_and_any_other_key_refused_by_name() {
    // Nodes 0 to 2 hold the chain's set; node 3 holds the same validators with other registered
    // Transaction keys, so to it validator 0's genuine record is signed by the wrong key.
    let set = chain(0xE0);
    let (a, _) = start(0, set.clone(), &[]).await;
    let boot = [(a.peer_id(), a.listen_addr())];
    let (b, _) = start(1, set.clone(), &boot).await;
    let (c, _) = start(2, set.clone(), &boot).await;
    let (d, d_events) = start(3, chain(0x11), &boot).await;
    let d_seen = collect(d_events);
    let nodes = [&a, &b, &c, &d];
    assert!(
        eventually(Duration::from_secs(20), || async {
            for node in nodes {
                if node.connected_peers().await.unwrap().len() < 3 {
                    return false;
                }
            }
            true
        })
        .await,
        "the four nodes did not connect"
    );

    // Validator 0's node publishes its record, signed offline with its registered key.
    let v0 = id_of(&set, 0);
    let here = ValidatorAddress {
        peer: a.peer_id(),
        address: a.listen_addr(),
    };
    let genuine = sign_validator_record(&tx_key(0xE0, 0), &v0, &here, SEQ, NET.as_str()).unwrap();
    a.put_record(genuine.clone()).await.unwrap();
    for node in [&b, &c] {
        assert_eq!(
            node.get_validator_record(v0).await.unwrap(),
            Some((genuine.clone(), here.clone())),
            "a node holding the set found validator 0"
        );
    }

    // Its node will not publish a record for it under another validator's key, and says why.
    let forged =
        sign_validator_record(&tx_key(0xE0, 1), &v0, &here, SEQ + 1, NET.as_str()).unwrap();
    match a.put_record(forged).await {
        Err(NodeError::Invalid(why)) => {
            assert_eq!(why, RecordRefusal::NotTheRegisteredKey.to_string());
        }
        other => panic!("a forged validator record was published: {other:?}"),
    }

    // Node 3, to which the key is not the registered one, refused it when it was stored with it,
    // penalising node 0, and refuses it when it looks it up.
    assert!(
        eventually(Duration::from_secs(10), || async {
            d_seen.lock().unwrap().iter().any(|event| {
                matches!(
                    event,
                    NodeEvent::Rejected { from, offence: Offence::InvalidRecord } if *from == a.peer_id()
                )
            })
        })
        .await,
        "node 3 did not refuse the record it was given"
    );
    assert_eq!(d.get_validator_record(v0).await.unwrap(), None);
    for node in nodes {
        node.shutdown().await;
    }
}

#[test]
fn wire_v1_golden_validator_address() {
    // Cut at G7 · S10 (D21): the value of a validator's record, the `PeerId`'s 32 bytes then the
    // address as length-prefixed text. If this fails, the record format changed, and that is a
    // network-breaking change, not a refactor.
    let text = include_str!("wire/validator_address_v1.hex");
    let bytes = hex::decode(text.split_whitespace().collect::<String>()).unwrap();
    let value = ValidatorAddress::decode(&bytes).unwrap();
    assert_eq!(
        value,
        ValidatorAddress {
            peer: PeerId { id: [0xA7; 32] },
            address: "127.0.0.1:7101".parse().unwrap(),
        }
    );
    assert_eq!(value.encode(), bytes);
    assert_eq!(
        &bytes[32..33],
        &[14],
        "the address's length follows the PeerId"
    );
}
