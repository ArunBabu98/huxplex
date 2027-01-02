//! **G6 · S5** — a node 100 heights behind catches up through `GetCommitted`, each block checked
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) S5, D11, D24).
//!
//! Two nodes on real QUIC (localhost). The server holds a 100-height chain built by a real
//! ledger, each block certified by a quorum of a real 4-validator set, and answers block-protocol
//! requests with [`committed_response`]. The client starts at the same genesis and runs
//! [`catch_up`]: every batch passes `check_batch` against the validator set, and every block passes
//! the client's own ledger as it is applied.
//!
//! | What | Test |
//! |---|---|
//! | 100 heights in batches of 64, ending on the server's tip and state root | `g6_s5_a_node_100_heights_behind_catches_up` |
//! | a short certificate stops the catch-up by name and costs the server | `a_bad_certificate_is_refused_and_the_peer_penalised` |
//! | a block the ledger refuses, though certified, stops it at that height | `a_block_the_ledger_refuses_is_not_applied` |
//! | a peer that never answers costs one request timeout, not the protocol's 30 s, and no penalty (D36) | `d36_a_silent_peer_costs_one_request_timeout` |
//! | a body is fetched from every source at once: a silent source asked first does not hold it back, and silence alone ends the fetch empty after one request timeout, unpenalised (D39) | `d39_a_silent_source_does_not_hold_a_body_back` |
//! | a wrong body costs its sender, and the right one still comes from another source (D39) | `d39_a_wrong_body_costs_its_sender_and_the_right_one_still_comes` |
//!
//! Tests wait on conditions, never on fixed sleeps (G5's lesson).

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use hux_consensus::{SyncRefusal, Tip, ValidatorSet};
use hux_crypto::{
    bip32::{KeyPurpose, derive_mldsa_seed_for_purpose},
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_network::{
    block::REQUEST_TIMEOUT,
    node::{Node, NodeConfig, NodeEvent, NodeHandle},
    peer::PeerId,
    peers::Offence,
    sync::{SyncError, catch_up, committed_response, fetch_block},
};
use hux_state::{
    ledger::{GenesisConfig, Ledger, Proposal},
    params::LedgerParams,
    store::memory::MemoryStore,
};
use hux_types::consensus::{
    Block, BlockHeader, BlockRequest, BlockResponse, CausalStamp, ChainName, ChainSpec,
    CommittedBlock, QuorumCertificate, RegistrationTerms, ValidatorRegistration, Vote, VotePhase,
};
use tokio::sync::mpsc::Receiver;

const NET: Network = Network::Testnet;
const HEIGHTS: u64 = 100;

fn qc_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

fn vote_key(i: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [i ^ 0x5C; 32]).unwrap()
}

/// Four validators, each with one vote key covering every height here.
fn validators() -> Arc<ValidatorSet> {
    let registrations: Vec<ValidatorRegistration> = (1..=4u8)
        .map(|i| {
            let identity =
                Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, &[i; 48]).unwrap();
            let terms = RegistrationTerms {
                suite: AlgoSuite::new(SigRole::Identity, SuiteVersion::V1),
                chain: ChainName::new("devnet-s5").unwrap(),
                epoch_heights: 1_000,
                transport: [i; 32],
                tx_suite: AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1),
                tx_key: Keypair::generate(SignatureSchemeId::Dilithium2, [0xE0 ^ i; 32])
                    .unwrap()
                    .public_key()
                    .clone(),
                vote_suite: qc_suite(),
                vote_keys: vec![vote_key(i).public_key().clone()],
            };
            ValidatorRegistration::sign(&identity, NET, terms).unwrap()
        })
        .collect();
    let spec = ChainSpec::new(
        NET,
        ChainName::new("devnet-s5").unwrap(),
        1_000,
        registrations,
    )
    .unwrap();
    Arc::new(ValidatorSet::from_spec(spec).unwrap())
}

/// A `Commit` certificate for `header` by the first `signers` validators (3 is a quorum).
fn commit(set: &ValidatorSet, header: &BlockHeader, signers: usize) -> QuorumCertificate {
    let votes: Vec<Vote> = set.ids()[..signers]
        .iter()
        .map(|id| {
            let i = (1..=4u8)
                .find(|i| {
                    set.registration(id).unwrap().terms().vote_keys[0] == *vote_key(*i).public_key()
                })
                .unwrap();
            Vote::sign(
                &vote_key(i),
                qc_suite(),
                NET,
                header.height,
                0,
                VotePhase::Commit,
                header.id(),
                *id,
            )
            .unwrap()
        })
        .collect();
    QuorumCertificate::from_votes(&votes).unwrap()
}

fn genesis() -> GenesisConfig {
    GenesisConfig {
        suite: qc_suite(),
        allocations: Vec::new(),
        causal_stamp: CausalStamp {
            vclock: BTreeMap::from([(0, 0)]),
            hlc: 1_800_000_000_000,
        },
        timestamp: 1_800_000_000,
        chain_spec: None,
    }
}

fn ledger() -> Ledger<MemoryStore> {
    let mut ledger = Ledger::open(MemoryStore::new(), LedgerParams::devnet(NET));
    ledger.init_genesis(&genesis()).unwrap();
    ledger
}

/// A `HEIGHTS`-block chain on a real ledger, each block certified by a quorum: the server's.
fn chain(set: &ValidatorSet) -> (Vec<CommittedBlock>, BlockHeader) {
    let mut ledger = ledger();
    let mut blocks = Vec::new();
    let mut tip = ledger.tip().unwrap().unwrap();
    for _ in 0..HEIGHTS {
        let mut causal_stamp = tip.causal_stamp.clone();
        *causal_stamp.vclock.entry(0).or_default() += 1;
        causal_stamp.hlc += 1_000;
        let proposal = Proposal {
            qc: commit(set, &tip, 3),
            proposer: set.leader(tip.height + 1, 0),
            causal_stamp,
            timestamp: tip.timestamp + 1,
        };
        let block = ledger.propose(Vec::new(), proposal).unwrap();
        ledger.apply_block(&block).unwrap();
        tip = block.header.clone();
        blocks.push(CommittedBlock {
            commit: commit(set, &block.header, 3),
            block,
        });
    }
    (blocks, tip)
}

fn transport_key(i: u8) -> Keypair {
    let seed = derive_mldsa_seed_for_purpose([i; 64], KeyPurpose::Transport, 0);
    Keypair::generate(SignatureSchemeId::Dilithium2, seed).unwrap()
}

async fn start(i: u8, bootstrap: &[(PeerId, SocketAddr)]) -> (NodeHandle, Receiver<NodeEvent>) {
    let mut config = NodeConfig::new(NET, transport_key(i), "127.0.0.1:0".parse().unwrap());
    config.bootstrap = bootstrap.to_vec();
    Node::start(config).await.unwrap().split()
}

/// Starts a server holding `blocks` (by height) and a client pointed at it, waits until they are
/// connected, and returns the client, its events and the server's id.
async fn pair(blocks: Vec<CommittedBlock>) -> (NodeHandle, Receiver<NodeEvent>, PeerId) {
    pair_answering(blocks, true).await
}

/// [`pair`], with a server that answers block requests only if `answers`: a silent one reads
/// each request and lets it wait, as a Byzantine peer would.
async fn pair_answering(
    blocks: Vec<CommittedBlock>,
    answers: bool,
) -> (NodeHandle, Receiver<NodeEvent>, PeerId) {
    let (server, mut server_events) = start(40, &[]).await;
    let by_height: BTreeMap<u64, CommittedBlock> = blocks
        .into_iter()
        .map(|b| (b.block.header.height, b))
        .collect();
    let responder = server.clone();
    tokio::spawn(async move {
        while let Some(event) = server_events.recv().await {
            if let NodeEvent::BlockRequest { request, id, .. } = event
                && answers
            {
                let response = match request {
                    BlockRequest::GetCommitted { from, max } => {
                        committed_response(from, max, |h| by_height.get(&h).cloned())
                    }
                    BlockRequest::GetBlock(_) => BlockResponse::Block(None),
                };
                let _ = responder.respond(id, response).await;
            }
        }
    });
    let (client, events) = start(41, &[(server.peer_id(), server.listen_addr())]).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !client
        .connected_peers()
        .await
        .unwrap()
        .contains(&server.peer_id())
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the nodes never connected"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let id = server.peer_id();
    // Keep the server alive for the test: its handle lives in the responder task.
    std::mem::forget(server);
    (client, events, id)
}

/// Starts a node that answers every `GetBlock` with `body` after `delay` (`None`: it never
/// answers, as a peer that is cut off or Byzantine), and returns its id and address.
async fn body_server(i: u8, body: Option<Block>, delay: Duration) -> (PeerId, SocketAddr) {
    let (server, mut events) = start(i, &[]).await;
    let (id, addr) = (server.peer_id(), server.listen_addr());
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            if let NodeEvent::BlockRequest { request, id, .. } = event
                && let (BlockRequest::GetBlock(_), Some(body)) = (request, &body)
            {
                tokio::time::sleep(delay).await;
                let response = BlockResponse::Block(Some(Box::new(body.clone())));
                let _ = server.respond(id, response).await;
            }
        }
    });
    (id, addr)
}

/// Starts a client pointed at `servers` and waits until it is connected to all of them.
async fn client_of(i: u8, servers: &[(PeerId, SocketAddr)]) -> (NodeHandle, Receiver<NodeEvent>) {
    let (client, events) = start(i, servers).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let connected = client.connected_peers().await.unwrap();
        if servers.iter().all(|(id, _)| connected.contains(id)) {
            return (client, events);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the client never connected to every server"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn genesis_tip() -> (Ledger<MemoryStore>, Tip) {
    let ledger = ledger();
    let header = ledger.tip().unwrap().unwrap();
    let tip = Tip {
        height: header.height,
        id: header.id(),
    };
    (ledger, tip)
}

/// Waits for the client to report `offence` against `server`.
async fn reported(events: &mut Receiver<NodeEvent>, server: PeerId, offence: Offence) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, events.recv()).await {
            Ok(Some(NodeEvent::Rejected { from, offence: o }))
                if from == server && o == offence =>
            {
                return true;
            }
            Ok(Some(_)) => continue,
            _ => return false,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g6_s5_a_node_100_heights_behind_catches_up() {
    let set = validators();
    let (blocks, server_tip) = chain(&set);
    let (client, _events, server) = pair(blocks).await;
    let (mut ledger, tip) = genesis_tip();
    let synced = catch_up(
        &client,
        server,
        &set,
        tip,
        REQUEST_TIMEOUT,
        |entry, _commit| ledger.apply_block(&entry.block).map_err(|e| e.to_string()),
    )
    .await
    .unwrap();
    assert_eq!(synced.applied, HEIGHTS);
    assert_eq!(synced.requests, 3, "64, then 36, then nothing newer");
    assert_eq!(synced.tip.id, server_tip.id());
    let ours = ledger.tip().unwrap().unwrap();
    assert_eq!(
        (ours.height, ours.state_root),
        (HEIGHTS, server_tip.state_root)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_certificate_is_refused_and_the_peer_penalised() {
    let set = validators();
    let (mut blocks, _) = chain(&set);
    blocks[36].commit = commit(&set, &blocks[36].block.header, 2);
    let (client, mut events, server) = pair(blocks).await;
    let (mut ledger, tip) = genesis_tip();
    let mut applied = 0;
    let stopped = catch_up(&client, server, &set, tip, REQUEST_TIMEOUT, |entry, _| {
        applied += 1;
        ledger.apply_block(&entry.block).map_err(|e| e.to_string())
    })
    .await;
    assert!(matches!(
        stopped,
        Err(SyncError::Refused(SyncRefusal::Certificate {
            height: 37,
            ..
        }))
    ));
    assert_eq!(
        applied, 0,
        "a batch is checked whole before any of it is applied"
    );
    assert!(reported(&mut events, server, Offence::BadBlockResponse).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_the_ledger_refuses_is_not_applied() {
    let set = validators();
    let (mut blocks, _) = chain(&set);
    // The last block claims another state root, and is certified as such: the certificates
    // check, the ledger does not.
    let last = blocks.last_mut().unwrap();
    last.block.header.state_root = [0xAB; 32];
    last.commit = commit(&set, &last.block.header, 3);
    let (client, mut events, server) = pair(blocks).await;
    let (mut ledger, tip) = genesis_tip();
    let stopped = catch_up(&client, server, &set, tip, REQUEST_TIMEOUT, |entry, _| {
        ledger.apply_block(&entry.block).map_err(|e| e.to_string())
    })
    .await;
    assert!(
        matches!(
            stopped,
            Err(SyncError::Ledger {
                height: HEIGHTS,
                ..
            })
        ),
        "{stopped:?}"
    );
    assert_eq!(ledger.tip().unwrap().unwrap().height, HEIGHTS - 1);
    assert!(reported(&mut events, server, Offence::BadBlockResponse).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d36_a_silent_peer_costs_one_request_timeout() {
    let set = validators();
    let (blocks, _) = chain(&set);
    let (client, mut events, server) = pair_answering(blocks, false).await;
    let (_, tip) = genesis_tip();
    let wait = Duration::from_secs(1);
    let begin = tokio::time::Instant::now();
    let stopped = catch_up(
        &client,
        server,
        &set,
        tip,
        wait,
        |_, _| Ok::<(), String>(()),
    )
    .await;
    let took = begin.elapsed();
    assert!(
        matches!(stopped, Err(SyncError::Timeout(w)) if w == wait),
        "{stopped:?}"
    );
    assert!(
        took >= wait && took < REQUEST_TIMEOUT / 2,
        "a silent peer cost {took:?}, not the catch-up's {wait:?}"
    );
    // Silence proves nothing: the peer is not reported for a bad answer.
    assert!(!reported(&mut events, server, Offence::BadBlockResponse).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d39_a_silent_source_does_not_hold_a_body_back() {
    let set = validators();
    let (blocks, _) = chain(&set);
    let body = blocks[0].block.clone();
    let silent = body_server(50, None, Duration::ZERO).await;
    let holder = body_server(51, Some(body.clone()), Duration::ZERO).await;
    let (client, mut events) = client_of(52, &[silent, holder]).await;
    // The silent source is asked first, and a request may wait far longer than the test.
    let wait = REQUEST_TIMEOUT;
    let begin = tokio::time::Instant::now();
    let fetched = fetch_block(&client, body.id(), &[silent.0, holder.0], wait).await;
    let took = begin.elapsed();
    assert_eq!(fetched, Some((holder.0, body.clone())));
    assert!(
        took < wait / 3,
        "the body took {took:?}: the silent source held it back"
    );
    // With only the silent source, the fetch ends empty after one request timeout, and silence
    // costs nothing.
    let wait = Duration::from_secs(1);
    let begin = tokio::time::Instant::now();
    assert_eq!(
        fetch_block(&client, body.id(), &[silent.0], wait).await,
        None
    );
    let took = begin.elapsed();
    assert!(
        took >= wait && took < REQUEST_TIMEOUT / 2,
        "an empty fetch took {took:?}, not its {wait:?}"
    );
    assert!(!reported(&mut events, silent.0, Offence::BadBlockResponse).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d39_a_wrong_body_costs_its_sender_and_the_right_one_still_comes() {
    let set = validators();
    let (blocks, _) = chain(&set);
    let (body, other) = (blocks[0].block.clone(), blocks[1].block.clone());
    // The liar answers every request with another block, before the holder answers, so a fetch
    // that took the first body would take the wrong one.
    let liar = body_server(53, Some(other), Duration::ZERO).await;
    let holder = body_server(54, Some(body.clone()), Duration::from_millis(300)).await;
    let (client, mut events) = client_of(55, &[liar, holder]).await;
    let fetched = fetch_block(&client, body.id(), &[liar.0, holder.0], REQUEST_TIMEOUT).await;
    assert_eq!(fetched, Some((holder.0, body)));
    assert!(reported(&mut events, liar.0, Offence::BadBlockResponse).await);
}
