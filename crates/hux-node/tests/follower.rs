//! **G7 · S10** — a follower opening its ledger ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md)
//! D21): what [`Follower::start`] accepts to follow, in process. The follower on the network,
//! finding the validators and following them, is G7-T2 and G7-T3 in `devnet.rs`.
//!
//! | What must hold | Test |
//! |---|---|
//! | an empty ledger is given the chain's genesis; a ledger holding another chain's genesis is refused, by name, before the network starts; a ledger restored from a certified snapshot, with no genesis block, is followed from its tip | `a_follower_opens_genesis_or_a_restored_tip_and_never_another_chain` |
//! | a catch-up waiting on a validator that does not answer holds up neither the status nor the metrics: both are served at once, as they stood after the last catch-up (G7 · S11, D24) | `d24_a_follower_serves_its_reports_while_a_catch_up_waits` |

mod common;

use std::{sync::Arc, time::Duration};

use common::{Chain, params};
use hux_crypto::{signature::Keypair, signaturescheme::SignatureSchemeId};
use hux_network::{
    node::{Node as NetworkNode, NodeConfig, NodeError, NodeEvent},
    record::{ValidatorAddress, sign_validator_record},
};
use hux_node::{
    authority::SetAuthority,
    follower::{FollowTiming, Follower, FollowerConfig, FollowerFault},
    snapshot::CertifiedSnapshot,
};
use hux_state::{
    ledger::Ledger,
    snapshot::Snapshot,
    store::{StateStore, memory::MemoryStore},
};
use hux_types::consensus::{QuorumCertificate, Vote, VotePhase};
use zeroize::Zeroizing;

/// A follower of `chain` with no bootstrap peer: enough to open a ledger.
fn config(chain: &Chain) -> FollowerConfig {
    FollowerConfig {
        set: chain.set.clone(),
        genesis: chain.genesis.clone(),
        params: params(),
        transport_seed: Zeroizing::new([0x77; 32]),
        listen: "127.0.0.1:0".parse().unwrap(),
        bootstrap: Vec::new(),
        heartbeat: Duration::from_millis(200),
        timing: FollowTiming::DEVNET,
    }
}

/// A certified snapshot of `chain`'s genesis, by three of its four validators.
fn certified_genesis(chain: &Chain) -> CertifiedSnapshot {
    let ledger = chain.genesis_ledger();
    let genesis = ledger.tip().unwrap().unwrap().id();
    let suite = hux_crypto::suite::AlgoSuite::new(
        hux_crypto::suite::SigRole::QuorumCert,
        hux_crypto::suite::SuiteVersion::V1,
    );
    let votes: Vec<Vote> = chain.keys[..3]
        .iter()
        .map(|k| {
            Vote::sign(
                &k.vote_key(0),
                suite,
                common::NET,
                0,
                0,
                VotePhase::Commit,
                genesis,
                k.id,
            )
            .unwrap()
        })
        .collect();
    CertifiedSnapshot {
        snapshot: Snapshot::export(ledger.store()).unwrap(),
        commit: QuorumCertificate::from_votes(&votes).unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follower_opens_genesis_or_a_restored_tip_and_never_another_chain() {
    let chain = Chain::new(4, "devnet-s10-follower");
    let genesis = chain.genesis_ledger().tip().unwrap().unwrap();

    // 1. An empty ledger: given the chain's genesis, and followed from it.
    let follower = Follower::start(config(&chain), Ledger::open(MemoryStore::new(), params()))
        .await
        .unwrap();
    assert_eq!(follower.status().borrow().tip.id, genesis.id());
    let ledger = follower.stop().await.unwrap();
    assert_eq!(ledger.store().block(0).unwrap().unwrap().id(), genesis.id());

    // 2. Another chain's genesis: refused, by name, before any network.
    let stranger = Chain::new(4, "devnet-s10-stranger");
    let refused = Follower::start(config(&chain), stranger.genesis_ledger()).await;
    assert!(matches!(refused.err(), Some(FollowerFault::WrongGenesis)));

    // 3. Restored from a certified snapshot: no genesis block, a tip, followed from there.
    let mut store = MemoryStore::new();
    let header = certified_genesis(&chain)
        .restore(&chain.set, &mut store)
        .unwrap();
    let mut restored = Ledger::open(store, params());
    restored.set_authority(Arc::new(SetAuthority::new(chain.set.clone())));
    assert!(restored.store().block(0).unwrap().is_none());
    let follower = Follower::start(config(&chain), restored).await.unwrap();
    assert_eq!(follower.status().borrow().tip.id, header.id());
    assert_eq!(follower.status().borrow().state_root, header.state_root);
    follower.stop().await.unwrap();
}

/// D24: a catch-up asks one validator at a time and waits up to [`FollowTiming::request`] for
/// its answer. A validator that went away without closing its connection (killed, its QUIC
/// connection still open until the idle timeout) never answers, and the catch-up waits the
/// whole time. The follower's routes must not wait with it: here validator 0's node is
/// stood in for by one that files the validator's record, takes the follower's block request,
/// and never answers it. While that catch-up waits, the status and the metrics are served at
/// once, saying where the follower stood after its last catch-up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d24_a_follower_serves_its_reports_while_a_catch_up_waits() {
    let chain = Chain::new(4, "devnet-s11-silent");
    let genesis = chain.genesis_ledger().tip().unwrap().unwrap();

    // Validator 0's transport identity, on a node that answers no block request: it holds
    // each one unanswered, and says when the first comes.
    let keypair =
        Keypair::generate(SignatureSchemeId::Dilithium2, *chain.keys[0].transport_seed).unwrap();
    let mut silent = NodeConfig::new(common::NET, keypair, "127.0.0.1:0".parse().unwrap());
    silent.validators = Some(chain.set.clone());
    silent.topics = Vec::new();
    silent.heartbeat = Duration::from_millis(200);
    let silent = NetworkNode::start(silent).await.unwrap();
    let (silent_peer, silent_addr) = (silent.peer_id(), silent.listen_addr());
    assert_eq!(silent_peer, chain.keys[0].peer);
    let (silent, mut events) = silent.split();
    let (asked_tx, asked) = tokio::sync::oneshot::channel();
    let held = tokio::spawn(async move {
        let (mut asked_tx, mut unanswered) = (Some(asked_tx), Vec::new());
        while let Some(event) = events.recv().await {
            if let NodeEvent::BlockRequest { id, .. } = event {
                unanswered.push(id);
                if let Some(tx) = asked_tx.take() {
                    let _ = tx.send(());
                }
            }
        }
        unanswered.len()
    });
    let record = sign_validator_record(
        &chain.keys[0].tx_key(),
        &chain.keys[0].id,
        &ValidatorAddress {
            peer: silent_peer,
            address: silent_addr,
        },
        1,
        common::NET.as_str(),
    )
    .unwrap();

    // The follower, bootstrapped from it, waiting far longer for an answer than the test will.
    let mut config = config(&chain);
    config.bootstrap = vec![(silent_peer, silent_addr)];
    config.timing.request = Duration::from_secs(60);
    let follower = Follower::start(config, Ledger::open(MemoryStore::new(), params()))
        .await
        .unwrap();
    // Filed once the follower is there to take it; a record already held needs no second put.
    let filed = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match silent.put_record(record.clone()).await {
                Ok(()) => return,
                Err(NodeError::Invalid(why)) if why.contains("does not supersede") => return,
                Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
            }
        }
    });
    filed.await.expect("the record filed");
    tokio::time::timeout(Duration::from_secs(60), asked)
        .await
        .expect("the follower found the validator and asked it for blocks")
        .unwrap();

    // The catch-up now waits on an answer that will not come. The reports do not.
    let client = follower.client();
    let served = tokio::time::timeout(Duration::from_secs(2), async {
        (client.status(), client.metrics())
    })
    .await
    .expect("the reports served while the catch-up waits");
    let (status, metrics) = served;
    assert_eq!(status.validators_found, 1);
    assert_eq!(status.tip.id, genesis.id());
    let text = metrics.text;
    assert!(text.contains("hux_height 1\n"), "{text}");
    assert!(text.ends_with("# EOF\n"), "{text}");

    // The silent node gone, its connection closes and the waiting request fails: the follower
    // stops without waiting out the request's 60 s.
    silent.shutdown().await;
    assert!(held.await.unwrap() >= 1);
    follower.stop().await.unwrap();
}
