//! **G7 · S10** — a follower opening its ledger ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md)
//! D21): what [`Follower::start`] accepts to follow, in process. The follower on the network,
//! finding the validators and following them, is G7-T2 and G7-T3 in `devnet.rs`.
//!
//! | What must hold | Test |
//! |---|---|
//! | an empty ledger is given the chain's genesis; a ledger holding another chain's genesis is refused, by name, before the network starts; a ledger restored from a certified snapshot, with no genesis block, is followed from its tip | `a_follower_opens_genesis_or_a_restored_tip_and_never_another_chain` |

mod common;

use std::{sync::Arc, time::Duration};

use common::{Chain, params};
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
