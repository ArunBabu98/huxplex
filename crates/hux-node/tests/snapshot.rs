//! **G7 · S10** — a certified snapshot ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md)
//! D21): G3's snapshot of a ledger and the `Commit` certificate of its block, restored only once
//! the certificate verifies against the chain's validator set.
//!
//! | What must hold | Test |
//! |---|---|
//! | a certified snapshot has one encoding, and restores into an empty store the state of its block: the same tip, roots and sizes | `a_certified_snapshot_restores_the_state_of_its_block` |
//! | refused, by name, and nothing written: a certificate short of a quorum, of another phase, of another block or height; another chain's snapshot, even under a set of the same keys, whose votes would verify; a store that holds anything; another format version, or bytes past the encoding | `what_a_certified_snapshot_may_not_be` |
//!
//! | freeze: the committed certified snapshot of a one-coin genesis under the kept chain's validators still decodes, verifies against that chain's set, is a fresh export of its genesis state, and re-encodes byte for byte | `golden_v1_certified_snapshot` |
//!
//! The process test, a follower restored from a running validator's `GET /snapshot`, is G7-T3
//! in `devnet.rs`.

mod common;

use common::{Chain, NET};
use hux_crypto::suite::{AlgoSuite, SigRole, SuiteVersion};
use hux_node::snapshot::{CertifiedSnapshot, SnapshotError};
use hux_state::{
    snapshot::{RestoreError, Snapshot},
    store::{StateStore, memory::MemoryStore},
};
use hux_types::consensus::ChainSpec;
use hux_types::{
    codec::{Codec, CodecError},
    consensus::{BlockId, QuorumCertificate, Vote, VotePhase},
};

fn qc_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

/// A certificate of `phase` for `block` at `height`, by the first `signers` of `chain`'s
/// validators.
fn certificate(
    chain: &Chain,
    signers: usize,
    height: u64,
    phase: VotePhase,
    block: BlockId,
) -> QuorumCertificate {
    let votes: Vec<Vote> = chain.keys[..signers]
        .iter()
        .map(|k| {
            Vote::sign(
                &k.vote_key(0),
                qc_suite(),
                NET,
                height,
                0,
                phase,
                block,
                k.id,
            )
            .unwrap()
        })
        .collect();
    QuorumCertificate::from_votes(&votes).unwrap()
}

/// A chain of four, its genesis ledger, and a certified snapshot of that genesis by three: a
/// quorum.
fn fixture(name: &str) -> (Chain, MemoryStore, CertifiedSnapshot) {
    let chain = Chain::new(4, &format!("devnet-s10-{name}"));
    let ledger = chain.genesis_ledger();
    let genesis = ledger.tip().unwrap().unwrap();
    let snapshot = CertifiedSnapshot {
        snapshot: Snapshot::export(ledger.store()).unwrap(),
        commit: certificate(&chain, 3, 0, VotePhase::Commit, genesis.id()),
    };
    (chain, ledger.into_store(), snapshot)
}

#[test]
fn a_certified_snapshot_restores_the_state_of_its_block() {
    let (chain, original, snapshot) = fixture("restore");
    let bytes = snapshot.encode();
    let decoded = CertifiedSnapshot::decode(&bytes).unwrap();
    assert_eq!(decoded, snapshot);
    assert_eq!(decoded.encode(), bytes, "one encoding");

    let mut store = MemoryStore::new();
    let header = decoded.restore(&chain.set, &mut store).unwrap();
    assert_eq!(Some(header.clone()), original.tip().unwrap());
    assert_eq!(store.tip().unwrap(), Some(header));
    assert_eq!(store.roots().unwrap(), original.roots().unwrap());
    let (ours, theirs) = (store.sizes().unwrap(), original.sizes().unwrap());
    assert_eq!(
        (ours.resources, ours.spent),
        (theirs.resources, theirs.spent)
    );
    // History below is not restored: the snapshot's block itself is not held.
    assert!(store.block(0).unwrap().is_none());
}

#[test]
fn what_a_certified_snapshot_may_not_be() {
    let (chain, original, snapshot) = fixture("refusals");
    let genesis = snapshot.header().id();
    let with = |commit: QuorumCertificate| CertifiedSnapshot {
        snapshot: snapshot.snapshot.clone(),
        commit,
    };
    // Each refused into an empty store, which stays empty.
    let refused = |candidate: &CertifiedSnapshot, set: &hux_consensus::ValidatorSet| {
        let mut store = MemoryStore::new();
        let error = candidate.restore(set, &mut store).expect_err("refused");
        assert!(store.tip().unwrap().is_none(), "nothing written: {error}");
        error
    };

    // Two of four: short of a quorum.
    let short = with(certificate(&chain, 2, 0, VotePhase::Commit, genesis));
    assert!(matches!(
        refused(&short, &chain.set),
        SnapshotError::Certificate(_)
    ));
    // A quorum of `Prepare` votes: the block was not committed by them.
    let prepared = with(certificate(&chain, 3, 0, VotePhase::Prepare, genesis));
    assert!(matches!(
        refused(&prepared, &chain.set),
        SnapshotError::Certificate(_)
    ));
    // A quorum's commit of another block.
    let other = BlockId([7; 32]);
    let elsewhere = with(certificate(&chain, 3, 0, VotePhase::Commit, other));
    match refused(&elsewhere, &chain.set) {
        SnapshotError::NotItsBlock { certified, height } => {
            assert_eq!((certified, height), (other, 0));
        }
        e => panic!("{e}"),
    }
    // This block's id, but committed at another height.
    let later = with(certificate(&chain, 3, 1, VotePhase::Commit, genesis));
    assert!(matches!(
        refused(&later, &chain.set),
        SnapshotError::NotItsBlock { height: 1, .. }
    ));
    // Another chain, whose validators hold the same keys (the fixture's identities): their
    // votes verify, since a vote does not sign the chain spec, but the state commits this
    // chain's spec, not theirs.
    let stranger = Chain::new(4, "devnet-s10-stranger");
    assert_ne!(stranger.set.spec_id(), chain.set.spec_id());
    assert!(
        hux_consensus::verify_qc(&stranger.set, snapshot.commit.clone(), VotePhase::Commit).is_ok()
    );
    assert!(matches!(
        refused(&snapshot, &stranger.set),
        SnapshotError::OtherChain
    ));

    // A store that holds anything is never overwritten.
    let mut held = original;
    let tip = held.tip().unwrap();
    assert!(matches!(
        snapshot.restore(&chain.set, &mut held),
        Err(SnapshotError::Restore(RestoreError::NotEmpty))
    ));
    assert_eq!(held.tip().unwrap(), tip);

    // Another format version; bytes past the encoding.
    let mut bytes = snapshot.encode();
    assert_eq!(bytes[0], 1, "the version leads");
    bytes[0] = 2;
    match CertifiedSnapshot::decode(&bytes) {
        Err(CodecError::Malformed(why)) => assert!(why.contains("format version 2"), "{why}"),
        other => panic!("{other:?}"),
    }
    let mut longer = snapshot.encode();
    longer.push(0);
    assert!(CertifiedSnapshot::decode(&longer).is_err());
}

/// The replay's kept chain spec (`engine.rs`): the same validators and genesis every run, where
/// a spec made at run time differs each time (its registrations are signed with randomised
/// SLH-DSA).
fn kept() -> Chain {
    let text = include_str!("golden/node_replay_spec_v1.hex");
    let bytes = hex::decode(text.split_whitespace().collect::<String>()).unwrap();
    Chain::from_spec(ChainSpec::decode(&bytes).unwrap())
}

/// The kept chain's validators over a genesis of one coin, so the vector stays small: the
/// chain-spec marker and that coin are its whole state.
fn small_genesis(chain: &Chain) -> hux_state::ledger::Ledger<MemoryStore> {
    let mut genesis = chain.genesis.clone();
    genesis.allocations.truncate(1);
    let mut ledger = common::memory_ledger();
    ledger.set_authority(std::sync::Arc::new(hux_node::authority::SetAuthority::new(
        chain.set.clone(),
    )));
    ledger.init_genesis(&genesis).unwrap();
    ledger
}

/// The certified snapshot of that genesis, by the kept chain's first three validators.
fn kept_snapshot(chain: &Chain) -> CertifiedSnapshot {
    let ledger = small_genesis(chain);
    let genesis = ledger.tip().unwrap().unwrap();
    CertifiedSnapshot {
        snapshot: Snapshot::export(ledger.store()).unwrap(),
        commit: certificate(chain, 3, 0, VotePhase::Commit, genesis.id()),
    }
}

#[test]
fn golden_v1_certified_snapshot() {
    // Cut once at G7 · S10 (D21), from `kept_snapshot`: the certificate's ML-DSA signatures are
    // hedged, so a new cut would differ in them, and these bytes are the freeze. If this fails,
    // the format of `GET /snapshot` and of the file `hux-node restore` reads changed: a
    // breaking change, not a refactor.
    let text = include_str!("golden/certified_snapshot_v1.hex");
    let bytes = hex::decode(text.split_whitespace().collect::<String>()).unwrap();
    let golden = CertifiedSnapshot::decode(&bytes).unwrap();
    let chain = kept();
    let genesis = small_genesis(&chain).tip().unwrap().unwrap();
    assert_eq!(golden.verify(&chain.set).unwrap(), genesis.id());
    assert_eq!(
        golden.snapshot.resources().len(),
        2,
        "the marker and one coin"
    );
    // The state is the genesis's, exported afresh; the certificate's signatures were cut once.
    assert_eq!(golden.snapshot, kept_snapshot(&chain).snapshot);
    assert_eq!(golden.encode(), bytes);
    assert_eq!(bytes[0], 1, "the format version leads");
}
