//! **G6 · S7** — the consensus store ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D13, D26), on disk.
//!
//! | What | Test |
//! |---|---|
//! | a store belongs to one network and one chain spec | `a_store_is_bound_to_its_network_and_chain` |
//! | a file of another format is refused | `a_file_of_another_format_is_refused` |
//! | the last decision survives a reopen | `the_tip_survives_a_reopen` |
//! | a decision drops own blocks and proposals at or below its height | `a_decision_drops_what_it_settles` |
//! | own proposals come back by height, in round order | `proposals_come_back_in_round_order` |
//! | evidence is kept once per slot | `evidence_is_kept_once_per_slot` |

mod common;

use common::{Chain, NET, TempDir, memory_ledger};
use hux_crypto::{
    context::Network,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_node::{ConsensusStore, ConsensusStoreError};
use hux_state::ledger::Proposal;
use hux_types::consensus::{
    Block, BlockId, CommittedBlock, DoubleSign, Evidence, ProposalEnvelope, QuorumCertificate,
    Vote, VotePhase,
};

fn qc_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

/// The fixture: a chain, a block built on its genesis, and a certificate for that genesis.
struct Fixture {
    chain: Chain,
    block: Block,
    dir: TempDir,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        let chain = Chain::new(4, &format!("devnet-s7-{name}"));
        let mut ledger = memory_ledger();
        let genesis = ledger.init_genesis(&chain.genesis).unwrap();
        let parent = Self::certificate(&chain, 0, 0, VotePhase::Commit, genesis.id());
        let block = ledger
            .propose(
                Vec::new(),
                Proposal {
                    qc: parent,
                    proposer: chain.keys[0].id,
                    causal_stamp: genesis.causal_stamp.clone(),
                    timestamp: genesis.timestamp,
                },
            )
            .unwrap();
        Fixture {
            chain,
            block,
            dir: TempDir::new(name),
        }
    }

    /// A certificate by the first three validators.
    fn certificate(
        chain: &Chain,
        height: u64,
        round: u32,
        phase: VotePhase,
        block: BlockId,
    ) -> QuorumCertificate {
        let votes: Vec<Vote> = chain.keys[..3]
            .iter()
            .map(|k| {
                Vote::sign(
                    &k.vote_key(0),
                    qc_suite(),
                    NET,
                    height,
                    round,
                    phase,
                    block,
                    k.id,
                )
                .unwrap()
            })
            .collect();
        QuorumCertificate::from_votes(&votes).unwrap()
    }

    fn open(&self) -> ConsensusStore {
        ConsensusStore::open(self.path(), NET, self.chain.set.spec_id()).unwrap()
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("consensus.redb")
    }

    /// The fixture block, moved to `height` (its id moves with it).
    fn block_at(&self, height: u64) -> Block {
        let mut block = self.block.clone();
        block.header.height = height;
        block
    }

    /// Validator 0's proposal of `block` in `round`.
    fn envelope(&self, block: &Block, round: u32) -> ProposalEnvelope {
        let k = &self.chain.keys[0];
        let vote = Vote::sign(
            &k.vote_key(0),
            qc_suite(),
            NET,
            block.header.height,
            round,
            VotePhase::PrePrepare,
            block.id(),
            k.id,
        )
        .unwrap();
        ProposalEnvelope::new(vote, None, None, block.header.clone()).unwrap()
    }
}

#[test]
fn a_store_is_bound_to_its_network_and_chain() {
    let fixture = Fixture::new("bound");
    drop(fixture.open());
    assert!(matches!(
        ConsensusStore::open(
            fixture.path(),
            Network::Mainnet,
            fixture.chain.set.spec_id()
        ),
        Err(ConsensusStoreError::WrongStore(_))
    ));
    assert!(matches!(
        ConsensusStore::open(fixture.path(), NET, [0x77; 32]),
        Err(ConsensusStoreError::WrongStore(_))
    ));
    drop(fixture.open());
}

#[test]
fn a_file_of_another_format_is_refused() {
    let fixture = Fixture::new("format");
    {
        let db = redb::Database::create(fixture.path()).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(hux_node::store::tables::META)
            .unwrap()
            .insert("format", b"huxplex-consensus/0".as_slice())
            .unwrap();
        txn.commit().unwrap();
    }
    assert!(matches!(
        ConsensusStore::open(fixture.path(), NET, fixture.chain.set.spec_id()),
        Err(ConsensusStoreError::Corrupt(_))
    ));
}

#[test]
fn the_tip_survives_a_reopen() {
    let fixture = Fixture::new("tip");
    let decided = CommittedBlock {
        commit: Fixture::certificate(&fixture.chain, 1, 2, VotePhase::Commit, fixture.block.id()),
        block: fixture.block.clone(),
    };
    {
        let mut store = fixture.open();
        assert_eq!(store.tip().unwrap(), None);
        store.set_tip(&decided).unwrap();
    }
    assert_eq!(fixture.open().tip().unwrap(), Some(decided));
}

#[test]
fn a_decision_drops_what_it_settles() {
    let fixture = Fixture::new("prune");
    let (three, four) = (fixture.block_at(3), fixture.block_at(4));
    // Signing is hedged: each envelope is made once and compared with itself as kept.
    let (at_three, at_four) = (fixture.envelope(&three, 1), fixture.envelope(&four, 1));
    let mut store = fixture.open();
    for (block, envelope) in [(&three, &at_three), (&four, &at_four)] {
        store.save_block(block).unwrap();
        store.save_proposal(envelope).unwrap();
    }
    assert_eq!(store.proposals(3).unwrap(), vec![at_three]);
    store
        .set_tip(&CommittedBlock {
            commit: Fixture::certificate(&fixture.chain, 3, 1, VotePhase::Commit, three.id()),
            block: three.clone(),
        })
        .unwrap();
    drop(store);
    let store = fixture.open();
    assert_eq!(store.own_block(3, three.id()).unwrap(), None);
    assert!(store.proposals(3).unwrap().is_empty());
    assert_eq!(store.own_block(4, four.id()).unwrap(), Some(four.clone()));
    assert_eq!(store.proposals(4).unwrap(), vec![at_four]);
}

#[test]
fn proposals_come_back_in_round_order() {
    let fixture = Fixture::new("rounds");
    let block = fixture.block_at(5);
    let mut store = fixture.open();
    let envelopes: Vec<ProposalEnvelope> = [4, 0, 2]
        .iter()
        .map(|&r| fixture.envelope(&block, r))
        .collect();
    for envelope in &envelopes {
        store.save_proposal(envelope).unwrap();
    }
    drop(store);
    let rounds: Vec<u32> = fixture
        .open()
        .proposals(5)
        .unwrap()
        .iter()
        .map(|e| e.pre_prepare().round)
        .collect();
    assert_eq!(rounds, vec![0, 2, 4]);
}

#[test]
fn evidence_is_kept_once_per_slot() {
    let fixture = Fixture::new("evidence");
    let k = &fixture.chain.keys[1];
    let vote = |block: BlockId| {
        Vote::sign(
            &k.vote_key(0),
            qc_suite(),
            NET,
            7,
            1,
            VotePhase::Prepare,
            block,
            k.id,
        )
        .unwrap()
    };
    let evidence = Evidence::DoubleSign(
        DoubleSign::new(vote(BlockId([1; 32])), vote(BlockId([2; 32]))).unwrap(),
    );
    let mut store = fixture.open();
    assert!(store.save_evidence(&evidence).unwrap());
    // Another pair for the same slot is not kept: one per slot, as the core reports.
    let other = Evidence::DoubleSign(
        DoubleSign::new(vote(BlockId([1; 32])), vote(BlockId([3; 32]))).unwrap(),
    );
    assert!(!store.save_evidence(&other).unwrap());
    drop(store);
    assert_eq!(fixture.open().evidence().unwrap(), vec![evidence]);
}
