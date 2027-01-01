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
//! | a causal regression and a double-sign at one `(height, round, validator)` are two slots, both kept across a reopen (G7 · S2) | `a_regression_and_a_double_sign_are_kept_apart` |
//! | the valid value survives a reopen, and goes with its height (G7 D29) | `the_valid_value_lasts_as_long_as_its_height` |
//! | a store from before D29 is opened as it is (G7 D29) | `a_store_without_the_valid_table_gains_it` |
//! | a proof for another block is refused (G7 D29) | `a_valid_value_whose_proof_is_for_another_block_is_corrupt` |
//! | an invalid proposal is kept once per leader's slot, survives a reopen, and must be a `PrePrepare` for its header (D34) | `d34_an_invalid_proposal_is_kept_once_per_slot` |

mod common;

use common::{Chain, NET, TempDir, memory_ledger};
use hux_crypto::{
    context::Network,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_node::{ConsensusStore, ConsensusStoreError, InvalidProposal};
use hux_state::ledger::Proposal;
use hux_types::consensus::{
    Block, BlockId, CausalRegression, CommittedBlock, DoubleSign, Evidence, ProposalEnvelope,
    QuorumCertificate, StampFault, Vote, VotePhase,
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
fn the_valid_value_lasts_as_long_as_its_height() {
    let fixture = Fixture::new("valid");
    let decided = |height: u64| {
        let block = fixture.block_at(height);
        CommittedBlock {
            commit: Fixture::certificate(&fixture.chain, height, 0, VotePhase::Commit, block.id()),
            block,
        }
    };
    let three = fixture.block_at(3);
    let proof = |round| {
        let id = fixture.block_at(3).id();
        Fixture::certificate(&fixture.chain, 3, round, VotePhase::Prepare, id)
    };
    let (older, newer) = (proof(0), proof(2));
    let mut store = fixture.open();
    assert_eq!(store.valid(3).unwrap(), None);
    store.save_valid(&three, &older).unwrap();
    store.save_valid(&three, &newer).unwrap();
    drop(store);

    // The newer one, across a reopen, and only at its own height.
    let mut store = fixture.open();
    let kept = Some((three, newer));
    assert_eq!(store.valid(3).unwrap(), kept);
    assert_eq!(store.valid(4).unwrap(), None);
    // The tip below is written again when its certificate comes late: height 3 goes on.
    store.set_tip(&decided(2)).unwrap();
    assert_eq!(store.valid(3).unwrap(), kept);
    store.set_tip(&decided(3)).unwrap();
    assert_eq!(store.valid(3).unwrap(), None);
}

#[test]
fn a_store_without_the_valid_table_gains_it() {
    let fixture = Fixture::new("valid-table");
    let decided = CommittedBlock {
        commit: Fixture::certificate(&fixture.chain, 1, 0, VotePhase::Commit, fixture.block.id()),
        block: fixture.block.clone(),
    };
    fixture.open().set_tip(&decided).unwrap();
    {
        // As a build from before D29 left it.
        let db = redb::Database::open(fixture.path()).unwrap();
        let txn = db.begin_write().unwrap();
        assert!(txn.delete_table(hux_node::store::tables::VALID).unwrap());
        txn.commit().unwrap();
    }
    let mut store = fixture.open();
    assert_eq!(store.tip().unwrap(), Some(decided));
    assert_eq!(store.valid(2).unwrap(), None);
    let two = fixture.block_at(2);
    let proof = Fixture::certificate(&fixture.chain, 2, 0, VotePhase::Prepare, two.id());
    store.save_valid(&two, &proof).unwrap();
    assert_eq!(store.valid(2).unwrap(), Some((two, proof)));
}

#[test]
fn a_valid_value_whose_proof_is_for_another_block_is_corrupt() {
    let fixture = Fixture::new("valid-proof");
    let (two, three) = (fixture.block_at(2), fixture.block_at(3));
    let proof = Fixture::certificate(&fixture.chain, 3, 0, VotePhase::Prepare, three.id());
    let mut store = fixture.open();
    store.save_valid(&two, &proof).unwrap();
    assert!(matches!(
        store.valid(2),
        Err(ConsensusStoreError::Corrupt(_))
    ));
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

#[test]
fn a_regression_and_a_double_sign_are_kept_apart() {
    let fixture = Fixture::new("regression");
    // The fixture block repeats genesis's stamp, so validator 0's proposal of it regresses.
    let genesis = memory_ledger()
        .init_genesis(&fixture.chain.genesis)
        .unwrap();
    let pre_prepare = fixture.envelope(&fixture.block, 1).pre_prepare().clone();
    let regression = CausalRegression::new(
        pre_prepare.clone(),
        fixture.block.header.clone(),
        genesis.clone(),
    )
    .unwrap();
    assert_eq!(
        regression.fault(),
        StampFault::NotNext {
            expected: genesis.causal_stamp.vclock[&0] + 1,
            actual: Some(genesis.causal_stamp.vclock[&0]),
        }
    );
    let regression = Evidence::CausalRegression(Box::new(regression));
    // And at the same height and round, validator 0 equivocates with a second PrePrepare.
    let mut other = fixture.block.clone();
    other.header.timestamp += 1;
    let double = Evidence::DoubleSign(
        DoubleSign::new(
            pre_prepare,
            fixture.envelope(&other, 1).pre_prepare().clone(),
        )
        .unwrap(),
    );
    let mut store = fixture.open();
    assert!(store.save_evidence(&double).unwrap());
    assert!(
        store.save_evidence(&regression).unwrap(),
        "a regression is its own slot, not the PrePrepare double-sign's"
    );
    assert!(!store.save_evidence(&regression).unwrap(), "once per slot");
    drop(store);
    // In slot order: the double-sign's phase code sorts below the regression's tag.
    assert_eq!(fixture.open().evidence().unwrap(), vec![double, regression]);
}

#[test]
fn d34_an_invalid_proposal_is_kept_once_per_slot() {
    let fixture = Fixture::new("invalid");
    let record = |block: &Block, round: u32, reason: &str| InvalidProposal {
        pre_prepare: fixture.envelope(block, round).pre_prepare().clone(),
        header: block.header.clone(),
        reason: reason.into(),
    };
    let (first, second) = (fixture.block_at(5), fixture.block_at(6));
    let kept = [
        record(&first, 2, "the ledger: a bad root"),
        record(&second, 0, "no parent"),
    ];
    let mut store = fixture.open();
    // Saved out of slot order; read back in it.
    assert!(store.save_invalid_proposal(&kept[1]).unwrap());
    assert!(store.save_invalid_proposal(&kept[0]).unwrap());
    // Another block in a kept slot is not kept: the first record per slot stays.
    let mut other = fixture.block_at(5);
    other.header.timestamp += 1;
    assert!(
        !store
            .save_invalid_proposal(&record(&other, 2, "another"))
            .unwrap()
    );
    // A vote that is not a PrePrepare, or not for the header, is not a record.
    let mut prevote = kept[0].clone();
    prevote.pre_prepare.phase = VotePhase::Prepare;
    let mut elsewhere = kept[0].clone();
    elsewhere.header = second.header.clone();
    for wrong in [prevote, elsewhere] {
        assert!(matches!(
            store.save_invalid_proposal(&wrong),
            Err(ConsensusStoreError::Corrupt(_))
        ));
    }
    // A decision does not settle a record: it is kept past its height, as evidence is.
    store
        .set_tip(&CommittedBlock {
            block: fixture.block_at(9),
            commit: Fixture::certificate(&fixture.chain, 9, 0, VotePhase::Commit, BlockId([9; 32])),
        })
        .unwrap();
    drop(store);
    let store = fixture.open();
    // In slot order: (5, 2), then (6, 0).
    assert_eq!(store.invalid_proposals().unwrap(), kept.to_vec());
}
