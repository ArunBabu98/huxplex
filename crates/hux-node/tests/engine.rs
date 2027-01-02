//! **G6 · S7** — the engine ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D13, D14, D20, D26), deterministically: real cores, keys, signers, verification and ledgers,
//! over an in-process bus on virtual time (`common::Harness`).
//!
//! | What | Test |
//! |---|---|
//! | one validator produces and finalizes blocks alone, with transactions | `g6_s7_a_validator_alone_produces_and_finalizes_blocks` |
//! | four validators agree on every height; every transaction included once | `four_validators_agree_on_every_height` |
//! | block 1 carries the genesis certificate: a quorum of `Commit`s for genesis at height 0 | `block_1_carries_the_genesis_certificate` |
//! | a validator restarted on its stores resumes at its tip and catches up | `a_restarted_validator_resumes_at_its_tip` |
//! | messages for the next height, arriving between heights, are held and replayed into it | `messages_for_the_next_height_wait_for_it` |
//! | a decision kept above the ledger's tip (a crash between the writes) is applied at start | `a_decision_kept_above_the_ledger_is_applied_at_start` |
//! | a proposer restarted after proposing re-broadcasts the same proposal | `a_restarted_proposer_rebroadcasts_the_same_proposal` |
//! | a block the ledger refuses gets a `nil` prevote at once; one whose only copy has a short parent certificate gets it when the propose timeout fires (G7 D31) | `a_block_the_ledger_refuses_gets_a_nil_prevote`, `a_short_parent_certificate_gets_a_nil_prevote` |
//! | a body that is not the header's costs the peer and is not judged | `a_body_that_is_not_the_headers_costs_the_peer` |
//! | a copy damaged where the block's id does not reach costs the peer, gives no verdict and no record, and the other sources are asked at once, that peer never again (G7 D31) | `d31_a_damaged_copy_costs_its_sender_and_is_asked_of_another` |
//! | four engines: a leader that hands one validator a damaged copy, lets the others lock and falls silent does not halt the chain (G7 D31) | `d31_a_leader_cannot_halt_the_chain_with_a_damaged_copy` |
//! | a body is asked of its relay, its builder and its voters at once, and again only once the last fetch ended or outlived its bound (D39) | `d39_a_body_is_fetched_from_its_voters_too_and_once_at_a_time` |
//! | a gossiped transaction is forwarded only when admitted; junk and bad signatures cost its author, nothing else costs anyone (G7 D23) | `d23_a_gossiped_transaction_is_forwarded_only_when_admitted` |
//! | a re-broadcast re-sends own messages of the current round and own precommits for a block of earlier rounds, with own `Commit` votes at the tip; no earlier proposal, prevote or `nil` precommit (G7 D22) | `d22_a_rebroadcast_resends_the_current_round_and_precommits_for_a_block` |
//! | a consensus message is forwarded when new, a copy only when its signer re-sends it, nothing refused (D40) | `d40_a_copy_is_forwarded_only_when_its_signer_sends_it` |
//! | a vote the keeper dropped as stale is counted when its voter sends it again (D38) | `d38_a_vote_dropped_as_stale_is_counted_when_it_comes_again` |
//! | a vote the keeper let go for its voter's higher round is counted when it comes again (D41) | `d41_a_vote_replaced_by_a_higher_round_is_counted_when_it_comes_again` |
//! | a block judged invalid is recorded with the leader's `PrePrepare`, its header and why; a valid one is not (D34) | `d34_an_invalid_proposal_is_recorded_with_why` |
//! | signed messages of `f + 1` validators above the node's height ask for a catch-up, one at a time | `a_node_behind_asks_to_catch_up` |
//! | forged messages above the window, in every validator's name, ask for none and cost their author; nor does one validator signing any number of heights; a second one does (G7 D30) | `d30_neither_forged_messages_nor_one_validator_start_a_catch_up` |
//! | a double vote is kept and published as evidence, once | `a_double_vote_is_kept_and_published_as_evidence` |
//! | a refused message costs its gossip author, by what was wrong; a repeat costs nothing | `refusals_cost_the_author_not_the_relay` |
//! | a valid block gets a prevote for it, and its parent certificate is adopted | `a_valid_block_gets_a_prevote_for_it` |
//! | D20's replay: 64 heights over real ledgers, pinned by `state_root` and tip `BlockId` | `d20_a_64_height_chain_over_real_ledgers_is_pinned` |
//!
//! **G7 · S4** — slashing ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D3, D4;
//! ADR-0027 §3), on chains bonded at genesis (`Chain::bonded`):
//!
//! | What | Test |
//! |---|---|
//! | the engine's authority is its validator set: the chain it names, its members, evidence verified under their keys | `the_set_authority_names_the_chain_and_verifies_evidence_under_the_set` |
//! | evidence against one validator is kept and passed on up to a cap, found and received together, across a restart (G7 D32) | `d32_evidence_against_one_validator_is_kept_and_forwarded_up_to_a_cap` |
//! | a proposal for a round not reached costs no fetch, no execution and no record, and only kept proposals are remembered (G7 D32) | `d32_proposals_for_rounds_not_reached_cost_no_body` |
//! | **G7-E2**, deterministically: a double vote becomes a slash at once; it is gossiped, committed once, burns the offender's bond on every ledger and no honest one; later evidence against it is kept but slashes nothing; every meter reports the one slash, at its height and in `hux_slashes_total` (G7 · S9) | `g7_e2_a_double_vote_on_a_bonded_chain_burns_the_bond_once` |
//! | on an unbonded chain evidence is kept and published as before, and nothing slashed | `evidence_on_an_unbonded_chain_slashes_nothing` |
//! | **G7-E3**: a block the ledger refuses for its causal stamp becomes evidence against its proposer, from the `PrePrepare`, its header and the tip's header, and a slash of its bond | `g7_e3_a_causal_regression_is_convicted_from_headers_and_slashed` |
//! | evidence received by gossip is slashed by a node that saw neither vote, once | `received_evidence_is_slashed_by_a_node_that_never_saw_the_offence` |
//! | evidence kept before a restart is slashed again on opening | `evidence_kept_before_a_restart_is_slashed_on_opening` |
//! | a block refused for anything else convicts no one | `a_block_refused_for_another_reason_convicts_no_one` |
//!
//! **G7 · S5**: parameters in state, changed by a quorum of validators
//! ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D6; ADR-0027 §4), on chains
//! keeping them from genesis (`Chain::governed`):
//!
//! | What | Test |
//! |---|---|
//! | a quorum signer's key is the `Transaction` key its registration binds; the state's quorum is consensus's | `the_set_authority_gives_each_validator_its_registered_transaction_key` |
//! | **G7-E4** through consensus: a change submitted to one node is committed by all, with a payment the new price would refuse beside it; from the next block every node judges under the new price, and refuses that payment; every meter reports the one change, at its height and in `hux_parameter_changes_total` (G7 · S9) | `g7_e4_a_parameter_change_is_committed_everywhere_and_binds_the_next_block` |
//!
//! **G7 · S7**: the signer in a process of its own, which may not answer
//! ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D18):
//!
//! | What | Test |
//! |---|---|
//! | a signer that stops answering between heights costs the validator its votes, never the engine: the next height waits, its core cleared, retried every `SIGNER_RETRY`; answered again, the chain goes on | `g7_s7_an_unreachable_signer_costs_votes_not_the_engine` |
//! | a signer lost mid-height, the height already started: the proposal and votes it does not answer are asked for again every `SIGNER_RETRY` while the round lasts, each counted; no round can time out without them, and the engine never faults; answering again, the height is decided within two retries | `g7_s7_a_signer_lost_mid_height_costs_its_votes_not_the_engine` |
//! | a signer down at a validator's first start: the genesis vote (block 1 carries its certificate) and the first height wait for it, asked for again; once it answers, the chain begins | `g7_s7_a_signer_down_at_the_first_start_is_waited_for` |
//! | a signer for another validator stops the engine | `a_signer_for_another_validator_stops_the_engine` |

mod common;

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use common::{Chain, Damage, Harness, NET, TempDir, agree, memory_ledger, params, payment};
use hux_consensus::{EVIDENCE_CAP, verify_qc};
use hux_crypto::suite::{AlgoSuite, SigRole, SuiteVersion};
use hux_network::{node::Propagation, peer::PeerId, peers::Offence};
use hux_node::{ConsensusStore, Effect, Engine, Now, Refusal, authority::SetAuthority};
use hux_state::{
    authority::{Authority, quorum},
    builder,
    ledger::{Ledger, Proposal},
    params::Parameters,
    stf::{InvalidTx, StfError},
    store::{StateStore, redb::RedbStore},
};
use hux_types::{
    codec::Codec,
    consensus::{
        Block, BlockId, BlockRequest, BlockResponse, ChainSpec, CommittedBlock, ConsensusMessage,
        DoubleSign, Evidence, LogicProof, ProposalEnvelope, QuorumCertificate, Transaction, TxId,
        ValidatorId, Vote, VotePhase,
    },
};

fn qc_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

/// Every transaction id in the validator's chain up to its tip.
fn included<S: StateStore>(engine: &Engine<S, hux_signer::LocalSigner>) -> Vec<TxId> {
    (1..=engine.tip().height)
        .flat_map(|h| engine.ledger().store().block(h).unwrap().unwrap().body)
        .map(|tx| tx.id())
        .collect()
}

#[test]
fn g6_s7_a_validator_alone_produces_and_finalizes_blocks() {
    let chain = Arc::new(Chain::new(1, "devnet-s7-alone"));
    let mut harness = Harness::memory(chain);
    let payments: Vec<_> = (0..3).map(payment).collect();
    for tx in &payments {
        harness.submit(0, tx);
    }
    harness.run_to(10);
    let engine = harness.engine(0);
    assert!(engine.status().certified);
    let ids: Vec<TxId> = payments.iter().map(|tx| tx.id()).collect();
    assert_eq!(
        included(engine),
        ids,
        "every payment included once, in order"
    );
    assert!(engine.mempool().is_empty());
}

#[test]
fn four_validators_agree_on_every_height() {
    let chain = Arc::new(Chain::new(4, "devnet-s7-four"));
    let mut harness = Harness::memory(chain);
    let mut submitted = BTreeSet::new();
    for height in 1..=30u64 {
        // Each payment enters at one validator and reaches the others by gossip.
        let tx = payment(height);
        submitted.insert(tx.id());
        harness.submit(height as usize % 4, &tx);
        harness.run_to(height);
    }
    harness.run_to(32);
    assert!(agree(&harness, 32), "the validators' chains differ");
    for engine in harness.engines.iter().flatten() {
        let ids = included(engine);
        let unique: BTreeSet<TxId> = ids.iter().copied().collect();
        assert_eq!(unique.len(), ids.len(), "a transaction included twice");
        assert_eq!(unique, submitted, "a payment was lost");
        assert!(engine.mempool().is_empty());
        assert_eq!(engine.status().unsigned, 0);
    }
    // Each block's parent certificate is a quorum's Commit for its parent.
    let engine = harness.engine(0);
    let set = harness.chain.set.clone();
    for h in 1..=32 {
        let block = engine.ledger().store().block(h).unwrap().unwrap();
        let parent = engine.ledger().store().block(h - 1).unwrap().unwrap();
        let qc = verify_qc(&set, block.qc.clone().unwrap(), VotePhase::Commit).unwrap();
        assert_eq!((qc.block_id(), qc.qc().height), (parent.id(), h - 1));
    }
}

#[test]
fn block_1_carries_the_genesis_certificate() {
    let chain = Arc::new(Chain::new(4, "devnet-s7-genesis"));
    let mut harness = Harness::memory(chain);
    harness.run_to(1);
    let store = harness.engine(2).ledger().store();
    let genesis = store.block(0).unwrap().unwrap();
    let qc = store.block(1).unwrap().unwrap().qc.unwrap();
    assert_eq!(
        (qc.height, qc.round, qc.phase, qc.block_id),
        (0, 0, VotePhase::Commit, genesis.id())
    );
    assert!(qc.signers().len() >= harness.chain.set.quorum());
    verify_qc(&harness.chain.set, qc, VotePhase::Commit).unwrap();
}

/// Validators on disk: redb ledgers, consensus stores and signers in each one's directory.
fn disk(chain: Arc<Chain>) -> Harness<RedbStore> {
    let n = chain.n();
    let mut harness: Harness<RedbStore> = Harness::empty(chain, n);
    for i in 0..n {
        reopen(&mut harness, i);
    }
    harness
}

/// Opens validator `i` from the files in its directory, as a restarted process would.
fn reopen(harness: &mut Harness<RedbStore>, i: usize) {
    let dir = harness.dir(i).to_path_buf();
    let ledger = Ledger::open(
        RedbStore::open(dir.join("ledger.redb")).unwrap(),
        common::params(),
    );
    let store =
        ConsensusStore::open(dir.join("consensus.redb"), NET, harness.chain.set.spec_id()).unwrap();
    let signer = harness.chain.signer(i, &dir);
    harness.open(i, ledger, signer, store);
}

#[test]
fn a_restarted_validator_resumes_at_its_tip() {
    let chain = Arc::new(Chain::new(4, "devnet-s7-restart"));
    let mut harness = disk(chain);
    harness.run_to(10);
    let tip = harness.engine(3).tip();
    drop(harness.stop(3));
    // Three of four are a quorum: the chain goes on without validator 3, through its rounds as
    // leader by timeout.
    harness.run_to(20);
    reopen(&mut harness, 3);
    assert_eq!(
        harness.engine(3).tip(),
        tip,
        "resumed at the tip it stopped at"
    );
    harness.run_to(25);
    assert!(agree(&harness, 25));
}

#[test]
fn a_decision_kept_above_the_ledger_is_applied_at_start() {
    let chain = Arc::new(Chain::new(4, "devnet-s7-recover"));
    let mut harness = disk(chain);
    harness.run_to(5);
    drop(harness.stop(0));
    harness.run_to(8);
    // The crash between the two writes: the decision of height 6 is in validator 0's consensus
    // store, and its ledger still ends at 5.
    let BlockResponse::Committed(batch) = harness
        .engine(1)
        .answer(&BlockRequest::GetCommitted { from: 6, max: 1 })
    else {
        panic!("a batch")
    };
    let decided: CommittedBlock = batch.into_iter().next().unwrap();
    {
        let mut store = ConsensusStore::open(
            harness.dir(0).join("consensus.redb"),
            NET,
            harness.chain.set.spec_id(),
        )
        .unwrap();
        store.set_tip(&decided).unwrap();
    }
    reopen(&mut harness, 0);
    assert_eq!(
        harness.engine(0).tip().height,
        6,
        "the kept decision was applied at start"
    );
    assert_eq!(harness.engine(0).tip().id, decided.block.id());
    assert!(harness.engine(0).status().certified);
    harness.run_to(12);
    assert!(agree(&harness, 12));
}

/// The proposal at `height` in what validator `i` published, if any.
fn proposal_at(
    harness: &Harness<impl StateStore>,
    i: usize,
    height: u64,
) -> Option<ProposalEnvelope> {
    harness.published[i]
        .iter()
        .find_map(|bytes| match ConsensusMessage::decode(bytes) {
            Ok(ConsensusMessage::Proposal(envelope)) if envelope.pre_prepare().height == height => {
                Some(envelope)
            }
            _ => None,
        })
}

#[test]
fn a_restarted_proposer_rebroadcasts_the_same_proposal() {
    let chain = Arc::new(Chain::new(4, "devnet-s7-g6t3"));
    let leader = chain.set.leader(3, 0);
    let l = chain.keys.iter().position(|k| k.id == leader).unwrap();
    let mut harness = Harness::memory(chain);
    harness.run_to(2);
    harness.submit(l, &payment(1));
    // Stop the leader as soon as it has proposed at height 3, before anyone sees the proposal.
    harness.run_until(100_000, |h| proposal_at(h, l, 3).is_some());
    let before = proposal_at(&harness, l, 3).unwrap();
    let (ledger, signer, store) = harness.stop(l);
    harness.published[l].clear();
    // Restarted with another transaction waiting: the proposal it made is the one it sends.
    harness.open(l, ledger, signer, store);
    harness.submit(l, &payment(2));
    let after = proposal_at(&harness, l, 3).expect("the kept proposal is re-broadcast at start");
    assert_eq!(
        after, before,
        "the same envelope: the same block, round and signature"
    );
    harness.run_to(3);
    let decided = harness
        .engine(0)
        .ledger()
        .store()
        .block(3)
        .unwrap()
        .unwrap();
    assert_eq!(decided.id(), before.pre_prepare().block_id);
    assert!(agree(&harness, 3));
}

#[test]
fn messages_for_the_next_height_wait_for_it() {
    let chain = Arc::new(Chain::new(4, "devnet-s7-buffer"));
    let leader = chain.set.leader(2, 0);
    let late = chain.keys.iter().position(|k| k.id != leader).unwrap();
    // One validator waits 30 ms between heights, the others 20: height 2's proposal and all its
    // votes reach it while it waits, and are held for it.
    let mut timeouts = vec![common::FAST; 4];
    timeouts[late].commit = std::time::Duration::from_millis(30);
    let mut harness = Harness::memory_with(chain, timeouts);
    harness.run_until(100_000, |h| h.engine(late).tip().height >= 2);
    // It decides at the instant it starts the height, from what it held (a quorum of precommits
    // and the proposal), before the others start height 3 at 40 ms; without them it could only
    // have caught up after that.
    assert_eq!(harness.clock, std::time::Duration::from_millis(30));
    harness.run_to(3);
    assert!(agree(&harness, 3));
}

// ─── Verdicts ────────────────────────────────────────────────────────────────────────────────

/// One validator's engine at height 1, not the leader of round 0, and the parts to forge the
/// leader's proposal: a ledger at the same genesis and the leader's keys.
struct Verdict {
    chain: Arc<Chain>,
    engine: Engine<hux_state::store::memory::MemoryStore, hux_signer::LocalSigner>,
    ledger: Ledger<hux_state::store::memory::MemoryStore>,
    leader: usize,
    _dir: TempDir,
}

const NOW: Now = Now {
    mono: std::time::Duration::ZERO,
    wall_ms: common::GENESIS_MS,
};

impl Verdict {
    fn new() -> Verdict {
        Self::on(Chain::new(4, "devnet-s7-verdict"))
    }

    /// [`Verdict::new`] on `chain`: a bonded one, for a conviction that slashes (G7 · S4).
    fn on(chain: Chain) -> Verdict {
        let chain = Arc::new(chain);
        let leader = chain
            .keys
            .iter()
            .position(|k| k.id == chain.set.leader(1, 0))
            .unwrap();
        let me = (leader + 1) % 4;
        let dir = TempDir::new("verdict");
        let mut engine = Engine::open(
            chain.config(me, common::FAST),
            memory_ledger(),
            chain.signer(me, dir.path()),
            chain.memory_store(),
            NOW,
        )
        .unwrap();
        engine.take_effects();
        let ledger = chain.genesis_ledger();
        Verdict {
            chain,
            engine,
            ledger,
            leader,
            _dir: dir,
        }
    }

    /// A `Commit` certificate for genesis by the first `signers` validators.
    fn genesis_certificate(&self, signers: usize) -> QuorumCertificate {
        let genesis = self.ledger.tip().unwrap().unwrap().id();
        let votes: Vec<Vote> = self.chain.keys[..signers]
            .iter()
            .map(|k| {
                Vote::sign(
                    &k.vote_key(0),
                    qc_suite(),
                    NET,
                    0,
                    0,
                    VotePhase::Commit,
                    genesis,
                    k.id,
                )
                .unwrap()
            })
            .collect();
        QuorumCertificate::from_votes(&votes).unwrap()
    }

    /// Block 1 built by the leader on `parent`, empty.
    fn block(&self, parent: QuorumCertificate) -> Block {
        self.block_of(parent, Vec::new())
    }

    /// Block 1 built by the leader on `parent` from `txs`.
    fn block_of(&self, parent: QuorumCertificate, txs: Vec<Transaction>) -> Block {
        let tip = self.ledger.tip().unwrap().unwrap();
        let mut causal_stamp = tip.causal_stamp.clone();
        *causal_stamp.vclock.entry(0).or_default() += 1;
        causal_stamp.hlc += 1;
        self.ledger
            .propose(
                txs,
                Proposal {
                    qc: parent,
                    proposer: self.chain.keys[self.leader].id,
                    causal_stamp,
                    timestamp: tip.timestamp,
                },
            )
            .unwrap()
    }

    /// The leader's proposal of `block` reaches the engine, which asks for the body.
    fn propose(&mut self, block: &Block) {
        let keys = &self.chain.keys[self.leader];
        let pre_prepare = Vote::sign(
            &keys.vote_key(0),
            qc_suite(),
            NET,
            1,
            0,
            VotePhase::PrePrepare,
            block.id(),
            keys.id,
        )
        .unwrap();
        let envelope =
            ProposalEnvelope::new(pre_prepare, None, None, block.header.clone()).unwrap();
        let bytes = ConsensusMessage::Proposal(envelope).encode();
        self.engine
            .on_consensus(NOW, keys.peer, keys.peer, &bytes)
            .unwrap();
        let effects = self.engine.take_effects();
        assert!(
            effects.contains(&Effect::Fetch {
                block: block.id(),
                from: vec![keys.peer]
            }),
            "the body is fetched from the relay, the builder: {effects:?}"
        );
    }

    /// The engine's prevote at height 1 among `effects`.
    fn prevote(effects: &[Effect]) -> Option<BlockId> {
        effects.iter().find_map(|e| match e {
            Effect::PublishConsensus(bytes) => match ConsensusMessage::decode(bytes) {
                Ok(ConsensusMessage::Vote(v)) if v.phase == VotePhase::Prepare && v.height == 1 => {
                    Some(v.block_id)
                }
                _ => None,
            },
            _ => None,
        })
    }

    /// Delivers `body` as the answer for `block` and returns the prevote it causes.
    fn deliver(&mut self, block: BlockId, body: Block) -> Option<BlockId> {
        let peer = self.chain.keys[self.leader].peer;
        self.engine
            .on_block(NOW, Some(peer), block, Some(body))
            .unwrap();
        Self::prevote(&self.engine.take_effects())
    }
}

#[test]
fn a_valid_block_gets_a_prevote_for_it() {
    let mut verdict = Verdict::new();
    let block = verdict.block(verdict.genesis_certificate(3));
    verdict.propose(&block);
    assert_eq!(verdict.deliver(block.id(), block.clone()), Some(block.id()));
    assert!(
        verdict.engine.status().certified,
        "the parent certificate is adopted"
    );
}

#[test]
fn a_short_parent_certificate_gets_a_nil_prevote() {
    let mut verdict = Verdict::new();
    let block = verdict.block(verdict.genesis_certificate(2));
    verdict.propose(&block);
    // The certificate is not under the block's id, so the copy is at fault, not yet the block
    // (G7 D31). No good copy comes, so the round ends as with no body at all: nil, in time.
    assert_eq!(verdict.deliver(block.id(), block), None);
    let timeout = Now {
        mono: common::FAST.propose,
        wall_ms: NOW.wall_ms,
    };
    verdict.engine.tick(timeout).unwrap();
    assert_eq!(
        Verdict::prevote(&verdict.engine.take_effects()),
        Some(BlockId::NIL)
    );
    assert!(!verdict.engine.status().certified);
}

#[test]
fn a_block_the_ledger_refuses_gets_a_nil_prevote() {
    let mut verdict = Verdict::new();
    let mut block = verdict.block(verdict.genesis_certificate(3));
    block.header.state_root = [0xEE; 32];
    verdict.propose(&block);
    assert_eq!(verdict.deliver(block.id(), block), Some(BlockId([0; 32])));
}

#[test]
fn d34_an_invalid_proposal_is_recorded_with_why() {
    // A valid block: nothing recorded.
    let mut verdict = Verdict::new();
    let block = verdict.block(verdict.genesis_certificate(3));
    verdict.propose(&block);
    assert_eq!(verdict.deliver(block.id(), block.clone()), Some(block.id()));
    assert!(verdict.engine.invalid_proposals().unwrap().is_empty());
    assert_eq!(verdict.engine.status().invalid_proposals, 0);

    // A root, then a shard, the ledger refuses: each recorded, with why. (What may be a bad copy
    // is not recorded against the leader: `d31_a_damaged_copy_costs_its_sender_…`.)
    for (shard, why) in [(0, "the ledger: state_root"), (1, "the ledger: shard 1")] {
        let mut verdict = Verdict::new();
        let mut block = verdict.block(verdict.genesis_certificate(3));
        block.header.shard_id = shard;
        block.header.state_root = [0xEE; 32];
        verdict.propose(&block);
        assert_eq!(
            verdict.deliver(block.id(), block.clone()),
            Some(BlockId::NIL)
        );
        let records = verdict.engine.invalid_proposals().unwrap();
        assert_eq!(records.len(), 1, "{why}");
        let record = &records[0];
        assert_eq!(record.header, block.header);
        let leader = &verdict.chain.keys[verdict.leader];
        assert_eq!(
            (
                record.pre_prepare.voter,
                record.pre_prepare.height,
                record.pre_prepare.round
            ),
            (leader.id, 1, 0),
            "the record names the leader's slot"
        );
        assert_eq!(record.pre_prepare.phase, VotePhase::PrePrepare);
        assert!(
            record.reason.starts_with(why),
            "the reason says what was wrong: {:?}",
            record.reason
        );
        assert_eq!(verdict.engine.status().invalid_proposals, 1);
    }
}

#[test]
fn a_body_that_is_not_the_headers_costs_the_peer() {
    let mut verdict = Verdict::new();
    let block = verdict.block(verdict.genesis_certificate(3));
    verdict.propose(&block);
    // The right header with another body: its tx_root is not the header's.
    let mut wrong = block.clone();
    wrong.body.push(payment(0));
    let peer = verdict.chain.keys[verdict.leader].peer;
    verdict
        .engine
        .on_block(NOW, Some(peer), block.id(), Some(wrong))
        .unwrap();
    let effects = verdict.engine.take_effects();
    assert_eq!(
        effects,
        vec![Effect::Penalize {
            peer,
            offence: Offence::BadBlockResponse
        }]
    );
    // The right body still counts when it comes.
    assert_eq!(verdict.deliver(block.id(), block.clone()), Some(block.id()));
}

/// Damage where a block's id does not reach, each keeping the id and the `tx_root`.
fn damages() -> [(&'static str, Damage); 3] {
    [
        ("no parent certificate", |block| block.qc = None),
        ("a certificate with another's signature", |block| {
            let qc = block.qc.take().unwrap();
            let mut votes: Vec<Vote> = qc.votes().collect();
            votes[0].sig = votes[1].sig.clone();
            block.qc = Some(QuorumCertificate::from_votes(&votes).unwrap());
        }),
        ("an altered witness", |block| {
            block.body[0].witnesses[0].bytes[17] ^= 1;
        }),
    ]
}

/// A block's id does not cover its parent's certificate or its witnesses, so a peer can hand
/// over a damaged copy under a good id. Until G7 D31 the engine took the damage for the block's,
/// and voted against a valid block for good.
#[test]
fn d31_a_damaged_copy_costs_its_sender_and_is_asked_of_another() {
    for (what, damage) in damages() {
        let mut verdict = Verdict::new();
        let chain = verdict.chain.clone();
        let block = verdict.block_of(verdict.genesis_certificate(3), vec![payment(0)]);
        verdict.propose(&block);
        let leader = chain.keys[verdict.leader].peer;
        let voters = [2, 3].map(|k| (verdict.leader + k) % 4);
        let hear = |verdict: &mut Verdict, v: usize| {
            let peer = chain.keys[v].peer;
            let bytes = vote_bytes(&chain, v, 1, 0, VotePhase::Prepare, block.id());
            verdict
                .engine
                .on_consensus(NOW, peer, peer, &bytes)
                .unwrap();
        };
        hear(&mut verdict, voters[0]);
        verdict.engine.take_effects();
        let mut copy = block.clone();
        damage(&mut copy);
        assert_eq!(copy.id(), block.id());
        let hand_over = |verdict: &mut Verdict, v: PeerId, body: &Block| {
            verdict
                .engine
                .on_block(NOW, Some(v), block.id(), Some(body.clone()))
                .unwrap();
            verdict.engine.take_effects()
        };
        // The sender pays, no vote is cast, and the voter who held the block is asked at once.
        let penalty = |peer| Effect::Penalize {
            peer,
            offence: Offence::BadBlockResponse,
        };
        let first = chain.keys[voters[0]].peer;
        assert_eq!(
            hand_over(&mut verdict, leader, &copy),
            vec![
                penalty(leader),
                Effect::Fetch {
                    block: block.id(),
                    from: vec![first]
                }
            ],
            "{what}"
        );
        // Not recorded against the leader: nothing it signed is wrong (D34). Nor handed on.
        assert!(verdict.engine.invalid_proposals().unwrap().is_empty());
        assert_eq!(
            verdict.engine.answer(&BlockRequest::GetBlock(block.id())),
            BlockResponse::Block(None),
            "{what}"
        );
        // Another bad copy, with no one left to ask: the next voter heard is asked at the next
        // re-broadcast, and neither sender ever again, whatever it votes.
        assert_eq!(
            hand_over(&mut verdict, first, &copy),
            vec![penalty(first)],
            "{what}"
        );
        hear(&mut verdict, voters[1]);
        let builder = verdict.leader;
        hear(&mut verdict, builder);
        let later = Now {
            mono: common::FAST.rebroadcast,
            wall_ms: NOW.wall_ms,
        };
        verdict.engine.tick(later).unwrap();
        let second = chain.keys[voters[1]].peer;
        assert_eq!(
            fetches(&verdict.engine.take_effects()),
            vec![(block.id(), vec![second])],
            "{what}"
        );
        // A good copy is judged as if no other had come.
        hand_over(&mut verdict, second, &block);
        let status = verdict.engine.status();
        assert_eq!(
            (status.awaiting, status.proposal_verdict),
            (0, Some((block.id(), Some(true)))),
            "{what}"
        );
    }
}

/// The attack D31 closes, whole. The leader of height 1 hands validator `victim` a damaged copy
/// and the other two a good one, votes with them until they lock on its block, and falls silent.
/// Every later quorum needs the victim, and the locked two accept no other block: a victim that
/// had condemned the block would have halted the chain for good.
#[test]
fn d31_a_leader_cannot_halt_the_chain_with_a_damaged_copy() {
    for (what, damage) in damages() {
        let chain = Arc::new(Chain::new(4, "devnet-s14-damaged"));
        let leader = chain
            .keys
            .iter()
            .position(|k| k.id == chain.set.leader(1, 0))
            .unwrap();
        let [victim, a, b] = [1, 2, 3].map(|k| (leader + k) % 4);
        let mut harness = Harness::memory(chain.clone());
        harness.damage = Some((leader, victim, damage));
        harness.submit(leader, &payment(0));
        // Both of the others have prevoted the block, so each has judged a good copy...
        let prevoted = |h: &Harness<_>, v: usize| {
            h.published[v].iter().any(|bytes| {
                matches!(
                    ConsensusMessage::decode(bytes),
                    Ok(ConsensusMessage::Vote(vote))
                        if (vote.height, vote.phase) == (1, VotePhase::Prepare)
                            && !vote.block_id.is_nil()
                )
            })
        };
        harness.run_until(10_000, |h| prevoted(h, a) && prevoted(h, b));
        // ...and nothing the leader says or holds reaches anyone from here on. Its prevote has.
        harness.cut = (0..4).map(|to| (to, leader)).collect();
        harness.run_until(10_000, |h| {
            [a, b].iter().all(|&v| h.engine(v).status().lock.is_some())
        });
        assert!(
            [a, b].iter().all(|&v| harness.engine(v).tip().height == 0),
            "{what}: locked, and nothing decided yet"
        );
        harness.stop(leader);
        harness.run_to(5);
        assert!(agree(&harness, 5), "{what}");
        let block = harness.engine(victim).ledger().store().block(1).unwrap();
        assert_eq!(
            block.unwrap().header.proposer,
            chain.keys[leader].id,
            "{what}: the block they locked on was decided"
        );
        // Only the leader paid, and only to its victim.
        assert_eq!(
            harness.penalties,
            vec![(victim, chain.keys[leader].peer, Offence::BadBlockResponse)],
            "{what}"
        );
    }
}

/// D40: what the engine tells the network to forward. A vote or proposal the pipeline lets
/// through is forwarded, whoever carried it; a copy of one is forwarded only when the envelope's
/// author is the validator that signed it (its re-broadcast), and withheld when anyone else
/// re-sends it; a message refused for what it is, or outside the window, is withheld.
#[test]
fn d40_a_copy_is_forwarded_only_when_its_signer_sends_it() {
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let judge = |verdict: &mut Verdict, author: usize, bytes: &[u8]| {
        let (author, relay) = (chain.keys[author].peer, chain.keys[2].peer);
        verdict
            .engine
            .on_consensus(NOW, author, relay, bytes)
            .unwrap()
    };
    let leader = verdict.leader;
    let (voter, other) = ((leader + 2) % 4, (leader + 3) % 4);
    // A vote, first carried by someone else's envelope: new, so forwarded.
    let vote = vote_bytes(&chain, voter, 1, 0, VotePhase::Prepare, BlockId::NIL);
    assert_eq!(judge(&mut verdict, other, &vote), Propagation::Forward);
    // A copy re-sent by its voter (a re-broadcast): forwarded. By anyone else: withheld.
    assert_eq!(judge(&mut verdict, voter, &vote), Propagation::Forward);
    assert_eq!(judge(&mut verdict, other, &vote), Propagation::Withhold);
    // A proposal and its copies, the same way: its signer is the round's leader.
    let block = verdict.block(verdict.genesis_certificate(3));
    let keys = &chain.keys[leader];
    let pre_prepare = Vote::sign(
        &keys.vote_key(0),
        qc_suite(),
        NET,
        1,
        0,
        VotePhase::PrePrepare,
        block.id(),
        keys.id,
    )
    .unwrap();
    let proposal = ConsensusMessage::Proposal(
        ProposalEnvelope::new(pre_prepare, None, None, block.header.clone()).unwrap(),
    )
    .encode();
    assert_eq!(judge(&mut verdict, other, &proposal), Propagation::Forward);
    assert_eq!(judge(&mut verdict, leader, &proposal), Propagation::Forward);
    assert_eq!(judge(&mut verdict, other, &proposal), Propagation::Withhold);
    // Refused for what it is, or outside the window: withheld, even from the voter itself.
    assert_eq!(
        judge(&mut verdict, voter, b"not a message"),
        Propagation::Withhold
    );
    let far = vote_bytes(&chain, voter, 9, 0, VotePhase::Prepare, BlockId::NIL);
    assert_eq!(judge(&mut verdict, voter, &far), Propagation::Withhold);
}

/// The fetches among `effects`, by block, with the peers each asks.
fn fetches(effects: &[Effect]) -> Vec<(BlockId, Vec<PeerId>)> {
    effects
        .iter()
        .filter_map(|e| match e {
            Effect::Fetch { block, from } => Some((*block, from.clone())),
            _ => None,
        })
        .collect()
}

/// D39: a body is asked of every source at once (the relay, the builder, and validators whose
/// vote named the block), and asked again only once the last fetch ended or outlived
/// `fetch_request`, never at every re-broadcast while one may be running.
#[test]
fn d39_a_body_is_fetched_from_its_voters_too_and_once_at_a_time() {
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let block = verdict.block(verdict.genesis_certificate(3));
    // The helper checks the first fetch: from the relay, who is also the builder.
    verdict.propose(&block);
    let leader = chain.keys[verdict.leader].peer;
    let (voter, other) = ((verdict.leader + 2) % 4, (verdict.leader + 3) % 4);
    let deliver = |verdict: &mut Verdict, v: usize, id: BlockId| {
        let peer = chain.keys[v].peer;
        let bytes = vote_bytes(&chain, v, 1, 0, VotePhase::Prepare, id);
        verdict
            .engine
            .on_consensus(NOW, peer, peer, &bytes)
            .unwrap();
    };
    // A prevote for the block makes its voter a source; a prevote for a block never proposed
    // makes no one a source of anything.
    deliver(&mut verdict, voter, block.id());
    deliver(&mut verdict, other, BlockId([7; 32]));
    let at = |ms: u64| Now {
        mono: Duration::from_millis(ms),
        wall_ms: NOW.wall_ms + ms,
    };
    // Re-broadcasts while the first fetch may still run ask for nothing.
    let rebroadcast = common::FAST.rebroadcast.as_millis() as u64;
    let bound = common::FAST.fetch_request.as_millis() as u64;
    let mut ms = rebroadcast;
    while ms < bound {
        verdict.engine.tick(at(ms)).unwrap();
        assert_eq!(
            fetches(&verdict.engine.take_effects()),
            vec![],
            "fetched again at {ms} ms, while the first fetch may still run"
        );
        ms += rebroadcast;
    }
    // Past the bound, the next re-broadcast asks every source learnt, the voter included.
    verdict.engine.tick(at(ms)).unwrap();
    let sources = vec![leader, chain.keys[voter].peer];
    assert_eq!(
        fetches(&verdict.engine.take_effects()),
        vec![(block.id(), sources.clone())]
    );
    // That fetch ends without a body: the next re-broadcast asks again, without waiting out the
    // bound.
    verdict
        .engine
        .on_block(at(ms), None, block.id(), None)
        .unwrap();
    ms += rebroadcast;
    verdict.engine.tick(at(ms)).unwrap();
    assert_eq!(
        fetches(&verdict.engine.take_effects()),
        vec![(block.id(), sources)]
    );
    // The body, when it comes, is judged as ever (too late to prevote for: the propose timeout
    // fired long ago, so the prevote was `nil`).
    verdict.deliver(block.id(), block.clone());
    let status = verdict.engine.status();
    assert_eq!(status.awaiting, 0, "the body is held");
    assert_eq!(status.proposal_verdict, Some((block.id(), Some(true))));
}

/// What `effects` publish on the consensus topic: votes as `(height, round, phase)`, and the
/// rounds of proposals.
fn rebroadcast_of(effects: &[Effect]) -> (Vec<(u64, u32, VotePhase)>, Vec<u32>) {
    let (mut votes, mut proposals) = (Vec::new(), Vec::new());
    for effect in effects {
        if let Effect::PublishConsensus(bytes) = effect {
            match ConsensusMessage::decode(bytes).unwrap() {
                ConsensusMessage::Vote(vote) => votes.push((vote.height, vote.round, vote.phase)),
                ConsensusMessage::Proposal(envelope) => {
                    proposals.push(envelope.pre_prepare().round);
                }
                ConsensusMessage::Evidence(_) => {}
            }
        }
    }
    (votes, proposals)
}

/// G7 D22: a re-broadcast re-sends own messages of the core's current round, own `Commit`
/// votes for a block from earlier rounds of the height (a decision is a quorum of precommits
/// at any round), and own `Commit` votes at the tip's height; nothing else of the rounds the
/// height has left behind. Here a validator leads a round, proposes, and precommits its block
/// on a quorum of prevotes for it; skipped on by `f + 1` later votes, it votes `nil` in the next
/// round, and then in the one after. Each re-broadcast carries the current round's votes, the
/// precommit for the block and the genesis vote: never the led round's proposal or prevote,
/// nor a `nil` precommit of a round gone by.
#[test]
fn d22_a_rebroadcast_resends_the_current_round_and_precommits_for_a_block() {
    use VotePhase::{Commit, Prepare};
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let me = (verdict.leader + 1) % 4;
    let others: Vec<usize> = (0..4).filter(|&v| v != me).collect();
    let at = |ms: u64| Now {
        mono: Duration::from_millis(ms),
        wall_ms: NOW.wall_ms + ms,
    };
    let vote = |verdict: &mut Verdict, ms: u64, v: usize, round, phase, block| {
        let peer = chain.keys[v].peer;
        let bytes = vote_bytes(&chain, v, 1, round, phase, block);
        verdict
            .engine
            .on_consensus(at(ms), peer, peer, &bytes)
            .unwrap();
    };
    // What one tick publishes, the votes sorted by height, round and phase.
    let tick = |verdict: &mut Verdict, ms: u64| {
        verdict.engine.tick(at(ms)).unwrap();
        let (mut votes, proposals) = rebroadcast_of(&verdict.engine.take_effects());
        votes.sort_by_key(|&(h, r, phase)| (h, r, phase == Commit));
        (votes, proposals)
    };
    // Two more genesis votes complete genesis's certificate, so the validator can propose.
    let genesis = verdict.ledger.tip().unwrap().unwrap().id();
    for &v in &others[..2] {
        let bytes = vote_bytes(&chain, v, 0, 0, Commit, genesis);
        let peer = chain.keys[v].peer;
        verdict
            .engine
            .on_consensus(NOW, peer, peer, &bytes)
            .unwrap();
    }
    // The first round of height 1 this validator leads.
    let led = (0..8)
        .find(|&r| chain.set.leader(1, r) == chain.keys[me].id)
        .expect("round-robin reaches every validator");
    assert!(led > 0, "the fixture's validator does not lead round 0");

    // 1. `f + 1` messages from round `led` skip it there before any round-0 timeout, and it
    //    proposes. Two prevotes for its block, with its own, are a quorum: it precommits the
    //    block. One precommit besides its own is no quorum, so the round lasts.
    vote(&mut verdict, 10, others[0], led, Prepare, BlockId::NIL);
    vote(&mut verdict, 10, others[2], led, Commit, BlockId::NIL);
    assert_eq!(verdict.engine.status().round, Some(led));
    let proposed: Vec<BlockId> = verdict
        .engine
        .take_effects()
        .iter()
        .filter_map(|effect| match effect {
            Effect::PublishConsensus(bytes) => match ConsensusMessage::decode(bytes) {
                Ok(ConsensusMessage::Proposal(envelope)) => Some(envelope.pre_prepare().block_id),
                _ => None,
            },
            _ => None,
        })
        .collect();
    let [block] = proposed[..] else {
        panic!("one proposal in the round it leads: {proposed:?}");
    };
    vote(&mut verdict, 20, others[1], led, Prepare, block);
    vote(&mut verdict, 20, others[2], led, Prepare, block);
    let (votes, _) = rebroadcast_of(&verdict.engine.take_effects());
    assert_eq!(votes, vec![(1, led, Commit)], "it precommits its block");
    let rebroadcast = common::FAST.rebroadcast.as_millis() as u64;
    let (votes, proposals) = tick(&mut verdict, rebroadcast);
    assert_eq!(
        proposals,
        vec![led],
        "its proposal of the current round, re-sent"
    );
    assert_eq!(
        votes,
        vec![(0, 0, Commit), (1, led, Prepare), (1, led, Commit)],
        "the genesis vote and the current round's votes"
    );

    // 2. Skipped on to the next round, where no one proposes: once the propose timeout fires
    //    it prevotes `nil` (it is locked on its block), and with the two `nil` prevotes that
    //    skipped it, a quorum, precommits `nil`. The next re-broadcast, alone, keeps the
    //    precommit for the block, and drops the proposal and prevote of the round it led.
    let propose_all = 10 * common::FAST.propose.as_millis() as u64;
    let mut ms = rebroadcast + 10;
    for round in [led + 1, led + 2] {
        for &v in &others[..2] {
            vote(&mut verdict, ms, v, round, Prepare, BlockId::NIL);
        }
        assert_eq!(verdict.engine.status().round, Some(round));
        ms += propose_all;
        let (votes, _) = tick(&mut verdict, ms);
        assert!(
            votes.contains(&(1, round, Prepare)) && votes.contains(&(1, round, Commit)),
            "its nil votes of round {round}: {votes:?}"
        );
        assert_eq!(
            verdict.engine.status().round,
            Some(round),
            "no quorum of precommits: still there"
        );
        ms += rebroadcast;
        let (votes, proposals) = tick(&mut verdict, ms);
        assert_eq!(
            proposals,
            Vec::<u32>::new(),
            "round {round}: the led round's proposal is not re-sent"
        );
        // 3. (round `led + 2`) The `nil` precommit of round `led + 1` is dropped in turn.
        assert_eq!(
            votes,
            vec![
                (0, 0, Commit),
                (1, led, Commit),
                (1, round, Prepare),
                (1, round, Commit)
            ],
            "round {round}: the genesis vote, the precommit for the block, the current round"
        );
        ms += 10;
    }
}

/// G7 D29: a validator locked on a block when it crashed re-proposes that block when it leads,
/// with the prevotes that prove it, and serves its body. Before D29 it forgot the proof, built a
/// block of its own, and then refused it: the lock could hold the height for good.
#[test]
fn d29_a_locked_validator_re_proposes_its_block_after_a_restart() {
    use VotePhase::{Commit, Prepare};
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    // The fixture's validator leads round 1; round 0's leader proposes.
    let me = (verdict.leader + 1) % 4;
    assert_eq!(chain.set.leader(1, 1), chain.keys[me].id);
    let others: Vec<usize> = (0..4).filter(|&v| v != me).collect();
    let block = verdict.block(verdict.genesis_certificate(3));
    verdict.propose(&block);
    assert_eq!(verdict.deliver(block.id(), block.clone()), Some(block.id()));
    for &v in &others[..2] {
        let bytes = vote_bytes(&chain, v, 1, 0, Prepare, block.id());
        let peer = chain.keys[v].peer;
        verdict
            .engine
            .on_consensus(NOW, peer, peer, &bytes)
            .unwrap();
    }
    let (votes, _) = rebroadcast_of(&verdict.engine.take_effects());
    assert_eq!(votes, vec![(1, 0, Commit)], "locked on the block");

    // The crash: all that is left is what its stores and its signer hold.
    let Verdict {
        engine, _dir: dir, ..
    } = verdict;
    let (ledger, signer, store) = engine.into_parts();
    let config = chain.config(me, common::FAST);
    let mut engine = Engine::open(config, ledger, signer, store, NOW).unwrap();
    let held = BlockResponse::Block(Some(Box::new(block.clone())));
    assert_eq!(
        engine.answer(&BlockRequest::GetBlock(block.id())),
        held,
        "the body is still served to whoever lacks it"
    );
    engine.take_effects();

    // `f + 1` messages from round 1 bring it there, to lead.
    for &v in &others[..2] {
        let bytes = vote_bytes(&chain, v, 1, 1, Prepare, BlockId::NIL);
        let peer = chain.keys[v].peer;
        engine.on_consensus(NOW, peer, peer, &bytes).unwrap();
    }
    let proposed: Vec<ProposalEnvelope> = engine
        .take_effects()
        .iter()
        .filter_map(|effect| match effect {
            Effect::PublishConsensus(bytes) => match ConsensusMessage::decode(bytes) {
                Ok(ConsensusMessage::Proposal(envelope)) => Some(envelope),
                _ => None,
            },
            _ => None,
        })
        .collect();
    let [envelope] = &proposed[..] else {
        panic!("one proposal in the round it leads: {proposed:?}");
    };
    assert_eq!(envelope.pre_prepare().round, 1);
    assert_eq!(envelope.pre_prepare().block_id, block.id());
    assert_eq!(envelope.valid_round(), Some(0));
    let proof = envelope.proof().cloned().expect("the proof-of-lock");
    verify_qc(&chain.set, proof, Prepare).unwrap();
    drop(dir);
}

/// G7 D23: a transaction from gossip is forwarded only when the pool admits it now. A refused
/// one is withheld; its author is penalised only for bytes that are no transaction or a
/// signature that does not verify, never for a copy, a conflict or a transaction its tip
/// cannot take.
#[test]
fn d23_a_gossiped_transaction_is_forwarded_only_when_admitted() {
    let mut verdict = Verdict::new();
    let author = verdict.chain.keys[2].peer;
    let gossip = |verdict: &mut Verdict, bytes: Vec<u8>| {
        let propagation = verdict.engine.on_transaction(author, &bytes);
        let penalties: Vec<(PeerId, Offence)> = verdict
            .engine
            .take_effects()
            .into_iter()
            .filter_map(|effect| match effect {
                Effect::Penalize { peer, offence } => Some((peer, offence)),
                _ => None,
            })
            .collect();
        (propagation, penalties)
    };
    let fine = (Propagation::Withhold, vec![]);
    assert_eq!(
        gossip(&mut verdict, payment(0).encode()),
        (Propagation::Forward, vec![]),
        "admitted: forwarded"
    );
    assert_eq!(verdict.engine.status().mempool, 1);
    assert_eq!(gossip(&mut verdict, payment(0).encode()), fine, "a copy");
    assert_eq!(
        gossip(&mut verdict, common::pay_again(1, 0).encode()),
        fine,
        "a conflict with the pooled payment"
    );
    assert_eq!(
        gossip(&mut verdict, common::pay(1, common::COINS + 1).encode()),
        fine,
        "a coin this tip does not hold"
    );
    assert_eq!(
        gossip(&mut verdict, vec![0xFF; 3]),
        (Propagation::Withhold, vec![(author, Offence::Malformed)]),
        "no transaction at all"
    );
    assert_eq!(
        gossip(&mut verdict, common::forged_pay(2, 0).encode()),
        (
            Propagation::Withhold,
            vec![(author, Offence::InvalidSignature)]
        ),
        "a witness that does not verify"
    );
    assert_eq!(verdict.engine.status().mempool, 1, "only the first held");
}

#[test]
fn refusals_cost_the_author_not_the_relay() {
    let mut verdict = Verdict::new();
    let (author, relay) = (
        verdict.chain.keys[verdict.leader].peer,
        verdict.chain.keys[2].peer,
    );
    let penalties = |verdict: &mut Verdict| -> Vec<Effect> {
        verdict
            .engine
            .take_effects()
            .into_iter()
            .filter(|e| matches!(e, Effect::Penalize { .. }))
            .collect()
    };
    // Bytes that are no consensus message.
    verdict
        .engine
        .on_consensus(NOW, author, relay, b"not a message")
        .unwrap();
    assert_eq!(
        penalties(&mut verdict),
        vec![Effect::Penalize {
            peer: author,
            offence: Offence::Malformed
        }]
    );
    // A vote whose signature is another validator's key: a bad signature.
    let chain = verdict.chain.clone();
    let keys = &chain.keys;
    let (voter, forger) = (&keys[0], &keys[1]);
    let forged = Vote::sign(
        &forger.vote_key(0),
        qc_suite(),
        NET,
        1,
        0,
        VotePhase::Prepare,
        BlockId([9; 32]),
        voter.id,
    )
    .unwrap();
    let bytes = ConsensusMessage::Vote(forged).encode();
    verdict
        .engine
        .on_consensus(NOW, author, relay, &bytes)
        .unwrap();
    assert_eq!(
        penalties(&mut verdict),
        vec![Effect::Penalize {
            peer: author,
            offence: Offence::InvalidSignature
        }]
    );
    // A genuine vote, then the same vote again: neither costs anything.
    let genuine = Vote::sign(
        &voter.vote_key(0),
        qc_suite(),
        NET,
        1,
        0,
        VotePhase::Prepare,
        BlockId([9; 32]),
        voter.id,
    )
    .unwrap();
    let bytes = ConsensusMessage::Vote(genuine).encode();
    for _ in 0..2 {
        verdict
            .engine
            .on_consensus(NOW, author, relay, &bytes)
            .unwrap();
        assert!(penalties(&mut verdict).is_empty());
    }
    assert_eq!(
        verdict.engine.status().refused,
        3,
        "the bad, the forged and the repeat"
    );
}

/// A verified-to-be `phase` vote by validator `v` at `(height, round)` for `block`, as bytes.
fn vote_bytes(
    chain: &Chain,
    v: usize,
    height: u64,
    round: u32,
    phase: VotePhase,
    block: BlockId,
) -> Vec<u8> {
    let k = &chain.keys[v];
    let vote = Vote::sign(
        &k.vote_key(0),
        qc_suite(),
        NET,
        height,
        round,
        phase,
        block,
        k.id,
    )
    .unwrap();
    ConsensusMessage::Vote(vote).encode()
}

#[test]
fn a_node_behind_asks_to_catch_up() {
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let others: Vec<usize> = (0..4)
        .filter(|&v| chain.keys[v].id != verdict.engine.me())
        .collect();
    let catch_ups = |verdict: &mut Verdict| -> Vec<Effect> {
        verdict
            .engine
            .take_effects()
            .into_iter()
            .filter(|e| matches!(e, Effect::CatchUp { .. }))
            .collect()
    };
    // f = 1: one validator at the next height proves nothing.
    let first = chain.keys[others[0]].peer;
    let bytes = vote_bytes(
        &chain,
        others[0],
        2,
        0,
        VotePhase::Prepare,
        BlockId([5; 32]),
    );
    verdict
        .engine
        .on_consensus(NOW, first, first, &bytes)
        .unwrap();
    assert!(catch_ups(&mut verdict).is_empty());
    // f + 1 do: at least one honest validator has moved on, so this height is decided.
    let second = chain.keys[others[1]].peer;
    let bytes = vote_bytes(
        &chain,
        others[1],
        2,
        0,
        VotePhase::Prepare,
        BlockId([5; 32]),
    );
    verdict
        .engine
        .on_consensus(NOW, second, second, &bytes)
        .unwrap();
    assert_eq!(
        catch_ups(&mut verdict),
        vec![Effect::CatchUp { peer: second }]
    );
    // One catch-up at a time: a message far above the window asks for none while it runs.
    let third = chain.keys[others[2]].peer;
    let bytes = vote_bytes(
        &chain,
        others[2],
        9,
        0,
        VotePhase::Prepare,
        BlockId([5; 32]),
    );
    verdict
        .engine
        .on_consensus(NOW, third, third, &bytes)
        .unwrap();
    assert!(catch_ups(&mut verdict).is_empty());
    // Once it ended, and the interval has passed, a message above the window asks for one:
    // three validators are known to be ahead.
    verdict.engine.caught_up(NOW).unwrap();
    let later = Now {
        mono: common::FAST.catch_up,
        wall_ms: NOW.wall_ms,
    };
    let bytes = vote_bytes(
        &chain,
        others[2],
        9,
        1,
        VotePhase::Prepare,
        BlockId([5; 32]),
    );
    verdict
        .engine
        .on_consensus(later, third, third, &bytes)
        .unwrap();
    assert_eq!(
        catch_ups(&mut verdict),
        vec![Effect::CatchUp { peer: third }]
    );
}

/// A catch-up stops the node until the peer answers, so what starts one must be proof. Before
/// G7 D30 any one message above the window did, its signature never checked: a peer could hold a
/// validator in catch-ups, and out of consensus, for good.
#[test]
fn d30_neither_forged_messages_nor_one_validator_start_a_catch_up() {
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let others: Vec<usize> = (0..4)
        .filter(|&v| chain.keys[v].id != verdict.engine.me())
        .collect();
    let [attacker, relay] = [chain.keys[others[2]].peer, chain.keys[others[1]].peer];
    let at = |turn: u32| Now {
        mono: common::FAST.catch_up * turn,
        wall_ms: NOW.wall_ms,
    };
    let block = BlockId([5; 32]);
    // Forged, in the name of every other validator: signed by the attacker's own key. Each turn
    // is a whole interval on, so nothing but the rule holds a catch-up back.
    for (turn, &voter) in (1..).zip(others.iter().cycle().take(6)) {
        let mut bytes_of = vote_bytes(&chain, voter, 9, turn, VotePhase::Prepare, block);
        let signature_byte = bytes_of.len() - 1;
        bytes_of[signature_byte] ^= 1;
        let heard = verdict
            .engine
            .on_consensus(at(turn), attacker, relay, &bytes_of)
            .unwrap();
        assert_eq!(heard, Propagation::Withhold);
        assert_eq!(
            verdict.engine.take_effects(),
            vec![Effect::Penalize {
                peer: attacker,
                offence: Offence::InvalidSignature
            }]
        );
    }
    // One validator, faulty for all a node can tell, signs for any height it likes: next to this
    // node's, above the window, and far above. It proves nothing and costs nothing.
    for (turn, height) in (7..).zip([2, 3, 9, 15, 9]) {
        let bytes = vote_bytes(&chain, others[0], height, turn, VotePhase::Commit, block);
        verdict
            .engine
            .on_consensus(at(turn), attacker, relay, &bytes)
            .unwrap();
        assert_eq!(verdict.engine.take_effects(), vec![], "at height {height}");
    }
    assert_eq!(verdict.engine.status().catch_ups, 0);
    // A second one, f + 1 in all: one of them is honest, so the node is behind.
    let bytes = vote_bytes(&chain, others[1], 9, 0, VotePhase::Prepare, block);
    verdict
        .engine
        .on_consensus(at(12), relay, relay, &bytes)
        .unwrap();
    assert_eq!(
        verdict.engine.take_effects(),
        vec![Effect::CatchUp { peer: relay }]
    );
}

/// G6-T1 found a node left behind for good: its one catch-up asked a Byzantine peer, which
/// answered with nothing, and every later message from the height ahead was a duplicate that
/// could not ask again (D29).
#[test]
fn a_catch_up_that_brings_nothing_is_asked_again_of_the_next_peer() {
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let others: Vec<usize> = (0..4)
        .filter(|&v| chain.keys[v].id != verdict.engine.me())
        .collect();
    let catch_ups = |verdict: &mut Verdict| -> Vec<PeerId> {
        verdict
            .engine
            .take_effects()
            .into_iter()
            .filter_map(|e| match e {
                Effect::CatchUp { peer } => Some(peer),
                _ => None,
            })
            .collect()
    };
    let at = |mono: Duration| Now {
        mono,
        wall_ms: NOW.wall_ms,
    };
    // f + 1 validators at the next height: the first catch-up, of the peer that delivered the
    // second message.
    let ahead = [others[0], others[1]];
    for &v in &ahead {
        let peer = chain.keys[v].peer;
        let bytes = vote_bytes(&chain, v, 2, 0, VotePhase::Prepare, BlockId([5; 32]));
        verdict
            .engine
            .on_consensus(NOW, peer, peer, &bytes)
            .unwrap();
    }
    assert_eq!(catch_ups(&mut verdict), vec![chain.keys[ahead[1]].peer]);
    // It brought nothing. Before the interval, nothing is asked; after it, each of the two
    // peers in turn, and then the first again: one peer cannot hold the node back.
    verdict.engine.caught_up(NOW).unwrap();
    let interval = common::FAST.catch_up;
    verdict.engine.tick(at(interval / 2)).unwrap();
    assert!(
        catch_ups(&mut verdict).is_empty(),
        "asked before the interval"
    );
    assert_eq!(verdict.engine.next_deadline().min(interval), interval);
    let mut asked = Vec::new();
    for turn in 1..=3u32 {
        let now = at(interval * turn);
        verdict.engine.tick(now).unwrap();
        let peers = catch_ups(&mut verdict);
        assert_eq!(peers.len(), 1, "one catch-up per interval");
        asked.push(peers[0]);
        verdict.engine.caught_up(now).unwrap();
    }
    let expected: BTreeSet<_> = ahead.iter().map(|&v| chain.keys[v].peer).collect();
    assert_eq!(
        asked[..2].iter().copied().collect::<BTreeSet<_>>(),
        expected
    );
    assert_eq!(asked[2], asked[0], "the turn comes round again");
}

/// G6-T3 found a node that held a quorum of `Commit` votes for a block at its own height, but
/// not the proposal, with no one ahead to see: the others waited for it in silence (D37). Such a
/// quorum, held a re-broadcast and a catch-up interval without a decision, starts a catch-up of a
/// voter's registered transport peer, never of the peer that relayed the votes; the next one
/// rests a whole interval from the end of the last; the status says so throughout.
#[test]
fn d37_an_undecided_quorum_catches_up_from_the_voters_after_a_wait() {
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let voters: Vec<usize> = (0..4)
        .filter(|&v| chain.keys[v].id != verdict.engine.me())
        .collect();
    let catch_ups = |verdict: &mut Verdict| -> Vec<PeerId> {
        verdict
            .engine
            .take_effects()
            .into_iter()
            .filter_map(|e| match e {
                Effect::CatchUp { peer } => Some(peer),
                _ => None,
            })
            .collect()
    };
    let at = |mono: Duration| Now {
        mono,
        wall_ms: NOW.wall_ms,
    };
    // Every vote arrives through one relay that is no validator's transport peer.
    let relay = PeerId { id: [0xEE; 32] };
    let block = BlockId([5; 32]);
    for &v in &voters {
        let bytes = vote_bytes(&chain, v, 1, 0, VotePhase::Commit, block);
        verdict
            .engine
            .on_consensus(NOW, relay, chain.keys[v].peer, &bytes)
            .unwrap();
    }
    let status = verdict.engine.status();
    assert!(status.undecided_quorum, "the quorum is held, undecided");
    assert_eq!((status.catch_ups, status.catching_up), (0, false));
    assert!(catch_ups(&mut verdict).is_empty(), "no catch-up at once");

    // Not before a re-broadcast and a catch-up interval: a proposer still up re-sends first.
    let wait = common::FAST.rebroadcast + common::FAST.catch_up;
    verdict
        .engine
        .tick(at(wait - Duration::from_millis(1)))
        .unwrap();
    assert!(catch_ups(&mut verdict).is_empty(), "asked before the wait");
    verdict.engine.tick(at(wait)).unwrap();
    let first = catch_ups(&mut verdict);
    let registered: BTreeSet<PeerId> = voters.iter().map(|&v| chain.keys[v].peer).collect();
    assert_eq!(first.len(), 1, "one catch-up");
    assert!(
        registered.contains(&first[0]),
        "a voter's own transport peer"
    );
    assert_ne!(first[0], relay, "never the relay");
    let status = verdict.engine.status();
    assert_eq!((status.catch_ups, status.catching_up), (1, true));

    // It runs long and brings nothing. The next waits a whole interval from its end.
    let end = wait + Duration::from_secs(2);
    verdict.engine.caught_up(at(end)).unwrap();
    let status = verdict.engine.status();
    assert_eq!(
        (status.catching_up, status.catch_ups_empty),
        (false, 1),
        "counted as empty"
    );
    verdict
        .engine
        .tick(at(end + common::FAST.catch_up - Duration::from_millis(1)))
        .unwrap();
    assert!(
        catch_ups(&mut verdict).is_empty(),
        "asked again before a whole interval after the end"
    );
    verdict
        .engine
        .tick(at(end + common::FAST.catch_up))
        .unwrap();
    let second = catch_ups(&mut verdict);
    assert_eq!(second.len(), 1);
    assert!(registered.contains(&second[0]));
    assert_ne!(second[0], first[0], "the turn moves on");
}

/// The soak found two honest validators held at a round for good, the third a round ahead (D38).
/// The third's vote at the round they were about to reach had arrived after its vote at a higher
/// one: the keeper dropped it, as its bound drops a voter's lower future round, while the
/// pipeline remembered it, so every re-broadcast of it was refused as a duplicate. Here: voter X
/// at round 2, then X's precommit at round 1 (dropped); the node skips to round 1, where A and B
/// precommit, and X's precommit arrives again. Counted, it completes the round's `2f + 1`
/// precommits, and the node moves on to round 2.
#[test]
fn d38_a_vote_dropped_as_stale_is_counted_when_it_comes_again() {
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let others: Vec<usize> = (0..4)
        .filter(|&v| chain.keys[v].id != verdict.engine.me())
        .collect();
    let (a, b, x) = (others[0], others[1], others[2]);
    let deliver = |verdict: &mut Verdict, v: usize, round: u32, phase: VotePhase| {
        let peer = chain.keys[v].peer;
        let bytes = vote_bytes(&chain, v, 1, round, phase, BlockId::NIL);
        verdict
            .engine
            .on_consensus(NOW, peer, peer, &bytes)
            .unwrap();
    };
    // X is two rounds ahead, and its round-1 precommit arrives after its round-2 prevote: the
    // keeper drops it, below X's highest future round.
    deliver(&mut verdict, x, 2, VotePhase::Prepare);
    deliver(&mut verdict, x, 1, VotePhase::Commit);
    assert_eq!(verdict.engine.status().round, Some(0));
    // A at round 1 too: f + 1 validators above round 0, so the node skips to round 1.
    deliver(&mut verdict, a, 1, VotePhase::Prepare);
    assert_eq!(verdict.engine.status().round, Some(1), "skipped to round 1");
    // A and B precommit at round 1, and X's precommit comes again, as its re-broadcast would.
    deliver(&mut verdict, a, 1, VotePhase::Commit);
    deliver(&mut verdict, b, 1, VotePhase::Commit);
    deliver(&mut verdict, x, 1, VotePhase::Commit);
    // Three precommits at round 1 start its precommit timeout; when it fires, round 2.
    let later = Now {
        mono: Duration::from_secs(5),
        wall_ms: NOW.wall_ms,
    };
    verdict.engine.tick(later).unwrap();
    assert!(
        verdict.engine.status().round >= Some(2),
        "held at round {:?}: the re-sent precommit was refused as a duplicate",
        verdict.engine.status().round
    );
}

/// The keeper's other drop (D41). X's round-1 precommit arrives first and is kept as X's one
/// future round; X's round-2 prevote replaces it, as a re-broadcast, which resends a voter's
/// votes of every round in order, delivers them to a node behind. The node skips to round 1 on
/// A's message; A and B precommit, and X's precommit comes again. Counted, it completes the
/// round's `2f + 1` precommits and the node moves on to round 2. Before D41 the pipeline still
/// remembered it and refused it as a duplicate: the node held two precommits with no timeout to
/// wait for, the shape of the stall the CI matrix's G6-T4 run reported.
#[test]
fn d41_a_vote_replaced_by_a_higher_round_is_counted_when_it_comes_again() {
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let others: Vec<usize> = (0..4)
        .filter(|&v| chain.keys[v].id != verdict.engine.me())
        .collect();
    let (a, b, x) = (others[0], others[1], others[2]);
    let deliver = |verdict: &mut Verdict, v: usize, round: u32, phase: VotePhase| {
        let peer = chain.keys[v].peer;
        let bytes = vote_bytes(&chain, v, 1, round, phase, BlockId::NIL);
        verdict
            .engine
            .on_consensus(NOW, peer, peer, &bytes)
            .unwrap();
    };
    // X's round-1 precommit, then its round-2 prevote: the second replaces the first.
    deliver(&mut verdict, x, 1, VotePhase::Commit);
    deliver(&mut verdict, x, 2, VotePhase::Prepare);
    assert_eq!(verdict.engine.status().round, Some(0));
    // A at round 1: with X ahead, f + 1 validators above round 0, so the node skips to round 1.
    deliver(&mut verdict, a, 1, VotePhase::Prepare);
    assert_eq!(verdict.engine.status().round, Some(1), "skipped to round 1");
    // A and B precommit at round 1, and X's precommit comes again, as its re-broadcast would.
    deliver(&mut verdict, a, 1, VotePhase::Commit);
    deliver(&mut verdict, b, 1, VotePhase::Commit);
    deliver(&mut verdict, x, 1, VotePhase::Commit);
    assert_eq!(
        verdict.engine.status().held.1,
        3,
        "X's re-sent precommit is held"
    );
    // Three precommits at round 1 start its precommit timeout; when it fires, round 2.
    let later = Now {
        mono: Duration::from_secs(5),
        wall_ms: NOW.wall_ms,
    };
    verdict.engine.tick(later).unwrap();
    assert!(
        verdict.engine.status().round >= Some(2),
        "held at round {:?}: the re-sent precommit was refused as a duplicate",
        verdict.engine.status().round
    );
}

#[test]
fn a_double_vote_is_kept_and_published_as_evidence() {
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let v = verdict.leader;
    let peer = chain.keys[v].peer;
    for block in [BlockId([5; 32]), BlockId([6; 32])] {
        let bytes = vote_bytes(&chain, v, 1, 0, VotePhase::Prepare, block);
        verdict
            .engine
            .on_consensus(NOW, peer, peer, &bytes)
            .unwrap();
    }
    let published: Vec<Evidence> = verdict
        .engine
        .take_effects()
        .into_iter()
        .filter_map(|e| match e {
            Effect::PublishConsensus(bytes) => match ConsensusMessage::decode(&bytes) {
                Ok(ConsensusMessage::Evidence(evidence)) => Some(evidence),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(published.len(), 1, "the double vote is published once");
    assert_eq!(published[0].offender(), chain.keys[v].id);
    assert_eq!(verdict.engine.evidence().unwrap(), published, "and kept");
    assert_eq!(verdict.engine.status().evidence, 1);
}

/// `v`'s double prevote at `(1, round)`, as evidence, in bytes.
fn double_prevote(chain: &Chain, v: usize, round: u32) -> Vec<u8> {
    let vote = |block| {
        let bytes = vote_bytes(chain, v, 1, round, VotePhase::Prepare, block);
        match ConsensusMessage::decode(&bytes) {
            Ok(ConsensusMessage::Vote(vote)) => vote,
            other => panic!("not a vote: {other:?}"),
        }
    };
    let double = DoubleSign::new(vote(BlockId([5; 32])), vote(BlockId([6; 32]))).unwrap();
    ConsensusMessage::Evidence(Evidence::DoubleSign(double)).encode()
}

/// D32: a validator can make a new, valid piece of evidence against itself at every slot there
/// is, and before the cap every node wrote each to disk for good and passed it on. Now each keeps
/// and passes on [`EVIDENCE_CAP`] against one validator, received and found together, across a
/// restart. More is refused at nobody's cost: whoever sent it may hold less.
#[test]
fn d32_evidence_against_one_validator_is_kept_and_forwarded_up_to_a_cap() {
    let chain = Arc::new(Chain::new(4, "devnet-g7-d32"));
    let (me, v, other, relay) = (0, 1, 2, chain.keys[3].peer);
    let dir = TempDir::new("d32");
    let path = dir.path().join("consensus.redb");
    let open = || {
        Engine::open(
            chain.config(me, common::FAST),
            memory_ledger(),
            chain.signer(me, dir.path()),
            ConsensusStore::open(&path, NET, chain.set.spec_id()).unwrap(),
            NOW,
        )
        .unwrap()
    };
    let cap = u32::try_from(EVIDENCE_CAP).unwrap();

    let mut engine = open();
    engine.take_effects();
    // All but one received; the slot each is for is free to its offender.
    for round in 1..cap {
        let bytes = double_prevote(&chain, v, round);
        let judged = engine.on_consensus(NOW, relay, relay, &bytes).unwrap();
        assert_eq!(judged, Propagation::Forward, "piece {round}");
    }
    drop(engine);

    // After a restart the count goes on from the store. The last one is found here, from two
    // votes, and published; the next is found too, and nothing is done with it.
    let mut engine = open();
    engine.take_effects();
    for (round, published) in [(0, 1), (cap, 0)] {
        for block in [BlockId([5; 32]), BlockId([6; 32])] {
            let bytes = vote_bytes(&chain, v, 1, round, VotePhase::Prepare, block);
            engine.on_consensus(NOW, relay, relay, &bytes).unwrap();
        }
        let evidence = engine
            .take_effects()
            .iter()
            .filter(|e| {
                matches!(e, Effect::PublishConsensus(bytes)
                    if matches!(ConsensusMessage::decode(bytes), Ok(ConsensusMessage::Evidence(_))))
            })
            .count();
        assert_eq!(evidence, published, "round {round}");
        assert_eq!(engine.status().evidence, EVIDENCE_CAP);
    }
    // Received past the cap: withheld, counted by name, and no one pays.
    for round in cap + 1..cap + 4 {
        let bytes = double_prevote(&chain, v, round);
        let judged = engine.on_consensus(NOW, relay, relay, &bytes).unwrap();
        assert_eq!(judged, Propagation::Withhold);
    }
    assert_eq!(engine.status().refused_by.get("enough_evidence"), Some(&3));
    assert!(engine.take_effects().is_empty());
    assert_eq!(engine.evidence().unwrap().len(), EVIDENCE_CAP);

    // Another validator's count is its own.
    let bytes = double_prevote(&chain, other, 1);
    let judged = engine.on_consensus(NOW, relay, relay, &bytes).unwrap();
    assert_eq!(judged, Propagation::Forward);
    assert_eq!(engine.evidence().unwrap().len(), EVIDENCE_CAP + 1);
}

/// D32: a validator can propose at once in every round it leads, and two ways or more in each.
/// What that leaves at a node is bounded: no body of a round not reached is fetched, executed or
/// recorded, and only the proposals the core keeps are remembered. Once the round is reached,
/// the body is fetched from who relayed it.
#[test]
fn d32_proposals_for_rounds_not_reached_cost_no_body() {
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let good = verdict.block(verdict.genesis_certificate(3));
    let relay = chain.keys[(verdict.leader + 2) % 4].peer;
    // Each a block of its own, by its timestamp, and one the ledger would refuse.
    let send = |verdict: &mut Verdict, round: u32, k: u64| {
        let mut block = good.clone();
        block.header.timestamp += k;
        block.header.state_root = [0xEE; 32];
        let keys = &chain.keys[verdict.leader];
        let pre_prepare = Vote::sign(
            &keys.vote_key(0),
            qc_suite(),
            NET,
            1,
            round,
            VotePhase::PrePrepare,
            block.id(),
            keys.id,
        )
        .unwrap();
        let envelope = ProposalEnvelope::new(pre_prepare, None, None, block.header.clone());
        let bytes = ConsensusMessage::Proposal(envelope.unwrap()).encode();
        verdict
            .engine
            .on_consensus(NOW, relay, relay, &bytes)
            .unwrap();
        block.id()
    };
    // Every fourth round has one leader. Twenty rounds, two blocks in each.
    let mut last = Vec::new();
    for k in 1..=20 {
        let round = 4 * u32::try_from(k).unwrap();
        last = vec![
            send(&mut verdict, round, 2 * k),
            send(&mut verdict, round, 2 * k + 1),
        ];
    }
    assert_eq!(fetches(&verdict.engine.take_effects()), vec![]);
    assert_eq!(verdict.engine.known_proposals(), 2, "the newest round's");
    assert!(verdict.engine.invalid_proposals().unwrap().is_empty());

    // In the round the node is in, the leader's first two are kept, and only those are fetched.
    let mut now = Vec::new();
    for k in 100..105 {
        now.push(send(&mut verdict, 0, k));
    }
    let asked: Vec<BlockId> = fetches(&verdict.engine.take_effects())
        .into_iter()
        .map(|(block, _)| block)
        .collect();
    assert_eq!(asked, now[..2]);
    assert_eq!(verdict.engine.known_proposals(), 4);

    // A second validator at round 80 takes the node there: now both of its blocks are fetched.
    let voter = (verdict.leader + 3) % 4;
    let bytes = vote_bytes(&chain, voter, 1, 80, VotePhase::Prepare, BlockId::NIL);
    let peer = chain.keys[voter].peer;
    verdict
        .engine
        .on_consensus(NOW, peer, peer, &bytes)
        .unwrap();
    assert_eq!(verdict.engine.status().round, Some(80));
    let builder = chain.keys[verdict.leader].peer;
    assert_eq!(
        fetches(&verdict.engine.take_effects()),
        vec![
            (last[0], vec![relay, builder]),
            (last[1], vec![relay, builder])
        ]
    );
}

// ─── Slashing (G7 · S4) ──────────────────────────────────────────────────────────────────────

#[test]
fn the_set_authority_names_the_chain_and_verifies_evidence_under_the_set() {
    let chain = Chain::new(4, "devnet-g7-authority");
    let authority = SetAuthority::new(chain.set.clone());
    assert_eq!(authority.chain_spec(), Some(chain.set.spec_id()));
    assert_eq!(
        authority.validators(),
        chain.keys.iter().map(|k| k.id).collect::<Vec<_>>()
    );
    // Two prevotes at one slot for two blocks, naming validator 1, signed with `signer`'s key.
    let double = |signer: usize| {
        let vote = |block: u8| {
            Vote::sign(
                &chain.keys[signer].vote_key(0),
                qc_suite(),
                NET,
                9,
                0,
                VotePhase::Prepare,
                BlockId([block; 32]),
                chain.keys[1].id,
            )
            .unwrap()
        };
        Evidence::DoubleSign(DoubleSign::new(vote(1), vote(2)).unwrap())
    };
    assert_eq!(authority.verify_evidence(&double(1)), Ok(()));
    assert!(
        authority.verify_evidence(&double(2)).is_err(),
        "signed with another validator's key"
    );
}

/// Whether `engine`'s ledger still holds validator `v`'s bond.
fn holds_bond<S: StateStore>(
    engine: &Engine<S, hux_signer::LocalSigner>,
    chain: &Chain,
    v: usize,
) -> bool {
    let bond = chain.bond(v).expect("a bonded chain");
    engine
        .ledger()
        .store()
        .resource(&bond.commitment())
        .unwrap()
        .is_some()
}

/// The slashes in `engine`'s chain: each committed transaction whose proof is evidence.
fn slashes_committed<S: StateStore>(
    engine: &Engine<S, hux_signer::LocalSigner>,
) -> Vec<Transaction> {
    (1..=engine.tip().height)
        .flat_map(|h| engine.ledger().store().block(h).unwrap().unwrap().body)
        .filter(|tx| matches!(tx.body.proofs[..], [LogicProof::Evidence(_)]))
        .collect()
}

/// Asserts that `engine`'s meter reports the slashes and parameter changes its ledger holds
/// (G7 · S9): each at the height of its block, and in `hux_slashes_total` and
/// `hux_parameter_changes_total`. Recounted here from the blocks, by each transaction's one
/// proof, and expected to be `(slashes, changes)`.
fn assert_economy_metered<S: StateStore>(
    engine: &Engine<S, hux_signer::LocalSigner>,
    expected: (u32, u32),
) {
    let records = engine.meter().records();
    let mut totals = (0, 0);
    for height in 1..=engine.tip().height {
        let block = engine.ledger().store().block(height).unwrap().unwrap();
        let recount = |is: fn(&[LogicProof]) -> bool| {
            block.body.iter().filter(|tx| is(&tx.body.proofs)).count() as u32
        };
        let here = (
            recount(|p| matches!(p, [LogicProof::Evidence(_)])),
            recount(|p| matches!(p, [LogicProof::Quorum { .. }])),
        );
        let cost = records
            .iter()
            .find(|r| r.height == height)
            .and_then(|r| r.block.as_ref())
            .unwrap_or_else(|| panic!("height {height} is not reported"));
        assert_eq!((cost.slashes, cost.changes), here, "height {height}");
        totals = (totals.0 + here.0, totals.1 + here.1);
    }
    assert_eq!(totals, expected);
    let text = engine.meter().render();
    assert!(
        text.contains(&format!("hux_slashes_total {}\n", expected.0)),
        "{text}"
    );
    assert!(
        text.contains(&format!("hux_parameter_changes_total {}\n", expected.1)),
        "{text}"
    );
}

#[test]
fn g7_e2_a_double_vote_on_a_bonded_chain_burns_the_bond_once() {
    let chain = Arc::new(Chain::bonded(4, "devnet-g7-e2"));
    let mut harness = Harness::memory(chain.clone());
    harness.run_to(2);
    // Validator 3 prevotes two blocks at the height validator 0 is in a round of: evidence there.
    // (Between heights, messages for the next one are held, one per slot, and the second refused
    // as a duplicate of the first: `messages_for_the_next_height_wait_for_it`.)
    const V: usize = 3;
    harness.run_until(100_000, |h| h.engine(0).status().round.is_some());
    let height = harness.engine(0).tip().height + 1;
    for block in [BlockId([5; 32]), BlockId([6; 32])] {
        let bytes = vote_bytes(&chain, V, height, 0, VotePhase::Prepare, block);
        harness.inject(0, V, &bytes);
    }
    assert_eq!(
        harness.engine(0).status().slashes,
        1,
        "a slash built at once"
    );
    // The slash is gossiped and committed: the bond is gone on every ledger.
    harness.run_until(2_000_000, |h| {
        h.engines
            .iter()
            .flatten()
            .all(|e| !holds_bond(e, &chain, V))
    });
    let tip = harness
        .engines
        .iter()
        .flatten()
        .map(|e| e.tip().height)
        .min()
        .unwrap();
    assert!(agree(&harness, tip));
    for engine in harness.engines.iter().flatten() {
        let committed = slashes_committed(engine);
        assert_eq!(committed.len(), 1, "one slash committed");
        assert_eq!(
            committed[0].body.consumed,
            vec![chain.bond(V).unwrap().commitment()]
        );
        for honest in 0..3 {
            assert!(holds_bond(engine, &chain, honest), "an honest bond burned");
        }
    }
    // Every node came to keep the evidence; only validator 0 built a slash: the others found it
    // pooled already, since a slash is published before its evidence.
    harness.run_until(100_000, |h| {
        h.engines.iter().flatten().all(|e| e.status().evidence == 1)
    });
    let built: usize = harness
        .engines
        .iter()
        .flatten()
        .map(|e| e.status().slashes)
        .sum();
    assert_eq!(built, 1);

    // New evidence against the burned bond is kept, and makes no second slash.
    harness.run_until(100_000, |h| h.engine(0).status().round.is_some());
    let height = harness.engine(0).tip().height + 1;
    for block in [BlockId([7; 32]), BlockId([8; 32])] {
        let bytes = vote_bytes(&chain, V, height, 0, VotePhase::Prepare, block);
        harness.inject(0, V, &bytes);
    }
    assert_eq!(harness.engine(0).status().evidence, 2);
    assert_eq!(harness.engine(0).status().slashes, 1);
    harness.run_to(tip + 2);
    assert!(agree(&harness, tip + 2));
    for engine in harness.engines.iter().flatten() {
        assert_economy_metered(engine, (1, 0));
    }
}

#[test]
fn evidence_on_an_unbonded_chain_slashes_nothing() {
    // Every chain made before G7 is unbonded: evidence is kept and published as it was, and
    // nothing more.
    let mut verdict = Verdict::new();
    let chain = verdict.chain.clone();
    let v = verdict.leader;
    for block in [BlockId([5; 32]), BlockId([6; 32])] {
        let bytes = vote_bytes(&chain, v, 1, 0, VotePhase::Prepare, block);
        let peer = chain.keys[v].peer;
        verdict
            .engine
            .on_consensus(NOW, peer, peer, &bytes)
            .unwrap();
    }
    assert_eq!(verdict.engine.status().evidence, 1);
    assert_eq!(verdict.engine.status().slashes, 0);
    assert!(
        !verdict
            .engine
            .take_effects()
            .iter()
            .any(|e| matches!(e, Effect::PublishTransaction(_)))
    );
}

#[test]
fn g7_e3_a_causal_regression_is_convicted_from_headers_and_slashed() {
    let mut verdict = Verdict::on(Chain::bonded(4, "devnet-g7-e3"));
    let chain = verdict.chain.clone();
    let leader = &chain.keys[verdict.leader];
    // Block 1 with genesis's stamp repeated: its counter does not follow its parent's.
    let mut block = verdict.block(verdict.genesis_certificate(3));
    block.header.causal_stamp = verdict.ledger.tip().unwrap().unwrap().causal_stamp;
    verdict.propose(&block);
    verdict
        .engine
        .on_block(NOW, Some(leader.peer), block.id(), Some(block.clone()))
        .unwrap();
    let effects = verdict.engine.take_effects();
    assert_eq!(Verdict::prevote(&effects), Some(BlockId::NIL));

    // Evidence against the leader, from the PrePrepare, the header and the tip's header alone.
    let kept = verdict.engine.evidence().unwrap();
    assert_eq!(kept.len(), 1);
    let Evidence::CausalRegression(regression) = &kept[0] else {
        panic!("not a causal regression: {:?}", kept[0]);
    };
    assert_eq!(regression.offender(), leader.id);
    assert_eq!(regression.header(), &block.header);
    assert!(
        effects.iter().any(|e| matches!(e,
        Effect::PublishConsensus(bytes)
            if ConsensusMessage::decode(bytes) == Ok(ConsensusMessage::Evidence(kept[0].clone()))))
    );
    // And a slash of the leader's bond, admitted and published.
    let slash = effects
        .iter()
        .find_map(|e| match e {
            Effect::PublishTransaction(bytes) => Some(Transaction::decode(bytes).unwrap()),
            _ => None,
        })
        .expect("a slash published");
    assert_eq!(
        slash.body.consumed,
        vec![chain.bond(verdict.leader).unwrap().commitment()]
    );
    assert_eq!(
        slash.body.proofs,
        vec![LogicProof::Evidence(Box::new(kept[0].clone()))]
    );
    assert_eq!(verdict.engine.status().slashes, 1);
    assert_eq!(verdict.engine.status().mempool, 1);
    // It is still an invalid proposal, recorded with why (D34).
    let records = verdict.engine.invalid_proposals().unwrap();
    assert_eq!(records.len(), 1);
    assert!(
        records[0].reason.starts_with("the ledger"),
        "{}",
        records[0].reason
    );
}

#[test]
fn received_evidence_is_slashed_by_a_node_that_never_saw_the_offence() {
    // Evidence gossiped to a node that saw neither vote: it keeps it and slashes, once, as the
    // node that found it would. (In the cluster this path is redundant with the finder's, so
    // only here does it decide anything.)
    let mut verdict = Verdict::on(Chain::bonded(4, "devnet-g7-received"));
    let chain = verdict.chain.clone();
    let v = verdict.leader;
    let vote = |block: u8| {
        let k = &chain.keys[v];
        Vote::sign(
            &k.vote_key(0),
            qc_suite(),
            NET,
            1,
            0,
            VotePhase::Prepare,
            BlockId([block; 32]),
            k.id,
        )
        .unwrap()
    };
    // At the engine's height: evidence far outside its window is not taken, as any message.
    let evidence = Evidence::DoubleSign(DoubleSign::new(vote(1), vote(2)).unwrap());
    let bytes = ConsensusMessage::Evidence(evidence.clone()).encode();
    // Relayed by another validator, not the offender.
    let relay = chain.keys[(v + 2) % 4].peer;
    for _ in 0..2 {
        verdict
            .engine
            .on_consensus(NOW, relay, relay, &bytes)
            .unwrap();
    }
    assert_eq!(verdict.engine.evidence().unwrap(), vec![evidence.clone()]);
    assert_eq!(
        verdict.engine.status().slashes,
        1,
        "once, though it came twice"
    );
    let slashes: Vec<Transaction> = verdict
        .engine
        .take_effects()
        .into_iter()
        .filter_map(|e| match e {
            Effect::PublishTransaction(bytes) => Some(Transaction::decode(&bytes).unwrap()),
            _ => None,
        })
        .collect();
    assert_eq!(slashes.len(), 1);
    assert_eq!(
        slashes[0].body.consumed,
        vec![chain.bond(v).unwrap().commitment()]
    );
    assert_eq!(
        slashes[0].body.proofs,
        vec![LogicProof::Evidence(Box::new(evidence))]
    );
}

#[test]
fn evidence_kept_before_a_restart_is_slashed_on_opening() {
    // A node that kept evidence and stopped before its slash was committed slashes again when
    // it opens: the slash is rebuilt from the consensus store, not lost with the mempool.
    let chain = Arc::new(Chain::bonded(4, "devnet-g7-reopen"));
    let v = 2;
    let me = (v + 1) % 4;
    let k = &chain.keys[v];
    let vote = |block: u8| {
        Vote::sign(
            &k.vote_key(0),
            qc_suite(),
            NET,
            1,
            0,
            VotePhase::Prepare,
            BlockId([block; 32]),
            k.id,
        )
        .unwrap()
    };
    let evidence = Evidence::DoubleSign(DoubleSign::new(vote(1), vote(2)).unwrap());
    let mut store = chain.memory_store();
    assert!(store.save_evidence(&evidence).unwrap());
    let dir = TempDir::new("reopen");
    let mut engine = Engine::open(
        chain.config(me, common::FAST),
        memory_ledger(),
        chain.signer(me, dir.path()),
        store,
        NOW,
    )
    .unwrap();
    assert_eq!(engine.status().evidence, 1);
    assert_eq!(engine.status().slashes, 1);
    assert_eq!(engine.status().mempool, 1);
    let slash = engine
        .take_effects()
        .into_iter()
        .find_map(|e| match e {
            Effect::PublishTransaction(bytes) => Some(Transaction::decode(&bytes).unwrap()),
            _ => None,
        })
        .expect("the slash published on opening");
    assert_eq!(
        slash.body.consumed,
        vec![chain.bond(v).unwrap().commitment()]
    );
}

#[test]
fn a_block_refused_for_another_reason_convicts_no_one() {
    // A wrong state root is an invalid proposal, not evidence: nothing to slash for.
    let mut verdict = Verdict::on(Chain::bonded(4, "devnet-g7-no-conviction"));
    let mut block = verdict.block(verdict.genesis_certificate(3));
    block.header.state_root = [0xEE; 32];
    verdict.propose(&block);
    assert_eq!(verdict.deliver(block.id(), block), Some(BlockId::NIL));
    assert_eq!(verdict.engine.invalid_proposals().unwrap().len(), 1);
    assert_eq!(verdict.engine.status().evidence, 0);
    assert_eq!(verdict.engine.status().slashes, 0);
}

// ─── G7 · S5: parameters ─────────────────────────────────────────────────────────────────────

#[test]
fn the_set_authority_gives_each_validator_its_registered_transaction_key() {
    let chain = Chain::governed(4, "devnet-g7-keys");
    let authority = SetAuthority::new(chain.set.clone());
    for keys in &chain.keys {
        assert_eq!(
            authority.transaction_key(&keys.id),
            Some(keys.tx_key().public_key()),
            "the key the registration binds, and the one the validator holds"
        );
        assert_ne!(
            authority.transaction_key(&keys.id),
            Some(keys.vote_key(0).public_key()),
            "never a vote key"
        );
    }
    assert_eq!(authority.transaction_key(&ValidatorId([0xEE; 32])), None);
    // `hux-state` cannot depend on consensus, so it keeps its own quorum: the same one, for
    // every set size a chain spec admits.
    for n in 1..=hux_types::consensus::MAX_VALIDATORS {
        assert_eq!(quorum(n), hux_consensus::set::quorum(n), "n = {n}");
    }
    assert_eq!(quorum(chain.n()), chain.set.quorum());
}

#[test]
fn g7_e4_a_parameter_change_is_committed_everywhere_and_binds_the_next_block() {
    let chain = Arc::new(Chain::governed(4, "devnet-g7-e4"));
    let mut harness = Harness::memory(chain.clone());
    harness.run_to(1);
    // Validators 0, 1 and 2, a quorum of four, raise the price from 0 to 1: every payment here,
    // which burns nothing, is underpaid under it.
    let raised = Parameters {
        gas_price: 1,
        ..params().governed()
    };
    let keys: Vec<_> = (0..3).map(|i| chain.keys[i].tx_key()).collect();
    let signers: Vec<_> = (0..3).map(|i| (chain.keys[i].id, &keys[i])).collect();
    let change =
        builder::change_parameters(NET, chain.parameters().unwrap(), &raised, &signers).unwrap();
    // Submitted together, so pooled together everywhere: whoever proposes next includes both,
    // and the payment is valid there, in the block of inclusion, under the old price.
    let free = payment(0);
    harness.submit(0, &change);
    harness.submit(1, &free);
    harness.run_until(2_000_000, |h| {
        h.engines
            .iter()
            .flatten()
            .all(|e| e.ledger().parameters().unwrap().gas_price == 1)
    });
    let engine = harness.engine(0);
    let included = (1..=engine.tip().height)
        .find(|&h| {
            let block = engine.ledger().store().block(h).unwrap().unwrap();
            block.body.iter().any(|tx| tx.id() == change.id())
        })
        .expect("the change committed");
    let block = engine.ledger().store().block(included).unwrap().unwrap();
    assert!(
        block.body.iter().any(|tx| tx.id() == free.id()),
        "the payment beside the change, under the old price"
    );
    // From the next block on, every node judges under the new price: the same payment, from
    // another coin, is refused by every pool, and the chain goes on without it.
    let late = payment(1);
    for i in 0..chain.n() {
        assert!(
            matches!(
                harness.engine_mut(i).submit(late.encode()),
                Err(Refusal::Invalid(StfError::Invalid(
                    InvalidTx::Underpaid { .. }
                )))
            ),
            "validator {i} admitted an underpaid transfer"
        );
    }
    harness.run_to(included + 2);
    assert!(agree(&harness, included + 2));
    for engine in harness.engines.iter().flatten() {
        assert_eq!(
            engine.ledger().parameters().unwrap(),
            params().governed_by(&raised)
        );
        assert_economy_metered(engine, (0, 1));
    }
}

// ─── D20's replay ────────────────────────────────────────────────────────────────────────────

const GOLDEN: &str = "tests/golden/node_replay_v1.txt";
/// The replay's chain spec, kept: registrations are signed with randomised SLH-DSA, so a spec
/// made at run time would give another genesis every run.
const SPEC: &str = "tests/golden/node_replay_spec_v1.hex";
const HEIGHTS: u64 = 64;

/// Four validators of `spec`, 64 heights, one payment submitted before each height to a
/// validator in turn: each height's decision round, block and state root, then the tip.
fn replay(spec: &ChainSpec) -> String {
    let chain = Arc::new(Chain::from_spec(spec.clone()));
    let mut harness = Harness::memory(chain);
    for height in 1..=HEIGHTS {
        harness.submit(height as usize % 4, &payment(height - 1));
        harness.run_to(height);
    }
    assert!(agree(&harness, HEIGHTS));
    let store = harness.engine(0).ledger().store();
    let mut text = String::from(
        "# G6 · S7 — D20's replay over real ledgers: height, decision round, block id, state root, transactions\n",
    );
    for h in 1..=HEIGHTS {
        let block = store.block(h).unwrap().unwrap();
        // A height's decision round is its certificate's, carried by the next block.
        let round = store
            .block(h + 1)
            .unwrap()
            .map_or_else(|| "-".into(), |b| b.qc.unwrap().round.to_string());
        text.push_str(&format!(
            "{h} {round} {} {} {}\n",
            hex(&block.id().0),
            hex(&block.header.state_root),
            block.body.len()
        ));
    }
    let tip = harness.engine(0).tip();
    text.push_str(&format!(
        "tip {} {} {}\n",
        tip.height,
        hex(&tip.id.0),
        hex(&store.block(tip.height).unwrap().unwrap().header.state_root)
    ));
    text
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let text = text.trim();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn d20_a_64_height_chain_over_real_ledgers_is_pinned() {
    let root = env!("CARGO_MANIFEST_DIR");
    let (golden, spec_path) = (format!("{root}/{GOLDEN}"), format!("{root}/{SPEC}"));
    if std::env::var("HUX_WRITE_GOLDEN").as_deref() == Ok("1") {
        let spec = Chain::new(4, "devnet-s7-replay").set.spec().clone();
        let text = replay(&spec);
        std::fs::create_dir_all(std::path::Path::new(&golden).parent().unwrap()).unwrap();
        std::fs::write(&spec_path, hex(&spec.encode()) + "\n").unwrap();
        std::fs::write(&golden, &text).unwrap();
        return;
    }
    let spec = std::fs::read_to_string(&spec_path)
        .unwrap_or_else(|_| panic!("missing {SPEC}: write it once with HUX_WRITE_GOLDEN=1"));
    let spec = ChainSpec::decode(&unhex(&spec)).unwrap();
    let text = replay(&spec);
    assert_eq!(replay(&spec), text, "the run is not deterministic");
    let pinned = std::fs::read_to_string(&golden)
        .unwrap_or_else(|_| panic!("missing {GOLDEN}: write it once with HUX_WRITE_GOLDEN=1"));
    assert!(
        text == pinned,
        "the chain moved: what is committed, or when, changed. If deliberate, re-pin with \
         HUX_WRITE_GOLDEN=1 and say why in the commit.\n--- pinned\n{pinned}\n--- now\n{text}"
    );
}

// ─── G7 · S7: a signer that does not answer ─────────────────────────────────────────────────

/// A signer that can be switched off: then every call is `Unavailable`, as a signer process
/// restarting is. With `signs` off, only signing is: what a signer lost mid-height looks like
/// once the height has started. `wrong` makes every vote request answer `WrongStore` instead.
struct Switch {
    inner: hux_signer::LocalSigner,
    up: Arc<std::sync::atomic::AtomicBool>,
    signs: Arc<std::sync::atomic::AtomicBool>,
    wrong: bool,
}

impl Switch {
    /// Validator `i`'s signer on a log in `dir`, answering every call until switched off.
    fn new(chain: &Chain, i: usize, dir: &std::path::Path) -> Switch {
        Switch {
            inner: chain.signer(i, dir),
            up: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            signs: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            wrong: false,
        }
    }
}

impl hux_signer::VoteSigner for Switch {
    fn sign(
        &mut self,
        slot: hux_signer::Slot,
        block_id: BlockId,
    ) -> Result<Vote, hux_signer::SignerError> {
        if self.wrong {
            return Err(hux_signer::SignerError::WrongStore(
                "another validator".into(),
            ));
        }
        if !self.up.load(std::sync::atomic::Ordering::SeqCst)
            || !self.signs.load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(hux_signer::SignerError::Unavailable("switched off".into()));
        }
        self.inner.sign(slot, block_id)
    }

    fn signed_at(&self, height: u64) -> Result<Vec<Vote>, hux_signer::SignerError> {
        if !self.up.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(hux_signer::SignerError::Unavailable("switched off".into()));
        }
        self.inner.signed_at(height)
    }
}

/// One engine alone on virtual time: its effects go nowhere (a validator alone needs no one).
struct Alone {
    engine: Engine<hux_state::store::memory::MemoryStore, Switch>,
    clock: Duration,
}

impl Alone {
    /// A one-validator chain's engine on `signer`, at virtual time zero.
    fn open(chain: &Chain, signer: Switch) -> Alone {
        let start = Now {
            mono: Duration::ZERO,
            wall_ms: common::GENESIS_MS,
        };
        let engine = Engine::open(
            chain.config(0, common::FAST),
            memory_ledger(),
            signer,
            chain.memory_store(),
            start,
        )
        .unwrap();
        Alone {
            engine,
            clock: Duration::ZERO,
        }
    }

    fn now(&self) -> Now {
        Now {
            mono: self.clock,
            wall_ms: common::GENESIS_MS + u64::try_from(self.clock.as_millis()).unwrap(),
        }
    }

    /// Runs the engine's timers until `done` holds, or until `limit` of virtual time has
    /// passed. Whether `done` held. Every tick must succeed, the engine never faulting here, and
    /// leave the next deadline in the future.
    fn run_until(&mut self, limit: Duration, done: impl Fn(&hux_node::Status) -> bool) -> bool {
        let end = self.clock + limit;
        loop {
            if done(&self.engine.status()) {
                return true;
            }
            let next = self.engine.next_deadline();
            if next > end {
                self.clock = end;
                return done(&self.engine.status());
            }
            self.clock = self.clock.max(next);
            let now = self.now();
            self.engine.tick(now).expect("the engine faulted");
            self.engine.take_effects();
            // Every deadline due was served: one still due would make a driver spin.
            assert!(
                self.engine.next_deadline() > self.clock,
                "the engine's next deadline is not after {:?}",
                self.clock
            );
        }
    }
}

#[test]
fn g7_s7_an_unreachable_signer_costs_votes_not_the_engine() {
    let chain = Chain::new(1, "devnet-s7-switch");
    let dir = TempDir::new("s7-switch");
    let signer = Switch::new(&chain, 0, dir.path());
    let up = signer.up.clone();
    let mut alone = Alone::open(&chain, signer);
    assert!(alone.run_until(Duration::from_secs(30), |s| s.tip.height >= 3));

    // Alone, a validator decides a height in the tick that starts it, so between ticks it is
    // always between heights: the next height waits for its start, which asks the signer what
    // it signed there.
    assert_eq!(alone.engine.status().round, None);
    up.store(false, std::sync::atomic::Ordering::SeqCst);
    let stalled = alone.engine.status().tip.height;
    let before = alone.engine.status().signer_unreachable;

    // Five seconds without an answer: every tick succeeds (`run_until` says so), no block is
    // decided, the engine always holds a retry within `SIGNER_RETRY`, and the retries count.
    let retry = hux_node::engine::SIGNER_RETRY;
    for _ in 0..20 {
        assert!(
            !alone.run_until(retry, |s| s.tip.height > stalled),
            "a block without a signer"
        );
        assert!(
            alone.engine.next_deadline() <= alone.clock + retry,
            "no retry pending at {:?}: next {:?}",
            alone.clock,
            alone.engine.next_deadline()
        );
    }
    let status = alone.engine.status();
    assert_eq!(
        status.round, None,
        "a height started without the signer's memory of it"
    );
    let retries = status.signer_unreachable - before;
    assert!(
        retries >= 20,
        "{retries} unanswered requests in 20 retry periods of {retry:?}"
    );

    // Answered again: a block within two retries, and the chain goes on.
    up.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(alone.run_until(retry * 2, |s| s.tip.height > stalled));
    assert!(alone.run_until(Duration::from_secs(30), |s| s.tip.height >= stalled + 3));
    let status = alone.engine.status();
    assert_eq!(status.unsigned, 0, "nothing was refused");
    assert_eq!(
        status.signer_unreachable,
        before + retries,
        "counted only while away"
    );
}

#[test]
fn g7_s7_a_signer_lost_mid_height_costs_its_votes_not_the_engine() {
    // The signer answers what it signed, so the height starts, and then signs nothing: the
    // signer lost after the height began. Alone, the validator's own votes are its quorum, and
    // no round times out before a quorum of votes is seen: skipped for good, its proposal would
    // leave the height waiting forever. So the engine asks again, every `SIGNER_RETRY`.
    let chain = Chain::new(1, "devnet-s7-mid");
    let dir = TempDir::new("s7-mid");
    let signer = Switch::new(&chain, 0, dir.path());
    let signs = signer.signs.clone();
    let mut alone = Alone::open(&chain, signer);
    assert!(alone.run_until(Duration::from_secs(30), |s| s.tip.height >= 3));
    signs.store(false, std::sync::atomic::Ordering::SeqCst);
    let stalled = alone.engine.status().tip.height;

    // The height starts (the signer answered `signed_at`), and then waits.
    assert!(
        alone.run_until(Duration::from_secs(5), |s| s.round.is_some()),
        "the height never started"
    );
    let before = alone.engine.status().signer_unreachable;
    let retry = hux_node::engine::SIGNER_RETRY;
    for _ in 0..20 {
        assert!(
            !alone.run_until(retry, |s| s.tip.height > stalled),
            "a block without a vote"
        );
        assert!(
            alone.engine.next_deadline() <= alone.clock + retry,
            "no retry pending at {:?}",
            alone.clock
        );
    }
    let status = alone.engine.status();
    assert_eq!(status.round, Some(0), "the round waits for its votes");
    assert!(
        status.signer_unreachable - before >= 20,
        "{} unanswered requests in 20 retry periods",
        status.signer_unreachable - before
    );
    assert_eq!(status.unsigned, 0, "an absence is not a refusal");

    // Signing again: the proposal asked for again is signed, and the height decided, within two
    // retries, still in round 0; then the chain goes on.
    signs.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        alone.run_until(retry * 2, |s| s.tip.height > stalled),
        "never asked again"
    );
    assert!(alone.run_until(Duration::from_secs(30), |s| s.tip.height >= stalled + 3));
}

#[test]
fn g7_s7_a_signer_down_at_the_first_start_is_waited_for() {
    // Down from the first instant: the engine opens (an absence is not a fault), but neither the
    // genesis `Commit` vote nor the first height's start is answered. Block 1 carries genesis's
    // certificate, which needs that vote: alone, nothing can be built until it is signed.
    let chain = Chain::new(1, "devnet-s7-first");
    let dir = TempDir::new("s7-first");
    let signer = Switch::new(&chain, 0, dir.path());
    let up = signer.up.clone();
    up.store(false, std::sync::atomic::Ordering::SeqCst);
    let mut alone = Alone::open(&chain, signer);
    assert!(!alone.run_until(Duration::from_secs(5), |s| s.tip.height > 0));
    let status = alone.engine.status();
    assert!(!status.certified, "genesis certified without its vote");
    assert!(status.signer_unreachable >= 20, "{status:?}");

    // Up: the genesis vote asked for again is signed, and the chain begins.
    up.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(alone.run_until(Duration::from_secs(30), |s| s.tip.height >= 3));
}

#[test]
fn a_signer_for_another_validator_stops_the_engine() {
    let chain = Chain::new(1, "devnet-s7-wrong");
    let dir = TempDir::new("s7-wrong");
    let signer = Switch {
        wrong: true,
        ..Switch::new(&chain, 0, dir.path())
    };
    let start = Now {
        mono: Duration::ZERO,
        wall_ms: common::GENESIS_MS,
    };
    // The genesis vote is the first thing asked: a signer for another validator is not an
    // absence to wait out, and the engine does not open.
    let opened = Engine::open(
        chain.config(0, common::FAST),
        memory_ledger(),
        signer,
        chain.memory_store(),
        start,
    );
    assert!(
        matches!(
            opened,
            Err(hux_node::EngineError::Signer(
                hux_signer::SignerError::WrongStore(_)
            ))
        ),
        "{opened:?}"
    );
}
