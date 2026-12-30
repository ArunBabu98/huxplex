//! **G6 · S9** — the meter ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D17, D31), deterministically: real cores, keys, verification and ledgers over the in-process
//! bus (`common::Harness`). The live half is G6-T5 in `tests/gate.rs`.
//!
//! Each node's per-height records are recounted here from the blocks in its own ledger, with
//! ML-DSA-44's sizes written out (FIPS 204), not taken from the code under test.
//!
//! | What | Test |
//! |---|---|
//! | every decided block's bytes, signatures and keys, and every check of it, match a recount | `every_decided_block_and_every_check_of_it_is_reported` |
//! | a block applied on recovery or from a catch-up is reported, with its checks and no wall time | `blocks_applied_without_deciding_them_are_reported_too` |
//! | a gossip envelope's signatures are counted in each kind of message: a vote, a re-proposal with its proof-of-lock, evidence | `every_signature_in_each_kind_of_envelope_is_counted` |
//! | each committed block's burn is kept in its record and summed into `hux_burned_total` (G7 · S3); a chain at price 0 whose payments hold no HUX burns nothing | `each_blocks_burn_is_recorded_and_summed`, and `every_decided_block_and_every_check_of_it_is_reported` |
//! | **state growth** (G7 · S9, D20): every height from genesis to the tip carries the ledger's sizes once it was committed, each equal to a recount from the blocks (live resources up by each output and down by each input consumed, spent nullifiers up by each spent), the tip's equal to the store's own; a memory store reports no disk size, a redb store its file's, and the gauges say the same | `state_growth_is_reported_at_every_height`, and `blocks_applied_without_deciding_them_are_reported_too` |
//! | **parallel validation** (G7 · S9, D11): each decided block's checks have a wall time and ran on the ledger's workers; `hux_block_checks_total` counts at least the decided blocks' checks, and `hux_block_check_workers` is the ledger's worker count | `state_growth_is_reported_at_every_height` |
//! | the slashes and parameter changes of committed blocks | `tests/engine.rs`: `g7_e2_…` and `g7_e4_…` |

mod common;

use std::sync::Arc;

use common::{Chain, Harness, NET, payment};
use hux_crypto::{
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_network::{message::GossipMessage, topic::GossipTopic};
use hux_node::{ConsensusStore, Engine, HeightCost, Meter, Site, metrics::envelope_bytes};
use hux_signer::LocalSigner;
use hux_state::{
    ledger::Ledger,
    logic::signature_logic,
    store::{StateStore, redb::RedbStore},
};
use hux_types::{
    codec::Codec,
    consensus::{
        Block, BlockId, BlockRequest, BlockResponse, ConsensusMessage, DoubleSign, Evidence,
        ProposalEnvelope, QuorumCertificate, Vote, VotePhase,
    },
};

/// An ML-DSA-44 signature's bytes (FIPS 204, Table 2).
const SIG: u64 = 2_420;
/// An ML-DSA-44 public key's bytes (FIPS 204, Table 2).
const KEY: u64 = 1_312;

/// The recount of a block: all bytes, signatures, keys, and the witness verifications one
/// check of it makes.
struct Recount {
    total: u64,
    signatures: u64,
    keys: u64,
    witness_per_check: u64,
}

/// Recounts `block` from its parts. Every input in these chains is a signature-logic coin of
/// one owner, spent with one witness, so one check verifies each witness once.
fn recount(block: &Block) -> Recount {
    let witnesses: u64 = block.body.iter().map(|tx| tx.witnesses.len() as u64).sum();
    let certificate = block.qc.as_ref().map_or(0, |qc| qc.sigs().len() as u64);
    let keys = block
        .body
        .iter()
        .flat_map(|tx| &tx.outputs)
        .filter(|output| output.logic_ref == signature_logic())
        .count() as u64;
    Recount {
        total: block.encode().len() as u64,
        signatures: witnesses + certificate,
        keys,
        witness_per_check: witnesses,
    }
}

/// Asserts that `record`'s block figures are those of the block at its height in `engine`'s
/// ledger, and that its checks verified each witness once.
fn assert_block_reported<S: StateStore>(engine: &Engine<S, LocalSigner>, record: &HeightCost) {
    let height = record.height;
    let block = engine.ledger().store().block(height).unwrap().unwrap();
    let cost = record
        .block
        .as_ref()
        .unwrap_or_else(|| panic!("height {height} has no block reported"));
    let expected = recount(&block);
    assert_eq!(cost.id, block.id(), "height {height}");
    // These chains run at price 0, and their payments hold a test label, not HUX (G7 · S3).
    assert_eq!(cost.burned, 0, "height {height}: burned");
    assert_eq!(cost.bytes.total, expected.total, "height {height}: bytes");
    assert_eq!(
        (cost.bytes.signatures, cost.bytes.signature),
        (expected.signatures, expected.signatures * SIG),
        "height {height}: signatures"
    );
    assert_eq!(
        (cost.bytes.keys, cost.bytes.key),
        (expected.keys, expected.keys * KEY),
        "height {height}: keys"
    );
    assert_eq!(
        cost.witness.count,
        u64::from(cost.checks) * expected.witness_per_check,
        "height {height}: a witness verified once per check"
    );
    assert_eq!(
        cost.certificate.count,
        u64::from(cost.judged),
        "height {height}: one certificate per judgement"
    );
    // A height's sites hold at least what its decided block's checks cost.
    assert!(record.at(Site::Witness).count >= cost.witness.count);
    assert!(record.at(Site::Certificate).count >= cost.certificate.count);
}

#[test]
fn every_decided_block_and_every_check_of_it_is_reported() {
    let chain = Arc::new(Chain::new(4, "devnet-s9-meter"));
    let mut harness = Harness::memory(chain);
    for height in 1..=8u64 {
        harness.submit(height as usize % 4, &payment(height));
        harness.submit((height as usize + 1) % 4, &payment(height + 16));
        harness.run_to(height);
    }
    harness.run_to(10);
    for engine in harness.engines.iter().flatten() {
        let tip = engine.tip().height;
        let records = engine.meter().records();
        let decided: Vec<&HeightCost> = records.iter().filter(|r| r.block.is_some()).collect();
        assert_eq!(
            decided.iter().map(|r| r.height).collect::<Vec<_>>(),
            (1..=tip).collect::<Vec<_>>(),
            "every height up to the tip, once"
        );
        let mut transactions = 0;
        for record in decided {
            assert_block_reported(engine, record);
            let cost = record.block.as_ref().unwrap();
            // Decided here: judged (its certificate verified) and applied, which checks it again.
            assert!(cost.judged >= 1, "height {}", record.height);
            assert_eq!(cost.checks, cost.judged + 1, "height {}", record.height);
            assert!(record.wall.is_some());
            // Every height's messages are checked, the node's own included.
            assert!(record.at(Site::Vote).count > 0);
            transactions += engine
                .ledger()
                .store()
                .block(record.height)
                .unwrap()
                .unwrap()
                .body
                .len();
        }
        assert_eq!(transactions, 16, "every payment was in a reported block");
        // In-process: the driver feeds no gossip, so no envelope is counted.
        assert!(records.iter().all(|r| r.at(Site::Envelope).count == 0));

        let text = engine.meter().render();
        let total: u64 = (1..=tip)
            .map(|h| recount(&engine.ledger().store().block(h).unwrap().unwrap()).total)
            .sum();
        assert!(
            text.contains(&format!(
                "hux_bytes_total{{scope=\"block\",part=\"all\"}} {total}\n"
            )),
            "{text}"
        );
        assert!(text.contains(&format!("hux_heights_total{{how=\"decided\"}} {tip}\n")));
        assert!(text.contains("hux_burned_total 0\n"), "{text}");
        assert!(text.ends_with("# EOF\n"));
    }
}

#[test]
fn each_blocks_burn_is_recorded_and_summed() {
    // Two real blocks, committed to a fresh meter with the burns a priced ledger would report:
    // what the engine passes on from `Ledger::apply_block_on` (its own path is covered above).
    let chain = Arc::new(Chain::new(4, "devnet-s3-burn"));
    let mut harness = Harness::memory(chain);
    harness.run_to(2);
    let engine = harness.engines[0].as_ref().unwrap();
    let block = |h| engine.ledger().store().block(h).unwrap().unwrap();
    let mut meter = Meter::new(1);
    let large = u128::from(u64::MAX) + 9;
    meter.committed(&block(1), true, 1_234);
    meter.committed(&block(2), false, large);
    let burned: Vec<u128> = meter
        .records()
        .iter()
        .filter_map(|r| r.block.as_ref().map(|b| b.burned))
        .collect();
    assert_eq!(burned, [1_234, large]);
    // A sum past u64, rendered whole.
    let text = meter.render();
    assert!(
        text.contains(&format!("hux_burned_total {}\n", 1_234 + large)),
        "{text}"
    );
    assert!(text.contains("# TYPE hux_burned counter\n"));
}

/// The gauge `name`'s value in `text`, if the family is there.
fn gauge(text: &str, name: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .map(|value| value.parse().unwrap())
}

#[test]
fn state_growth_is_reported_at_every_height() {
    let chain = Arc::new(Chain::new(4, "devnet-s9-growth"));
    let mut harness = Harness::memory(chain);
    for height in 1..=6u64 {
        harness.submit(height as usize % 4, &payment(height));
        harness.run_to(height);
    }
    harness.run_to(8);
    for engine in harness.engines.iter().flatten() {
        let tip = engine.tip().height;
        let records = engine.meter().records();
        let state_at = |height: u64| {
            records
                .iter()
                .find(|r| r.height == height)
                .and_then(|r| r.state)
                .unwrap_or_else(|| panic!("height {height} has no state reported"))
        };
        // From genesis, sized as the node started, each height follows from the one before by
        // what its block created, consumed and spent.
        let mut expected = state_at(0);
        assert!(expected.resources > 0, "genesis holds the coins");
        for height in 1..=tip {
            let block = engine.ledger().store().block(height).unwrap().unwrap();
            for tx in &block.body {
                expected.resources += tx.outputs.len() as u64;
                expected.resources -= tx.body.consumed.len() as u64;
                expected.spent += tx.body.nullifiers.len() as u64;
            }
            assert_eq!(state_at(height), expected, "height {height}");
        }
        assert!(expected.spent >= 6, "every payment spent its coin");
        assert_eq!(expected, engine.ledger().store().sizes().unwrap());
        assert_eq!(expected.disk_bytes, None, "a memory store is on no disk");

        let text = engine.meter().render();
        assert_eq!(
            gauge(&text, "hux_state_resources"),
            Some(expected.resources)
        );
        assert_eq!(gauge(&text, "hux_state_nullifiers"), Some(expected.spent));
        assert_eq!(gauge(&text, "hux_state_disk_bytes"), None);

        // Every decided block's checks took time, on the ledger's workers; the total counts
        // them and any other block judged.
        let workers = engine.ledger().workers();
        let mut checks = 0;
        for cost in records.iter().filter_map(|r| r.block.as_ref()) {
            assert!(cost.check_time > std::time::Duration::ZERO);
            assert_eq!(cost.workers, workers);
            checks += u64::from(cost.checks);
        }
        assert!(gauge(&text, "hux_block_checks_total").unwrap() >= checks);
        assert_eq!(
            gauge(&text, "hux_block_check_workers"),
            Some(workers as u64)
        );
        assert!(text.contains("# TYPE hux_block_check_seconds counter\n"));
    }
}

/// Validators on disk, as in `tests/engine.rs`.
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
fn blocks_applied_without_deciding_them_are_reported_too() {
    let chain = Arc::new(Chain::new(4, "devnet-s9-applied"));
    let mut harness = disk(chain);
    harness.submit(1, &payment(1));
    harness.run_to(4);
    drop(harness.stop(0));
    for k in 2..=5 {
        harness.submit(1, &payment(k));
    }
    harness.run_to(10);

    // Validator 0 comes back with the decision of height 5 kept above its ledger (a crash
    // between the two writes), and catches up on the rest.
    let BlockResponse::Committed(batch) = harness
        .engine(1)
        .answer(&BlockRequest::GetCommitted { from: 5, max: 1 })
    else {
        panic!("a batch")
    };
    {
        let mut store = ConsensusStore::open(
            harness.dir(0).join("consensus.redb"),
            NET,
            harness.chain.set.spec_id(),
        )
        .unwrap();
        store.set_tip(&batch[0]).unwrap();
    }
    reopen(&mut harness, 0);
    harness.run_to(14);

    let engine = harness.engine(0);
    let records = engine.meter().records();
    let recovered = records.iter().find(|r| r.height == 5).expect("height 5");
    let cost = recovered.block.as_ref().expect("the recovered block");
    assert_eq!(
        (cost.checks, cost.judged, recovered.wall),
        (1, 0, None),
        "applied at start: one check, no judgement, no wall time"
    );
    assert_block_reported(engine, recovered);

    let caught_up: Vec<&HeightCost> = records
        .iter()
        .filter(|r| r.height > 5 && r.block.as_ref().is_some_and(|b| b.judged == 0))
        .collect();
    assert!(!caught_up.is_empty(), "a catch-up brought blocks");
    for record in caught_up {
        let cost = record.block.as_ref().unwrap();
        assert_eq!(
            (cost.checks, record.wall),
            (2, None),
            "height {}: checked by the catch-up, then applied",
            record.height
        );
        assert_block_reported(engine, record);
    }
    let witnessed: u64 = records
        .iter()
        .filter_map(|r| r.block.as_ref())
        .map(|b| b.witness.count)
        .sum();
    assert!(witnessed > 0, "the payments' witnesses were verified");
    for record in records.iter().filter(|r| r.height > 10 && r.height <= 14) {
        assert_block_reported(engine, record);
    }
    // On disk, the state's size is the ledger file's (G7 · S9, D20): sampled after the last
    // commit, the last write to that file.
    let file = std::fs::metadata(harness.dir(0).join("ledger.redb"))
        .unwrap()
        .len();
    let latest = records.iter().rev().find_map(|r| r.state).unwrap();
    assert_eq!(latest, engine.ledger().store().sizes().unwrap());
    assert_eq!(latest.disk_bytes, Some(file));
    assert_eq!(
        gauge(&engine.meter().render(), "hux_state_disk_bytes"),
        Some(file)
    );
}

#[test]
fn every_signature_in_each_kind_of_envelope_is_counted() {
    let chain = Arc::new(Chain::new(4, "devnet-s9-envelopes"));
    let mut harness = Harness::memory(chain.clone());
    harness.run_to(1);
    let header = harness
        .engine(0)
        .ledger()
        .store()
        .block(1)
        .unwrap()
        .unwrap()
        .header;
    let suite = AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1);
    let vote = |i: usize, round: u32, phase: VotePhase, block: BlockId| {
        let key = chain.keys[i].vote_key(0);
        Vote::sign(&key, suite, NET, 1, round, phase, block, chain.keys[i].id).unwrap()
    };
    let transport = Keypair::generate(SignatureSchemeId::Dilithium2, [9; 32]).unwrap();
    let envelope = |message: ConsensusMessage| {
        GossipMessage::sign(
            &transport,
            GossipTopic::consensus(),
            NET.as_str(),
            message.encode(),
        )
        .unwrap()
    };
    let block = header.id();

    // A re-proposal in round 1 of the block three validators prevoted in round 0.
    let prevotes: Vec<Vote> = (1..4)
        .map(|i| vote(i, 0, VotePhase::Prepare, block))
        .collect();
    let proof = QuorumCertificate::from_votes(&prevotes).unwrap();
    let leader = (0..4)
        .find(|&i| chain.set.leader(1, 1) == chain.keys[i].id)
        .unwrap();
    let proposal = ProposalEnvelope::new(
        vote(leader, 1, VotePhase::PrePrepare, block),
        Some(0),
        Some(proof),
        header,
    )
    .unwrap();
    let double = DoubleSign::new(
        vote(0, 0, VotePhase::Prepare, block),
        vote(0, 0, VotePhase::Prepare, BlockId::NIL),
    )
    .unwrap();

    // Each kind: the envelope's own signature and key, and its payload's signatures.
    for (message, in_payload) in [
        (
            ConsensusMessage::Vote(vote(2, 0, VotePhase::Commit, block)),
            1,
        ),
        (ConsensusMessage::Proposal(proposal), 1 + 3),
        (ConsensusMessage::Evidence(Evidence::DoubleSign(double)), 2),
    ] {
        let sent = envelope(message);
        let (height, bytes) = envelope_bytes(&sent);
        assert_eq!(height, Some(1));
        assert_eq!(bytes.total, sent.encode().len() as u64);
        assert_eq!(
            (bytes.signatures, bytes.signature),
            (1 + in_payload, (1 + in_payload) * SIG),
            "{sent:?}"
        );
        assert_eq!((bytes.keys, bytes.key), (1, KEY));
    }

    // A payload that is not a consensus message: the envelope's own signature and key only.
    let garbage = GossipMessage::sign(
        &transport,
        GossipTopic::consensus(),
        NET.as_str(),
        vec![0xff; 8],
    )
    .unwrap();
    let (height, bytes) = envelope_bytes(&garbage);
    assert_eq!(height, None);
    assert_eq!((bytes.signatures, bytes.keys), (1, 1));
}
