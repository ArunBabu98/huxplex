//! **G6 · S5** — consensus messages and the block protocol on the wire
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D7, D11, D24).
//!
//! | What | Tests |
//! |---|---|
//! | every kind round-trips, byte for byte | `every_kind_round_trips` |
//! | an envelope's parts must fit, each fault by name | `an_envelopes_parts_must_fit` |
//! | the same faults refuse decoding | `a_misfit_envelope_does_not_decode` |
//! | unknown kinds, `0` included, do not decode | `unknown_kinds_do_not_decode` |
//! | a batch asks for 1 to 64 blocks, and holds at most 64 | `batches_are_bounded` |
//! | bounds are checked by length before decoding | `oversized_bytes_are_refused_by_length` |
//! | the layouts are pinned | `g6_s5_golden_encodings` |
//!
//! Signatures are hedged, so the golden bytes come from one signing and are decoded, not
//! re-signed. A failing pin means what travels between nodes changed: every node must upgrade
//! together.

use std::collections::BTreeMap;

use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_types::{
    codec::{Codec, CodecError},
    consensus::{
        Block, BlockHeader, BlockId, BlockRequest, BlockResponse, CausalStamp, CommittedBlock,
        ConsensusMessage, DoubleSign, EnvelopeFault, Evidence, MAX_BLOCK_REQUEST_LEN,
        MAX_COMMITTED_BATCH, MAX_CONSENSUS_MESSAGE_LEN, ProposalEnvelope, QuorumCertificate,
        ValidatorId, Vote, VotePhase,
    },
};

const H: u64 = 41;

fn qc_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

fn kp(seed: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [seed; 32]).unwrap()
}

fn header(height: u64) -> BlockHeader {
    BlockHeader {
        suite: qc_suite(),
        height,
        shard_id: 0,
        parent: BlockId([0x44; 32]),
        state_root: [0x55; 32],
        tx_root: [0x66; 32],
        causal_stamp: CausalStamp {
            vclock: BTreeMap::from([(0, 7)]),
            hlc: 1_791_331_200_000,
        },
        proposer: ValidatorId([2; 32]),
        timestamp: 1_791_331_200,
    }
}

fn vote(seed: u8, height: u64, round: u32, phase: VotePhase, block: BlockId) -> Vote {
    Vote::sign(
        &kp(seed),
        qc_suite(),
        Network::Testnet,
        height,
        round,
        phase,
        block,
        ValidatorId([seed; 32]),
    )
    .unwrap()
}

fn certificate(round: u32, phase: VotePhase, block: BlockId) -> QuorumCertificate {
    QuorumCertificate::from_votes(&[1, 2, 3].map(|s| vote(s, H, round, phase, block))).unwrap()
}

/// A re-proposal at round 2 of a block locked at round 1.
fn envelope() -> ProposalEnvelope {
    let header = header(H);
    let id = header.id();
    ProposalEnvelope::new(
        vote(2, H, 2, VotePhase::PrePrepare, id),
        Some(1),
        Some(certificate(1, VotePhase::Prepare, id)),
        header,
    )
    .unwrap()
}

fn block(height: u64) -> Block {
    Block {
        header: header(height),
        body: Vec::new(),
        qc: Some(certificate(0, VotePhase::Commit, BlockId([0x44; 32]))),
    }
}

fn samples() -> Vec<(&'static str, Vec<u8>)> {
    let id = BlockId([0x99; 32]);
    let evidence = Evidence::DoubleSign(
        DoubleSign::new(
            vote(3, H, 0, VotePhase::Prepare, id),
            vote(3, H, 0, VotePhase::Prepare, BlockId::NIL),
        )
        .unwrap(),
    );
    let committed = CommittedBlock {
        block: block(H),
        commit: certificate(0, VotePhase::Commit, block(H).id()),
    };
    vec![
        (
            "consensus_proposal",
            ConsensusMessage::Proposal(envelope()).encode(),
        ),
        (
            "consensus_vote",
            ConsensusMessage::Vote(vote(1, H, 0, VotePhase::Prepare, id)).encode(),
        ),
        (
            "consensus_evidence",
            ConsensusMessage::Evidence(evidence).encode(),
        ),
        ("block_request_get", BlockRequest::GetBlock(id).encode()),
        (
            "block_request_committed",
            BlockRequest::GetCommitted { from: 7, max: 64 }.encode(),
        ),
        (
            "block_response_block",
            BlockResponse::Block(Some(Box::new(block(H)))).encode(),
        ),
        ("block_response_none", BlockResponse::Block(None).encode()),
        (
            "block_response_committed",
            BlockResponse::Committed(vec![committed]).encode(),
        ),
    ]
}

/// Decodes `bytes` as the sample's type and re-encodes it.
fn round_trip(label: &str, bytes: &[u8]) -> Vec<u8> {
    match label {
        l if l.starts_with("consensus_") => ConsensusMessage::decode(bytes).unwrap().encode(),
        l if l.starts_with("block_request_") => BlockRequest::decode(bytes).unwrap().encode(),
        _ => BlockResponse::decode(bytes).unwrap().encode(),
    }
}

#[test]
fn every_kind_round_trips() {
    for (label, bytes) in samples() {
        assert_eq!(round_trip(label, &bytes), bytes, "{label}");
    }
    // The kind byte comes first, and is the declared code.
    let kinds: Vec<u8> = samples().iter().map(|(_, b)| b[0]).collect();
    assert_eq!(kinds, vec![1, 2, 3, 1, 2, 1, 1, 2]);
}

#[test]
fn an_envelopes_parts_must_fit() {
    let fitting = header(H);
    let id = fitting.id();
    let proof = || Some(certificate(1, VotePhase::Prepare, id));
    let cases = [
        (
            ProposalEnvelope::new(
                vote(2, H, 2, VotePhase::Prepare, id),
                Some(1),
                proof(),
                fitting.clone(),
            ),
            EnvelopeFault::NotPrePrepare(VotePhase::Prepare),
        ),
        (
            ProposalEnvelope::new(
                vote(2, H, 2, VotePhase::PrePrepare, BlockId([0x99; 32])),
                Some(1),
                proof(),
                fitting.clone(),
            ),
            EnvelopeFault::HeaderMismatch,
        ),
        (
            // The vote is at height H but names the height-(H + 1) header: the id fits, the
            // height does not.
            ProposalEnvelope::new(
                vote(2, H, 2, VotePhase::PrePrepare, header(H + 1).id()),
                None,
                None,
                header(H + 1),
            ),
            EnvelopeFault::HeightMismatch,
        ),
        (
            ProposalEnvelope::new(
                vote(2, H, 2, VotePhase::PrePrepare, id),
                Some(1),
                None,
                fitting.clone(),
            ),
            EnvelopeFault::ProofMismatch,
        ),
        (
            ProposalEnvelope::new(
                vote(2, H, 2, VotePhase::PrePrepare, id),
                None,
                proof(),
                fitting.clone(),
            ),
            EnvelopeFault::ProofMismatch,
        ),
    ];
    for (built, fault) in cases {
        assert_eq!(built, Err(fault.clone()), "{fault}");
    }
    // A fresh proposal fits.
    let fresh = ProposalEnvelope::new(
        vote(2, H, 0, VotePhase::PrePrepare, id),
        None,
        None,
        fitting,
    );
    assert!(fresh.is_ok());
}

#[test]
fn a_misfit_envelope_does_not_decode() {
    // Swap the header for another block's, keeping the rest: the canonical bytes of a misfit
    // envelope, which `new` would never build. Splice by re-encoding the parts in layout order.
    let (pre_prepare, valid_round, proof, _) = envelope().into_parts();
    let mut other = header(H);
    other.timestamp += 1;
    let mut bytes = vec![ConsensusMessage::KIND_PROPOSAL];
    bytes.extend(pre_prepare.encode());
    bytes.extend(hux_types::codec::to_canonical(&valid_round));
    bytes.extend(hux_types::codec::to_canonical(&proof));
    bytes.extend(other.encode());
    assert!(matches!(
        ConsensusMessage::decode(&bytes),
        Err(CodecError::Malformed(_))
    ));
}

#[test]
fn unknown_kinds_do_not_decode() {
    for (label, bytes) in samples() {
        for kind in [0, 4, 0xFF] {
            let mut bad = bytes.clone();
            bad[0] = kind;
            let refused = match label {
                l if l.starts_with("consensus_") => ConsensusMessage::decode(&bad).is_err(),
                l if l.starts_with("block_request_") => BlockRequest::decode(&bad).is_err(),
                _ => BlockResponse::decode(&bad).is_err(),
            };
            assert!(refused, "{label} with kind {kind}");
        }
    }
}

#[test]
fn batches_are_bounded() {
    for max in [0, MAX_COMMITTED_BATCH + 1, u8::MAX] {
        let bytes =
            hux_types::codec::to_canonical(&(BlockRequest::KIND_GET_COMMITTED, (7u64, max)));
        assert!(BlockRequest::decode(&bytes).is_err(), "max {max}");
    }
    let small = CommittedBlock {
        block: Block {
            header: header(H),
            body: Vec::new(),
            qc: None,
        },
        commit: certificate(0, VotePhase::Commit, header(H).id()),
    };
    let at_bound = BlockResponse::Committed(vec![small.clone(); MAX_COMMITTED_BATCH as usize]);
    assert!(BlockResponse::decode(&at_bound.encode()).is_ok());
    let past = BlockResponse::Committed(vec![small; MAX_COMMITTED_BATCH as usize + 1]);
    assert!(BlockResponse::decode(&past.encode()).is_err());
}

#[test]
fn oversized_bytes_are_refused_by_length() {
    assert!(matches!(
        ConsensusMessage::decode(&vec![2; MAX_CONSENSUS_MESSAGE_LEN + 1]),
        Err(CodecError::TooLarge { .. })
    ));
    assert!(matches!(
        BlockRequest::decode(&[1; MAX_BLOCK_REQUEST_LEN + 1]),
        Err(CodecError::TooLarge { .. })
    ));
}

// ── The pin ───────────────────────────────────────────────────────────────────────────────────

fn golden_path(name: &str) -> String {
    format!(
        "{}/tests/consensus/{name}_v1.hex",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn g6_s5_golden_encodings() {
    // New at G6 · S5. A failure means what consensus nodes send each other changed.
    if std::env::var("HUX_WRITE_GOLDEN").as_deref() == Ok("1") {
        for (label, bytes) in samples() {
            std::fs::write(golden_path(label), hex::encode(bytes) + "\n").unwrap();
        }
        return;
    }
    for (label, _) in samples() {
        let text = std::fs::read_to_string(golden_path(label))
            .unwrap_or_else(|_| panic!("missing {label}: write with HUX_WRITE_GOLDEN=1"));
        let bytes = hex::decode(text.trim()).unwrap();
        assert_eq!(round_trip(label, &bytes), bytes, "{label}");
    }
    // The pinned proposal decodes to the parts it was built from.
    let text = std::fs::read_to_string(golden_path("consensus_proposal")).unwrap();
    let ConsensusMessage::Proposal(e) =
        ConsensusMessage::decode(&hex::decode(text.trim()).unwrap()).unwrap()
    else {
        panic!("the pinned proposal is not a proposal");
    };
    assert_eq!(e.header(), &header(H));
    assert_eq!((e.pre_prepare().round, e.valid_round()), (2, Some(1)));
    assert_eq!(e.proof().unwrap().signers().len(), 3);
}
