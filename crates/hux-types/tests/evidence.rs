//! **G6 · S1** — `Evidence::DoubleSign`'s shape and encoding
//! ([ADR-0026](../../../docs/adr/0026-g6-consensus-foundations.md) §5,
//! [plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D5, D20); and **G7 · S2**,
//! `Evidence::CausalRegression` ([ADR-0027](../../../docs/adr/0027-g7-economy-and-devnet-foundations.md)
//! §3, §5; [plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D4, D5).
//!
//! Whether signatures verify under the offender's key, and a certificate is a quorum's, is
//! `hux-consensus`'s test; here, what evidence *is*. A double-sign: two votes, one voter, one
//! slot, two blocks, one encoding. A causal regression: a proposer's `PrePrepare`, its header and
//! the parent it names, chained together by hashes, with a stamp that does not follow.
//!
//! | Property | Tests |
//! |---|---|
//! | a causal regression's parts chain, and its stamp truly breaks the rule | `a_causal_regression_is_a_proposal_whose_stamp_does_not_follow` |
//! | each other shape refused by name: wrong phase, header, proposer or parent; a stamp that follows | `what_is_not_a_causal_regression_is_refused_by_name` |
//! | an honest proposal cannot be framed with a forged parent: the header names its parent by hash | `an_honest_proposal_cannot_be_framed_with_another_parent` |
//! | every stamp fault is evidence | `every_stamp_fault_is_a_regression` |
//! | the two kinds keep separate slots | `a_regression_and_a_double_sign_have_separate_slots` |
//! | decoding checks the shape; round trip; mutations | `a_causal_regression_decodes_only_as_built` |
//! | G6's double-sign bytes are unchanged; the regression pinned | `g6_v1_evidence_golden`, `g7_causal_regression_golden` |

use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use std::collections::BTreeMap;

use hux_types::{
    codec::{Codec, CodecError, to_canonical},
    consensus::{
        BlockHeader, BlockId, CausalRegression, CausalStamp, DoubleSign, Evidence, EvidenceFault,
        StampFault, ValidatorId, Vote, VotePhase,
        evidence::{check_causal_regression, check_double_sign},
    },
};
use serde::Serialize;

fn kp(seed: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [seed; 32]).unwrap()
}

fn vote(voter: u8, height: u64, round: u32, phase: VotePhase, block: u8) -> Vote {
    Vote::sign(
        &kp(voter),
        AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
        Network::Testnet,
        height,
        round,
        phase,
        BlockId([block; 32]),
        ValidatorId([voter; 32]),
    )
    .unwrap()
}

#[test]
fn a_double_sign_is_one_voter_one_slot_two_blocks() {
    let a = vote(1, 7, 2, VotePhase::Prepare, 0xB0);
    let b = vote(1, 7, 2, VotePhase::Prepare, 0xA0);
    let d = DoubleSign::new(a.clone(), b.clone()).unwrap();
    // Stored lower block first, whichever order it was found in.
    assert_eq!(d.votes(), (&b, &a));
    assert_eq!(DoubleSign::new(b.clone(), a.clone()).unwrap(), d);
    assert_eq!(
        (d.voter(), d.height(), d.round(), d.phase()),
        (ValidatorId([1; 32]), 7, 2, VotePhase::Prepare)
    );
    let e = Evidence::DoubleSign(d);
    assert_eq!((e.offender(), e.height()), (ValidatorId([1; 32]), 7));

    // nil against a value is a double-sign too (ADR-0026 §5: "nil included").
    let nil = vote(1, 7, 2, VotePhase::Commit, 0x00);
    assert_eq!(nil.block_id, BlockId::NIL);
    assert!(DoubleSign::new(nil, vote(1, 7, 2, VotePhase::Commit, 0xA0)).is_ok());
}

#[test]
fn what_is_not_a_double_sign_is_refused_by_name() {
    use EvidenceFault as F;
    let base = || vote(1, 7, 2, VotePhase::Prepare, 0xA0);
    let cases = [
        (vote(2, 7, 2, VotePhase::Prepare, 0xB0), F::DifferentVoters),
        (vote(1, 8, 2, VotePhase::Prepare, 0xB0), F::DifferentSlots),
        (vote(1, 7, 3, VotePhase::Prepare, 0xB0), F::DifferentSlots),
        // Different phases are different slots: a Prepare and a Commit for different blocks in
        // one round is Tendermint working, not equivocating.
        (vote(1, 7, 2, VotePhase::Commit, 0xB0), F::DifferentSlots),
        (vote(1, 7, 2, VotePhase::Prepare, 0xA0), F::SameBlock),
    ];
    for (other, expected) in cases {
        assert_eq!(
            DoubleSign::new(base(), other),
            Err(expected.clone()),
            "{expected:?}"
        );
    }
    // A precommit for one block in round 2 and another in round 3 is honest unlocking, which the
    // removed "conflicting commit" rule would have punished (ADR-0026 §5).
    assert_eq!(
        DoubleSign::new(
            vote(1, 7, 2, VotePhase::Commit, 0xA0),
            vote(1, 7, 3, VotePhase::Commit, 0xB0)
        ),
        Err(F::DifferentSlots)
    );
}

/// The evidence wire layout, for encodings `DoubleSign::new` would not produce.
#[derive(Serialize)]
struct Shadow {
    kind: u8,
    first: Vote,
    second: Vote,
}

#[test]
fn decode_refuses_every_other_shape() {
    let low = vote(1, 7, 2, VotePhase::Prepare, 0xA0);
    let high = vote(1, 7, 2, VotePhase::Prepare, 0xB0);
    let good = Shadow {
        kind: 1,
        first: low.clone(),
        second: high.clone(),
    };
    assert!(Evidence::decode(&to_canonical(&good)).is_ok());

    let malformed = |s: Shadow| {
        matches!(
            Evidence::decode(&to_canonical(&s)),
            Err(CodecError::Malformed(_))
        )
    };
    // Reversed order: the same evidence with a second encoding, refused.
    assert!(malformed(Shadow {
        kind: 1,
        first: high.clone(),
        second: low.clone()
    }));
    assert_eq!(
        check_double_sign(&high, &low),
        Err(EvidenceFault::NotOrdered)
    );
    // Kind 0 is never valid; kind 2 is a causal regression, whose payload two votes are not
    // (changed at G7 · S2, when kind 2 was defined); kind 3 is not defined.
    assert!(malformed(Shadow {
        kind: 0,
        first: low.clone(),
        second: high.clone()
    }));
    assert!(malformed(Shadow {
        kind: 2,
        first: low.clone(),
        second: high.clone()
    }));
    assert!(malformed(Shadow {
        kind: 3,
        first: low.clone(),
        second: high.clone()
    }));
    // A repeat of one vote.
    assert!(malformed(Shadow {
        kind: 1,
        first: low.clone(),
        second: low.clone()
    }));
}

#[test]
fn round_trip_and_random_bytes() {
    let e = Evidence::DoubleSign(
        DoubleSign::new(
            vote(3, 9, 0, VotePhase::Commit, 0x10),
            vote(3, 9, 0, VotePhase::Commit, 0x20),
        )
        .unwrap(),
    );
    let bytes = e.encode();
    assert_eq!(Evidence::decode(&bytes).unwrap(), e);
    let mut x: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..20_000 {
        let mut mutated = bytes.clone();
        let at = (next() as usize) % mutated.len();
        mutated[at] ^= (next() as u8) | 1;
        if let Ok(decoded) = Evidence::decode(&mutated) {
            assert_eq!(decoded.encode(), mutated);
        }
        let len = (next() % 256) as usize;
        let _ = Evidence::decode(&(0..len).map(|_| next() as u8).collect::<Vec<_>>());
    }
}

fn golden_path() -> String {
    format!(
        "{}/tests/consensus/evidence_v1.hex",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn g6_v1_evidence_golden() {
    // New at G6 · S1. A failure means gossiped evidence changed shape: every node must agree on
    // the new one before any is exchanged — never a refactor.
    let text = std::fs::read_to_string(golden_path()).expect("missing evidence_v1.hex");
    let bytes = hex::decode(text.split_whitespace().collect::<String>()).unwrap();
    let e = Evidence::decode(&bytes).unwrap();
    assert_eq!(e.encode(), bytes);
    let Evidence::DoubleSign(d) = &e else {
        panic!("the G6 golden is a double-sign");
    };
    let (first, second) = d.votes();
    for v in [first, second] {
        assert!(v.verify(kp(5).public_key(), Network::Testnet).unwrap());
    }
    assert_eq!(
        (first.block_id, second.block_id),
        (BlockId::NIL, BlockId([0x44; 32]))
    );
}

/// Writes the golden file. Run once with `HUX_WRITE_GOLDEN=1`; otherwise inert.
#[test]
fn write_evidence_golden_when_asked() {
    if std::env::var("HUX_WRITE_GOLDEN").as_deref() != Ok("1") {
        return;
    }
    // A nil prevote against a value prevote: the case the first amendment's replay argument
    // is about.
    let e = Evidence::DoubleSign(
        DoubleSign::new(
            vote(5, 41, 1, VotePhase::Prepare, 0x44),
            vote(5, 41, 1, VotePhase::Prepare, 0x00),
        )
        .unwrap(),
    );
    let hex = hex::encode(e.encode());
    let wrapped: Vec<&str> = hex
        .as_bytes()
        .chunks(96)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    std::fs::write(golden_path(), wrapped.join("\n") + "\n").unwrap();
}

// ─── Causal regression (G7 · S2) ─────────────────────────────────────────────────────────────

/// The parent's height in every regression here.
const PARENT: u64 = 4;
/// The offender: validator 1, which proposes at height 5.
const OFFENDER: u8 = 1;

fn stamp(counter: u64, hlc: u64) -> CausalStamp {
    CausalStamp {
        vclock: BTreeMap::from([(0, counter)]),
        hlc,
    }
}

fn header(height: u64, parent: BlockId, causal_stamp: CausalStamp, proposer: u8) -> BlockHeader {
    BlockHeader {
        suite: AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
        height,
        shard_id: 0,
        parent,
        state_root: [0x51; 32],
        tx_root: [0; 32],
        causal_stamp,
        proposer: ValidatorId([proposer; 32]),
        timestamp: 1_800_000_000 + height,
    }
}

/// The parent: height 4, stamped with counter 4 at HLC 4,000.
fn parent() -> BlockHeader {
    header(PARENT, BlockId([0x0F; 32]), stamp(PARENT, 4_000), 2)
}

/// `voter`'s `PrePrepare` of `header`'s block in `round`.
fn proposal_of(voter: u8, round: u32, header: &BlockHeader) -> Vote {
    vote_on(voter, VotePhase::PrePrepare, round, header)
}

/// `voter`'s `phase` vote on `header`'s block, at `header`'s height.
fn vote_on(voter: u8, phase: VotePhase, round: u32, header: &BlockHeader) -> Vote {
    Vote::sign(
        &kp(voter),
        AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1),
        Network::Testnet,
        header.height,
        round,
        phase,
        header.id(),
        ValidatorId([voter; 32]),
    )
    .unwrap()
}

/// The offender's block on `parent`, stamped `causal_stamp`.
fn child(parent: &BlockHeader, causal_stamp: CausalStamp) -> BlockHeader {
    header(parent.height + 1, parent.id(), causal_stamp, OFFENDER)
}

/// The parts of a causal regression: a block on `parent()` that repeats the parent's counter.
fn parts() -> (Vote, BlockHeader, BlockHeader) {
    let on = parent();
    let proposed = child(&on, stamp(PARENT, 5_000));
    (proposal_of(OFFENDER, 1, &proposed), proposed, on)
}

#[test]
fn a_causal_regression_is_a_proposal_whose_stamp_does_not_follow() {
    let (pre_prepare, proposed, on) = parts();
    let c = CausalRegression::new(pre_prepare.clone(), proposed.clone(), on.clone()).unwrap();
    assert_eq!(
        c.fault(),
        StampFault::NotNext {
            expected: PARENT + 1,
            actual: Some(PARENT),
        }
    );
    assert_eq!(
        (c.offender(), c.height()),
        (ValidatorId([OFFENDER; 32]), PARENT + 1)
    );
    assert_eq!(
        (c.pre_prepare(), c.header(), c.parent()),
        (&pre_prepare, &proposed, &on)
    );
    let e = Evidence::CausalRegression(Box::new(c));
    assert_eq!(
        (e.offender(), e.height()),
        (ValidatorId([OFFENDER; 32]), PARENT + 1)
    );
    // One signature: the PrePrepare's, which covers both headers through their hashes.
    assert_eq!(e.signatures(), vec![&pre_prepare.sig]);
}

#[test]
fn what_is_not_a_causal_regression_is_refused_by_name() {
    use EvidenceFault as F;
    let (pre_prepare, proposed, on) = parts();
    let check =
        |v: &Vote, h: &BlockHeader, p: &BlockHeader| check_causal_regression(v, h, p).map(|_| ());
    assert_eq!(check(&pre_prepare, &proposed, &on), Ok(()));

    // Not a proposal: a prevote for the same block convicts nothing here.
    let prevote = vote_on(OFFENDER, VotePhase::Prepare, 1, &proposed);
    assert_eq!(
        check(&prevote, &proposed, &on),
        Err(F::NotPrePrepare(VotePhase::Prepare))
    );
    // The PrePrepare proposes another block, or names the same block at another height.
    let other = child(&on, stamp(PARENT, 5_001));
    assert_eq!(
        check(&proposal_of(OFFENDER, 1, &other), &proposed, &on),
        Err(F::HeaderNotProposed)
    );
    let mut wrong_height = pre_prepare.clone();
    wrong_height.height += 1;
    assert_eq!(
        check(&wrong_height, &proposed, &on),
        Err(F::HeaderNotProposed)
    );
    // Validator 3's PrePrepare of a block whose header names validator 1: a re-proposal, which
    // convicts the block's own proposer only.
    assert_eq!(
        check(&proposal_of(3, 1, &proposed), &proposed, &on),
        Err(F::ProposerMismatch)
    );
    // The parent is not the header's: another block (here the parent with a higher stamp, as a
    // framer would forge it), or a parent whose height is not one below.
    let mut higher = on.clone();
    higher.causal_stamp = stamp(PARENT + 3, 4_000);
    assert_eq!(check(&pre_prepare, &proposed, &higher), Err(F::WrongParent));
    let low = header(PARENT - 1, BlockId([0x0F; 32]), stamp(PARENT, 4_000), 2);
    let skipping = header(PARENT + 1, low.id(), stamp(PARENT, 5_000), OFFENDER);
    assert_eq!(
        check(&proposal_of(OFFENDER, 1, &skipping), &skipping, &low),
        Err(F::WrongParent)
    );
    // A stamp that follows: an honest proposal is never evidence.
    let honest = child(&on, stamp(PARENT + 1, 5_000));
    assert_eq!(
        check(&proposal_of(OFFENDER, 1, &honest), &honest, &on),
        Err(F::StampFollows)
    );
}

#[test]
fn an_honest_proposal_cannot_be_framed_with_another_parent() {
    // The attack the parent's hash rules out: take an honest proposal and pair it with a parent
    // header whose stamp is higher, so the honest stamp looks like a repeat. The header names its
    // parent by id, so any other parent is refused, whatever it claims.
    let on = parent();
    let honest = child(&on, stamp(PARENT + 1, 5_000));
    let pre_prepare = proposal_of(OFFENDER, 0, &honest);
    for counter in [PARENT + 1, PARENT + 2, u64::MAX] {
        let mut forged = on.clone();
        forged.causal_stamp = stamp(counter, 4_000);
        assert_eq!(
            CausalRegression::new(pre_prepare.clone(), honest.clone(), forged),
            Err(EvidenceFault::WrongParent),
            "a forged parent at counter {counter}"
        );
    }
    assert_eq!(
        CausalRegression::new(pre_prepare, honest, on),
        Err(EvidenceFault::StampFollows)
    );
}

#[test]
fn every_stamp_fault_is_a_regression() {
    let on = parent();
    let regression = |causal_stamp: CausalStamp| {
        let proposed = child(&on, causal_stamp);
        CausalRegression::new(proposal_of(OFFENDER, 0, &proposed), proposed, on.clone())
            .unwrap()
            .fault()
    };
    assert_eq!(
        regression(stamp(PARENT + 2, 5_000)),
        StampFault::NotNext {
            expected: PARENT + 1,
            actual: Some(PARENT + 2),
        }
    );
    assert_eq!(
        regression(CausalStamp {
            vclock: BTreeMap::from([(0, PARENT + 1), (2, 1)]),
            hlc: 5_000,
        }),
        StampFault::ForeignShard(2)
    );
    assert_eq!(
        regression(stamp(PARENT + 1, 3_999)),
        StampFault::HlcRegression {
            parent: 4_000,
            next: 3_999,
        }
    );
    // An exhausted parent: any child regresses.
    let full = header(PARENT, BlockId([0x0F; 32]), stamp(u64::MAX, 4_000), 2);
    let proposed = child(&full, stamp(u64::MAX, 5_000));
    let c = CausalRegression::new(proposal_of(OFFENDER, 0, &proposed), proposed, full).unwrap();
    assert_eq!(c.fault(), StampFault::Exhausted);
}

#[test]
fn a_regression_and_a_double_sign_have_separate_slots() {
    let (pre_prepare, proposed, on) = parts();
    // The same validator equivocating with two PrePrepares at the same height and round.
    let other = proposal_of(OFFENDER, 1, &child(&on, stamp(9, 9)));
    let regression = Evidence::CausalRegression(Box::new(
        CausalRegression::new(pre_prepare.clone(), proposed, on).unwrap(),
    ));
    let double = Evidence::DoubleSign(DoubleSign::new(pre_prepare, other).unwrap());
    let (r, d) = (regression.slot(), double.slot());
    assert_eq!(
        (r.height, r.round, r.offender),
        (d.height, d.round, d.offender)
    );
    assert_eq!(d.tag, u8::from(VotePhase::PrePrepare));
    assert_eq!(r.tag, Evidence::TAG_CAUSAL_REGRESSION);
    assert_ne!(r, d, "two kinds, two slots");
    // The regression's tag is above every phase code.
    for phase in VotePhase::ALL {
        assert!(Evidence::TAG_CAUSAL_REGRESSION > u8::from(phase));
    }
}

/// A causal regression's wire layout, through the crate's own encodings: how a test writes a
/// kind-2 encoding no constructor would produce.
#[derive(Serialize)]
struct RegressionShadow {
    kind: u8,
    pre_prepare: Vote,
    header: BlockHeader,
    parent: BlockHeader,
}

#[test]
fn a_causal_regression_decodes_only_as_built() {
    let (pre_prepare, proposed, on) = parts();
    let e = Evidence::CausalRegression(Box::new(
        CausalRegression::new(pre_prepare.clone(), proposed.clone(), on.clone()).unwrap(),
    ));
    let bytes = e.encode();
    assert_eq!(Evidence::decode(&bytes).unwrap(), e);
    // The layout is the kind, then the three parts back to back.
    let shadow = |header: BlockHeader, pre_prepare: Vote| RegressionShadow {
        kind: Evidence::KIND_CAUSAL_REGRESSION,
        pre_prepare,
        header,
        parent: on.clone(),
    };
    assert_eq!(to_canonical(&shadow(proposed, pre_prepare)), bytes);
    // An honest proposal in the same layout is refused at decode: there is no regression.
    let honest = child(&on, stamp(PARENT + 1, 5_000));
    let honest_vote = proposal_of(OFFENDER, 1, &honest);
    assert!(matches!(
        Evidence::decode(&to_canonical(&shadow(honest, honest_vote))),
        Err(CodecError::Malformed(_))
    ));
    // Mutations of a valid encoding: never a panic, and anything accepted re-encodes to itself.
    let mut x: u64 = 0x5DEE_CE66_D1CE_4E5B;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..5_000 {
        let mut mutated = bytes.clone();
        let at = (next() as usize) % mutated.len();
        mutated[at] ^= (next() as u8) | 1;
        if let Ok(decoded) = Evidence::decode(&mutated) {
            assert_eq!(decoded.encode(), mutated);
        }
    }
}

fn regression_golden_path() -> String {
    format!(
        "{}/tests/consensus/evidence_causal_regression_v1.hex",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn g7_causal_regression_golden() {
    // New at G7 · S2. A failure means gossiped or slashed evidence changed shape: every node
    // must agree on the new one before any is exchanged — never a refactor.
    let text = std::fs::read_to_string(regression_golden_path())
        .expect("missing evidence_causal_regression_v1.hex");
    let bytes = hex::decode(text.split_whitespace().collect::<String>()).unwrap();
    let e = Evidence::decode(&bytes).unwrap();
    assert_eq!(e.encode(), bytes);
    let Evidence::CausalRegression(c) = &e else {
        panic!("the G7 golden is a causal regression");
    };
    let (_, proposed, on) = parts();
    assert_eq!((c.header(), c.parent()), (&proposed, &on));
    assert!(
        c.pre_prepare()
            .verify(kp(OFFENDER).public_key(), Network::Testnet)
            .unwrap()
    );
    assert_eq!(
        c.fault(),
        StampFault::NotNext {
            expected: PARENT + 1,
            actual: Some(PARENT),
        }
    );
}

/// Writes the causal-regression golden file. Run once with `HUX_WRITE_GOLDEN=1`; otherwise inert.
#[test]
fn write_causal_regression_golden_when_asked() {
    if std::env::var("HUX_WRITE_GOLDEN").as_deref() != Ok("1") {
        return;
    }
    let (pre_prepare, proposed, on) = parts();
    let e = Evidence::CausalRegression(Box::new(
        CausalRegression::new(pre_prepare, proposed, on).unwrap(),
    ));
    let hex = hex::encode(e.encode());
    let wrapped: Vec<&str> = hex
        .as_bytes()
        .chunks(96)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    std::fs::write(regression_golden_path(), wrapped.join("\n") + "\n").unwrap();
}
