//! **G6 · S1** — `Evidence::DoubleSign`'s shape and encoding
//! ([ADR-0026](../../../docs/adr/0026-g6-consensus-foundations.md) §5,
//! [plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D5, D20).
//!
//! Whether both signatures verify under the voter's key is `hux-consensus`'s test; here, what
//! evidence *is*: two votes, one voter, one slot, two blocks, one encoding.

use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_types::{
    codec::{Codec, CodecError, to_canonical},
    consensus::{
        BlockId, DoubleSign, Evidence, EvidenceFault, ValidatorId, Vote, VotePhase,
        evidence::check_double_sign,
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
    // Kind 0 is never valid; kind 2 is not defined.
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
    let Evidence::DoubleSign(d) = &e;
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
