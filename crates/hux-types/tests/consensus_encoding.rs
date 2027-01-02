//! Gate **G2b** — canonical encoding of the consensus types
//! ([ADR-0022](../../../docs/adr/0022-g2-split-wire-and-consensus-encoding.md),
//! [plan](../../../docs/18-implementation-plan/05-g2b-consensus-encoding.md)).
//!
//! | Test | Property |
//! |---|---|
//! | **G2-T1** | `decode(encode(x)) == x` **and** `encode(decode(b)) == b`, every top-level type |
//! | **G2-T2** | alternate encodings refused: trailing bytes, overlong varints, truncation, unknown or wrong-role descriptors, unknown tags, unsorted or duplicate keys, unsorted or duplicate signers |
//! | **G2-T3** | `TxId` excludes witnesses — *and* every body field moves it |
//! | **G2-T4** | 10⁶ random byte strings per decoder and 2×10⁴ mutations per type: no panic, no two inputs to one value |
//! | votes | a vote verifies only under its own phase and network; a QC over the same votes has one encoding |
//! | freeze | committed golden encodings decode, verify and re-encode byte for byte |
//! | reservation | `LogicProof` kind 3 is reserved for proof-verified logic and refused in every shape (G4 · S1, ADR-0025 §5) |
//! | kind 4 | `LogicProof` kind 4 carries one canonical `Evidence`, witness 0, and nothing else; a slash's mutations; its golden and TxId pinned (G7 · S4, ADR-0027 §3) |
//! | kind 5 | `LogicProof` kind 5 carries one canonical list of at most `MAX_VALIDATORS` signers, witness 0, and nothing else; a parameter change's mutations; its golden and TxId pinned, its signatures verified (G7 · S5, ADR-0027 §4) |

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
        Block, BlockHeader, BlockId, CausalStamp, Evidence, LogicProof, MAX_RESOURCE_LEN,
        Nullifier, QuorumCertificate, Resource, ResourceCommitment, Transaction, TxBody, TxWeight,
        ValidatorId, Vote, VotePhase,
    },
};

fn tx_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1)
}

fn qc_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

fn kp(seed: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [seed; 32]).unwrap()
}

fn resource(nonce: u64) -> Resource {
    Resource {
        suite: tx_suite(),
        logic_ref: [0x11; 32],
        label: [0x22; 32],
        quantity: 1_000_000_000_000_000_000_000,
        data: b"datum".to_vec(),
        nonce,
        ephemeral: false,
    }
}

fn body() -> TxBody {
    let input = resource(1);
    TxBody {
        suite: tx_suite(),
        consumed: vec![input.commitment()],
        nullifiers: vec![input.nullifier(&[0x33; 32])],
        created: vec![resource(2).commitment(), resource(3).commitment()],
        proofs: vec![LogicProof::Signature { witness: 0 }],
        weight: TxWeight {
            bytes: 4_000,
            inputs: 1,
            outputs: 2,
            wasm_gas: 0,
            causal_complexity: 1,
        },
    }
}

/// The resources [`body`] creates, in order: what its outputs disclose (G3 · S1, ADR-0024 §1).
fn outputs() -> Vec<Resource> {
    vec![resource(2), resource(3)]
}

fn transaction() -> Transaction {
    let body = body();
    let witness = body.witness(&kp(1), Network::Testnet).unwrap();
    Transaction {
        body,
        witnesses: vec![witness],
        outputs: outputs(),
    }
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
            vclock: BTreeMap::from([(0, 7), (3, 1)]),
            hlc: 1_791_331_200_000,
        },
        proposer: ValidatorId([0x77; 32]),
        timestamp: 1_791_331_200,
    }
}

fn vote(seed: u8, phase: VotePhase) -> Vote {
    Vote::sign(
        &kp(seed),
        qc_suite(),
        Network::Testnet,
        41,
        0,
        phase,
        BlockId([0x44; 32]),
        ValidatorId([seed; 32]),
    )
    .unwrap()
}

fn qc() -> QuorumCertificate {
    // Deliberately out of order: from_votes sorts.
    QuorumCertificate::from_votes(&[
        vote(3, VotePhase::Commit),
        vote(1, VotePhase::Commit),
        vote(2, VotePhase::Commit),
    ])
    .unwrap()
}

fn block() -> Block {
    Block {
        header: header(42),
        body: vec![transaction()],
        qc: Some(qc()),
    }
}

/// Every top-level type's canonical bytes, labelled.
fn samples() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("resource", resource(9).encode()),
        ("transaction", transaction().encode()),
        ("header", header(7).encode()),
        ("block", block().encode()),
        (
            "genesis",
            Block {
                header: header(0),
                body: vec![],
                qc: None,
            }
            .encode(),
        ),
        ("vote", vote(5, VotePhase::Prepare).encode()),
        ("qc", qc().encode()),
    ]
}

/// Decodes `bytes` as the type `label` names and re-encodes the result.
fn reencode(label: &str, bytes: &[u8]) -> Result<Vec<u8>, CodecError> {
    Ok(match label {
        "resource" => Resource::decode(bytes)?.encode(),
        "transaction" => Transaction::decode(bytes)?.encode(),
        "header" => BlockHeader::decode(bytes)?.encode(),
        "block" | "genesis" => Block::decode(bytes)?.encode(),
        "vote" => Vote::decode(bytes)?.encode(),
        "qc" => QuorumCertificate::decode(bytes)?.encode(),
        _ => unreachable!(),
    })
}

// ─── G2-T1 ───────────────────────────────────────────────────────────────────────────────────

#[test]
fn g2_t1_round_trip_and_re_encode_stability() {
    fn both_ways<T: Codec + PartialEq + std::fmt::Debug>(x: T) {
        let bytes = x.encode();
        let back = T::decode(&bytes).unwrap();
        assert_eq!(back, x, "decode(encode(x)) != x");
        assert_eq!(back.encode(), bytes, "encode(decode(b)) != b");
    }
    both_ways(resource(0));
    both_ways(Resource {
        quantity: u128::MAX,
        nonce: u64::MAX,
        ephemeral: true,
        data: vec![0xAB; 4096],
        ..resource(0)
    });
    both_ways(transaction());
    both_ways(Transaction {
        body: TxBody {
            proofs: vec![LogicProof::Program {
                bytes: vec![1, 2, 3],
            }],
            ..body()
        },
        witnesses: vec![],
        outputs: outputs(),
    });
    both_ways(header(u64::MAX));
    both_ways(block());
    both_ways(Block {
        header: header(0),
        body: vec![],
        qc: None,
    });
    for phase in VotePhase::ALL {
        both_ways(vote(6, phase));
    }
    both_ways(qc());
}

// ─── G2-T2 ───────────────────────────────────────────────────────────────────────────────────

#[test]
fn g2_t2_trailing_bytes_and_every_truncation_are_rejected() {
    for (label, bytes) in samples() {
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            reencode(label, &trailing),
            Err(CodecError::NonCanonical),
            "{label}: trailing byte"
        );
        for len in 0..bytes.len() {
            assert!(
                reencode(label, &bytes[..len]).is_err(),
                "{label}: accepted a {len}-byte prefix"
            );
        }
    }
}

#[test]
fn g2_t2_an_overlong_varint_is_rejected() {
    // A vote begins with role 1 (QuorumCert) as one byte; [0x81, 0x00] spells 1 in two.
    let bytes = vote(5, VotePhase::Prepare).encode();
    assert_eq!(bytes[0], 0x01);
    let mut overlong = vec![0x81, 0x00];
    overlong.extend_from_slice(&bytes[1..]);
    assert!(Vote::decode(&overlong).is_err(), "overlong role accepted");
}

#[test]
fn g2_t2_descriptors_must_be_registered_and_of_the_types_role() {
    // Role byte → 9 (unregistered), and → the other role: each type is signed under one role,
    // and a relabelled descriptor fails at decode, whether alone or nested.
    for (label, bytes, wrong) in [
        ("resource", resource(9).encode(), 0x01u8),
        ("transaction", transaction().encode(), 0x01),
        ("header", header(7).encode(), 0x00),
        ("vote", vote(5, VotePhase::Prepare).encode(), 0x00),
        ("qc", qc().encode(), 0x00),
    ] {
        for role in [9u8, wrong] {
            let mut b = bytes.clone();
            b[0] = role;
            assert!(
                matches!(reencode(label, &b), Err(CodecError::Malformed(_))),
                "{label}: role {role} accepted"
            );
        }
    }
    // Nested: the transaction inside a block, relabelled.
    let block = block();
    let tx_at = block.header.encode().len() + 1; // header ‖ body length (1 byte) ‖ tx…
    let mut b = block.encode();
    assert_eq!(b[tx_at], 0x00, "the nested transaction's role");
    b[tx_at] = 0x01;
    assert!(
        Block::decode(&b).is_err(),
        "a nested relabelled transaction was accepted"
    );
}

#[test]
fn g2_t2_tags_are_explicit_codes_and_zero_is_never_one() {
    // ephemeral is a bool: only 0 and 1.
    let mut r = resource(9).encode();
    let last = r.len() - 1;
    r[last] = 2;
    assert!(Resource::decode(&r).is_err(), "bool 2 accepted");

    // VotePhase codes 1..=3. The phase follows suite (2 bytes), height (1: 41) and round (1: 0).
    let v = vote(5, VotePhase::Prepare).encode();
    assert_eq!(v[4], 2);
    for code in [0u8, 4, 0xFF] {
        let mut b = v.clone();
        b[4] = code;
        assert!(Vote::decode(&b).is_err(), "vote phase {code} accepted");
    }

    // LogicProof: kind 1 with a program, kind 2 with a witness index, and kind 0/3, all refused.
    assert!(
        Transaction::decode(&with_proof(vec![1, 0, 0])).is_ok(),
        "the control case"
    );
    for bad in [
        vec![1, 0, 1, 0xAA],
        vec![2, 5, 0],
        vec![0, 0, 0],
        vec![3, 0, 0],
    ] {
        assert!(
            Transaction::decode(&with_proof(bad.clone())).is_err(),
            "logic proof {bad:?} accepted"
        );
    }
}

/// A valid transaction's encoding with its proofs replaced by exactly one, given as raw bytes
/// (`kind ‖ witness ‖ program`), so a test can put any proof on the wire, valid or not.
fn with_proof(proof: Vec<u8>) -> Vec<u8> {
    let mut t = transaction();
    t.body.proofs.clear();
    let mut bytes = t.encode();
    // The proofs list is empty: its length byte (0) sits just before the weight. Splice one
    // hand-made proof in and bump the count.
    let weight = hux_types::codec::to_canonical(&t.body.weight);
    let tail = bytes.len() - weight.len() - wit_len(&t);
    assert_eq!(bytes[tail - 1], 0);
    bytes[tail - 1] = 1;
    bytes.splice(tail..tail, proof);
    bytes
}

#[test]
fn logic_proof_kind_3_is_reserved_and_refused_in_every_shape() {
    // ADR-0025 §5 reserves kind 3 for proof-verified logic. Until a later ADR defines it, no
    // encoding of it decodes: not the shape of a signature proof, not the shape of a program
    // proof, not both fields at once. The control cases show the splice itself is sound.
    let kind = LogicProof::KIND_RESERVED_PROOF_VERIFIED;
    assert!(
        Transaction::decode(&with_proof(vec![LogicProof::KIND_SIGNATURE, 0, 0])).is_ok(),
        "control: a signature proof"
    );
    assert!(
        Transaction::decode(&with_proof(vec![LogicProof::KIND_PROGRAM, 0, 1, 0xAA])).is_ok(),
        "control: a program proof"
    );
    for shape in [
        vec![kind, 0, 0],
        vec![kind, 1, 0],
        vec![kind, 0, 2, 0xAA, 0xBB],
        vec![kind, 5, 1, 0xAA],
    ] {
        assert!(
            Transaction::decode(&with_proof(shape.clone())).is_err(),
            "reserved logic proof {shape:?} decoded"
        );
    }
}

/// Encoded length of everything after a transaction's body: its witnesses and, since G3 · S1, its
/// outputs. Used to find where the body ends.
fn wit_len(t: &Transaction) -> usize {
    t.encode().len() - hux_types::codec::to_canonical(&t.body).len()
}

#[test]
fn g2_t2_maps_must_be_sorted_with_unique_keys() {
    // vclock {0: 7, 3: 1} encodes as len 2 ‖ (0, 7) ‖ (3, 1). Swap the entries; then repeat a key.
    let h = header(7);
    let bytes = h.encode();
    let at = bytes
        .windows(5)
        .position(|w| w == [2, 0, 7, 3, 1])
        .expect("the vclock bytes");
    for (bad, what) in [
        ([2u8, 3, 1, 0, 7], "unsorted"),
        ([2, 3, 1, 3, 1], "duplicate"),
    ] {
        let mut b = bytes.clone();
        b[at..at + 5].copy_from_slice(&bad);
        assert_eq!(
            BlockHeader::decode(&b),
            Err(CodecError::NonCanonical),
            "{what} vclock keys accepted"
        );
    }
}

#[test]
fn g2_t2_qc_signers_are_strictly_ascending_and_match_the_signatures() {
    let qc = qc();
    assert!(
        qc.signers().windows(2).all(|p| p[0] < p[1]),
        "from_votes sorts"
    );
    let bytes = qc.encode();
    let first = bytes
        .windows(32)
        .position(|w| w == [1u8; 32])
        .expect("signer 1");
    assert_eq!(&bytes[first + 32..first + 64], &[2u8; 32]);

    let mut swapped = bytes.clone();
    swapped[first..first + 32].copy_from_slice(&[2; 32]);
    swapped[first + 32..first + 64].copy_from_slice(&[1; 32]);
    assert!(
        QuorumCertificate::decode(&swapped).is_err(),
        "unsorted signers"
    );

    let mut twice = bytes.clone();
    twice[first + 32..first + 64].copy_from_slice(&[1; 32]);
    assert!(QuorumCertificate::decode(&twice).is_err(), "a signer twice");

    // One vote twice cannot even be assembled.
    assert!(
        QuorumCertificate::from_votes(&[vote(1, VotePhase::Commit), vote(1, VotePhase::Commit)])
            .is_err()
    );
    // Votes that disagree cannot be one certificate.
    assert!(
        QuorumCertificate::from_votes(&[vote(1, VotePhase::Commit), vote(2, VotePhase::Prepare)])
            .is_err()
    );
    // signers and sigs of different lengths: drop the last signer (count 3 → 2).
    let count_at = first - 1;
    assert_eq!(bytes[count_at], 3);
    let mut short = bytes[..count_at].to_vec();
    short.push(2);
    short.extend_from_slice(&bytes[first..first + 64]);
    short.extend_from_slice(&bytes[first + 96..]);
    assert!(
        QuorumCertificate::decode(&short).is_err(),
        "2 signers, 3 signatures"
    );
}

#[test]
fn g2_t2_oversized_input_is_refused_by_length() {
    assert_eq!(
        Resource::decode(&vec![0; MAX_RESOURCE_LEN + 1]),
        Err(CodecError::TooLarge {
            max: MAX_RESOURCE_LEN,
            actual: MAX_RESOURCE_LEN + 1
        })
    );
}

// ─── G2-T3 ───────────────────────────────────────────────────────────────────────────────────

#[test]
fn g2_t3_txid_excludes_witnesses() {
    let tx = transaction();
    let id = tx.id();
    let other = tx.body.witness(&kp(2), Network::Testnet).unwrap();

    let mut flipped = tx.clone();
    flipped.witnesses[0].bytes[0] ^= 0x01;
    let mut added = tx.clone();
    added.witnesses.push(other.clone());
    let mut reordered = added.clone();
    reordered.witnesses.reverse();
    let mut pruned = tx.clone();
    pruned.witnesses.clear();

    for (what, t) in [
        ("a flipped signature bit", flipped),
        ("an added witness", added),
        ("reordered witnesses", reordered),
        ("every witness pruned", pruned),
    ] {
        assert_ne!(t.encode(), tx.encode(), "{what}: the mutation did nothing");
        assert_eq!(t.id(), id, "{what} changed the TxId");
    }
}

#[test]
fn g2_t3_every_body_field_moves_the_txid() {
    // The half that makes the first mean something: an id that hashed nothing would also be
    // unchanged by witnesses.
    let base = transaction();
    let id = base.id();
    type Mutation = (&'static str, fn(&mut TxBody));
    let mutations: Vec<Mutation> = vec![
        ("consumed", |b| b.consumed[0].0[0] ^= 1),
        ("nullifiers", |b| b.nullifiers[0].0[0] ^= 1),
        ("created", |b| b.created.pop().map(drop).unwrap()),
        ("proofs", |b| {
            b.proofs[0] = LogicProof::Signature { witness: 1 }
        }),
        ("weight.bytes", |b| b.weight.bytes += 1),
        ("weight.inputs", |b| b.weight.inputs += 1),
        ("weight.outputs", |b| b.weight.outputs += 1),
        ("weight.wasm_gas", |b| b.weight.wasm_gas += 1),
        ("weight.causal_complexity", |b| {
            b.weight.causal_complexity += 1
        }),
    ];
    for (field, mutate) in mutations {
        let mut t = base.clone();
        mutate(&mut t.body);
        assert_ne!(t.id(), id, "{field} is outside the TxId");
    }
}

#[test]
fn d3_no_signature_is_inside_the_body() {
    // Signature logic's proof is an index; the witness bytes appear only after the body.
    let tx = transaction();
    let body = hux_types::codec::to_canonical(&tx.body);
    let sig = &tx.witnesses[0].bytes;
    assert!(
        !body.windows(64).any(|w| w == &sig[..64]),
        "signature bytes inside the body"
    );
    assert!(
        tx.encode().starts_with(&body),
        "the encoding is body ‖ witnesses"
    );
}

#[test]
fn witnesses_verify_under_tx_v1_on_their_network_only() {
    let tx = transaction();
    let key = kp(1).public_key().clone();
    assert!(tx.verify_witness(0, &key, Network::Testnet).unwrap());
    assert!(
        !tx.verify_witness(0, &key, Network::Mainnet).unwrap(),
        "cross-network"
    );
    assert!(
        !tx.verify_witness(0, kp(2).public_key(), Network::Testnet)
            .unwrap(),
        "wrong key"
    );
    assert!(
        !tx.verify_witness(1, &key, Network::Testnet).unwrap(),
        "no such witness"
    );
    let mut changed = tx.clone();
    changed.body.weight.bytes += 1;
    assert!(
        !changed.verify_witness(0, &key, Network::Testnet).unwrap(),
        "body changed"
    );
}

// ─── Output disclosure (G3 · S1, ADR-0024 §1) ────────────────────────────────────────────────

/// Encodes `tx` with its outputs replaced, **bypassing** the constructor's check: the bytes a
/// hostile peer could send.
fn with_outputs(tx: &Transaction, outputs: Vec<Resource>) -> Vec<u8> {
    let mut bytes = hux_types::codec::to_canonical(&tx.body);
    bytes.extend(hux_types::codec::to_canonical(&(
        tx.witnesses
            .iter()
            .map(|w| (w.scheme.as_u16(), w.bytes.clone()))
            .collect::<Vec<_>>(),
        outputs,
    )));
    bytes
}

#[test]
fn outputs_must_open_the_created_commitments_in_order() {
    let tx = transaction();
    assert_eq!(
        with_outputs(&tx, outputs()),
        tx.encode(),
        "the helper spells a valid transaction exactly as encode() does"
    );

    let mut wrong = outputs();
    wrong[1].quantity -= 1;
    let mut reordered = outputs();
    reordered.reverse();
    let mut extra = outputs();
    extra.push(resource(4));
    for (what, outs) in [
        ("an output that opens nothing", wrong),
        ("outputs in the wrong order", reordered),
        ("a missing output", vec![resource(2)]),
        ("no outputs", vec![]),
        ("an extra output", extra),
    ] {
        assert!(
            matches!(
                Transaction::decode(&with_outputs(&tx, outs.clone())),
                Err(CodecError::Malformed(_))
            ),
            "{what}: accepted alone"
        );
        assert!(
            Transaction::new(tx.body.clone(), outs.clone()).is_err(),
            "{what}: accepted by the constructor"
        );

        // Nested: the check lives in Deserialize, so a block cannot carry what a transaction
        // alone could not.
        let b = block();
        let at = b.header.encode().len() + 1;
        let honest = b.body[0].encode();
        let mut nested = b.encode();
        assert_eq!(&nested[at..at + honest.len()], &honest[..]);
        nested.splice(at..at + honest.len(), with_outputs(&b.body[0], outs));
        assert!(
            Block::decode(&nested).is_err(),
            "{what}: accepted in a block"
        );
    }
}

#[test]
fn outputs_are_outside_the_txid_and_fixed_by_the_body() {
    let tx = transaction();
    assert!(
        tx.encode()
            .ends_with(&hux_types::codec::to_canonical(&outputs())),
        "the encoding is body ‖ witnesses ‖ outputs"
    );
    assert!(
        !hux_types::codec::to_canonical(&tx.body)
            .windows(5)
            .any(|w| w == b"datum"),
        "an output's contents are inside the body"
    );
    // Changing an output changes the body's commitment, so the only decodable change to
    // `outputs` is one that also moves the TxId. The constructor agrees.
    let mut changed = outputs();
    changed[0].nonce += 100;
    assert!(Transaction::new(tx.body.clone(), changed.clone()).is_err());
    let mut body = tx.body.clone();
    body.created[0] = changed[0].commitment();
    assert_ne!(
        Transaction::new(body, changed).unwrap().id(),
        tx.id(),
        "a different output set has a different TxId"
    );
}

// ─── Hashes over the encodings ───────────────────────────────────────────────────────────────

#[test]
fn commitments_and_nullifiers_cover_every_field_and_the_binding() {
    let r = resource(9);
    let c = r.commitment();
    let n = r.nullifier(&[0; 32]);
    let variants = [
        Resource {
            logic_ref: [0; 32],
            ..r.clone()
        },
        Resource {
            label: [0; 32],
            ..r.clone()
        },
        Resource {
            quantity: 1,
            ..r.clone()
        },
        Resource {
            data: vec![],
            ..r.clone()
        },
        Resource {
            nonce: 10,
            ..r.clone()
        },
        Resource {
            ephemeral: true,
            ..r.clone()
        },
    ];
    for v in &variants {
        assert_ne!(v.commitment(), c);
        assert_ne!(v.nullifier(&[0; 32]), n);
    }
    assert_ne!(
        r.nullifier(&[1; 32]),
        n,
        "the spender binding is inside the nullifier"
    );
    assert_ne!(
        ResourceCommitment(n.0),
        c,
        "commitment and nullifier domains coincide"
    );
    assert_ne!(Nullifier(c.0), n);
}

#[test]
fn the_block_id_is_the_header_id() {
    let b = block();
    assert_eq!(b.id(), b.header.id());
    let mut other = b.clone();
    other.body.clear();
    assert_eq!(
        other.id(),
        b.id(),
        "the body is committed by tx_root, not by the id directly"
    );
    let mut moved = b.clone();
    moved.header.causal_stamp.hlc += 1;
    assert_ne!(moved.id(), b.id());
}

// ─── Votes and certificates ──────────────────────────────────────────────────────────────────

#[test]
fn a_vote_verifies_only_under_its_own_phase_and_network() {
    let v = vote(5, VotePhase::Prepare);
    let key = kp(5).public_key().clone();
    assert!(v.verify(&key, Network::Testnet).unwrap());
    assert!(!v.verify(&key, Network::Mainnet).unwrap(), "cross-network");
    for phase in [VotePhase::PrePrepare, VotePhase::Commit] {
        let relabelled = Vote { phase, ..v.clone() };
        assert!(
            !relabelled.verify(&key, Network::Testnet).unwrap(),
            "a Prepare vote verified as {phase:?}"
        );
    }
    let mut moved = v.clone();
    moved.block_id.0[0] ^= 1;
    assert!(!moved.verify(&key, Network::Testnet).unwrap());
}

#[test]
fn a_qc_verifies_against_its_signers_keys() {
    let qc = qc();
    let keys = |id: &ValidatorId| Some(kp(id.0[0]).public_key().clone());
    assert!(qc.verify(Network::Testnet, keys).unwrap());
    assert!(!qc.verify(Network::Mainnet, keys).unwrap());
    assert!(
        !qc.verify(Network::Testnet, |_| None).unwrap(),
        "a signer with no key"
    );
    // The same votes in any order make one certificate.
    let again = QuorumCertificate::from_votes(&[
        vote(2, VotePhase::Commit),
        vote(3, VotePhase::Commit),
        vote(1, VotePhase::Commit),
    ])
    .unwrap();
    assert_eq!(again.signers(), qc.signers());
}

// ─── G2-T4 ───────────────────────────────────────────────────────────────────────────────────

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// No panic, and anything that decodes re-encodes to exactly its input.
fn check(label: &str, bytes: &[u8]) {
    if let Ok(again) = reencode(label, bytes) {
        assert_eq!(
            again, bytes,
            "{label}: decoded to a value that re-encodes differently"
        );
    }
}

const DECODERS: [&str; 6] = ["resource", "transaction", "header", "block", "vote", "qc"];

#[test]
fn g2_t4_a_million_random_byte_strings_per_decoder() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut buf = Vec::with_capacity(256);
    for _ in 0..1_000_000 {
        buf.clear();
        let len = rng.below(256);
        // Bias the descriptor towards valid codes so decoding gets past the first field.
        for i in 0..len {
            buf.push(match i {
                0 => rng.below(3) as u8,
                1 => rng.below(3) as u8,
                _ => rng.next() as u8,
            });
        }
        for label in DECODERS {
            check(label, &buf);
        }
    }
}

#[test]
fn g2_t4_mutations_of_valid_encodings() {
    let seeds = samples();
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    for _ in 0..(20_000 * seeds.len()) {
        let (label, base) = &seeds[rng.below(seeds.len())];
        let mut b = base.clone();
        match rng.below(4) {
            0 => {
                let at = rng.below(b.len());
                b[at] ^= 1 << rng.below(8);
            }
            1 => b.truncate(rng.below(b.len())),
            2 => {
                let at = rng.below(b.len() + 1);
                b.insert(at, rng.next() as u8);
            }
            _ => {
                let at = rng.below(b.len());
                b.remove(at);
            }
        }
        check(label, &b);
    }
}

// ─── Kind 4: evidence as a proof (G7 · S4) ───────────────────────────────────────────────────

/// The G6 double-sign golden (`evidence_v1.hex`): the evidence every slash here carries.
fn golden_evidence() -> Evidence {
    Evidence::decode(&golden("evidence")).unwrap()
}

/// A slash as `hux-state`'s `builder::slash` makes it: one consumed bond, its nullifier, the
/// evidence as its only proof, nothing created, no witnesses, no outputs; the weight sealed to
/// the transaction's own length by the same fixed point. The bond here is [`resource`]-shaped:
/// its logic hash is the state's business, not the wire's.
fn slash() -> Transaction {
    let bond = resource(1);
    let mut tx = Transaction {
        body: TxBody {
            suite: tx_suite(),
            consumed: vec![bond.commitment()],
            nullifiers: vec![bond.nullifier(&[0x33; 32])],
            created: vec![],
            proofs: vec![LogicProof::Evidence(Box::new(golden_evidence()))],
            weight: TxWeight {
                bytes: 0,
                inputs: 1,
                outputs: 0,
                wasm_gas: 0,
                causal_complexity: 0,
            },
        },
        witnesses: vec![],
        outputs: vec![],
    };
    // A varint grows by a byte per 7 bits: a few rounds settle it.
    for _ in 0..8 {
        let len = u32::try_from(tx.encode().len()).unwrap();
        if len == tx.body.weight.bytes {
            return tx;
        }
        tx.body.weight.bytes = len;
    }
    unreachable!("the weight did not settle")
}

/// A kind-4 proof on the wire: `kind ‖ witness ‖ program`, the program `program` given raw.
fn evidence_proof(witness: u8, program: &[u8]) -> Vec<u8> {
    let mut proof = vec![LogicProof::KIND_EVIDENCE, witness];
    proof.extend(hux_types::codec::to_canonical(&program.to_vec()));
    proof
}

#[test]
fn logic_proof_kind_4_carries_evidence_and_nothing_else() {
    // ADR-0027 §3: kind 4 reuses the frozen proof wire, witness 0 and the evidence's canonical
    // encoding as its program. Decoding admits that and only that.
    let evidence = golden_evidence().encode();
    let decoded = Transaction::decode(&with_proof(evidence_proof(0, &evidence)))
        .expect("control: a kind-4 proof carrying the G6 double-sign");
    assert_eq!(
        decoded.body.proofs,
        vec![LogicProof::Evidence(Box::new(golden_evidence()))]
    );
    // A witness index means nothing to evidence: refused, not ignored, so one proof has one
    // encoding.
    assert!(Transaction::decode(&with_proof(evidence_proof(1, &evidence))).is_err());
    // No program; garbage; the evidence with a trailing byte (not canonical); a vote, which is
    // signed bytes but not evidence; the evidence truncated.
    let mut trailing = evidence.clone();
    trailing.push(0);
    for (case, program) in [
        ("empty", vec![]),
        ("garbage", vec![0xAA; 40]),
        ("trailing byte", trailing),
        ("a vote", vote(5, VotePhase::Prepare).encode()),
        ("truncated", evidence[..evidence.len() - 1].to_vec()),
    ] {
        assert!(
            Transaction::decode(&with_proof(evidence_proof(0, &program))).is_err(),
            "{case}: decoded as evidence"
        );
    }
    // The evidence is inside the body, so inside the TxId (deliberately: ADR-0027 §3); its
    // signatures do not make a slash's id malleable, because evidence has one encoding.
    let tx = slash();
    let body = hux_types::codec::to_canonical(&tx.body);
    assert!(body.windows(evidence.len()).any(|w| w == evidence));
    let mut other = tx.clone();
    other.body.proofs = vec![LogicProof::Evidence(Box::new(
        Evidence::decode(&golden("evidence_causal_regression")).unwrap(),
    ))];
    assert_ne!(other.id(), tx.id(), "the evidence moves the TxId");
}

#[test]
fn g2_t4_mutations_of_a_slash() {
    // G2-T4's mutation sweep over the kind-4 encoding: no panic, nothing that decodes to a value
    // that re-encodes differently.
    let base = slash().encode();
    let mut rng = Rng(0x5EED_0000_0000_0004);
    for _ in 0..20_000 {
        let mut b = base.clone();
        match rng.below(4) {
            0 => {
                let at = rng.below(b.len());
                b[at] ^= 1 << rng.below(8);
            }
            1 => b.truncate(rng.below(b.len())),
            2 => {
                let at = rng.below(b.len() + 1);
                b.insert(at, rng.next() as u8);
            }
            _ => {
                let at = rng.below(b.len());
                b.remove(at);
            }
        }
        check("transaction", &b);
    }
}

fn slash_golden_path(extension: &str) -> String {
    format!(
        "{}/tests/consensus/transaction_slash_v1.{extension}",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn g7_slash_golden() {
    // New at G7 · S4. A failure means a slash changed shape on the wire, or its TxId did: every
    // node must agree on the new one before any is exchanged — never a refactor.
    let bytes = golden("transaction_slash");
    assert_eq!(bytes, slash().encode(), "rebuilt from evidence_v1.hex");
    let tx = Transaction::decode(&bytes).unwrap();
    assert_eq!(tx.encode(), bytes);
    assert_eq!(
        tx.body.proofs,
        vec![LogicProof::Evidence(Box::new(golden_evidence()))]
    );
    assert!(tx.witnesses.is_empty() && tx.outputs.is_empty() && tx.body.created.is_empty());
    assert_eq!(tx.body.weight.bytes as usize, bytes.len());
    assert_eq!(
        hex::encode(tx.id().0),
        std::fs::read_to_string(slash_golden_path("txid"))
            .expect("missing transaction_slash_v1.txid")
            .trim()
    );
}

/// Writes the slash golden files. Run once with `HUX_WRITE_GOLDEN=1`; otherwise inert.
#[test]
fn write_slash_golden_when_asked() {
    if std::env::var("HUX_WRITE_GOLDEN").as_deref() != Ok("1") {
        return;
    }
    let tx = slash();
    let hex = hex::encode(tx.encode());
    let wrapped: Vec<&str> = hex
        .as_bytes()
        .chunks(96)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    std::fs::write(slash_golden_path("hex"), wrapped.join("\n") + "\n").unwrap();
    std::fs::write(slash_golden_path("txid"), hex::encode(tx.id().0) + "\n").unwrap();
}

// ─── Kind 5: a quorum as a proof (G7 · S5) ───────────────────────────────────────────────────

/// The quorum of the parameter-change golden: validators 1, 2 and 3, ascending, each signing
/// with `kp(i)`.
fn quorum_signers() -> Vec<ValidatorId> {
    (1..=3).map(|i| ValidatorId([i; 32])).collect()
}

/// A parameter change as `hux-state`'s `builder::change_parameters` makes it: the current
/// parameters consumed, the next created and disclosed, the quorum's signers as the one proof
/// and their signatures as the witnesses, in the same order; the weight sealed to the signed
/// transaction's length. The resources are [`resource`]-shaped: the parameters logic and label
/// are the state's business, not the wire's. Signing is hedged, so the witnesses differ run to
/// run; the body, and so the TxId, do not.
fn parameter_change() -> Transaction {
    let current = resource(1);
    let next = resource(2);
    let signers = quorum_signers();
    let mut tx = Transaction {
        body: TxBody {
            suite: tx_suite(),
            consumed: vec![current.commitment()],
            nullifiers: vec![current.nullifier(&[0x33; 32])],
            created: vec![next.commitment()],
            proofs: vec![LogicProof::Quorum {
                signers: signers.clone(),
            }],
            weight: TxWeight {
                bytes: 0,
                inputs: 1,
                outputs: 1,
                wasm_gas: 0,
                causal_complexity: 0,
            },
        },
        witnesses: vec![],
        outputs: vec![next],
    };
    // Sealed with placeholder witnesses of the scheme's fixed size, then signed: the fixed
    // point of `builder::seal_weight`.
    let placeholder = tx.body.witness(&kp(1), Network::Testnet).unwrap();
    tx.witnesses = vec![placeholder; signers.len()];
    for _ in 0..8 {
        let len = u32::try_from(tx.encode().len()).unwrap();
        if len == tx.body.weight.bytes {
            tx.witnesses = (1..=3)
                .map(|i| tx.body.witness(&kp(i), Network::Testnet).unwrap())
                .collect();
            return tx;
        }
        tx.body.weight.bytes = len;
    }
    unreachable!("the weight did not settle")
}

/// A kind-5 proof on the wire: `kind ‖ witness ‖ program`, the program `program` given raw.
fn quorum_proof(witness: u8, program: &[u8]) -> Vec<u8> {
    let mut proof = vec![LogicProof::KIND_QUORUM, witness];
    proof.extend(hux_types::codec::to_canonical(&program.to_vec()));
    proof
}

#[test]
fn logic_proof_kind_5_carries_signers_and_nothing_else() {
    // ADR-0027 §4: kind 5 reuses the frozen proof wire, witness 0 and the signers' canonical
    // encoding as its program. Decoding admits that and only that; order, repeats and
    // membership are the state transition's (check 10), not the wire's.
    let signers = hux_types::codec::to_canonical(&quorum_signers());
    let decoded = Transaction::decode(&with_proof(quorum_proof(0, &signers)))
        .expect("control: a kind-5 proof naming three signers");
    assert_eq!(
        decoded.body.proofs,
        vec![LogicProof::Quorum {
            signers: quorum_signers()
        }]
    );
    // Unsorted and repeated lists are on the wire, to be refused by name in the STF.
    let unsorted: Vec<ValidatorId> = quorum_signers().into_iter().rev().collect();
    let repeated = vec![ValidatorId([1; 32]); 2];
    for list in [unsorted, repeated, vec![]] {
        let bytes = hux_types::codec::to_canonical(&list);
        assert!(Transaction::decode(&with_proof(quorum_proof(0, &bytes))).is_ok());
    }
    // The witnesses are named by position in the list: a witness index is refused, not ignored.
    assert!(Transaction::decode(&with_proof(quorum_proof(1, &signers))).is_err());
    // Garbage; a trailing byte; truncated; one id more than a full set.
    let mut trailing = signers.clone();
    trailing.push(0);
    let too_many: Vec<ValidatorId> = (0..=hux_types::consensus::MAX_VALIDATORS)
        .map(|i| ValidatorId([i as u8; 32]))
        .collect();
    for (case, program) in [
        ("garbage", vec![0xAA; 40]),
        ("trailing byte", trailing),
        ("truncated", signers[..signers.len() - 1].to_vec()),
        (
            "above a full set",
            hux_types::codec::to_canonical(&too_many),
        ),
    ] {
        assert!(
            Transaction::decode(&with_proof(quorum_proof(0, &program))).is_err(),
            "{case}: decoded as a quorum"
        );
    }
    // The signers are in the body, so in the TxId and under every signature: none can be
    // swapped for another without the quorum signing again.
    let tx = parameter_change();
    let mut other = tx.clone();
    other.body.proofs = vec![LogicProof::Quorum {
        signers: vec![
            ValidatorId([1; 32]),
            ValidatorId([2; 32]),
            ValidatorId([4; 32]),
        ],
    }];
    assert_ne!(other.id(), tx.id(), "the signers move the TxId");
    assert!(
        !other
            .verify_witness(2, kp(3).public_key(), Network::Testnet)
            .unwrap()
    );
}

#[test]
fn g2_t4_mutations_of_a_parameter_change() {
    // G2-T4's mutation sweep over the kind-5 encoding: no panic, nothing that decodes to a value
    // that re-encodes differently.
    let base = parameter_change().encode();
    let mut rng = Rng(0x5EED_0000_0000_0005);
    for _ in 0..20_000 {
        let mut b = base.clone();
        match rng.below(4) {
            0 => {
                let at = rng.below(b.len());
                b[at] ^= 1 << rng.below(8);
            }
            1 => b.truncate(rng.below(b.len())),
            2 => {
                let at = rng.below(b.len() + 1);
                b.insert(at, rng.next() as u8);
            }
            _ => {
                let at = rng.below(b.len());
                b.remove(at);
            }
        }
        check("transaction", &b);
    }
}

fn parameters_golden_path(extension: &str) -> String {
    format!(
        "{}/tests/consensus/transaction_parameters_v1.{extension}",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn g7_parameter_change_golden() {
    // New at G7 · S5. A failure means a parameter change changed shape on the wire, or its TxId
    // did: every node must agree on the new one before any is exchanged — never a refactor.
    let bytes = golden("transaction_parameters");
    let tx = Transaction::decode(&bytes).unwrap();
    assert_eq!(tx.encode(), bytes);
    // The body is rebuilt exactly; the witnesses, hedged, are verified instead.
    assert_eq!(tx.body, parameter_change().body, "rebuilt from its fixture");
    assert_eq!(tx.outputs, parameter_change().outputs);
    assert_eq!(tx.witnesses.len(), 3);
    for i in 0..3 {
        assert!(
            tx.verify_witness(i, kp(i as u8 + 1).public_key(), Network::Testnet)
                .unwrap(),
            "witness {i} is signer {i}'s"
        );
    }
    assert_eq!(tx.body.weight.bytes as usize, bytes.len());
    assert_eq!(
        hex::encode(tx.id().0),
        std::fs::read_to_string(parameters_golden_path("txid"))
            .expect("missing transaction_parameters_v1.txid")
            .trim()
    );
}

/// Writes the parameter-change golden files. Run once with `HUX_WRITE_GOLDEN=1`; otherwise inert.
#[test]
fn write_parameter_change_golden_when_asked() {
    if std::env::var("HUX_WRITE_GOLDEN").as_deref() != Ok("1") {
        return;
    }
    let tx = parameter_change();
    let hex = hex::encode(tx.encode());
    let wrapped: Vec<&str> = hex
        .as_bytes()
        .chunks(96)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    std::fs::write(parameters_golden_path("hex"), wrapped.join("\n") + "\n").unwrap();
    std::fs::write(
        parameters_golden_path("txid"),
        hex::encode(tx.id().0) + "\n",
    )
    .unwrap();
}

// ─── The freeze ──────────────────────────────────────────────────────────────────────────────

fn golden(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/consensus/{name}_v1.hex",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("missing {path}"));
    hex::decode(text.split_whitespace().collect::<String>()).unwrap()
}

#[test]
fn consensus_v1_golden_encodings() {
    // Frozen at G2b. If one fails, the consensus encoding changed: that is a hard fork of every
    // TxId, commitment and BlockId computed so far — never a refactor.
    for (label, _) in samples() {
        let bytes = golden(label);
        assert_eq!(reencode(label, &bytes).unwrap(), bytes, "{label}");
    }
    let tx = Transaction::decode(&golden("transaction")).unwrap();
    assert!(
        tx.verify_witness(0, kp(1).public_key(), Network::Testnet)
            .unwrap()
    );
    let qc = QuorumCertificate::decode(&golden("qc")).unwrap();
    assert!(
        qc.verify(Network::Testnet, |id| Some(
            kp(id.0[0]).public_key().clone()
        ))
        .unwrap()
    );
    let v = Vote::decode(&golden("vote")).unwrap();
    assert!(v.verify(kp(5).public_key(), Network::Testnet).unwrap());
    // Identities pinned too: the hash domains and the field order meet here.
    assert_eq!(
        hex::encode(
            Resource::decode(&golden("resource"))
                .unwrap()
                .commitment()
                .0
        ),
        include_str!("consensus/resource_v1.commitment").trim()
    );
    assert_eq!(
        hex::encode(tx.id().0),
        include_str!("consensus/transaction_v1.txid").trim()
    );
    assert_eq!(
        hex::encode(BlockHeader::decode(&golden("header")).unwrap().id().0),
        include_str!("consensus/header_v1.blockid").trim()
    );
}

/// Writes the golden files. Run once at the freeze with `HUX_WRITE_GOLDEN=1`; otherwise inert.
#[test]
fn write_golden_when_asked() {
    if std::env::var("HUX_WRITE_GOLDEN").as_deref() != Ok("1") {
        return;
    }
    let dir = format!("{}/tests/consensus", env!("CARGO_MANIFEST_DIR"));
    let wrap = |bytes: &[u8]| {
        hex::encode(bytes)
            .as_bytes()
            .chunks(96)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    };
    for (label, bytes) in samples() {
        std::fs::write(format!("{dir}/{label}_v1.hex"), wrap(&bytes)).unwrap();
    }
    let r = Resource::decode(&golden("resource")).unwrap();
    std::fs::write(
        format!("{dir}/resource_v1.commitment"),
        hex::encode(r.commitment().0) + "\n",
    )
    .unwrap();
    let t = Transaction::decode(&golden("transaction")).unwrap();
    std::fs::write(
        format!("{dir}/transaction_v1.txid"),
        hex::encode(t.id().0) + "\n",
    )
    .unwrap();
    let h = BlockHeader::decode(&golden("header")).unwrap();
    std::fs::write(
        format!("{dir}/header_v1.blockid"),
        hex::encode(h.id().0) + "\n",
    )
    .unwrap();
}
