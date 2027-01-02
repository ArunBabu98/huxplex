//! BLAKE3-256 and the [`Hasher`] trait — **G2b task E1** (and the BLAKE3 row of G1 · C10).
//!
//! | Test | Property |
//! |---|---|
//! | KAT | the primitive reproduces the BLAKE3 team's own vectors, in both modes Huxplex uses |
//! | domains | every registered hash domain is distinct, and gives unrelated digests of one input |
//! | registry | the registry is append-only: every string, in order, pinned |
//! | Hasher | `Blake3_256` *is* BLAKE3's `derive_key` mode keyed by the domain — not a lookalike |
//!
//! The vectors are external: `tests/kat/blake3_256.kat` is transcribed from the reference
//! implementation's `test_vectors.json`, so a pass means "BLAKE3", not "agrees with itself".

#[path = "kat/parse.rs"]
mod kat;

use std::collections::HashSet;

use hux_crypto::{
    hash::{
        blake3_256::{blake3_256, blake3_256_in_context},
        domain::HashDomain,
    },
    suite::HashId,
    traits::{self, Hasher},
};

/// The official vectors' input: `len` bytes of 0, 1, …, 250, 0, 1, …
fn input(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

const VECTOR_CONTEXT: &str = "BLAKE3 2019-12-27 16:29:52 test vectors context";

fn cases() -> Vec<kat::Vector> {
    let cases = kat::parse(include_str!("kat/blake3_256.kat"));
    assert_eq!(cases.len(), 35, "the fixture lost vectors");
    cases
}

fn len(case: &kat::Vector) -> usize {
    u32::from_be_bytes(case.array("len")) as usize
}

#[test]
fn kat_blake3_256_hash_mode_matches_the_reference_vectors() {
    for case in cases() {
        assert_eq!(
            blake3_256(&input(len(&case))),
            case.array::<32>("hash"),
            "hash, input length {}",
            len(&case)
        );
    }
}

#[test]
fn kat_blake3_256_derive_key_mode_matches_the_reference_vectors() {
    // The mode every protocol hash uses (decision D1), so it is the one that most needs pinning.
    for case in cases() {
        assert_eq!(
            blake3_256_in_context(VECTOR_CONTEXT, &input(len(&case))),
            case.array::<32>("derive_key"),
            "derive_key, input length {}",
            len(&case)
        );
    }
}

#[test]
fn e1_the_blake3_hasher_is_derive_key_mode_under_the_domain_string() {
    let data = input(1025);
    for &domain in HashDomain::ALL {
        assert_eq!(
            traits::Blake3_256.hash(domain, &data),
            blake3_256_in_context(domain.as_str(), &data)
        );
    }
}

#[test]
fn e1_domains_are_distinct_and_separate_every_hasher() {
    let names: HashSet<&str> = HashDomain::ALL.iter().map(|d| d.as_str()).collect();
    assert_eq!(
        names.len(),
        HashDomain::ALL.len(),
        "two domains share a string"
    );
    for name in &names {
        assert!(
            name.starts_with("huxplex:") && name.ends_with(":v1"),
            "{name} is not a versioned huxplex domain"
        );
    }

    // One input, every domain, both hashes: no two digests coincide, and none is the
    // undomained digest — a commitment can never be confused with a TxId.
    let data = b"one byte string, read as two different types";
    for id in [HashId::Shake256, HashId::Blake3_256] {
        let hasher = traits::hasher(id);
        assert_eq!(hasher.id(), id);
        let mut digests: HashSet<[u8; 32]> = HashDomain::ALL
            .iter()
            .map(|&d| hasher.hash(d, data))
            .collect();
        assert_eq!(
            digests.len(),
            HashDomain::ALL.len(),
            "{id:?}: domains collide"
        );
        assert!(
            digests.insert(blake3_256(data)),
            "{id:?}: a domain is a no-op"
        );
    }
}

#[test]
fn the_registry_is_append_only() {
    // Every domain string, in registration order, with the gate that added it. Changing a string
    // re-hashes all state that used it, a hard fork. Removing or reordering one is a sign that
    // a domain was edited rather than appended. So the list is pinned whole: a new domain is a
    // new last line here, and nothing above it moves.
    const REGISTERED: &[&str] = &[
        "huxplex:commitment:v1",      // G2b
        "huxplex:nullifier:v1",       // G2b
        "huxplex:txid:v1",            // G2b
        "huxplex:blockid:v1",         // G2b
        "huxplex:smt:leaf:v1",        // G3
        "huxplex:smt:node:v1",        // G3
        "huxplex:txroot:leaf:v1",     // G3
        "huxplex:txroot:node:v1",     // G3
        "huxplex:state-root:v1",      // G3
        "huxplex:spender-binding:v1", // G3
        "huxplex:builtin-logic:v1",   // G3
        "huxplex:program-hash:v1",    // G4 · S1 (ADR-0025 §4)
        "huxplex:chain-spec:v1",      // G6 · S1 (ADR-0026, first amendment)
        "huxplex:label:v1",           // G7 · S3 (ADR-0027 §2)
    ];
    let registry: Vec<&str> = HashDomain::ALL.iter().map(|d| d.as_str()).collect();
    assert_eq!(registry, REGISTERED);
    assert_eq!(HashDomain::PROGRAM_HASH.as_str(), "huxplex:program-hash:v1");
    assert_eq!(HashDomain::CHAIN_SPEC.as_str(), "huxplex:chain-spec:v1");
    assert_eq!(HashDomain::LABEL.as_str(), "huxplex:label:v1");
}

#[test]
fn e1_the_shake_hasher_is_length_prefixed_domain_then_data() {
    // Its definition, pinned: shifting a byte between domain and data must change the digest,
    // which an unprefixed concatenation would not guarantee.
    let domain = HashDomain::TX_ID;
    let mut expected = (domain.as_str().len() as u16).to_be_bytes().to_vec();
    expected.extend_from_slice(domain.as_str().as_bytes());
    expected.extend_from_slice(b"data");
    assert_eq!(
        traits::Shake256.hash(domain, b"data"),
        hux_crypto::hash::shake::shake256_32(&expected)
    );
}

#[test]
fn e1_state_hashing_is_blake3() {
    // ADR-0010: BLAKE3 is the state hash; SHAKE-256 stays the identity hash.
    assert_eq!(traits::state_hasher().id(), HashId::Blake3_256);
}
