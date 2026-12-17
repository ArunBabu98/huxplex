//! The builtin logics' `logic_ref` values: their definitions, pinned
//! ([ADR-0024 §4](../../../docs/adr/0024-g3-ledger-foundations.md),
//! [ADR-0025 §4](../../../docs/adr/0025-g4-huxvm-foundations.md)).
//!
//! | Test | Property |
//! |---|---|
//! | definition | each builtin's `logic_ref` is BLAKE3 `derive_key` under `huxplex:builtin-logic:v1` of its name, computed here without the crate's hasher plumbing |
//! | golden | the values never move: a change re-labels every resource ever created under them |
//! | separation | no builtin equals another, nor the program-hash digest of its own name, so no program can pass for a builtin |

use hux_crypto::{
    hash::{blake3_256::blake3_256_in_context, domain::HashDomain},
    traits::state_hasher,
};
use hux_state::logic::{code_logic, signature_logic};

/// Every builtin logic, as (name, the crate's value, the pinned value in hex).
fn builtins() -> [(&'static str, [u8; 32], &'static str); 2] {
    [
        ("signature", signature_logic(), SIGNATURE_LOGIC_V1),
        ("code", code_logic(), CODE_LOGIC_V1),
    ]
}

/// `SIGNATURE_LOGIC_V1`, G3 (ADR-0024 §4). Every G3 golden root already depends on it.
const SIGNATURE_LOGIC_V1: &str = "4159b9df92167b8392f0fcd4242da8cfe6a57d1970da4fa0b1fe3c4cc059263a";
/// `CODE_LOGIC_V1`, G4 · S1 (ADR-0025 §4).
const CODE_LOGIC_V1: &str = "bddde7dd73a9c6e596249c758a7bbd9f816fbb118f6c5b583796dcab4916522c";

#[test]
fn each_builtin_is_the_builtin_logic_hash_of_its_name() {
    for (name, value, _) in builtins() {
        assert_eq!(
            value,
            blake3_256_in_context("huxplex:builtin-logic:v1", name.as_bytes()),
            "{name}"
        );
    }
}

#[test]
fn the_builtin_logic_refs_are_pinned() {
    for (name, value, pinned) in builtins() {
        assert_eq!(hex::encode(value), pinned, "{name} moved: a hard fork");
    }
}

#[test]
fn no_builtin_is_another_or_a_program_digest() {
    let [(_, signature, _), (_, code, _)] = builtins();
    assert_ne!(signature, code);
    for (name, value, _) in builtins() {
        assert_ne!(
            value,
            state_hasher().hash(HashDomain::PROGRAM_HASH, name.as_bytes()),
            "a program could compute the {name} builtin's logic_ref"
        );
    }
}
