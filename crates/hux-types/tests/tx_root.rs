//! **G3 · S4** — `tx_root`, the Merkle root over a block body's `TxId`s (G3 decision D5,
//! [plan](../../../docs/18-implementation-plan/06-g3-hrm-state.md)).
//!
//! | Test | Property |
//! |---|---|
//! | definition | roots for 0–3 leaves derived from the formula through the raw BLAKE3 primitive and the literal domain strings, not through `tx_root` |
//! | no CVE-2012-2459 | `[a, b, c]` and `[a, b, c, c]` differ; no two lengths up to 64 collide |
//! | order | the root commits to block order |
//! | block | `Block::compute_tx_root` is `tx_root` over the body's ids |
//! | golden | the definition's values, pinned |

use std::collections::HashSet;

use hux_crypto::hash::blake3_256::blake3_256_in_context;
use hux_types::{
    codec::Codec,
    consensus::{Block, TxId, tx_root},
};

fn leaf(id: &TxId) -> [u8; 32] {
    blake3_256_in_context("huxplex:txroot:leaf:v1", &id.0)
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut input = left.to_vec();
    input.extend_from_slice(right);
    blake3_256_in_context("huxplex:txroot:node:v1", &input)
}

fn id(n: u8) -> TxId {
    TxId([n; 32])
}

#[test]
fn small_roots_follow_the_definition() {
    let (a, b, c, d, e) = (id(1), id(2), id(3), id(4), id(5));
    assert_eq!(tx_root(&[]), [0; 32], "an empty body");
    assert_eq!(tx_root(&[a]), leaf(&a), "one transaction: its leaf");
    assert_eq!(tx_root(&[a, b]), node(&leaf(&a), &leaf(&b)));
    // Three: c is promoted past the first level, not paired with itself.
    assert_eq!(
        tx_root(&[a, b, c]),
        node(&node(&leaf(&a), &leaf(&b)), &leaf(&c))
    );
    assert_eq!(
        tx_root(&[a, b, c, d]),
        node(&node(&leaf(&a), &leaf(&b)), &node(&leaf(&c), &leaf(&d)))
    );
    // Five: e is promoted twice.
    assert_eq!(
        tx_root(&[a, b, c, d, e]),
        node(
            &node(&node(&leaf(&a), &leaf(&b)), &node(&leaf(&c), &leaf(&d))),
            &leaf(&e)
        )
    );
}

#[test]
fn no_odd_node_duplication_and_no_two_lengths_collide() {
    let (a, b, c) = (id(1), id(2), id(3));
    assert_ne!(
        tx_root(&[a, b, c]),
        tx_root(&[a, b, c, c]),
        "CVE-2012-2459: the duplicated last transaction gave the same root"
    );
    // Prefixes of one list, every length up to 64: all distinct.
    let ids: Vec<TxId> = (0..64).map(id).collect();
    let roots: HashSet<[u8; 32]> = (0..=ids.len()).map(|n| tx_root(&ids[..n])).collect();
    assert_eq!(roots.len(), ids.len() + 1);
}

#[test]
fn the_root_commits_to_order() {
    assert_ne!(tx_root(&[id(1), id(2)]), tx_root(&[id(2), id(1)]));
    assert_ne!(
        tx_root(&[id(1), id(2), id(3)]),
        tx_root(&[id(1), id(3), id(2)])
    );
}

#[test]
fn a_block_root_is_over_its_bodys_ids() {
    let genesis = Block::decode(&golden("genesis")).unwrap();
    let block = Block::decode(&golden("block")).unwrap();
    assert_eq!(genesis.compute_tx_root(), [0; 32]);
    let ids: Vec<TxId> = block.body.iter().map(|tx| tx.id()).collect();
    assert_eq!(block.compute_tx_root(), tx_root(&ids));
    assert_eq!(block.compute_tx_root(), leaf(&ids[0]));
}

fn golden(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/consensus/{name}_v1.hex",
        env!("CARGO_MANIFEST_DIR")
    );
    hex::decode(
        std::fs::read_to_string(path)
            .unwrap()
            .split_whitespace()
            .collect::<String>(),
    )
    .unwrap()
}

#[test]
fn golden_roots_are_pinned() {
    // The definition's values (the first test proves they are the definition's), frozen: a
    // change here changes the tx_root of every block ever produced.
    let ids: Vec<TxId> = (1..=5).map(id).collect();
    for (n, pinned) in [
        (
            1,
            "4f4bc9cf1c59c543e964a0c27932aaa43cb59d1e4e523d0a0b5cc903d891dc43",
        ),
        (
            2,
            "19c3facf09e6f82c95ded09574b4668e311e1cb00f2087e268ccb3be751faf47",
        ),
        (
            3,
            "3e5db195ce11f1c826f4641ee25c42d2d33e7754165811609bd14d50f5840a51",
        ),
        (
            5,
            "51ae8a681645fec57105aed10b193ba868ece3fc2ce9c813197bdf93341bc34c",
        ),
    ] {
        assert_eq!(hex::encode(tx_root(&ids[..n])), pinned, "{n} transactions");
    }
}
