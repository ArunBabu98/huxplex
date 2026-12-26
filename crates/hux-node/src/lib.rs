//! Huxplex — the node, gate **G6**
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D12, D13, D19).
//!
//! The top layer: where the ledger, the network, the consensus core, the signer and the mempool
//! meet (D19). Nothing depends on this crate.
//!
//! # Built so far
//!
//! | Task | Module |
//! |---|---|
//! | S6 · the v1 mempool: admitted, deduplicated, capped, first-in first-out, re-checked after every commit | [`mempool`] |

pub mod mempool;

pub use mempool::{Caps, Claim, Eviction, Mempool, Recheck, Refusal};
