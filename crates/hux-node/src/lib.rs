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
//! | S7 · the consensus store: the last decision, own proposals and evidence, across a crash (D13, D26) | [`store`] |
//! | S7 · the engine: the parts joined without I/O, one height at a time (D26) | [`engine`] |
//! | S7 · the network driver: an engine over `hux-network`'s node (D7, D11, D26) | [`node`] |
//! | S9 · what post-quantum signatures cost: per-height records and OpenMetrics text (D17, D31) | [`metrics`] |
//! | G7 · S4 · the chain's authority over its validator set; slashing evidence; a regressing proposal made evidence | [`authority`], [`engine`] |
//! | G7 · S5 · a quorum signer's `Transaction` key from the set; the mempool under the parameters in force | [`authority`], [`mempool`] |
//! | G7 · S6 · slashes and parameter changes outside the mempool's caps and proposed first; the fee a floor, not a priority; the parameters in force read from a running validator | [`mempool`], [`node`] |
//! | G7 · S8 · the `hux-node` binary: its configuration, its HTTP routes, and the offline tools that make keys, registrations, a devnet genesis and its load (D9, D19) | [`config`], [`http`], [`tool`] |
//! | G7 · S7 · a signer in a process of its own that may not answer: the vote, re-broadcast or height start skipped and counted, never the node (D18) | [`engine`] |
//! | G7 · S9 · the metrics served: the state's growth per height, slashes and parameter changes, parallel validation's time and workers (D11, D20) | [`metrics`], [`engine`] |
//! | G7 · S10 · joining a running chain: a follower that finds the validators by their signed records and follows them; a certified snapshot to start from (D10, D21) | [`follower`], [`snapshot`], [`node`] |
//! | G7 · S11 · the G6 follow-ups: a re-broadcast resends the current round and precommits for a block; the mempool topic is judged, forwarding only what the pool admits; a follower publishes its metrics, so a scrape never waits on a catch-up (D15, D22, D23, D24) | [`engine`], [`node`], [`follower`] |
//! | G7 · S13 · the consensus store's page cache capped, as the ledger's and the signer's are, so a node's memory does not follow its history (D27) | [`store`] |

pub mod authority;
pub mod config;
pub mod engine;
pub mod follower;
pub mod http;
pub mod mempool;
pub mod metrics;
pub mod node;
pub mod snapshot;
pub mod store;
pub mod tool;

pub use engine::{
    ApplyError, Effect, Engine, EngineConfig, EngineError, Now, RoundVotes, Status, Timeouts,
    refusal_kind, transaction_offence,
};
pub use mempool::{Caps, Claim, Eviction, Mempool, Recheck, Refusal};
pub use metrics::{BlockCost, Bytes, HeightCost, Meter, Report, Site, Verifications};
pub use node::{Client, NodeFault, Parts, Validator, ValidatorConfig};
pub use store::{ConsensusStore, ConsensusStoreError, InvalidProposal};
