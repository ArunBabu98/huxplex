//! Huxplex — Q-BFT consensus, gate **G6**
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md),
//! [ADR-0026](../../../docs/adr/0026-g6-consensus-foundations.md); the
//! [consensus spec](../../../docs/15-specifications/04-consensus-spec.md)).
//!
//! v1's commit rule is **Tendermint** (Buchman, Kwon, Milosevic 2018), mapped onto the phases
//! frozen at G2b: `PrePrepare` is the signed proposal, `Prepare` the prevote, `Commit` the
//! precommit, and `nil` the all-zero `BlockId` (ADR-0026 §1).
//!
//! # Built so far
//!
//! | Task | Module |
//! |---|---|
//! | S1 · the validator set from the chain spec: membership, key epochs, quorum, `leader(h, r)` | [`set`] |
//! | S1 · votes, certificates and evidence verified against the set, each refusal named | [`qc`] |
//! | S3 · proposals verified against the set: the leader, the proof-of-lock | [`qc`] |
//! | S3 · the core: Algorithm 1 for one height, the lock derived from this validator's votes | [`machine`] |
//! | S3 · every message of a height, tallied, with a bound on future rounds | `keeper` |
//! | S3 · double-sign detection, once per slot; the cap on evidence against one validator (G7 D32) | `evidence` |
//! | S5 · the D10 message pipeline: bytes in, a verified message or a named refusal out | [`pipeline`] |
//! | S5 · catch-up's checks on a batch of committed blocks | [`sync`] |
//!
//! # Pure by construction
//!
//! This crate decides; it never acts. It has **no clock, no I/O, no async and no randomness**,
//! and no dependency that could bring them (plan D19, enforced by `scripts/check-layering.sh`).
//! The same code then runs in a deterministic simulator (S4) and in a node (S7), and every input
//! that could be forged is verified before the core sees it: verification constructs
//! [`qc::VerifiedVote`] and [`qc::VerifiedQc`], and nothing else can.
//!
//! # Layering
//!
//! `hux-consensus → hux-types → hux-crypto`. It must not depend on `hux-signer`, which holds the
//! keys, nor on any store, socket or runtime. `hux-node` is where they meet.

mod evidence;
mod keeper;
pub mod machine;
pub mod pipeline;
pub mod qc;
pub mod set;
pub mod sync;

pub use evidence::EVIDENCE_CAP;
pub use machine::{Core, CoreError, Decision, Ignored, Input, Output, Step, Timeout, VoteRequest};
pub use pipeline::{Checked, Memory, Pipeline, Refusal};
pub use qc::{
    EvidenceRefusal, ProposalRefusal, QcRefusal, VerifiedEvidence, VerifiedProposal, VerifiedQc,
    VerifiedVote, VoteRefusal, verify_evidence, verify_proposal, verify_qc, verify_vote,
};
pub use set::{KeyRefusal, SetError, ValidatorSet};
pub use sync::{SyncRefusal, Tip, check_batch};
