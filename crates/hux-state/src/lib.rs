//! Huxplex — the HRM ledger, gate **G3**
//! ([plan](../../../docs/18-implementation-plan/06-g3-hrm-state.md),
//! [ADR-0024](../../../docs/adr/0024-g3-ledger-foundations.md),
//! [HRM spec](../../../docs/15-specifications/03-hrm-state-transition.md)).
//!
//! The global state is the pair `(CommitmentSet, NullifierSet)` (HRM spec §1). Each set is
//! authenticated by a [`smt::SparseMerkleSet`], and `state_root` commits to both (decision D6).
//!
//! # Built so far
//!
//! | Task | Module |
//! |---|---|
//! | S3 · the sparse Merkle set | [`smt`] |
//! | S5 · parameters and weight limits | [`params`] |
//! | S5 · signature logic, the v1 builtin | [`logic`] |
//! | S5 · the validity predicate | [`stf`] |
//! | S5 · the uncommitted overlay, and application | [`state`] |
//! | S5 · the storage boundary, in memory | [`store`] |
//! | S5 · building valid transactions | [`builder`] |
//! | S6 · blocks, genesis, the ledger | [`ledger`] |
//! | S7 · the ledger on disk, and a full consistency audit | [`store::redb`], [`store::audit()`] |
//! | S8 · witness pruning and snapshots | [`ledger::Ledger::prune_witnesses`], [`snapshot`] |
//!
//! # Layering
//!
//! `hux-state → hux-types → hux-crypto`. Hashes come from `hux-crypto`'s `Hasher` in a registered
//! domain, and encodings from `hux-types`' one `Codec`. This crate names neither `blake3` nor
//! `postcard` (`scripts/check-primitive-encapsulation.sh`).

pub mod builder;
pub mod error;
pub mod ledger;
pub mod logic;
pub mod params;
pub mod smt;
pub mod snapshot;
pub mod state;
pub mod stf;
pub mod store;

pub use error::StoreError;
