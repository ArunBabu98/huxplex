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
//!
//! The state-transition function, blocks, persistence and snapshots (S5–S8) land here next.
//!
//! # Layering
//!
//! `hux-state → hux-types → hux-crypto`. Hashes come from `hux-crypto`'s `Hasher` in a registered
//! domain, and encodings from `hux-types`' one `Codec`. This crate names neither `blake3` nor
//! `postcard` (`scripts/check-primitive-encapsulation.sh`).

pub mod error;
pub mod smt;

pub use error::StoreError;
