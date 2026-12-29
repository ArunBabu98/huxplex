//! Huxplex — the HRM ledger, gates **G3** and **G4**, and G7's economy
//! ([G3 plan](../../../docs/18-implementation-plan/06-g3-hrm-state.md),
//! [G4 plan](../../../docs/18-implementation-plan/07-g4-huxvm-execution.md),
//! [G7 plan](../../../docs/18-implementation-plan/09-g7-devnet.md),
//! [ADR-0024](../../../docs/adr/0024-g3-ledger-foundations.md),
//! [ADR-0025](../../../docs/adr/0025-g4-huxvm-foundations.md),
//! [ADR-0027](../../../docs/adr/0027-g7-economy-and-devnet-foundations.md),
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
//! | G4 · S6 · code resources: deploying a program, finding it, never consuming it | [`logic`], [`stf`] |
//! | G4 · S7 · program logic: resources under a program, program proofs run on a shared gas budget, witnesses a program verifies, the gas limits, the builder's dry run | [`stf::run_programs`], [`params`], [`builder::build`] |
//! | G4 · S8 · parallel validation: resolve, compute in parallel, apply in order | [`parallel`], [`ledger::Ledger::check_block_sequential`] |
//! | G4 · S9 · the example programs through the ledger; G4-T1's pinned cases and replay (tests only) | `tests/examples.rs`, `tests/vectors/examples_golden_v1.txt` |
//! | G4 · S9a · a block's set changes applied to each sparse Merkle set as one batch | [`smt::SparseMerkleSet::apply_batch`], [`state`] |
//! | G4 · S10 · G4-T4's world shared; parallel validation fuzzed against sequential (tests and tooling only) | `tests/common/blocks.rs`, `fuzz/src/parallel.rs` |
//! | G7 · S2 · the causal stamp follows its parent exactly | [`ledger`] (check 4) |
//! | G7 · S3 · HUX, the fee and the burn: check 9 lets HUX fall by at least the fee; a block's burn | [`fee`], [`stf`] (check 9), [`store::StateChanges::burned`], [`builder::paying`] |
//! | G7 · S4 · the authority, bonds and slashes: evidence as a proof, the stake logic, the genesis bond rules | [`authority`], [`logic::bond`], [`stf`] (checks 3, 6, 8, 10), [`ledger`] (genesis), [`builder::slash`] |
//! | G7 · S5 · parameters in state, changed by a quorum of validators from the next block; slashes and changes owe no fee | [`params::Parameters`], [`logic::parameters_resource`], [`authority::quorum`], [`stf`] (checks 3, 6, 8, 9, 10), [`ledger::Ledger::parameters`], [`builder::change_parameters`] |
//!
//! # Layering
//!
//! `hux-state → hux-vm → hux-types → hux-crypto`, each also directly below. `hux-vm` validates a
//! program at deploy and runs it (G4); it never sees the ledger. Hashes come from `hux-crypto`'s
//! `Hasher` in a registered domain, and encodings from `hux-types`' one `Codec`. This crate names
//! neither `blake3` nor `postcard` (`scripts/check-primitive-encapsulation.sh`).

pub mod authority;
pub mod builder;
pub mod error;
pub mod fee;
pub mod ledger;
pub mod logic;
pub mod parallel;
pub mod params;
pub mod smt;
pub mod snapshot;
pub mod state;
pub mod stf;
pub mod store;

pub use error::StoreError;
