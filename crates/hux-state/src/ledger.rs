//! Blocks and genesis: the single-node ledger, **G3 · S6**
//! ([plan](../../../../docs/18-implementation-plan/06-g3-hrm-state.md), decisions D5, D6, D11).
//!
//! A [`Ledger`] owns a [`StateStore`] and the network's [`LedgerParams`], and moves the chain
//! forward one block at a time. A block is checked and applied into a [`PendingState`]; the
//! overlay is committed with the block, atomically, only if everything holds. A refused block
//! leaves the store exactly as it was.
//!
//! # What the ledger checks (D11)
//!
//! | # | Check | Error |
//! |---|---|---|
//! | 1 | the header's suite resolves | [`InvalidBlock::UnsupportedSuite`] |
//! | 2 | `height` = tip + 1, `parent` = tip's `BlockId`, `shard_id` = 0 (single shard, ADR-0006) | `WrongHeight`, `WrongParent`, `WrongShard` |
//! | 3 | a QC is present, and certifies the parent: its `block_id` and `height` are the tip's | `MissingQc`, `QcNotForParent` |
//! | 4 | the causal stamp follows the parent's: exactly one `vclock` entry, shard 0's counter plus one, and an HLC not below the parent's (G7 · S2, D5; [`CausalStamp::check_successor`]) | `CausalRegression(StampFault)` |
//! | 5 | `tx_root` is the body's (D5) | `TxRootMismatch` |
//! | 6 | the body's summed weight is within the block limits | `OverLimit` |
//! | 7 | every transaction is valid, applied in order (HRM §2) | `Transaction { index, error }` |
//! | 8 | `state_root` is the resulting state's (D6) | `StateRootMismatch` |
//!
//! Check 7 is validated **in parallel** since G4 · S8 ([`crate::parallel`], G4 D18), by
//! [`Ledger::check_block`] and [`Ledger::propose`] alike: signatures and programs are computed
//! ahead on several threads, then the transactions are applied in order exactly as before. The
//! result is the sequential result, by construction, and
//! [`Ledger::check_block_sequential`] is kept as the oracle G4-T4 compares it with. The number of
//! threads is a node setting ([`Ledger::set_max_workers`]), never consensus.
//!
//! Not checked here: the QC's signatures, its phase and quorum, and the proposer's eligibility.
//! Those need a validator set, which is G6's. Nor is the HLC bounded against a local clock: time
//! is advisory (G6 plan D8). The ledger is the pure function `(state, block) → state'` that G6
//! calls.
//!
//! Check 4 is v1's causal frontier (HRM spec §8, for one shard): a block can have observed only
//! its parent, so its stamp is its parent's, advanced by one. Before G7 the ledger checked only
//! that a stamp did not regress, which let a proposer claim counters nobody had observed, or
//! other shards' entries (open item 6). The rule is written once, in `hux-types`, and shared with
//! causal-regression evidence, so the ledger and a slash can never disagree on what regresses.
//!
//! # A block and its copies (G7 · S14, D31)
//!
//! A `BlockId` is the header's hash, and the header covers the body's `TxId`s and the state they
//! lead to. It does not cover the parent's certificate ([`Block::qc`]) or any witness, so that
//! both can be pruned or come from different signers. Whoever hands over a block can therefore
//! damage either without changing its id. [`InvalidBlock::holds_for_every_copy`] tells a refusal
//! of the block from one that may be only this copy's: a validator that took the second for the
//! first would vote against a valid block for good.
//!
//! # Genesis
//!
//! Genesis has no transactions: supply is **allocated** (ADR-0024 §4), each allocation obeying
//! D8 like a transaction output. The genesis block has height 0, an all-zero `parent`, an empty
//! body (so `tx_root` = 0³²), no QC, and the `state_root` of the allocated state. Its causal
//! stamp may hold only shard 0's entry, or none (check 4's rule starts from it). Its `BlockId`
//! names the chain. A node reaches the same genesis from the same [`GenesisConfig`].
//!
//! A consensus chain also commits its **chain spec** at genesis (G6 · S1, ADR-0026 first
//! amendment): [`GenesisConfig::chain_spec`] adds the chain-spec marker
//! ([`crate::logic::chain_spec_marker`]) to the allocated state, so a node with another
//! validator set reaches another genesis. Without one, nothing is added, and every genesis
//! made before G6 is unchanged.
//!
//! # Bonds and the authority (G7 · S4)
//!
//! A ledger may hold the chain's [`Authority`] ([`Ledger::set_authority`]; G7 plan D8), which
//! names the validators and checks a slash's evidence; without one it holds [`NoAuthority`].
//! Genesis then holds the allocated bonds ([`crate::logic`]) to the validator set:
//!
//! | Rule | Error |
//! |---|---|
//! | the authority's chain spec, if it has one, is the one genesis commits | `AuthorityMismatch` |
//! | a bond names a validator | `BondForNonValidator { allocation }` |
//! | no validator holds two bonds | `SecondBond { allocation }` |
//! | a bond holds at least `min_bond` | `BondBelowMinimum { allocation }` |
//! | when `min_bond` > 0, every validator holds a bond | `Unbonded(validator)` |
//!
//! One bond per validator is what makes a validator slashed once: a slash consumes the bond, and
//! its nullifier refuses the next. At `min_bond` 0 a validator may hold none, as every chain made
//! before G7 does. (S4 also refused a bond below the largest fee, so a slash could always pay
//! its own; since S5 a slash owes no fee, and the rule is gone.)
//!
//! # Parameters in state (G7 · S5)
//!
//! A chain may allocate its governed [`Parameters`] at genesis, as the parameters resource
//! ([`crate::logic::parameters_resource`]; at most one, else `SecondParameters`). From then on
//! **each block is checked under the parameters of its parent's state**:
//! [`Ledger::parameters`], the configuration [`Ledger::open`] was given with the state's
//! governed values laid over it ([`LedgerParams::governed_by`]). A parameter change committed in
//! block `h` is therefore in force from block `h + 1`, and the block that includes it, every
//! transaction in it, is checked under the old values (G7-E4). A chain without the resource keeps
//! its configuration's values, as every chain made before G7 does.
//!
//! The parameters in force are read once from state, by a scan of the live resources the first
//! time they are needed after [`Ledger::open`] (the one scan outside audits and snapshots), then
//! kept in step by every commit from the block's own changes. So they need no table, index or
//! store format of their own, and a restored snapshot carries them in its state.

use hux_crypto::suite::{AlgoSuite, SigRole};
use hux_types::consensus::{
    Block, BlockHeader, BlockId, CausalStamp, Hash32, QuorumCertificate, Resource, STAMP_SHARD,
    ShardId, StampFault, Transaction, ValidatorId,
};

use std::{
    collections::BTreeSet,
    sync::{Arc, OnceLock},
};

use crate::{
    authority::{Authority, NoAuthority},
    error::StoreError,
    logic::{bond_validator, chain_spec_marker, is_bond, is_parameters, read_parameters},
    parallel::{self, TxMemo, Validation},
    params::{LedgerParams, Parameters, WeightTotals},
    snapshot::Snapshot,
    state::PendingState,
    stf::{Dimension, InvalidTx, StfError, check_limits, computed_weight},
    store::{Pruned, StateChanges, StateStore},
};

/// The only shard v1 runs (ADR-0006; HRM spec §7).
pub const SHARD: ShardId = 0;

// The shard a header runs on and the shard its stamp counts are one and the same in v1.
const _: () = assert!(SHARD == STAMP_SHARD);

/// Why a block is invalid.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidBlock {
    #[error("the header's suite resolves to no signature scheme")]
    UnsupportedSuite,
    #[error("height {actual}, expected {expected}")]
    WrongHeight { expected: u64, actual: u64 },
    #[error("the parent is not the tip")]
    WrongParent,
    #[error("shard {0}; v1 runs only shard {SHARD}")]
    WrongShard(ShardId),
    #[error("a block after genesis must carry its parent's QC")]
    MissingQc,
    #[error("the QC does not certify the parent")]
    QcNotForParent,
    /// The causal stamp does not follow the parent's (check 4), or a genesis stamp names a
    /// shard other than 0.
    #[error("the causal stamp does not follow the parent's: {0}")]
    CausalRegression(StampFault),
    #[error("tx_root is not the body's")]
    TxRootMismatch,
    #[error("the body is over the block's {0:?} limit")]
    OverLimit(Dimension),
    #[error("transaction {index} is invalid: {error}")]
    Transaction { index: usize, error: InvalidTx },
    #[error("state_root is not the resulting state's")]
    StateRootMismatch { declared: Hash32, computed: Hash32 },
    #[error("genesis is already committed")]
    AlreadyInitialized,
    #[error("no genesis: a block cannot be applied to an empty chain")]
    NoGenesis,
    /// A genesis allocation breaks D8. The error names the allocation's position, as an
    /// `Output*` variant or `DuplicateOutput`.
    #[error("a genesis allocation is invalid: {0}")]
    Allocation(InvalidTx),
    /// The ledger's authority was built from another chain spec than the one genesis commits
    /// (G7 · S4, D8).
    #[error("the authority's chain spec is not the one genesis commits")]
    AuthorityMismatch,
    #[error("genesis allocation {allocation} bonds someone who is not a validator (G7 D3)")]
    BondForNonValidator { allocation: usize },
    #[error("genesis allocation {allocation} is a validator's second bond (G7 D3)")]
    SecondBond { allocation: usize },
    #[error("genesis allocation {allocation} bonds less than min_bond (G7 D3)")]
    BondBelowMinimum { allocation: usize },
    #[error("genesis allocation {allocation} is a second parameters resource (G7 D6)")]
    SecondParameters { allocation: usize },
    #[error("validator {} holds no bond, and min_bond is above 0 (G7 D3)", hex(&.0.0))]
    Unbonded(ValidatorId),
}

impl InvalidBlock {
    /// Whether this refusal holds for **every** copy of the block, one with the same `BlockId`,
    /// or might be this copy's alone: its certificate, its witnesses, or a body that is not the
    /// header's (see the module documentation, and [`InvalidTx::holds_for_every_copy`]).
    ///
    /// Transactions are applied in order and a refusal names the first that fails, so a
    /// transaction refused for its body is refused in every copy: a copy whose earlier
    /// transactions pass reaches the same state before it, and the same refusal.
    ///
    /// No wildcard: a new refusal has to be placed.
    pub fn holds_for_every_copy(&self) -> bool {
        use InvalidBlock as E;
        match self {
            // The header, or the state it leads to.
            E::UnsupportedSuite
            | E::WrongHeight { .. }
            | E::WrongParent
            | E::WrongShard(_)
            | E::CausalRegression(_)
            | E::StateRootMismatch { .. }
            // The ledger's own state, or genesis: no copy of a block is concerned.
            | E::AlreadyInitialized
            | E::NoGenesis
            | E::Allocation(_)
            | E::AuthorityMismatch
            | E::BondForNonValidator { .. }
            | E::SecondBond { .. }
            | E::BondBelowMinimum { .. }
            | E::SecondParameters { .. }
            | E::Unbonded(_) => true,
            E::MissingQc | E::QcNotForParent | E::TxRootMismatch => false,
            // Computed, not declared (check 6), so witnesses count in the length, and the length
            // in the scalar weight.
            E::OverLimit(dimension) => match dimension {
                Dimension::Bytes | Dimension::Scalar => false,
                Dimension::Inputs
                | Dimension::Outputs
                | Dimension::WasmGas
                | Dimension::CausalComplexity => true,
            },
            E::Transaction { error, .. } => error.holds_for_every_copy(),
        }
    }
}

/// Lowercase hex, for messages.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A block could not be applied: it is invalid, or the store failed. Kept apart for the same
/// reason as [`StfError`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BlockError {
    #[error("invalid block: {0}")]
    Invalid(#[from] InvalidBlock),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Everything that determines a chain's genesis block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisConfig {
    /// The header's descriptor: `(QuorumCert, version)`.
    pub suite: AlgoSuite,
    /// The initial supply, each an output-shaped resource (D8).
    pub allocations: Vec<Resource>,
    /// The genesis causal stamp: where every later stamp starts from.
    pub causal_stamp: CausalStamp,
    /// Advisory, as every header timestamp.
    pub timestamp: u64,
    /// The chain spec's id (`hux_types::consensus::ChainSpec::id`), committed through the
    /// chain-spec marker; `None` commits none (G6 · S1).
    pub chain_spec: Option<Hash32>,
}

/// What a proposer chooses for a new block, beyond its transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// The tip's QC (G6 produces it; the ledger checks only that it is for the tip).
    pub qc: QuorumCertificate,
    pub proposer: ValidatorId,
    pub causal_stamp: CausalStamp,
    pub timestamp: u64,
}

/// The single-node ledger over a store.
pub struct Ledger<S: StateStore> {
    store: S,
    /// The configuration the ledger was opened with: the genesis values, of which the governed
    /// part may be overridden in state (G7 · S5).
    params: LedgerParams,
    /// The governed parameters in the tip's state, once read: `Some(None)` for a chain that keeps
    /// none. Filled lazily from state, replaced by every commit ([`Self::parameters`]).
    governed: OnceLock<Option<Parameters>>,
    /// The validator set's answers: who the validators are, and whether evidence convicts
    /// (G7 · S4, D8). [`NoAuthority`] until [`Self::set_authority`].
    authority: Arc<dyn Authority>,
    /// The most threads parallel validation may use: a node setting, not consensus.
    max_workers: Option<usize>,
}

impl<S: StateStore> Ledger<S> {
    /// A ledger over `store`, which may be empty (call [`Self::init_genesis`]) or hold a chain.
    /// It validates blocks on as many threads as the machine offers, until
    /// [`Self::set_max_workers`] caps them.
    pub fn open(store: S, params: LedgerParams) -> Self {
        Ledger {
            store,
            params,
            governed: OnceLock::new(),
            authority: Arc::new(NoAuthority),
            max_workers: None,
        }
    }

    /// Sets the chain's authority (G7 · S4, D8), built by the caller from the chain spec genesis
    /// commits. Consensus: every node of a chain must hold the same one, or they judge a slash,
    /// and a genesis with bonds, differently.
    pub fn set_authority(&mut self, authority: Arc<dyn Authority>) {
        self.authority = authority;
    }

    /// The chain's authority.
    pub fn authority(&self) -> &dyn Authority {
        &*self.authority
    }

    /// Caps the threads parallel validation uses at `max` (at least 1), or lifts the cap with
    /// `None`. A node setting: it changes how fast blocks are checked, never what is valid.
    pub fn set_max_workers(&mut self, max: Option<usize>) {
        self.max_workers = max.map(|max| max.max(1));
    }

    /// The threads parallel validation uses: the machine's available parallelism, capped by
    /// [`Self::set_max_workers`].
    pub fn workers(&self) -> usize {
        let available = parallel::default_workers();
        self.max_workers.map_or(available, |max| available.min(max))
    }

    /// The configuration this ledger was opened with. On a chain that keeps its parameters in
    /// state (G7 · S5), blocks are checked under [`Self::parameters`] instead, which may differ
    /// in the governed values; the network, the coefficients and the per-transaction limits are
    /// always these.
    pub fn params(&self) -> &LedgerParams {
        &self.params
    }

    /// The parameters the next block is checked under: the configuration, with the governed
    /// values the tip's state holds, if any, laid over it (G7 · S5; see the
    /// [module documentation](self#parameters-in-state-g7--s5)). Before genesis, the
    /// configuration.
    pub fn parameters(&self) -> Result<LedgerParams, StoreError> {
        let governed = match self.governed.get() {
            Some(governed) => *governed,
            None => {
                let found = self.find_parameters()?;
                // Another thread may have filled it meanwhile, from the same state.
                let _ = self.governed.set(found);
                found
            }
        };
        Ok(governed.map_or(self.params, |p| self.params.governed_by(&p)))
    }

    /// The governed parameters in the committed state, by one scan of the live resources: the
    /// one well-formed parameters resource, or `None`. More than one, or a malformed one, cannot
    /// have been committed by this ledger's rules, so either is a corrupt store.
    fn find_parameters(&self) -> Result<Option<Parameters>, StoreError> {
        let mut found: Option<Parameters> = None;
        self.store.scan_resources(&mut |(commitment, resource)| {
            if !is_parameters(&resource) {
                return Ok(());
            }
            let parameters = read_parameters(&resource).ok_or_else(|| {
                StoreError::Corrupt(format!(
                    "live parameters resource {} is malformed",
                    hex(&commitment.0)
                ))
            })?;
            if found.replace(parameters).is_some() {
                return Err(StoreError::Corrupt(
                    "the state holds two parameters resources".into(),
                ));
            }
            Ok(())
        })?;
        Ok(found)
    }

    /// Commits `changes`, then keeps [`Self::parameters`] in step: a parameters resource the
    /// changes create is the new one. The only way to the store's commit.
    fn commit(&mut self, changes: StateChanges) -> Result<(), StoreError> {
        let created = changes
            .resources
            .values()
            .flatten()
            .find(|resource| is_parameters(resource))
            .map(read_parameters);
        self.store.commit(changes)?;
        if let Some(parameters) = created {
            // Check 8 created it, so it is well formed; a malformed one is the scan's to report.
            self.governed = match parameters {
                Some(parameters) => OnceLock::from(Some(parameters)),
                None => OnceLock::new(),
            };
        }
        Ok(())
    }

    /// The committed state, read-only.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Gives the store back, e.g. to reopen it as a node restarting would.
    pub fn into_store(self) -> S {
        self.store
    }

    /// The tip's header, `None` before genesis.
    pub fn tip(&self) -> Result<Option<BlockHeader>, StoreError> {
        self.store.tip()
    }

    /// Drops the witnesses of every block at or below `finalized` (G3 · S8, decision D12): the
    /// post-finality signature pruning of HRM §6, atomic in the store.
    ///
    /// **`finalized` must be final.** A block's witnesses are what prove its spends were
    /// authorized; once pruned, the block can no longer be re-validated, so a fork that
    /// replaced it could not be checked against it. The ledger cannot know finality before G6
    /// and does not guess: the caller (consensus, or an operator's policy with its own safety
    /// window) answers for it. State, block ids, `TxId`s and `tx_root`s are unchanged.
    pub fn prune_witnesses(&mut self, finalized: u64) -> Result<Pruned, StoreError> {
        self.store.prune_witnesses(finalized)
    }

    /// The snapshot of the state at the tip (decision D13): what a new node restores from
    /// instead of replaying pruned history. See [`Snapshot::export`].
    pub fn snapshot(&self) -> Result<Snapshot, StoreError> {
        Snapshot::export(&self.store)
    }

    /// The genesis block `config` defines, and the state changes that commit it. Pure: the store
    /// must be empty, and is only read.
    pub fn genesis(&self, config: &GenesisConfig) -> Result<(Block, StateChanges), BlockError> {
        if self.store.tip()?.is_some() {
            return Err(InvalidBlock::AlreadyInitialized.into());
        }
        config
            .suite
            .signature_scheme()
            .map_err(|_| InvalidBlock::UnsupportedSuite)?;
        // Every later stamp is checked against this one (check 4), which counts only shard 0.
        if let Some(&shard) = config
            .causal_stamp
            .vclock
            .keys()
            .find(|&&s| s != STAMP_SHARD)
        {
            return Err(InvalidBlock::CausalRegression(StampFault::ForeignShard(shard)).into());
        }
        let mut pending = PendingState::open(&self.store)?;
        pending
            .allocate(&self.params, &config.allocations)
            .map_err(|error| match error {
                StfError::Invalid(error) => BlockError::Invalid(InvalidBlock::Allocation(error)),
                StfError::Store(error) => BlockError::Store(error),
            })?;
        // The genesis's own parameters, if it allocates them, decide its bond rules.
        let params = genesis_parameters(&self.params, config)?;
        self.check_bonds(&params, config)?;
        if let Some(spec_id) = config.chain_spec {
            // A resource's descriptor is a Transaction-role one; the header's version is the
            // chain's, so the marker's is the same.
            let suite = AlgoSuite::new(SigRole::Transaction, config.suite.version);
            pending.mark_chain_spec(chain_spec_marker(suite, spec_id))?;
        }
        let block = Block {
            header: BlockHeader {
                suite: config.suite,
                height: 0,
                shard_id: SHARD,
                parent: BlockId([0; 32]),
                state_root: pending.state_root()?,
                tx_root: [0; 32],
                causal_stamp: config.causal_stamp.clone(),
                proposer: ValidatorId([0; 32]),
                timestamp: config.timestamp,
            },
            body: Vec::new(),
            qc: None,
        };
        let mut changes = pending.into_changes()?;
        changes.block = Some(block.clone());
        Ok((block, changes))
    }

    /// The genesis rules for bonds (see the [module documentation](self#bonds-and-the-authority-g7--s4)).
    /// Each allocation is already well formed (D8, and a bond's own form); these hold the bonds
    /// to the validator set and the parameters.
    fn check_bonds(
        &self,
        params: &LedgerParams,
        config: &GenesisConfig,
    ) -> Result<(), InvalidBlock> {
        if let Some(spec) = self.authority.chain_spec()
            && config.chain_spec != Some(spec)
        {
            return Err(InvalidBlock::AuthorityMismatch);
        }
        let validators: BTreeSet<&ValidatorId> = self.authority.validators().iter().collect();
        let mut bonded = BTreeSet::new();
        for (allocation, resource) in config.allocations.iter().enumerate() {
            if !is_bond(resource) {
                continue;
            }
            // `allocate` refused a malformed bond, so it names a validator id.
            let Some(validator) = bond_validator(resource) else {
                return Err(InvalidBlock::Allocation(InvalidTx::OutputMalformedBond {
                    output: allocation,
                }));
            };
            if !validators.contains(&validator) {
                return Err(InvalidBlock::BondForNonValidator { allocation });
            }
            if !bonded.insert(validator) {
                return Err(InvalidBlock::SecondBond { allocation });
            }
            if resource.quantity < params.min_bond {
                return Err(InvalidBlock::BondBelowMinimum { allocation });
            }
        }
        if params.min_bond > 0
            && let Some(unbonded) = validators.into_iter().find(|v| !bonded.contains(*v))
        {
            return Err(InvalidBlock::Unbonded(*unbonded));
        }
        Ok(())
    }

    /// Commits the genesis `config` defines. Returns its header; its `id()` names the chain.
    pub fn init_genesis(&mut self, config: &GenesisConfig) -> Result<BlockHeader, BlockError> {
        let (block, changes) = self.genesis(config)?;
        self.commit(changes)?;
        Ok(block.header)
    }

    /// Checks `block` against the tip and computes the state it leads to, **without
    /// committing**: how a validator evaluates a proposal (D11).
    ///
    /// The body is validated in parallel on [`Self::workers`] threads ([`crate::parallel`]),
    /// with exactly [`Self::check_block_sequential`]'s result.
    pub fn check_block(&self, block: &Block) -> Result<StateChanges, BlockError> {
        self.check_block_on(block, self.workers()).0
    }

    /// [`Self::check_block`] on exactly `workers` threads, with how the work went: how G4-T4
    /// checks every worker count, and G4-T5 measures. The verdict does not depend on `workers`.
    pub fn check_block_on(
        &self,
        block: &Block,
        workers: usize,
    ) -> (Result<StateChanges, BlockError>, Validation) {
        let start = std::time::Instant::now();
        let mut validation = Validation {
            workers,
            ..Validation::default()
        };
        let result = self.check_block_with(block, Some(workers), &mut validation);
        validation.time = start.elapsed();
        (result, validation)
    }

    /// [`Self::check_block`] with no parallel phase: every transaction applied in order through
    /// the STF, each check computed where it falls. The definition parallel validation must
    /// equal, kept as its oracle (G4 D18, G4-T4).
    pub fn check_block_sequential(&self, block: &Block) -> Result<StateChanges, BlockError> {
        self.check_block_with(block, None, &mut Validation::default())
    }

    /// Checks `block`, validating its body in parallel on `workers` threads, or sequentially
    /// with `None`.
    fn check_block_with(
        &self,
        block: &Block,
        workers: Option<usize>,
        validation: &mut Validation,
    ) -> Result<StateChanges, BlockError> {
        let tip = self.store.tip()?.ok_or(InvalidBlock::NoGenesis)?;
        // Under the parameters of the parent's state: a change in this block is not yet in force.
        let params = self.parameters()?;
        // The header first, block limits included: they bound the parallel phase's work.
        check_header(&params, &tip, block)?;
        let mut pending = PendingState::open(&self.store)?;
        self.apply_body(&params, &mut pending, &block.body, workers, validation)?;
        let computed = pending.state_root()?;
        if block.header.state_root != computed {
            return Err(InvalidBlock::StateRootMismatch {
                declared: block.header.state_root,
                computed,
            }
            .into());
        }
        let mut changes = pending.into_changes()?;
        changes.block = Some(block.clone());
        Ok(changes)
    }

    /// Checks `block` and, if valid, commits it as the new tip, atomically.
    pub fn apply_block(&mut self, block: &Block) -> Result<(), BlockError> {
        self.apply_block_on(block, self.workers()).0.map(drop)
    }

    /// [`Self::apply_block`] on exactly `workers` threads, with how the check went: how a node
    /// measures the signature work of applying a block (G6 · S9, plan D31). Once applied, it
    /// returns the HUX the block burned ([`StateChanges::burned`]; G7 · S3), which the node
    /// meters.
    pub fn apply_block_on(
        &mut self,
        block: &Block,
        workers: usize,
    ) -> (Result<u128, BlockError>, Validation) {
        let (checked, validation) = self.check_block_on(block, workers);
        let result = checked.and_then(|changes| {
            let burned = changes.burned;
            self.commit(changes)?;
            Ok(burned)
        });
        (result, validation)
    }

    /// The block a proposer would build on the tip from `txs`, with `tx_root` and `state_root`
    /// filled in. Every transaction must be valid in order: a proposer filters its mempool before
    /// proposing, and an invalid transaction here is reported, not skipped.
    ///
    /// Validated in parallel, as [`Self::check_block`] is, when `txs` are within the block
    /// limits. A proposal checks no header, so nothing else bounds the parallel phase's work,
    /// which computes every transaction before Apply stops at the first invalid one. Over the
    /// limits, `txs` are applied sequentially instead, which stops computing there. The result
    /// is the same either way.
    pub fn propose(&self, txs: Vec<Transaction>, proposal: Proposal) -> Result<Block, BlockError> {
        let tip = self.store.tip()?.ok_or(InvalidBlock::NoGenesis)?;
        let params = self.parameters()?;
        let mut pending = PendingState::open(&self.store)?;
        let workers = check_block_weight(&params, &txs)
            .is_ok()
            .then(|| self.workers());
        self.apply_body(
            &params,
            &mut pending,
            &txs,
            workers,
            &mut Validation::default(),
        )?;
        let mut block = Block {
            header: BlockHeader {
                suite: tip.suite,
                height: tip.height + 1,
                shard_id: SHARD,
                parent: tip.id(),
                state_root: pending.state_root()?,
                tx_root: [0; 32],
                causal_stamp: proposal.causal_stamp,
                proposer: proposal.proposer,
                timestamp: proposal.timestamp,
            },
            body: txs,
            qc: Some(proposal.qc),
        };
        block.header.tx_root = block.compute_tx_root();
        Ok(block)
    }

    /// Applies `txs` in order into `pending`: check 7. With `workers`, through parallel
    /// validation (G4 D18): resolve against the state `pending` starts from, compute on `workers`
    /// threads, then apply each transaction with its memo. Without, the plain sequential STF.
    /// Either way the first invalid transaction is reported at its index.
    ///
    /// Transaction `i` is given only a memo that says it was computed for position `i`; any
    /// other is ignored and every check computed inline. `validation.inline` counts the checks
    /// computed inline, for every transaction applied or refused.
    fn apply_body(
        &self,
        params: &LedgerParams,
        pending: &mut PendingState<'_, S>,
        txs: &[Transaction],
        workers: Option<usize>,
        validation: &mut Validation,
    ) -> Result<(), BlockError> {
        let Some(workers) = workers else {
            for (index, tx) in txs.iter().enumerate() {
                pending
                    .apply_under(params, &*self.authority, tx, None)
                    .map_err(|error| in_block(index, error))?;
            }
            return Ok(());
        };
        let resolved = parallel::resolve(&*pending, txs)?;
        let memos = parallel::compute_all(params, txs, &resolved, workers);
        for (index, tx) in txs.iter().enumerate() {
            let placed = memos.get(index).filter(|memo| memo.position() == index);
            let fallback;
            let memo = match placed {
                Some(memo) => memo,
                None => {
                    fallback = TxMemo::empty(index);
                    &fallback
                }
            };
            let result = pending.apply_under(params, &*self.authority, tx, Some(memo));
            validation.inline += memo.inline();
            validation.signatures += memo.verified();
            validation.verify_time += memo.verify_time();
            if let Err(error) = result {
                // Compute verified the later transactions too: that work was done, so it is
                // reported, though Apply never reached them.
                for later in memos.iter().skip(index + 1) {
                    validation.signatures += later.verified();
                    validation.verify_time += later.verify_time();
                }
                return Err(in_block(index, error));
            }
        }
        Ok(())
    }
}

/// The parameters a genesis `config` starts its chain under: `params` with the governed values
/// of the parameters resource it allocates, if any (G7 · S5). Allocation already held each one to
/// its form and to safe limits (check 8); a second is refused here, at its position.
fn genesis_parameters(
    params: &LedgerParams,
    config: &GenesisConfig,
) -> Result<LedgerParams, InvalidBlock> {
    let mut found = None;
    for (allocation, resource) in config.allocations.iter().enumerate() {
        if !is_parameters(resource) {
            continue;
        }
        if found.is_some() {
            return Err(InvalidBlock::SecondParameters { allocation });
        }
        // `allocate` ran check 8 on every allocation first, so a parameters resource here is well
        // formed and this is `Some`: the rule counts resources, whatever their values.
        found = read_parameters(resource);
    }
    Ok(found.map_or(*params, |p| params.governed_by(&p)))
}

/// Checks 1–6 of the module table: everything about `block` that needs no state but the tip.
fn check_header(
    params: &LedgerParams,
    tip: &BlockHeader,
    block: &Block,
) -> Result<(), InvalidBlock> {
    let header = &block.header;
    header
        .suite
        .signature_scheme()
        .map_err(|_| InvalidBlock::UnsupportedSuite)?;
    let expected = tip.height + 1;
    if header.height != expected {
        return Err(InvalidBlock::WrongHeight {
            expected,
            actual: header.height,
        });
    }
    let parent = tip.id();
    if header.parent != parent {
        return Err(InvalidBlock::WrongParent);
    }
    if header.shard_id != SHARD {
        return Err(InvalidBlock::WrongShard(header.shard_id));
    }
    let qc = block.qc.as_ref().ok_or(InvalidBlock::MissingQc)?;
    if qc.block_id != parent || qc.height != tip.height {
        return Err(InvalidBlock::QcNotForParent);
    }
    CausalStamp::check_successor(&tip.causal_stamp, &header.causal_stamp)
        .map_err(InvalidBlock::CausalRegression)?;
    if header.tx_root != block.compute_tx_root() {
        return Err(InvalidBlock::TxRootMismatch);
    }
    check_block_weight(params, &block.body)
}

/// Check 6 of the module table: the summed weight of `txs` is within the block limits.
///
/// Computed, not declared, weights: a body whose transactions lie about their weight is refused
/// when they are applied, but must not slip past the block limit first.
fn check_block_weight(params: &LedgerParams, txs: &[Transaction]) -> Result<(), InvalidBlock> {
    let mut totals = WeightTotals::default();
    for tx in txs {
        let weight = computed_weight(tx).map_err(over_block_limit)?;
        totals = totals
            .checked_add(&weight)
            .ok_or(InvalidBlock::OverLimit(Dimension::Bytes))?;
    }
    check_limits(params, &params.block_limits, &totals).map_err(over_block_limit)
}

/// A limit error from the per-transaction weight code, as the block's.
fn over_block_limit(error: InvalidTx) -> InvalidBlock {
    match error {
        InvalidTx::OverLimit(dimension) => InvalidBlock::OverLimit(dimension),
        other => unreachable!("the weight code returns only OverLimit, got {other}"),
    }
}

/// An STF error at body position `index`, as a block error.
fn in_block(index: usize, error: StfError) -> BlockError {
    match error {
        StfError::Invalid(error) => InvalidBlock::Transaction { index, error }.into(),
        StfError::Store(error) => BlockError::Store(error),
    }
}
