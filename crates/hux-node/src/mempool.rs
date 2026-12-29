//! The v1 mempool — **G6 · S6**
//! ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D12, D25), with the
//! economy's two exceptions from **G7 · S6**
//! ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md) D17).
//!
//! Linear: transactions are admitted in the order they arrive, held first-in first-out, and
//! offered to the proposer in that order, slashes and parameter changes first. Everything a peer
//! can make the pool hold is bounded.
//!
//! # Admission
//!
//! [`Mempool::admit`] runs these steps in order, cheapest first, each refusal named:
//!
//! | Step | Refusal |
//! |---|---|
//! | canonical, bounded decode | [`Refusal::Undecodable`] |
//! | a transaction already pooled, by `TxId` | [`Refusal::Duplicate`] |
//! | the caps: [`Caps::transactions`] and [`Caps::bytes`] of encodings, unless the transaction is fee-exempt (below) | [`Refusal::Full`] |
//! | a nullifier or created commitment a pooled transaction already claims | [`Refusal::Conflict`] |
//! | the STF's `validate` against the tip's state, under the ledger's authority, which checks a slash's evidence and a quorum (G7 · S4, S5), and under the parameters in force at the tip (S5) | [`Refusal::Invalid`] |
//!
//! **First seen wins.** Two transactions each valid against the tip, but spending one input or
//! creating one resource, cannot both be in a block, so the second is refused before any
//! signature work. An admitted transaction claims its nullifiers and its created commitments;
//! the claims are what make the pool's contents a set the ledger accepts together.
//!
//! **Full refuses the newest**, and evicts nothing to make room: the order stays first-in
//! first-out, and no one can push others out.
//!
//! **The fee is a floor, not a priority** (owner's decision, G7 · S6). Admission requires a
//! transaction to pay at least its fee at the price in force (the STF's check 9), and nothing
//! more: the pool does not order by fee. Every fee is burned and v1 pays proposers nothing, so a
//! proposer gains nothing from fee order, while fee priority would bring replacement and eviction
//! rules, each a way for one sender to push out another's. Priority by fee is for after v1.
//!
//! # Slashes and parameter changes
//!
//! A slash (`LogicProof` kind 4) and a parameter change (kind 5) owe no fee, so nothing prices
//! them out of a block; and they must not be crowded out of the pool either, or anyone could
//! hold off a slash or a quorum's change by keeping the pool full of cheap payments. So
//! (owner's decision, G7 · S6) such a transaction, [`hux_state::stf::is_fee_exempt`]:
//!
//! - **is held outside the caps**: the caps are not checked for it, and it does not count
//!   towards them, so it neither is refused as `Full` nor takes a payment's room;
//! - **is offered first**: [`Mempool::select`] takes the pooled exempt transactions, in arrival
//!   order, before any other.
//!
//! **Still bounded.** Every other step applies to it, the STF's above all: a slash is admitted
//! only if its evidence convicts a validator under the chain's authority and its bond is live, a
//! change only with its quorum. A valid one spends exactly one bond or the parameters (check 3),
//! and its nullifier is claimed, so the pool holds at most one slash per validator and one
//! parameter change: at most *n* + 1 exempt transactions over the caps, for a set of *n*.
//! Claiming exemption without earning it buys a refusal, not room.
//!
//! **Validated against the tip only**, so a transaction spending another pooled transaction's
//! output is refused: no chains within the pool in v1.
//!
//! # Selection, and after a commit
//!
//! [`Mempool::select`] takes the exempt transactions, then the others, each first-in first-out,
//! while their summed computed weight stays within the block limits (the ledger's own
//! `check_limits`), skipping, not stopping at, one that does not fit. [`Mempool::committed`] removes a committed block's transactions and
//! validates every other one again against the new tip: one that no longer is valid (an input the
//! block spent, an output the block created first) is evicted with its reason, and its claims are
//! released.
//!
//! # The parameters
//!
//! The pool keeps no parameters of its own. Each step reads the parameters in force at the
//! ledger's tip, [`Ledger::parameters`], which the next block is checked under: admission and
//! re-validation judge under them, and selection fills a proposal to their block limits. A
//! parameter change a block commits (G7 · S5) is therefore the pool's from that commit on, and a
//! pool can never judge under values the chain has left.

use std::collections::{BTreeMap, HashMap, VecDeque};

use hux_state::{
    error::StoreError,
    ledger::Ledger,
    params::WeightTotals,
    state::PendingState,
    stf::{StfError, check_limits, computed_weight, is_fee_exempt, validate_under},
    store::StateStore,
};
use hux_types::{
    codec::{Codec, CodecError},
    consensus::{Block, Nullifier, ResourceCommitment, Transaction, TxId, TxWeight},
};

/// The pool's bounds (D12), on every transaction but a fee-exempt one (G7 · S6; see the module
/// documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// The most transactions held.
    pub transactions: usize,
    /// The most bytes of transaction encodings held.
    pub bytes: usize,
}

impl Caps {
    /// The devnet's: 8,192 transactions or 64 MiB.
    pub const DEVNET: Caps = Caps {
        transactions: 8_192,
        bytes: 64 * 1024 * 1024,
    };
}

/// Why a transaction is not admitted.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error("not a canonical, bounded transaction: {0}")]
    Undecodable(CodecError),
    #[error("already in the pool")]
    Duplicate,
    #[error("the pool is full: {transactions} transactions, {bytes} bytes")]
    Full { transactions: usize, bytes: usize },
    #[error("{what} is already claimed by pooled transaction {by:?}")]
    Conflict { what: Claim, by: TxId },
    #[error("invalid against the tip: {0}")]
    Invalid(StfError),
}

/// Why a pooled transaction left the pool after a commit.
#[derive(Debug, thiserror::Error)]
pub enum Eviction {
    #[error("included in the committed block")]
    Included,
    #[error("no longer valid against the new tip: {0}")]
    Invalid(StfError),
}

/// Something a pooled transaction claims, so no other may: an input it spends, or an output it
/// creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Claim {
    Nullifier(Nullifier),
    Created(ResourceCommitment),
}

impl std::fmt::Display for Claim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Claim::Nullifier(n) => write!(f, "nullifier {:02x?}", &n.0[..4]),
            Claim::Created(c) => write!(f, "created commitment {:02x?}", &c.0[..4]),
        }
    }
}

/// A pooled transaction.
#[derive(Clone, Debug)]
struct Entry {
    tx: Transaction,
    bytes: usize,
    /// Its weight as the block-limit check computes it.
    weight: TxWeight,
    /// A slash or a parameter change: outside the caps, and offered first (G7 · S6).
    exempt: bool,
}

impl Entry {
    fn claims(&self) -> impl Iterator<Item = Claim> + '_ {
        let body = &self.tx.body;
        body.nullifiers
            .iter()
            .map(|n| Claim::Nullifier(*n))
            .chain(body.created.iter().map(|c| Claim::Created(*c)))
    }
}

/// The pool. See the module documentation.
#[derive(Debug)]
pub struct Mempool {
    caps: Caps,
    /// Arrival order, of every pooled transaction.
    order: VecDeque<TxId>,
    entries: HashMap<TxId, Entry>,
    claims: BTreeMap<Claim, TxId>,
    /// Bytes of every pooled encoding.
    bytes: usize,
    /// The transactions and bytes the caps bound: those of the transactions not exempt.
    capped: usize,
    capped_bytes: usize,
}

/// What a commit did to the pool.
#[derive(Debug, Default)]
pub struct Recheck {
    /// Transactions that left the pool, and why.
    pub evicted: Vec<(TxId, Eviction)>,
}

impl Mempool {
    /// An empty pool within `caps`. Its parameters are always its ledger's (see the module
    /// documentation).
    pub fn new(caps: Caps) -> Self {
        Mempool {
            caps,
            order: VecDeque::new(),
            entries: HashMap::new(),
            claims: BTreeMap::new(),
            bytes: 0,
            capped: 0,
            capped_bytes: 0,
        }
    }

    /// Transactions held, exempt ones included.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Bytes of transaction encodings held, exempt ones included.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn contains(&self, id: &TxId) -> bool {
        self.entries.contains_key(id)
    }

    /// The pooled transactions' ids, in arrival order.
    pub fn ids(&self) -> impl Iterator<Item = &TxId> {
        self.order.iter()
    }

    /// Admits a transaction received as `bytes`, checked against `ledger`'s tip. See the module
    /// documentation for the steps.
    pub fn admit<S: StateStore>(
        &mut self,
        ledger: &Ledger<S>,
        bytes: &[u8],
    ) -> Result<TxId, Refusal> {
        let tx = Transaction::decode(bytes).map_err(Refusal::Undecodable)?;
        let id = tx.id();
        if self.entries.contains_key(&id) {
            return Err(Refusal::Duplicate);
        }
        // Exempt by its claim alone, before anything is verified: the STF below admits it only
        // if it is the slash or the change it claims to be (see the module documentation).
        let exempt = is_fee_exempt(&tx);
        if !exempt
            && (self.capped >= self.caps.transactions
                || self.capped_bytes + bytes.len() > self.caps.bytes)
        {
            return Err(Refusal::Full {
                transactions: self.capped,
                bytes: self.capped_bytes,
            });
        }
        let entry = Entry {
            weight: TxWeight::default(),
            bytes: bytes.len(),
            tx,
            exempt,
        };
        if let Some((what, by)) = entry
            .claims()
            .find_map(|claim| self.claims.get(&claim).map(|by| (claim, *by)))
        {
            return Err(Refusal::Conflict { what, by });
        }
        let store = |e| Refusal::Invalid(StfError::Store(e));
        // Under the parameters the next block is checked under (G7 · S5).
        let params = ledger.parameters().map_err(store)?;
        let pending = PendingState::open(ledger.store()).map_err(store)?;
        validate_under(&params, ledger.authority(), &pending, &entry.tx)
            .map_err(Refusal::Invalid)?;
        // A transaction the STF accepts has a computable weight: the STF checked it.
        let weight = computed_weight(&entry.tx).map_err(|e| Refusal::Invalid(e.into()))?;
        let entry = Entry { weight, ..entry };
        for claim in entry.claims().collect::<Vec<_>>() {
            self.claims.insert(claim, id);
        }
        self.bytes += entry.bytes;
        if !entry.exempt {
            self.capped += 1;
            self.capped_bytes += entry.bytes;
        }
        self.order.push_back(id);
        self.entries.insert(id, entry);
        Ok(id)
    }

    /// The transactions for a proposal: the exempt ones, then the others, each first-in
    /// first-out, each one whose weight keeps the block within its limits, skipping one that does
    /// not fit.
    ///
    /// Under the block limits in force at `ledger`'s tip, which the proposal is checked under.
    pub fn select<S: StateStore>(
        &self,
        ledger: &Ledger<S>,
    ) -> Result<Vec<Transaction>, StoreError> {
        let params = ledger.parameters()?;
        let limits = &params.block_limits;
        let mut totals = WeightTotals::default();
        let mut chosen = Vec::new();
        // Two passes over one order: the exempt first (G7 · S6), then the rest.
        let exempt_first = [true, false].into_iter().flat_map(|exempt| {
            self.order
                .iter()
                .map(|id| &self.entries[id])
                .filter(move |entry| entry.exempt == exempt)
        });
        for entry in exempt_first {
            let Some(next) = totals.checked_add(&entry.weight) else {
                continue;
            };
            if check_limits(&params, limits, &next).is_ok() {
                totals = next;
                chosen.push(entry.tx.clone());
            }
        }
        Ok(chosen)
    }

    /// After `block` has been applied to `ledger`: its transactions leave the pool, and every
    /// other one is validated again against the new tip, evicted with its reason if it no longer
    /// is valid.
    pub fn committed<S: StateStore>(
        &mut self,
        ledger: &Ledger<S>,
        block: &Block,
    ) -> Result<Recheck, StoreError> {
        let mut recheck = Recheck::default();
        for tx in &block.body {
            let id = tx.id();
            if self.remove(&id) {
                recheck.evicted.push((id, Eviction::Included));
            }
        }
        // A parameter change the block committed is in force from the next block, so the pool
        // is judged under it from here on (G7 · S5).
        let params = ledger.parameters()?;
        let pending = PendingState::open(ledger.store())?;
        let stale: Vec<(TxId, StfError)> = self
            .order
            .iter()
            .filter_map(|id| {
                validate_under(&params, ledger.authority(), &pending, &self.entries[id].tx)
                    .err()
                    .map(|e| (*id, e))
            })
            .collect();
        for (id, why) in stale {
            // A store failure is the node's, not the transaction's: stop, and keep the pool.
            if let StfError::Store(e) = why {
                return Err(e);
            }
            self.remove(&id);
            recheck.evicted.push((id, Eviction::Invalid(why)));
        }
        Ok(recheck)
    }

    /// Removes a pooled transaction and releases its claims. Whether it was pooled.
    fn remove(&mut self, id: &TxId) -> bool {
        let Some(entry) = self.entries.remove(id) else {
            return false;
        };
        for claim in entry.claims() {
            self.claims.remove(&claim);
        }
        self.bytes -= entry.bytes;
        if !entry.exempt {
            self.capped -= 1;
            self.capped_bytes -= entry.bytes;
        }
        self.order.retain(|o| o != id);
        true
    }
}
