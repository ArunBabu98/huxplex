//! The hash-domain registry — every domain a protocol hash may be computed in, as code.
//!
//! The signature contexts have [`crate::context`]; hashes have this. Each consensus hash names
//! its domain, so a byte string that happens to be a valid encoding of two types still has
//! unrelated hashes in each role — a `Resource` commitment can never equal a `TxId` (G2b decision
//! D1). A [`HashDomain`] is constructible only here: a caller cannot invent an ad-hoc domain,
//! exactly as it cannot invent a signing context.
//!
//! Adding a domain is an append. Changing a string is a re-hash of all state that used it.

/// A registered hash domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashDomain(&'static str);

impl HashDomain {
    /// `ResourceCommitment = H(Codec(Resource))` — data-model spec §3.1.
    pub const COMMITMENT: HashDomain = HashDomain("huxplex:commitment:v1");
    /// `Nullifier = H(Codec(Resource) ‖ spender_binding)` — data-model spec §3.1.
    pub const NULLIFIER: HashDomain = HashDomain("huxplex:nullifier:v1");
    /// `TxId = H(Codec(TxBody))`, witnesses excluded — data-model spec §3.2.
    pub const TX_ID: HashDomain = HashDomain("huxplex:txid:v1");
    /// `BlockId = H(Codec(BlockHeader))` — data-model spec §3.3.
    pub const BLOCK_ID: HashDomain = HashDomain("huxplex:blockid:v1");

    // ── G3: the ledger (ADR-0024; plan docs/18-implementation-plan/06-g3-hrm-state.md) ──────

    /// A sparse Merkle set's one-key subtree: `H(key)` (ADR-0024 §3).
    pub const SMT_LEAF: HashDomain = HashDomain("huxplex:smt:leaf:v1");
    /// A sparse Merkle set's internal node: `H(left ‖ right)` (ADR-0024 §3).
    pub const SMT_NODE: HashDomain = HashDomain("huxplex:smt:node:v1");
    /// A `tx_root` leaf: `H(TxId)` (G3 decision D5).
    pub const TX_ROOT_LEAF: HashDomain = HashDomain("huxplex:txroot:leaf:v1");
    /// A `tx_root` internal node: `H(left ‖ right)` (G3 decision D5).
    pub const TX_ROOT_NODE: HashDomain = HashDomain("huxplex:txroot:node:v1");
    /// `state_root = H(commitment_root ‖ nullifier_root)` (G3 decision D6).
    pub const STATE_ROOT: HashDomain = HashDomain("huxplex:state-root:v1");
    /// The v1 transparent `spender_binding = H(network)` (ADR-0024 §4).
    pub const SPENDER_BINDING: HashDomain = HashDomain("huxplex:spender-binding:v1");
    /// A builtin logic's `logic_ref = H(name)`, e.g. `"signature"` (ADR-0024 §4). Separate from
    /// any future program-hash domain, so no program can be mistaken for a builtin.
    pub const BUILTIN_LOGIC: HashDomain = HashDomain("huxplex:builtin-logic:v1");

    // ── G4: HuxVM (ADR-0025; plan docs/18-implementation-plan/07-g4-huxvm-execution.md) ──────

    /// The HuxVM host function `hash(src, len, dst)`: what a program hashes (ADR-0025 §4, plan
    /// D9). A program chooses its input freely, so this domain is its own. No digest a program
    /// computes can equal a commitment, a `TxId`, a root or a builtin `logic_ref`, which keeps a
    /// program from forging any value the ledger trusts.
    pub const PROGRAM_HASH: HashDomain = HashDomain("huxplex:program-hash:v1");

    // ── G6: consensus (ADR-0026; plan docs/18-implementation-plan/08-g6-qbft-consensus.md) ───

    /// A chain spec's id, `H(Codec(ChainSpec))`: the validator set and its key schedule, as one
    /// digest. Genesis commits it through the chain-spec marker resource, so two specs give two
    /// genesis blocks (ADR-0026, first amendment). Its own domain, so a chain spec's id can never
    /// equal a block's, a transaction's or a commitment.
    pub const CHAIN_SPEC: HashDomain = HashDomain("huxplex:chain-spec:v1");

    // ── G7: the economy (ADR-0027; plan docs/18-implementation-plan/09-g7-devnet.md) ───────────

    /// A protocol-named label, `H(name)`: in v1 only `"HUX"`, the fee asset (ADR-0027 §2, plan
    /// D1). Its own domain, so the fee asset's label can never equal a commitment, a logic
    /// reference or a chain-spec id, and no other derivation can produce it.
    pub const LABEL: HashDomain = HashDomain("huxplex:label:v1");

    /// Every registered domain, in registration order. The tests sweep it, as G1-T2 sweeps the
    /// signing contexts, and pin its order, so a domain is only ever appended.
    pub const ALL: &'static [HashDomain] = &[
        HashDomain::COMMITMENT,
        HashDomain::NULLIFIER,
        HashDomain::TX_ID,
        HashDomain::BLOCK_ID,
        HashDomain::SMT_LEAF,
        HashDomain::SMT_NODE,
        HashDomain::TX_ROOT_LEAF,
        HashDomain::TX_ROOT_NODE,
        HashDomain::STATE_ROOT,
        HashDomain::SPENDER_BINDING,
        HashDomain::BUILTIN_LOGIC,
        HashDomain::PROGRAM_HASH,
        HashDomain::CHAIN_SPEC,
        HashDomain::LABEL,
    ];

    pub const fn as_str(self) -> &'static str {
        self.0
    }
}
