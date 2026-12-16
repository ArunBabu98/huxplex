# 03 — HRM State-Transition Specification

> Normative. Defines the operational semantics of the Huxplex Resource Machine: what state is,
> what a valid transition is, and the exact validity predicate a node applies. Justified by
> [ADR-0003](../adr/0003-state-model-hrm.md) (HRM as canonical, eUTXO as a subset). Types are in
> [01-data-model-and-encoding](01-data-model-and-encoding.md).
>
> Keywords per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).
>
> **Status (2026-12-16).** 🟢 **Built for a single shard with signature logic** at G3, in
> `crates/hux-state`. All five gate tests are green in CI on the three-architecture matrix (run
> [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402)). That covers
> §1 state, §2 the transition function, §3.1 signature logic, §4 blocks, §5 genesis,
> §6 determinism, §7 pruning and snapshots, and the non-regression half of §8.
> 🟡 **Specified, unbuilt:** §3.2 program logic (G4; until then refused, never accepted), the
> frontier half of §8 and its slashing (G6), and more than one shard (§9).
>
> The v1 choices come from two places. [ADR-0024](../adr/0024-g3-ledger-foundations.md) (D1–D4,
> accepted) adds the transaction's `outputs`, specifies the sparse Merkle set, and fixes the
> transparent v1 semantics. The [G3 plan](../18-implementation-plan/06-g3-hrm-state.md#decisions)
> (D5–D13, accepted 2026-12-16) fixes `tx_root`, `state_root`, freshness, the program-logic stub,
> weight accounting, the ledger/consensus split, pruning and snapshots. This spec cites them by
> number. G3 closed 2026-12-16.

### Where each part is built

| § | What | Code | Proven by |
|---|---|---|---|
| 1 | The two sets, `state_root` | `hux-state/src/smt.rs`, `store/mod.rs` (`state_root_of`) | `tests/smt.rs` (12,000 steps against the reference root, golden roots) |
| 2 | The validity predicate, application | `stf.rs` (`validate`), `state.rs` (`PendingState::apply`) | `tests/stf.rs` (every `InvalidTx`), **G3-T1**, **G3-T3** |
| 2.3 | Weight | `stf.rs` (`computed_weight`, `check_limits`), `params.rs` | `tests/stf.rs`, the builder's fixed-point test |
| 3.1 | Signature logic | `logic.rs` | `tests/stf.rs` |
| 4, 5 | Blocks, genesis | `ledger.rs`; `hux-types/src/consensus/block.rs` (`tx_root`) | `tests/ledger.rs` (every `InvalidBlock`), **G3-T2**, replay to a pinned root |
| 6 | Determinism | the above, `smt.rs` (`take_diff`) | **G3-T2** |
| 7 | Pruning, snapshots | `store/{mod,memory,redb}.rs`, `snapshot.rs` | **G3-T4**, `tests/snapshot.rs` |
| — | Durable, crash-consistent storage | `store/redb.rs`, `store/audit.rs` | **G3-T5**, `tests/redb.rs` |

`scripts/g3-gate.sh` runs the gate tests by name; it is a step of the CI matrix job.

## 1. State

The global state is the pair `(CommitmentSet, NullifierSet)`:

- **CommitmentSet**: the `ResourceCommitment`s of resources that have been *created* and not yet
  *consumed*.
- **NullifierSet**: the `Nullifier`s that have been *spent*. A nullifier is a resource's
  one-way spend-marker. Membership means "already spent".

A resource is **live** iff its commitment ∈ CommitmentSet and its nullifier ∉ NullifierSet. A
node MUST also keep, for each live commitment, the `Resource` that opens it (taken from the
creating transaction's `outputs`, ADR-0024 §1): consuming a resource requires its fields.

**Authentication (D3, D6).** Each set is a **sparse Merkle set** over 256-bit keys, read
most-significant bit first:

```
root(∅)          = 0³²                                   (not a hash output)
root({k})        = H("huxplex:smt:leaf:v1", k)          (a one-key subtree collapses to a leaf)
root(S), |S| ≥ 2 = H("huxplex:smt:node:v1", root(S₀) ‖ root(S₁))   (S split on the next bit)

state_root = H("huxplex:state-root:v1", root(CommitmentSet) ‖ root(NullifierSet))
```

`H` is BLAKE3-256 in `derive_key` mode under the named domain ([crypto spec](02-cryptography-spec.md)
hash-domain registry). This is the Jellyfish shape (no node for a subtree with fewer than two
keys), owned rather than taken from the `jmt` crate (ADR-0024 §3). A root is a function of the set
alone, never of insertion order. Both sets are authenticated, so two nodes that disagree on what
is spent cannot agree on `state_root`.

> eUTXO mapping (ADR-0003): a UTXO is a Resource with `quantity > 0` and signature logic;
> "spending an output" = "publishing its nullifier + consuming its commitment".

## 2. The transition function

A block applies an ordered list of transactions to state: `apply(state, [tx]) -> state'`
(§4). Before the transition function sees a transaction, it MUST have decoded canonically
(ADR-0011), and the decoder MUST have checked that `outputs[i]` opens `body.created[i]` for
every `i` ([01 §3.2](01-data-model-and-encoding.md)).

### 2.1 Validity: ten ordered checks

`validate(params, state, tx)` is a pure function of the ledger parameters, read access to
state, and the transaction. A transaction is valid iff all ten checks pass. The checks MUST be
evaluated **in this order**, and a transaction MUST be reported invalid with the error of the
**first** check it fails: peers score each other on the verdict, so the verdict must be
deterministic too. Cheap and structural checks come first and signature verification last, so a
malformed or unbalanced transaction never costs an ML-DSA verification.

Indices below are positions in `body.consumed` (input `i`), `body.created` and `outputs`
(output `j`), and `witnesses`.

| # | Check | Error (`InvalidTx::…`) | Source |
|---|---|---|---|
| 1 | `body.suite` resolves to a signature scheme | `UnsupportedSuite` | ADR-0002 |
| 2 | at least one input: `|consumed| ≥ 1` | `NoInputs` | D7 |
| 3 | `|nullifiers| = |consumed|` and `|proofs| = |consumed|` | `NullifierCount`, `ProofCount` | one nullifier and one proof per input |
| 4 | no repeat within `consumed`, within `nullifiers`, or within `created` | `DuplicateInput`, `DuplicateNullifier`, `DuplicateOutput` | no in-transaction double spend; D8 |
| 5 | `body.weight` **equals** the computed weight (§2.3), and that weight is within every per-transaction limit | `WeightMismatch`, `OverLimit(dimension)` | D10 |
| 6 | for each input `i`, in order: (a) `proofs[i]` is a signature proof; (b) `consumed[i]` is live, giving resource `rᵢ`; (c) `nullifiers[i] = Nullifier(rᵢ, spender_binding)`; (d) `nullifiers[i]` ∉ NullifierSet; (e) `rᵢ.logic_ref = SIGNATURE_LOGIC_V1`; (f) `rᵢ.data` is one canonical public key of the suite's scheme; (g) the proof's witness index is `< |witnesses|` | (a) `ProgramLogicUnavailable` (D9), (b) `InputNotLive`, (c) `WrongNullifier`, (d) `AlreadySpent`, (e) `UnknownLogic`, (f) `MalformedOwner`, (g) `MissingWitness` | §3 |
| 7 | every witness is referenced by some input's proof | `UnusedWitness` | every byte is accounted for (D10) |
| 8 | for each output `j`, in order (D8): (a) not ephemeral; (b) its suite is `body.suite`; (c) its `logic_ref` is `SIGNATURE_LOGIC_V1`; (d) its `data` is one canonical public key of the suite's scheme; (e) its commitment is not live; (f) its nullifier is not spent | (a) `OutputEphemeral`, (b) `OutputSuiteMismatch`, (c) `OutputLogicUnavailable`, (d) `OutputMalformedOwner`, (e) `OutputNotFresh`, (f) `OutputAlreadySpent` | D8 |
| 9 | for every label `L`: Σ `quantity` of inputs with `L` = Σ `quantity` of outputs with `L`, summed in `u128` | `BalanceOverflow` (a sum overflows), else `Unbalanced` for the smallest unbalanced label | ADR-0024 §4 |
| 10 | each input's witness verifies, under `rᵢ`'s owner key, over `Codec(TxBody)` in context `huxplex-{network}:tx:v1` | `BadWitness` | §3.1 |

Notes on the checks:

- **Check 1** cannot fail with suite v1, the only registered version, since every role resolves.
  It becomes reachable when a version registers a row a build does not implement.
- **Check 6(b)** is what refuses a second spend of the same input in one block: the first
  transaction's application removed the commitment, so the second reports `InputNotLive`
  (G3-T1).
- **Check 8** keeps every live resource spendable. A re-created spent resource, or a resource
  under a logic v1 cannot evaluate, would be a live commitment no one can ever consume. Ephemeral
  resources exist for intents, which [v1 scope](06-v1-scope.md) §3 excludes.
- **Check 9** admits no mint or burn in v1. Supply is created only at genesis (§5), so per-label
  supply is constant on every chain (G3-T3).
- **Check 10**: several inputs owned by one key MAY share one witness. Each distinct
  `(witness, key)` pair is verified once.

`validate` MUST NOT read a clock, draw randomness, or iterate over an unordered collection.
Store failures (I/O, corruption) are reported apart from invalidity (`StfError::Store` vs
`StfError::Invalid`): a node MUST NOT treat its own storage fault as the transaction's.

### 2.2 Application

A valid transaction is applied as

```
state' = state with NullifierSet  ∪= body.nullifiers
               with CommitmentSet (−= body.consumed) (+= body.created)
               keeping outputs[j] as the opening of created[j]
```

If **any** check fails, the transaction is invalid and MUST NOT be applied. A block containing an
invalid transaction is itself invalid (§4).

### 2.3 Weight (D10)

Every transaction's weight is computed, never trusted:

```
bytes             = len(Codec(Transaction))    witnesses and outputs included
inputs            = |body.consumed|
outputs           = |body.created|
wasm_gas          = 0                          no VM before G4
causal_complexity = 0                          the frozen TxBody carries no causal stamp (§8)

scalar_weight = bytes·c_bytes + inputs·c_inputs + outputs·c_outputs
              + wasm_gas·c_wasm_gas + causal_complexity·c_causal      (computed in u128)
```

The declared `body.weight` MUST equal it (check 5), so the weight recorded on-chain is honest
research data. `bytes` counts the varint of its own field. A builder reaches the fixed point in
at most two steps. Because the weight is in the signed body, a block whose witnesses are later
pruned cannot be re-declared lighter without changing its `TxId`, `tx_root` and `BlockId` (§7).

The coefficients and the limits are **governance parameters** (`LedgerParams`), fixed at genesis
in v1. Every node of a network MUST run with the same values. Only the formula's shape is
consensus-fixed ([01 §3.4](01-data-model-and-encoding.md)). Each dimension and the scalar weight
have a per-transaction limit and a per-block limit; the per-block limit applies to the sum over
the body. The devnet values (`LedgerParams::devnet`) are:

| | `bytes` | `inputs` | `outputs` | `wasm_gas` | `causal_complexity` | scalar |
|---|---|---|---|---|---|---|
| coefficient | 1 | 10 | 5 | 2 | 3 | — |
| per transaction | 1 MiB (`MAX_TRANSACTION_LEN`) | 256 | 256 | 0 | 0 | 2,000,000 |
| per block | 16 MiB | 8,192 | 8,192 | 0 | 0 | 20,000,000 |

A one-input, two-output transfer weighs 5,340 B, mostly the two 1,312-byte owner keys and the
2,420-byte ML-DSA-44 signature. The limits are starting values, to be tuned from the
measurements v1 exists to produce.

## 3. Resource logic (validity predicates)

Each resource names a `logic_ref` (hash of its controlling logic). Consuming a resource requires
showing its logic is satisfied (§2.1 check 6). Creating one requires that its logic is one the
ledger can evaluate (check 8).

Logic evaluation MUST be a pure function of on-chain data and the provided witness: no clocks,
no network, no randomness outside the protocol-provided beacon.

### 3.1 Signature logic: the eUTXO subset, the v1 default 🟢

```
logic_ref       = SIGNATURE_LOGIC_V1 = H("huxplex:builtin-logic:v1", "signature")
data            = Codec(WirePublicKey)          the owner's key: scheme ‖ len ‖ key bytes
spender_binding = H("huxplex:spender-binding:v1", network)      "mainnet" | "testnet"
```

The proof is `LogicProof::Signature { witness }`, pointing at a witness that verifies under the
owner key over `Codec(TxBody)` in `huxplex-{network}:tx:v1` ([crypto spec §5](02-cryptography-spec.md)).
It needs no VM. The key is public from creation (pay-to-public-key): ML-DSA's security does not
rest on hiding it, and a hidden key would need a transaction field the frozen layout does not
have (ADR-0024 §4).

`spender_binding` is a public per-network constant in v1. It separates networks but gives **no
unlinkability**: anyone can compute a resource's nullifier. Unlinkable spends need a secret
nullifier key and ZK (R-B8), outside v1. A shielded suite replaces the constant at the same
position in the nullifier's input ([01 §3.1](01-data-model-and-encoding.md)).

### 3.2 Program logic: full HRM 🟡 (G4)

The proof is a HuxVM (deterministic WASM, [ADR-0008](../adr/0008-vm-engine.md)) execution that
MUST return `accept` given `(resource, tx_context, witness)`. Execution is metered by `wasm_gas`;
non-termination or running out of gas means reject.

**Until G4, program logic is stubbed closed (D9).** A `LogicProof::Program` is refused with
`ProgramLogicUnavailable`, never treated as satisfied. No resource may be created under a logic
other than `SIGNATURE_LOGIC_V1` (D8), so no live resource waits on an evaluator that does not
exist.

## 4. Blocks 🟢

A block is valid on a chain whose tip is `T` iff these checks pass, in this order (D11). A valid
block commits **atomically**: its state changes, the block and the new tip in one store
transaction. An invalid block changes nothing.

| # | Check | Error (`InvalidBlock::…`) |
|---|---|---|
| 1 | the header's suite resolves | `UnsupportedSuite` |
| 2 | `height = T.height + 1`; `parent = BlockId(T)`; `shard_id = 0` | `WrongHeight`, `WrongParent`, `WrongShard` |
| 3 | a QC is present, and certifies the parent: its `block_id` is `BlockId(T)` and its `height` is `T.height` | `MissingQc`, `QcNotForParent` |
| 4 | the causal stamp does not regress below `T`'s (§8) | `CausalRegression` |
| 5 | `tx_root` is the body's (below) | `TxRootMismatch` |
| 6 | the body's summed **computed** weight is within every block limit (§2.3) | `OverLimit(dimension)` |
| 7 | every transaction is valid against the state left by those before it, and is applied in order (§2) | `Transaction { index, error }` |
| 8 | `state_root` is the resulting state's (§1) | `StateRootMismatch` |

Applying a block to a store with no genesis is refused (`NoGenesis`).

**`tx_root` (D5)** is a binary Merkle tree over the body's `TxId`s in block order:

```
leaf  = H("huxplex:txroot:leaf:v1", TxId)
node  = H("huxplex:txroot:node:v1", left ‖ right)
an odd last node at any level is promoted unchanged, never duplicated
tx_root(empty body) = 0³²
```

Duplicating the odd node would let two different bodies share a root (CVE-2012-2459).
Witnesses are not committed: they are outside `TxId` ([01 §3.2](01-data-model-and-encoding.md)),
so a header stays verifiable after they are pruned.

**What the ledger does not check (D11).** The QC's signatures, phase and quorum; the proposer's
eligibility; whether a stamp is ahead of the frontier it claims. Each needs a validator set or a
view of the network, which consensus has ([04](04-consensus-spec.md), G6). The ledger is the pure
function `(state, block) → state'` that consensus calls.

## 5. Genesis 🟢

Genesis has no transactions. Supply is **allocated**: a genesis configuration lists output-shaped
resources, and each MUST pass §2.1 check 8 as a transaction output would (`Allocation(…)`, with
the allocation's position). The genesis block has:

- height 0, an all-zero `parent` and `shard_id = 0`;
- an empty body, so `tx_root = 0³²`;
- no QC;
- the configured causal stamp, which every later stamp starts from;
- the `state_root` of the allocated state.

Its `BlockId` names the chain. The same configuration gives every node the same genesis block.
Genesis is the only place supply is created (§2.1 check 9). Initializing an already-initialized
store is refused (`AlreadyInitialized`).

## 6. Determinism requirements 🟢

- The STF MUST be a pure function: given the same `(state, block)`, every node computes the same
  `state'`, the same `state_root` and the same verdict, including which error an invalid input
  reports.
- Iteration over sets and maps MUST follow the canonical ordering ([01 §1](01-data-model-and-encoding.md) rule 5).
- No floating point, no wall-clock dependence, no nondeterministic allocation-order effects in
  hashing.
- Transactions that do not conflict give the same `state_root` in any order. Built, the root is a
  function of the sets by construction (§1). The state changes a block commits are an exact diff
  from the parent state, so they are identical too, not just the root. **G3-T2** applies 24
  random orders of 12 transactions and compares the whole commit.

## 7. Pruning and snapshots 🟢

**Pruning (D12).** Because witnesses are excluded from `TxId` and `tx_root`, a final block's
signatures MAY be pruned. The `(CommitmentSet, NullifierSet)` transition is fully determined by
the non-witness transaction, and the `QuorumCertificate` attests finality. This is the
mechanism behind "signature pruning after finality".

- A node prunes **every transaction's witnesses** in every stored block at or below a height its
  caller declares final. Finality is consensus's to know, so the ledger takes the height as an
  argument and never guesses it.
- The pruning mark is recorded with the rewrite, atomically. It only rises: a lower height prunes
  nothing, and a height above the tip is refused.
- Headers, bodies, outputs and QCs stay, so every `BlockId`, `TxId`, `tx_root` and the state are
  unchanged. Outputs are not prunable: the next spend needs them.
- A pruned block can no longer be re-validated. Its first failing check is a transaction's weight (§2.1 check 5),
  because its encoded length shrank while its declared weight cannot change (§2.3). History
  below the mark therefore no longer replays, and a new node joins by snapshot.

**Snapshots (D13).** A snapshot is the state after one block:

```
Snapshot = version: u8 (= 1)
         ‖ header: BlockHeader          the block whose state this is
         ‖ resources: len ‖ Resource…   every live resource, strictly ascending by commitment
         ‖ spent: len ‖ Nullifier…      every spent nullifier, strictly ascending
```

in the canonical `Codec`, at most 256 MiB. A decoder MUST refuse an unknown version, and any
out-of-order or repeated entry, so **one state at one block has exactly one snapshot encoding**.
Tree nodes are not included: they are derived data.

Restoring takes the `BlockId` the caller already trusts. A node MUST refuse a snapshot whose
header is not that block (`Untrusted`). It MUST rebuild both sets from the listed keys and refuse
unless they give the header's `state_root` (`StateRootMismatch`). It MUST restore only into an
empty store (`NotEmpty`), as one atomic commit with the header as the tip. A `state_root` binds
the sets exactly, so this check suffices. The trusted id comes from finality at G6; until then
the caller supplies it.

A node exporting a snapshot MUST recompute the root from what it exports and refuse to send a
snapshot that disagrees with its own tip. **G3-T4**: a node restored from a snapshot and a node
replaying full history agree on every later root.

## 8. Causal validity (anti-grinding)

Each block carries a `CausalStamp` (vector clock + HLC). In v1 the stamp is a **block**
property: the frozen `TxBody` has no stamp (D10, D11), so transactions carry none and
`causal_complexity` is 0.

- 🟢 **Non-regression.** A node MUST reject a block whose stamp regresses below its parent's:
  its `hlc` is below the parent's, or a shard counter in the parent's `vclock` is missing from it
  or lower in it (§4 check 4).
- 🟡 **The frontier (G6).** A node MUST reject a stamp that claims to have observed an event it
  cannot have, a vector-clock entry beyond the known frontier. That needs a view of the network,
  which is consensus's.

Causal regression by a validator is a **slashing condition** ([04-consensus-spec](04-consensus-spec.md),
G6). The novelty/"sentience" metric is **NOT** part of the STF: per
[ADR-0007](../adr/0007-sentience-framing.md) it is opt-in and off the consensus-critical path.
The STF uses causality only for *ordering integrity*, never for scoring.

## 9. Sharding (forward-compatible, single-shard in v1)

Per [ADR-0006](../adr/0006-sharding-strategy.md) v1 runs a single shard: a block MUST have
`shard_id = 0` (§4 check 2). The model is shard-ready. Resources carry enough information to be
assigned to a shard (S-EUTXO), and `state_root` composes per-set roots, the per-shard shape
(D6). Cross-shard atomicity (two-phase, with nullifier reservation) is specified later. v1
implementations MUST NOT assume more than one shard, but MUST NOT hard-code assumptions that block
sharding (e.g. global mutable singletons keyed without `shard_id`).

## 10. Storage (local, not consensus)

How a node stores state is its own choice, but the following properties are required of every
store. The two built stores (in memory, and redb per ADR-0024 §2) both have them.

- A block commits **atomically and durably**. After a crash, a node MUST reopen at a consistent
  height: the stored tip's `state_root` equals the root recomputed from the stored sets, and no
  block is half-applied or half-pruned. **G3-T5** kills a writer at random points (360 kills
  over 15 runs locally, 432 in CI) and checks this after every kill.
- A commit computed against a state that has since moved MUST be refused, not applied over it.
- A store MUST refuse a block that does not extend its tip, or whose `state_root` is not the new
  state's, even if a caller skips the ledger's checks.

The redb on-disk format (version 1) is documented in `hux-state/src/store/redb.rs`. It is local
to a node and never crosses the wire.

---

### Open Questions
- Exact nullifier derivation binding (`spender_binding`): what prevents nullifier
  precomputation or grinding while keeping spends unlinkable? **v1:** a public per-network
  constant (§3.1, ADR-0024 §4); unlinkability needs a secret nullifier key and ZK (R-B8), out of
  v1 scope.
- Is the balance rule (§2.1 check 9) per label sufficient, or do we need typed resource
  conservation laws for non-fungible or data resources? **v1:** exact per-label balance, supply
  created only at genesis, no mint or burn (ADR-0024 §4).
- Where do the `LedgerParams` live once governance can change them (v1 scope §2, *basic
  governance parameter voting*)? **v1:** fixed at genesis, outside the state.
- Cross-shard atomic commit protocol: defer to a dedicated spec. What is the minimal v1 stub that
  stays forward-compatible?
