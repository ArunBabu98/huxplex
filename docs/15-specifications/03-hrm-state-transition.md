# 03 — HRM State-Transition Specification

> Normative. Defines the operational semantics of the Huxplex Resource Machine: what state is,
> what a valid transition is, and the exact validity predicate a node applies. Justified by
> [ADR-0003](../adr/0003-state-model-hrm.md) (HRM as canonical, eUTXO as a subset). Types are in
> [01-data-model-and-encoding](01-data-model-and-encoding.md).
>
> Keywords per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).
>
> **Amended by [ADR-0027](../adr/0027-g7-economy-and-devnet-foundations.md)** (accepted
> 2026-12-29): check 9 lets HUX fall by a burn of at least each transaction's fee; bonds, slashes
> and parameters are built-in logics with `LogicProof` kinds 4 and 5; §8's stamp is exactly one
> `vclock` entry, shard 0, the parent's plus one. Where this text and ADR-0027 differ, ADR-0027
> governs until G7 rewrites the sections as built. Rewritten so far: §4 check 4 and §8, the stamp
> (G7 · S2, 2026-12-29); §2.1 check 9, the fee and the burn (G7 · S3, 2026-12-29); §2.1 checks
> 3, 6, 8 and 10, §3.3 stake logic and §5's bonds, the slash (G7 · S4, 2026-12-29); §2.1 checks
> 3, 6, 8, 9, 10 and 13, §2.3's governed limits, §3.4 parameters logic, §4 and §5's parameters,
> the parameter change (G7 · S5, 2026-12-29).
>
> **Status (2026-12-18).** 🟢 **Built for a single shard** at G3 (signature logic) and G4
> (program logic, parallel validation), in `crates/hux-state` and `crates/hux-vm`. G3's five gate
> tests are green in CI on the three-architecture matrix (run
> [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402)), and so are G4's
> (run [50278994305](https://github.com/ArunBabu98/huxplex/actions/runs/50278994305), PR
> [#31](https://github.com/ArunBabu98/huxplex/pull/31)). That covers §1 state, §2 the transition
> function, §3.1 signature logic, §3.2 program logic, §4 blocks and their parallel validation,
> §5 genesis, §6 determinism, §7 pruning and snapshots, and §8 for one shard: non-regression
> at G3, the frontier at G7 · S2 (closing
> [open item 6](../20-completion/01-outstanding-work.md#open-items)).
> 🟡 **Specified, unbuilt:** more than one shard (§9). G4 closed on 2026-12-18, and the gas schedule V1 ([HuxVM spec
> §6.3](08-huxvm.md)) is frozen.
>
> The v1 choices come from two places. [ADR-0024](../adr/0024-g3-ledger-foundations.md) (D1–D4,
> accepted) adds the transaction's `outputs`, specifies the sparse Merkle set, and fixes the
> transparent v1 semantics. The [G3 plan](../18-implementation-plan/06-g3-hrm-state.md#decisions)
> (D5–D13, accepted 2026-12-16) fixes `tx_root`, `state_root`, freshness, the program-logic stub,
> weight accounting, the ledger/consensus split, pruning and snapshots. This spec cites them by
> number. G3 closed 2026-12-16.
>
> G4 extends it. [ADR-0025](../adr/0025-g4-huxvm-foundations.md) (accepted 2026-12-17) makes
> programs resources, fixes the engine and its gas, and makes validation parallel with sequential
> semantics. The [G4 plan](../18-implementation-plan/07-g4-huxvm-execution.md#decisions)
> (D6–D18) fixes the details; this spec cites them as *G4 D*n. The VM itself is specified in
> [08 — HuxVM](08-huxvm.md).

### Where each part is built

| § | What | Code | Proven by |
|---|---|---|---|
| 1 | The two sets, `state_root` | `hux-state/src/smt.rs`, `store/mod.rs` (`state_root_of`) | `tests/smt.rs` (12,000 steps against the reference root, golden roots) |
| 2 | The validity predicate, application | `stf.rs` (`validate`), `state.rs` (`PendingState::apply`) | `tests/stf.rs` (every `InvalidTx`), **G3-T1**, **G3-T3** |
| 2.3 | Weight | `stf.rs` (`computed_weight`, `check_limits`), `params.rs` | `tests/stf.rs`, the builder's fixed-point test |
| 3.1 | Signature logic | `logic.rs` | `tests/stf.rs` |
| 3.2 | Code resources, program logic, program gas | `logic.rs`, `stf.rs` (`check_new_resource`, `run_programs`), `builder.rs`; the VM in `hux-vm` ([08](08-huxvm.md)) | `tests/code.rs`, `tests/programs.rs` (**G4-T2**), `tests/examples.rs` (**G4-T1**) |
| 3.3 | Stake logic: bonds, slashes, the authority | `logic.rs` (`bond`, `bond_validator`), `stf.rs` (checks 3, 6, 8, 10), `authority.rs`, `ledger.rs` (genesis bonds), `builder.rs` (`slash`); `hux-node/src/authority.rs` (`SetAuthority`) | `tests/stake.rs` (**G7-E2**, **G7-E3** in the ledger; every genesis bond rule), `tests/stf.rs`; `hux-node`'s `tests/engine.rs` and `tests/gate.rs` (live **G7-E2**) |
| 4, 5 | Blocks, genesis | `ledger.rs`; `hux-types/src/consensus/block.rs` (`tx_root`) | `tests/ledger.rs` (every `InvalidBlock`), **G3-T2**, replay to a pinned root |
| 4.1 | Parallel validation | `parallel.rs`, `ledger.rs` (`check_block`, `propose`) | `tests/parallel.rs` (**G4-T4**, **G4-T5**), the `parallel_block` fuzz target |
| 6 | Determinism | the above, `smt.rs` (`take_diff`) | **G3-T2** |
| 7 | Pruning, snapshots | `store/{mod,memory,redb}.rs`, `snapshot.rs` | **G3-T4**, `tests/snapshot.rs` |
| — | Durable, crash-consistent storage | `store/redb.rs`, `store/audit.rs` | **G3-T5**, `tests/redb.rs` |

`scripts/g3-gate.sh` and `scripts/g4-gate.sh` run the gate tests by name; each is a step of the
CI matrix job.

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

### 2.1 Validity: thirteen ordered checks

`validate(params, state, tx)` is a pure function of the ledger parameters, read access to
state, and the transaction. A transaction is valid iff every check passes. G3 had ten; G4
dispatched check 6 on the proof's kind, extended check 8 to code and program resources, and
added 11 and 12 for programs and their gas. Check 7 moved to 13, because a program may use any
witness, so which are used is known only after the programs have run (G4 D11, D12). The checks MUST be
evaluated **in this order**, and a transaction MUST be reported invalid with the error of the
**first** check it fails: peers score each other on the verdict, so the verdict must be
deterministic too. Cheap and structural checks come first and signature verification last, so a
malformed or unbalanced transaction never costs an ML-DSA verification or a program run.

Indices below are positions in `body.consumed` (input `i`), `body.created` and `outputs`
(output `j`), and `witnesses`.

| # | Check | Error (`InvalidTx::…`) | Source |
|---|---|---|---|
| 1 | `body.suite` resolves to a signature scheme | `UnsupportedSuite` | ADR-0002 |
| 2 | at least one input: `|consumed| ≥ 1` | `NoInputs` | D7 |
| 3 | `|nullifiers| = |consumed|` and `|proofs| = |consumed|`; a transaction with an evidence proof (a slash, §3.3) has exactly one input, nothing created, no outputs and no witnesses; one with a quorum proof (a parameter change, §3.4) has exactly one input, one output and one witness per signer | `NullifierCount`, `ProofCount`, `SlashShape`, `QuorumShape` | one nullifier and one proof per input; G7 D4, D6 |
| 4 | no repeat within `consumed`, within `nullifiers`, or within `created` | `DuplicateInput`, `DuplicateNullifier`, `DuplicateOutput` | no in-transaction double spend; D8 |
| 5 | `body.weight` **equals** the computed weight (§2.3), and that weight is within every per-transaction limit | `WeightMismatch`, `OverLimit(dimension)` | D10; G4 D8 |
| 6 | for each input `i`, in order: (a) `consumed[i]` is live, giving resource `rᵢ`; (b) `nullifiers[i] = Nullifier(rᵢ, spender_binding)`; (c) `nullifiers[i]` ∉ NullifierSet; (d) `rᵢ` is not a code resource; (e) `proofs[i]`'s kind is `rᵢ`'s logic's: a signature proof under `SIGNATURE_LOGIC_V1`, an evidence proof under `STAKE_LOGIC_V1` for a well-formed bond (§3.3), a quorum proof under `PARAMETERS_LOGIC_V1` (§3.4), a program proof under any other `logic_ref`; then, for an evidence proof, (e′) its offender is the validator the bond names; then, for a signature proof, (f) `rᵢ.data` is one canonical public key of the suite's scheme and (g) the proof's witness index is `< |witnesses|`; for a program proof, (h) `rᵢ.logic_ref` names a live code resource | (a) `InputNotLive`, (b) `WrongNullifier`, (c) `AlreadySpent`, (d) `CodeNotSpendable`, (e) `ProofKindMismatch`, (e′) `SlashNotOffender`, (f) `MalformedOwner`, (g) `MissingWitness`, (h) `ProgramNotDeployed` | §3; G4 D11; G7 D3, D4, D6 |
| 7 | *moved to 13 (G4 D11)* | | |
| 8 | for each output `j`, in order: (a) not ephemeral; (b) its suite is `body.suite`; (c) its encoding fits `MAX_RESOURCE_LEN`; (d) by its logic: under `SIGNATURE_LOGIC_V1`, its `data` is one canonical public key of the suite's scheme; under `CODE_LOGIC_V1`, it is in the canonical code form (§3.2) and its program is valid ([08 §4](08-huxvm.md)); under `STAKE_LOGIC_V1`, never (bonds are created only at genesis, §5), and at genesis only a well-formed bond (§3.3); under `PARAMETERS_LOGIC_V1`, only at genesis or as a parameter change's output, well formed and safe (§3.4), and a parameter change's output is nothing else; under any other `logic_ref`, that program is live; (e) its commitment is not live; (f) its nullifier is not spent | (a) `OutputEphemeral`, (b) `OutputSuiteMismatch`, (c) `OutputTooLarge`, (d) `OutputMalformedOwner`, `NonCanonicalCode`, `InvalidProgram { reason }`, `OutputBond`, `OutputMalformedBond` (genesis), `OutputParameters`, `OutputMalformedParameters`, `ParametersUnsafe { dimension }`, `OutputProgramUnavailable`, (e) `OutputNotFresh`, (f) `OutputAlreadySpent` | D8; G4 D4, D11; G7 D3, D6 |
| 9 | for every label `L`: Σ `quantity` of inputs with `L` = Σ `quantity` of outputs with `L`, summed in `u128`; except `HUX_LABEL`, whose inputs may exceed its outputs. Then `burned` = Σ HUX in − Σ HUX out (0 without HUX) is at least `fee = gas_price × scalar_weight` (§2.3), computed in `u128`, unless the transaction is a slash or a parameter change, which owes no fee | `BalanceOverflow` (a sum overflows), else `Unbalanced` for the smallest unbalanced label (HUX only if it rises); then `FeeOverflow` (the fee overflows), else `Underpaid { fee, burned }` | ADR-0024 §4; ADR-0027 §2, G7 D2; the owner's decision at S5 |
| 10 | each signature input's witness verifies, under `rᵢ`'s owner key, over `Codec(TxBody)` in context `huxplex-{network}:tx:v1`; each evidence proof convicts its offender under the chain's validator set, as the ledger's `Authority` checks it (§3.3); a quorum's signers are strictly ascending, each a validator, at least `⌊2n/3⌋ + 1` of the `n`, and witness `i` verifies under `signers[i]`'s registered `Transaction` key (§3.4) | `BadWitness`, `BadEvidence`, `QuorumUnsorted`, `QuorumDuplicateSigner`, `QuorumNonValidator`, `QuorumShort { signers, needed }`, `QuorumBadSignature` | §3.1; G7 D6, D8 |
| 11 | each program input's program accepts, run in input order on the declared `wasm_gas`, which they share (§3.2) | `ProgramRejected { code }`, `ProgramTrapped { trap }`, `OutOfGas`, `StackExhausted` | G4 D8, D10, D11 |
| 12 | the gas the programs consumed equals the declared `wasm_gas` | `GasMismatch` | G4 D8 |
| 13 | every witness is used: referenced by a signature proof, signed by a quorum's signer, or verified successfully by a program's `verify_witness` | `UnusedWitness` | every byte is accounted for (D10); G4 D12 |

Notes on the checks:

- **Check 1** cannot fail with suite v1, the only registered version, since every role resolves.
  It becomes reachable when a version registers a row a build does not implement.
- **Check 6(b)** is what refuses a second spend of the same input in one block: the first
  transaction's application removed the commitment, so the second reports `InputNotLive`
  (G3-T1).
- **Check 6(d)** refuses a code resource whatever its proof, so that verdict never depends on
  the proof's kind. A deployed program stays deployed.
- **Check 8** keeps every live resource spendable. A re-created spent resource, or a resource
  under a logic v1 cannot evaluate, would be a live commitment no one can ever consume. So a
  resource under a program may be created only while that program is live; `state` is the state
  before this transaction, so a program deployed by a transaction is not yet live for that
  transaction's own outputs. A later transaction, in the same block or after, may use it.
  Redeploying a live program is `OutputNotFresh`, like any live resource. (c) is the bound every
  store and snapshot decodes a resource under, so a larger resource could be created but never
  read back. Ephemeral resources exist for intents, which [v1 scope](06-v1-scope.md) §3
  excludes.
- **Check 9** admits no mint in v1, and one burn: of HUX, by at least the fee (G7 · S3; ADR-0027
  §2). Supply is created only at genesis (§5), so every label's supply is constant on every
  chain (G3-T3), except HUX's, which falls by exactly the burns (G7-E1). `HUX_LABEL =
  H(label, "HUX")` in the domain `huxplex:label:v1`. A transaction pays by imbalance: `TxBody`
  has no fee field, and **all** of `burned` is destroyed, the excess over the fee included, so a
  builder that cannot know its final length in advance may round up (`builder::paying`). The
  burn may pay for nothing else: HUX falling never balances another label rising. At a
  `gas_price` of 0 (the devnet parameters', and every chain's before G7) the fee is 0 and every
  label but HUX is held to G3's rule. `gas_price` is the parameters' in force (§3.4): a genesis
  value, or the last a quorum set. A slash and a parameter change owe no fee, whatever the price
  (the owner's decision at S5): the price can never put the validators' one way of changing it,
  or of punishing an offence, out of reach. A block's burn is the sum of its transactions', reported with its state changes
  (`StateChanges::burned`) and metered by the node (`hux_burned_total`).
- **Check 10**: several inputs owned by one key MAY share one witness. Each distinct
  `(witness, key)` pair is verified once. Evidence is verified every time it is checked, never
  answered from the parallel memo (§4.1): its verdict depends on the authority, not on the
  transaction alone.
- **Checks 3, 6, 8 and 10 for a slash** (G7 · S4; ADR-0027 §3). The shape comes first (check
  3), so a malformed slash is refused before any lookup; the offender is matched against the
  bond (check 6), a cheap comparison, before the evidence's signatures are verified (check 10),
  the costly step. A slash's single input is the bond, all of which is burned: check 9 sees HUX
  fall by the bond's quantity, and a slash owes no fee. Its weight is sealed as any
  transaction's (§2.3) and counts against the block limits.
- **Checks 3, 6, 8 and 10 for a parameter change** (G7 · S5; ADR-0027 §4). The shape comes first
  (check 3); the input's logic is matched to the quorum proof (check 6); the output is the next
  parameters resource, well formed and safe (check 8); and only then are the signers judged and
  their signatures verified (check 10): order, then membership, then the count, then each
  signature, so a malformed quorum never costs a verification. Check 9 sees the parameters'
  own label conserved (one in, one out) and no HUX: a change owes no fee.
- **Checks 11–13** come last because they are the most expensive: a malformed, unbalanced or
  badly signed transaction never runs a program.
- **Replaced at G4 · S7.** G3 refused every program proof with `ProgramLogicUnavailable`, an
  unknown input logic with `UnknownLogic`, and an output under a logic other than signature
  logic with `OutputLogicUnavailable` (G3 D9). Those refusals are gone: a program proof under
  signature logic is now `ProofKindMismatch`, a program proof naming no deployed program
  `ProgramNotDeployed`, and an output under no live program `OutputProgramUnavailable`.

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
wasm_gas          = body.weight.wasm_gas if any proof is a program proof, else 0
                                               (taken as declared; check 12 holds it to the gas consumed)
causal_complexity = 0                          the frozen TxBody carries no causal stamp (§8)

scalar_weight = bytes·c_bytes + inputs·c_inputs + outputs·c_outputs
              + wasm_gas·c_wasm_gas + causal_complexity·c_causal      (computed in u128)
```

The declared `body.weight` MUST equal it (check 5), so the weight recorded on-chain is honest
research data. `bytes` counts the varint of its own field. A builder reaches the fixed point in
at most two steps. Because the weight is in the signed body, a block whose witnesses are later
pruned cannot be re-declared lighter without changing its `TxId`, `tx_root` and `BlockId` (§7).

The coefficients and the limits are **governance parameters** (`LedgerParams`), fixed at genesis
in v1, except the per-block limits, which a chain keeping its parameters in state may change by a
quorum of validators (§3.4; G7 · S5). Every node of a network MUST run with the same values. Only the formula's shape is
consensus-fixed ([01 §3.4](01-data-model-and-encoding.md)). Each dimension and the scalar weight
have a per-transaction limit and a per-block limit; the per-block limit applies to the sum over
the body. The devnet values (`LedgerParams::devnet`) are:

| | `bytes` | `inputs` | `outputs` | `wasm_gas` | `causal_complexity` | scalar |
|---|---|---|---|---|---|---|
| coefficient | 1 | 10 | 5 | 2 | 3 | — |
| per transaction | 1 MiB (`MAX_TRANSACTION_LEN`) | 256 | 256 | 1,000,000 | 0 | 2,000,000 |
| per block | 16 MiB | 8,192 | 8,192 | 10,000,000 | 0 | 20,000,000 |

A one-input, two-output transfer weighs 5,340 B, mostly the two 1,312-byte owner keys and the
2,420-byte ML-DSA-44 signature. The limits are starting values, to be tuned from the
measurements v1 exists to produce.

**Program gas (G4 D8).** `wasm_gas` keeps its frozen name and means program gas: what the
transaction's programs consume under the gas schedule ([08 §6](08-huxvm.md)). Only running them
can tell it, so check 5 takes it as declared and holds it to the limits before anything runs,
and check 12 holds the declaration to the gas consumed. A builder finds the value by a dry run.
At the coefficient of 2, each gas limit is the whole scalar limit, so neither is looser than the
other; a transaction that uses any bytes is held a little below its gas limit by the scalar.
Deployment is charged by `bytes`: the program is in the encoded transaction.

## 3. Resource logic (validity predicates)

Each resource names a `logic_ref` (hash of its controlling logic). Consuming a resource requires
showing its logic is satisfied (§2.1 checks 6, 10, 11). Creating one requires that its logic is
one the ledger can evaluate (check 8). v1 has four kinds of logic: signature logic (§3.1), code
(§3.2, never consumable), programs (§3.2), and stake (§3.3, consumable only by evidence).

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

### 3.2 Program logic: full HRM 🟢 (G4)

**Programs are resources (ADR-0025 §4, G4 D4).** A program is deployed by creating its **code
resource**:

```
CodeResource(program) = Resource { suite: the transaction's,
                                   logic_ref: CODE_LOGIC_V1 = H("huxplex:builtin-logic:v1", "code"),
                                   label: 0³², quantity: 0, data: program, nonce: 0, ephemeral: false }
program id            = ResourceCommitment(CodeResource(program))
```

A code resource MUST be in exactly this form (`NonCanonicalCode`) and hold a program the HuxVM
validity rule accepts (`InvalidProgram { reason }`, [08 §4](08-huxvm.md)). It can never be
consumed (`CodeNotSpendable`), so a deployed program stays deployed. Finding a program is
`live_resource(program id)`, the lookup an input already uses: code needs no table, no new set,
and no change to `state_root`, the store formats or the snapshot format (G4 D17).

**Resources under a program.** A resource whose `logic_ref` is neither builtin names a program:
`logic_ref = program id`. It may be created only while that program is live (check 8), so every
live resource stays spendable. Consuming it takes a `LogicProof::Program { bytes }`, whose bytes
are the program's **arguments**. Like every proof they are inside `TxId`, so they cannot carry a
signature over the body; signatures stay in `witnesses`, and a program checks one with the
`verify_witness` host function.

**Running (check 11).** For each program input, in input order, the program runs once, from its
entry point, against a read-only view of the transaction: its id, every input and output
resource, and this input's arguments ([08 §7](08-huxvm.md)). It sees no state, block, height or
time (G4-T3), so validity still depends only on the transaction and the content and liveness of
its inputs, and G3-T2's order independence holds. A program accepts only by `exit(1)`; any other
code is `ProgramRejected { code }`, and a trap, running out of gas or exhausting its stack are
`ProgramTrapped { trap }`, `OutOfGas` and `StackExhausted`, each at its input. The first program
that does not accept decides the error.

**Gas (G4 D8, D10).** `body.weight.wasm_gas` is the transaction's budget, shared by its program
inputs: each runs on what the earlier ones left, and each is charged its instantiation every
time. Once every program has accepted, the total MUST equal the declaration (check 12). v1 has no
fees, so an out-of-gas transaction is simply invalid: it is never included, nothing is charged,
and a block that includes one is invalid. The bound is the defence: the most a transaction's
programs can cost a validator is the per-transaction gas limit (§2.3).

**Witnesses (G4 D12).** A witness that a program verifies with result 1 counts as used, whether or
not that program then accepts. One that nothing uses is `UnusedWitness` (check 13).

**The node keeps the deployed bytes (G4 D13).** Each execution validates, meters and loads the
program as deployed. A node MAY cache the loaded form; that is not consensus, and instantiation is
charged whether or not it was cached. A stored program that no longer validates cannot be the
transaction's fault, since it was validated when it was deployed: it is reported as store
corruption, never as a verdict.

**Reserved.** `LogicProof` kind 3 is reserved for proof-verified logic, a succinct proof that a
program run off-chain accepted, and the codec refuses it until a later ADR defines it
(ADR-0025 §5). No inference or other non-reproducible computation runs in consensus.

### 3.3 Stake logic: bonds and slashes 🟢 (G7 · S4)

```
logic_ref = STAKE_LOGIC_V1 = H("huxplex:builtin-logic:v1", "stake")
label     = HUX_LABEL                                     (§2.1 check 9)
data      = Codec(ValidatorId)                            the bonded validator
ephemeral = false
```

A resource of this shape is a **bond**. Bonds are created only at genesis (§5; check 8), one per
validator, and never by a transaction: in v1 the validator set is static, so there is nothing to
unbond into, and an unbonding period would be a time lock, which v1 has none of (G7 D3). A
resource under `STAKE_LOGIC_V1` that is not of this shape is refused at genesis
(`OutputMalformedBond`), so every live resource under the stake logic is a well-formed bond.

A bond's owner cannot spend it: the stake logic takes no signature proof and no program proof
(`ProofKindMismatch`). It is consumed by exactly one thing, a **slash**: a transaction whose only
input is the bond and whose proof is `LogicProof::Evidence` (kind 4, [01](01-data-model-and-encoding.md)),
naming the bonded validator as its offender:

- `Evidence::DoubleSign`: two votes by one validator at one slot for two blocks;
- `Evidence::CausalRegression`: a proposer's signed `PrePrepare`, the header it proposes and that
  header's parent, whose stamp does not follow (§8).

The ledger checks the evidence through the `Authority` its caller gives it (G7 D8): `hux-node`
gives the chain's validator set, whose spec genesis commits, so the verdict is a function of the
chain. A ledger with no authority convicts no one. Anyone may submit a slash; it needs no witness.
Its nullifier makes it once: a second slash of the same bond, on the same or other evidence, finds
the bond gone (`InputNotLive`). The whole bond is burned, and a slash owes no fee (§2.1 check 9);
nothing is paid to the reporter in v1.

### 3.4 Parameters logic: governed parameters 🟢 (G7 · S5)

```
logic_ref = PARAMETERS_LOGIC_V1 = H("huxplex:builtin-logic:v1", "parameters")
label     = PARAMETERS_LABEL    = H("huxplex:label:v1", "parameters")
quantity  = 1
data      = Codec(Parameters)   { gas_price: u64, min_bond: u128, block_limits }
ephemeral = false
```

`block_limits` is the six per-block limits of §2.3 in the order bytes, inputs, outputs,
wasm_gas, causal_complexity, scalar. The layout is pinned by
`crates/hux-state/tests/vectors/parameters_v1.hex`, the two hashes beside it. A resource of this
shape is **the parameters resource**. A chain that allocates one at genesis (§5) keeps its
**governed parameters** in state; the rest of `LedgerParams` (network, coefficients,
per-transaction limits) stays fixed at genesis. A chain without it keeps its configuration's
values, as every chain made before G7 does.

It is consumed by exactly one thing, a **parameter change**: a transaction whose only input is
it, whose proof is `LogicProof::Quorum` (kind 5, [01](01-data-model-and-encoding.md)) naming the
signers, whose witnesses are their signatures in the same order, and whose only output is the
next parameters resource, fresh as every output must be (the builder takes the input's nonce
plus one). The signers are a quorum of the
validator set the ledger's `Authority` names, `⌊2n/3⌋ + 1` distinct validators, each signing
`Codec(TxBody)` in `huxplex-{network}:tx:v1` with the `Transaction` key its registration binds
([04](04-consensus-spec.md)). A ledger with no authority has no validators, so its parameters
never change. Its own label and quantity 1 make check 9 keep exactly one parameters resource in
existence; a second change of the same resource finds it gone (`InputNotLive`).

A change's output MUST be **safe**: no per-block limit below the per-transaction limit of the
same dimension (`ParametersUnsafe { dimension }`, the first in the order above). Otherwise a
quorum could lower a block below the size of the transaction that would raise it again, and no
later change could ever fit in a block (the owner's decision at S5). The rule holds at genesis
too.

**In force from the next block.** Each block is checked under the parameters of its parent's
state: a change committed in block `h` governs block `h + 1` on, and block `h`, every
transaction in it, is checked under the old values (G7-E4). The node's mempool judges and selects
under the same parameters.

`min_bond` is recorded with the others, but binds only genesis (§5): v1 creates no bond after
it (G7 D3).

## 4. Blocks 🟢

A block is valid on a chain whose tip is `T` iff these checks pass, in this order (D11). A valid
block commits **atomically**: its state changes, the block and the new tip in one store
transaction. An invalid block changes nothing.

| # | Check | Error (`InvalidBlock::…`) |
|---|---|---|
| 1 | the header's suite resolves | `UnsupportedSuite` |
| 2 | `height = T.height + 1`; `parent = BlockId(T)`; `shard_id = 0` | `WrongHeight`, `WrongParent`, `WrongShard` |
| 3 | a QC is present, and certifies the parent: its `block_id` is `BlockId(T)` and its `height` is `T.height` | `MissingQc`, `QcNotForParent` |
| 4 | the causal stamp follows `T`'s: exactly one `vclock` entry, shard 0's counter plus one, and an HLC not below `T`'s (§8; G7 · S2) | `CausalRegression(StampFault)` |
| 5 | `tx_root` is the body's (below) | `TxRootMismatch` |
| 6 | the body's summed **computed** weight is within every block limit (§2.3), under the parameters in force: those of `T`'s state (§3.4) | `OverLimit(dimension)` |
| 7 | every transaction is valid against the state left by those before it, and is applied in order (§2), validated in parallel (§4.1) | `Transaction { index, error }` |
| 8 | `state_root` is the resulting state's (§1) | `StateRootMismatch` |

Applying a block to a store with no genesis is refused (`NoGenesis`).

**A refusal of the block, or of one copy** (G7 D31). The header commits to check 5's `TxId`s and check
8's state, not to check 3's QC or to any witness. So `MissingQc`, `QcNotForParent`, `TxRootMismatch`,
an `OverLimit` in bytes or scalar weight (computed from a length that counts witnesses), and a
transaction refused for its witnesses, its length, or what a program made of them say only that
*this copy* is bad. Every other refusal holds for every copy.
`InvalidBlock::holds_for_every_copy` and `InvalidTx::holds_for_every_copy` say which is which, with
no default: a new refusal has to be placed. Consensus acts on the difference
([04 §9.2](04-consensus-spec.md)).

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

### 4.1 Parallel validation 🟢 (G4 D1, D18)

**Sequential application is the only definition.** A block is valid iff applying its
transactions one by one, in block order, succeeds. The first error, its index, the state changes
and `state_root` are defined by that and nothing else. A node validates in three phases that
produce exactly the same result:

1. **Resolve** (sequential). Map every commitment the block creates to its output. Resolve every
   consumed commitment, and every program a program input names, to its content: from that map,
   or from the state the block builds on. Liveness is not checked; a commitment found nowhere
   stays unresolved.
2. **Compute** (parallel). One job per transaction: verify each `(witness, key)` pair its
   signature inputs name, and run its programs on its declared gas. A job reads only the
   transaction and resolved content, and writes only its own result, placed by position. A job
   does nothing for a transaction that fails check 5, so every job is bounded by the
   per-transaction limits, gas included, even where no block limit was checked first (a
   proposal).
3. **Apply** (sequential). The STF of §2 in block order, unchanged except that checks 10 and 11
   first look for the transaction's result. A result that is absent, or placed for another
   position, is computed inline.

**Why it is exact.** A commitment is the hash of a resource's content, and a program's id is its
code resource's commitment, so a commitment names one content wherever it is found. Compute
evaluates pure functions of (transaction, content), and Apply consults a result only where the
sequential STF would compute it, after every earlier check has established that the inputs and
programs are live with that content. So Apply *is* the sequential STF: there are no conflicts to
detect and nothing to abort. Block-STM and TCHAO are not needed for HRM v1
([ADR-0009](../adr/0009-parallel-execution.md), amended).

The worker count is a node setting, never consensus: one worker and sixty-four give the same
result. A worker that panics is a node bug, re-raised as a panic, never a verdict. The sequential
path stays as the oracle. **G4-T4** compares the two on 48 seeded blocks (chained spends, a deploy
and its use in one block, double spends, rejections and out-of-gas at random positions) at 1, 2,
4 and 8 workers and at the machine's parallelism, and checks that no result was computed inline.
**G4-T5** measures the speedup on a block at the weight limits. Under V1 that block holds 1,723
ML-DSA-signed transactions, 172 of them program spends. The speedup is 1.53–1.57× at 10 workers
on the reference machine. In CI, over the runs since this spec was written, it is 1.07–1.24× on
`x86_64` (4 workers), 1.54–1.58× on `aarch64` Linux (4) and 1.29–1.64× on macOS (3). What bounds it is Apply, which is sequential by
definition.

### 4.2 What the ledger does not check (D11)

The QC's signatures, phase and quorum; the proposer's
eligibility. Each needs a validator set, which consensus has. (A slash's evidence is the one place
the ledger meets the set, and it does so through the `Authority` it is given, §3.3, without
depending on consensus.) (Whether a stamp is ahead of the
frontier it claims was listed here until G7 · S2: with one shard, the frontier is the parent's
counter, which the ledger holds, so check 4 now decides it.) ([04](04-consensus-spec.md), G6). The ledger is the pure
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

**Bonds** (G7 · S4). Genesis is the only place bonds are created (§3.3). After the allocations, a
ledger holds them to its `Authority`, in this order:

| Rule | Error |
|---|---|
| the authority's chain spec, if it names one, is the one genesis commits | `AuthorityMismatch` |
| each bond names a validator of the authority's set (with no authority, none does) | `BondForNonValidator { allocation }` |
| no validator holds two bonds | `SecondBond { allocation }` |
| each bond holds at least `min_bond` | `BondBelowMinimum { allocation }` |
| when `min_bond > 0`, every validator holds a bond | `Unbonded(validator)` |

`min_bond` is the genesis parameters' (below), else the configuration's. At `min_bond = 0` (the
devnet configuration's) a validator may hold no bond, as on every chain made before G7. G7 · S4
also required each bond to pay the largest transaction's fee, so that its slash could pay its
own (`BondBelowFee`); G7 · S5 removed the rule with the slash's fee (§2.1 check 9).

**Parameters** (G7 · S5). Genesis may allocate one parameters resource (§3.4); a second is
`SecondParameters { allocation }`. As an allocation it passes check 8, so unsafe values are
`Allocation(ParametersUnsafe { … })`. Its values govern from genesis on, the bond rules above
included.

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
- Program execution is bit-identical across architectures: same verdict, same gas, same
  `state_root`. **G4-T1** pins it four ways (a golden corpus, a digest over 1,000 random
  programs, the example programs through the ledger, and a replay with deployments and program
  spends to a pinned tip), identical on `x86_64`, `aarch64` and `arm64`
  ([08 §10](08-huxvm.md)).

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

- 🟢 **Non-regression** (G3). A node MUST reject a block whose `hlc` is below its parent's
  (`StampFault::HlcRegression`).
- 🟢 **The frontier, for one shard** (G7 · S2; ADR-0027 §5). A node MUST reject a stamp that
  claims to have observed an event it cannot have. With one shard, the only event a proposer can
  have observed is its parent, so a block's `vclock` MUST hold exactly one entry, shard 0's,
  equal to the parent's counter plus one (a parent without one counts as 0). Another shard's
  entry is `ForeignShard`; a counter that is missing, skips or repeats is `NotNext`; a parent
  counter at `u64::MAX`, which has no successor, is `Exhausted`. A genesis stamp holding another
  shard's entry is refused too. The rule is one function, `CausalStamp::check_successor` in
  `hux-types`, which this check, the evidence and the proposer share, so a stamp the ledger
  refuses is exactly one the evidence convicts. Every honest chain already stamped this way:
  no replay pin moved.

Causal regression by a validator is a **slashing condition**: from G7 a signed proposal whose
stamp does not follow its parent's is `Evidence::CausalRegression`, provable from the two
headers ([04-consensus-spec](04-consensus-spec.md) §10), and slashed (§3.3; G7 · S4). Multi-shard
frontiers remain §9's. The novelty/"sentience" metric is **NOT** part of the STF: per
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
