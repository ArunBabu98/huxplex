# ADR-0027: G7 foundations — the economy first, HUX burned as fees, stake bonded at genesis and burned by evidence, validators voting parameters, a tightened causal stamp, a signer of its own, a devnet of processes

- Status: **Accepted** by the owner, 2026-12-29, as proposed (proposed the same day). Its four
  framing choices are the owner's own, made on 2026-12-29, each the recommended option:
  - one G7, with the economy built first (§1);
  - validators vote on parameters (§4);
  - the devnet is processes on one machine (§7);
  - the causal stamp is tightened in v1 (§5).

  The mechanisms below were accepted as written. Amended twice, 2026-12-29:
  - without moving a decision, the causal-regression evidence carries no certificate
    ([below](#amendment--2026-12-29-the-causal-regression-evidence-carries-no-certificate));
  - by the owner's two decisions at G7 · S5, a slash and a parameter change owe no fee, and a
    parameter change must leave a block room for one transaction
    ([below](#amendment--2026-12-29-slashes-and-parameter-changes-owe-no-fee-and-a-change-must-be-safe)).
  Amends [ADR-0024](0024-g3-ledger-foundations.md) §4 (supply changes by burn, §2) and
  [ADR-0026](0026-g6-consensus-foundations.md) (a registration gains a `Transaction` key, §6;
  slashing moves stake, §3). Answers the [v1 scope](../15-specifications/06-v1-scope.md) open
  question on splitting v1 (it is not split) and HRM spec §8's frontier
  ([open item 6](../20-completion/01-outstanding-work.md#open-items)).
- Date: 2026-12-29
- Deciders: Founding architect, protocol, economics, operations

## Context

G7 is v1's exit gate. Its exit is the whole of [v1 scope](../15-specifications/06-v1-scope.md) §2
checked, the report published, and G7-T5 in CI
([action plan §G7](../16-action-plan.md#g7--devnet---the-v1-exit-gate)). After G6, §2 stands at
13 of 21. Its five gate tests (soak, sync, snapshot equivalence, report, dependency audit) cover
the devnet and the research output. They do not cover the economy section, which the exit also
requires:
- basic staking with HUX, with slashing wired to the consensus conditions;
- burn-based fee accounting.
Nor do they cover parameter voting, or full validator key custody.

Each of those touches something frozen or decided:
- **Supply.** v1 has no mint or burn: every transaction balances exactly per label (HRM §2.7,
  check 9; ADR-0024 §4, which left fee burn to "the economy work as its own decision").
- **The validator set is static** (ADR-0026, D6): it changes only with a new chain spec.
- **A block carries no evidence.** `Block` is a header, a body of transactions and a QC, frozen
  at G2b. Evidence is gossiped and kept by each node (ADR-0026 §5), and no stake moves.
- **No time locks in v1** (the owner's decision).
- **Causal regression** is an invalid proposal, recorded locally, which no other node can check
  without the parent state (consensus spec §10).
- **The project's documents disagree on governance.**
  - v1 scope §2 asks for basic parameter voting.
  - [governance-model](../07-governance/governance-model.md)'s MVP has a foundation multisig set
    parameters.
  - [phase 1](../09-roadmap/phase1-testnet.md) leaves on-chain governance out.

So the economy needs decisions before code, as G3, G4 and G6 did.

## Decision

### 1. One G7, the economy first (the owner's choice)

G7 has two parts in one plan:
- **Part A** builds the economy, and the consensus rules it needs, on the ledger and the node.
- **Part B** builds the devnet, the operator tooling, the served metrics, sync and snapshots. It
  ends with the 24-hour soak and the report.

The soak runs last, on the code that ships. v1 is not split, and the scope contract does not
change. The economy gains gate tests of its own, **G7-E1…E4**, because the action plan's
G7-T1…T5 do not reach it. The [G7 plan](../18-implementation-plan/09-g7-devnet.md) names them.

### 2. HUX, fees and the burn

- **HUX is a label**: `HUX_LABEL = H("huxplex:label:v1", "HUX")`, under a new hash domain. Its
  supply is created at genesis, as every label's is. **The only way any supply changes in v1 is
  a burn of HUX.** There is no mint, so there are no block rewards in v1; neither v1 scope §2 nor
  its exit asks for them.
- **The fee** is `gas_price × weight(tx)`. `weight` is the scalar of
  [fee-model](../06-tokenomics/fee-model.md), over the five `TxWeight` dimensions the
  transaction already declares: `bytes×1 + inputs×10 + outputs×5 + wasm_gas×2 +
  causal_complexity×3`. `gas_price` is a governed parameter (§4).
- **A transaction pays by imbalance.** Its HUX inputs exceed its HUX outputs by **at least** the
  fee, and the whole difference is burned. Every other label still balances exactly. Check 9
  becomes per-label conservation, except that HUX may fall, and must fall by at least the fee.
  `TxBody` needs no new field.
- **A genesis `gas_price` of 0 keeps the rule vacuous**, so every existing chain, replay pin and
  test keeps its meaning. Each block's burned HUX is metered: it is the research instrument the
  box names.

### 3. Stake: bonded at genesis, burned by evidence

- **A bond is a HUX resource under a new built-in logic**, `STAKE_LOGIC_V1 = H(builtin-logic,
  "stake")`, with `data = Codec(ValidatorId)`. Bonds are created only at genesis. The genesis
  check refuses a chain spec whose validators do not each hold at least `min_bond`, a governed
  parameter.
- **A bond cannot be spent by its owner in v1.** The validator set is static (ADR-0026, D6), so
  there is nothing to unbond into, and no unbonding period, which would be a time lock. A
  validator leaves with a new chain spec, as before. Stake does not weight votes: one validator,
  one vote, as G6 built it. That is the "basic" in "basic staking".
- **A slash is a transaction that consumes the offender's bonds and burns them.** It creates
  nothing for the offender. Its proof is a new `LogicProof` kind, **4, `Evidence`**, carrying
  canonical evidence:
  - **`DoubleSign`**, G6's evidence: two signed votes for one slot.
  - **`CausalRegression`**, new: the offender's signed `PrePrepare`, the proposed header and the
    parent header. Under §5's rule, a stamp can be checked from the two headers alone, so a
    causal regression becomes provable by anyone with the validator set. (The parent's `Commit`
    QC, first listed here, was dropped by the
    [amendment](#amendment--2026-12-29-the-causal-regression-evidence-carries-no-certificate).)
- **Anyone may submit a slash, and none needs a witness.** A bond burns once: its nullifier makes
  a second slash for the same bond invalid. Evidence about any height is accepted, because it is
  checked against the registrations in the chain spec, whose keys are public.
- **A slash pays its fee from the bond it burns.** The burn is HUX falling, so check 9 (§2) is
  met without the submitter spending HUX of its own, and a reporter needs no balance to report.
  (*Amended at S5: a slash owes no fee at all; the bond is still burned whole.*)
- **Kind 4 is an additive layout change.** The codec's kinds are explicit tags (data-model §1),
  so no existing encoding or golden vector moves; the new kind gains its own vector.

### 4. Parameters, changed by a quorum of validators (the owner's choice)

- **The governed parameters in v1** are `gas_price`, `min_bond` and the block limits.
- **They live in state**, in one resource under a new built-in logic, `PARAMS_LOGIC_V1 =
  H(builtin-logic, "parameters")`, with `data = Codec(Parameters)` and a label of its own. Its
  quantity is 1 and it cannot be split. It is created at genesis.
- **A change is a transaction that consumes the current parameters resource and creates the
  next.** Its proof is a new `LogicProof` kind, **5, `Quorum`**: the indices of witnesses from at
  least ⌊2n/3⌋ + 1 distinct registered validators, each signing the transaction body with the
  `Transaction` key its registration binds (§6). The validators gather the signatures off-chain;
  the transaction is the tally.
- **A change takes effect from the next block.** No activation height is scheduled. Every block
  is checked under the parameters in its parent's state.
  (*Amended at S5: a change owes no fee, and its values must be safe.*)

This is voting as v1 scope words it, on the keys and the set G6 built. HUX holders do not vote,
and the multisig of the governance MVP is not built.

### 5. The causal stamp, tightened (the owner's choice)

- **Single shard, so a valid block's `vclock` holds exactly one entry:** shard 0, the parent's
  counter plus one.
- **The HLC keeps its rule:** never below the parent's (time is advisory, G6 plan D8).
- A stamp claiming another shard, a skipped count, or anything a proposer cannot have observed is
  an invalid block.

That builds HRM spec §8's frontier for v1's one shard, and closes open item 6. Honest proposers
already stamp this way, as does every chain the tests build, so no replay pin moves.
Multi-shard frontiers remain HRM §9's.

### 6. Key custody: the signer in a process of its own

- **The vote keys and the guard leave the node.** A `hux-signer` process holds them and answers
  signing requests over a local Unix-domain socket, so a compromised node binary still cannot
  make a validator equivocate: ADR-0014 rule 3, with its "ideally" taken.
  (*Built at S7 as written; the socket's access, its protocol and what the node does when the
  signer does not answer are the plan's D18, the owner's three decisions.*)
- **The master seed and the identity key never reach a validator host** (ADR-0014 rule 4).
  Offline tooling derives each epoch's vote keys from the seed and exports only those, and makes
  the registration with the cold identity key.
- **The identity key gets its HD path** (open item 3): a 48-byte SLH-DSA seed derived from the
  master seed, at a path the cryptography spec will fix.
- **A registration binds one `Transaction` key** (open item 1). That key signs parameter votes
  (§4) and the validator's DHT records. (*The records are built at S10: keyed by the
  `ValidatorId`, naming the registered transport identity and an address, signed offline and
  published by the node, refused by every node when signed by any other key; they are how a
  follower finds the validators. The plan's D21, the owner's three decisions; wire spec §4.*)
  - This adds a registration field, so the registration's layout and golden vector change, and
    so does every chain-spec hash built on it. The devnet's chain is new, so nothing deployed
    moves.

### 7. The devnet: processes on one machine (the owner's choice)

- **A `hux-node` binary**, with subcommands for keys, registration, genesis and running a node,
  and a configuration file.
- **A launcher** starts 4 validators and their 4 signers as separate OS processes on localhost.
  It injects faults (crash and restart), scrapes each node's metrics and keeps them as data.
  (*Built at S8 as written; how transactions enter, the configuration's format and where the
  checks live are the plan's D19, the owner's three decisions.*)
- **The 24-hour soak (G7-T1) runs locally**, because CI cannot hold a job for 24 hours. CI keeps
  G6's 5-minute in-process soak and gains short process-level runs.
- **No containers and no new infrastructure.** That matches v1 scope's "local devnet" and keeps
  Docker out of the trusted tooling.

## Consequences

- ➕ The scope contract is met as written: one exit and one soak, on the code that ships.
- ➕ No frozen layout moves except the registration (§6). Kinds 4 and 5 are additive, check 9 is
  amended, and a `gas_price` of 0 keeps every existing pin.
- ➕ Causal regression becomes slashable from headers alone (§3, §5): the half the G6 box could
  not reach.
- ➕ Custody is met in full: no vote key in the node, and no seed or identity key on a host.
- ➕ Parameter changes need no new message type, topic or context: a quorum transaction is a
  transaction.
- ➖ Two new `LogicProof` kinds and three built-in logics enter the consensus path, each one more
  rule to get right. They are mitigated by gate tests G7-E1…E4, the fuzz targets and the named
  mutants.
- ➖ The ledger must check evidence and quorums. That needs the validator set, which `hux-state`
  does not know. The [plan](../18-implementation-plan/09-g7-devnet.md)'s D8 injects it, as the
  ledger already takes finality from its caller.
- ➖ The registration's golden vector and chain-spec hashes are re-pinned (§6).
- ⚠️ Stake is locked for a chain's life. That is acceptable for a devnet, and staking's unbonding
  (a time lock) is a post-v1 decision.
- ⚠️ No block rewards. A validator earns nothing in v1, and supply only falls. The research
  report says so; it is a property of the instrument, not a model of HUX.

## Alternatives not taken

- **Split v1 into chain and economy** (the scope contract's own question): the owner chose not
  to.
- **Stake-weighted voting, or a foundation multisig**, for governance: the owner chose
  validators.
- **Slashing by a field in the block:** it would change the frozen `Block` layout. A transaction
  carries evidence without that.
- **A fee field in `TxBody`:** a layout change for what an imbalance already expresses.
- **Moving the frontier out of v1**: the owner chose to tighten the stamp instead.
- **Containers or several machines** for the devnet: the owner chose processes on one machine.

## Amendment — 2026-12-29: the causal-regression evidence carries no certificate

G7 · S2 built §3's `CausalRegression` and found that its fourth part, the parent's `Commit` QC,
protects nothing. It is dropped. No decision moves: a causal regression is still provable from
the two headers by anyone with the validator set.

**The parent is already bound.** The offender's `PrePrepare` signs the proposed header's
`BlockId`, a BLAKE3 hash over the whole header, and that header names its parent by `BlockId`.
The evidence is refused unless `parent.id()` equals `header.parent`. So the parent header in a
valid piece of evidence is the only one the offender's signature can be about. Framing an honest
proposer with a different parent, say one whose counter is higher so that the honest stamp looks
like a skip, needs a second preimage of BLAKE3, which the QC would not make any harder.

**Whether the parent was committed does not matter.** An honest proposer builds only on its
committed tip, whose header it holds, and stamps from that header (§5). A signed proposal whose
stamp does not follow the parent it names is misbehaviour whatever that parent is, so a
certificate for the parent adds nothing to the conviction.

**It would dominate the evidence.** A `Commit` QC holds up to one signature per validator: about
630 KB at the 256-validator cap. The rest of the evidence is bounded at 144 KiB (a vote and two
headers at their codec limits), and the golden vector's is under 3 KB. A slash transaction (§3)
would carry the certificate in its witness to no effect.

The layout is therefore `kind 2 = pre_prepare: Vote ‖ header: BlockHeader ‖ parent: BlockHeader`,
pinned by `evidence_causal_regression_v1.hex`. The kind-1 double-sign encodes byte-for-byte as at
G6, and its golden is unchanged. The [plan](../18-implementation-plan/09-g7-devnet.md)'s D4 and
S2 are amended to match.

## Amendment — 2026-12-29: slashes and parameter changes owe no fee, and a change must be safe

G7 · S5 built §4 and found two ways the economy could lock the chain's own controls. The owner
decided both on 2026-12-29, each the recommended option.

**A slash and a parameter change owe no fee.** §3 had a slash pay its fee from the bond, and S4
built a genesis rule to match: each bond had to cover the largest transaction's fee
(`BondBelowFee`). With the price in state, §4 turns that guarantee into a hazard. A quorum that
raised the price past what any bond holds would make every slash invalid. And a parameter
change's one input is the parameters resource, with no HUX to burn: to pay a fee it would need a
HUX input of some validator's, and a price set high enough would put every change, including the
one lowering it, out of reach. So both are exempt from the fee (check 9), whatever the price.
Their weight still counts against the block limits, so they cannot crowd a block for free beyond
what those allow; a slash is still one per bond (its nullifier), and a change needs a quorum.
`BondBelowFee` is removed; the whole bond is still burned.

**A change must be safe.** A quorum could lower a per-block limit below the per-transaction
limit of the same dimension. A block could then hold less than one transaction may, and if the
change that would undo it is larger than the block, no later change could ever be included. A
parameters resource whose per-block limit is below the per-transaction limit, in any dimension,
is refused by name (`ParametersUnsafe { dimension }`), as a change's output and at genesis.

**The quorum's layout, as built.** §4 described kind 5 as "the indices of witnesses". As built, its
`program` is the canonical list of the signers' `ValidatorId`s, strictly ascending, with witness
`i` signed by `signers[i]`, and its `witness` field 0: the ids are what the state transition
checks membership against, and order makes one quorum one encoding. Pinned by
`transaction_parameters_v1.hex`. The [plan](../18-implementation-plan/09-g7-devnet.md)'s D6 and S5
are amended to match.

## Links

- [G7 plan](../18-implementation-plan/09-g7-devnet.md): tasks, decisions D1–D16, gate tests
- [v1 scope](../15-specifications/06-v1-scope.md) §2, §4;
  [action plan §G7](../16-action-plan.md#g7--devnet---the-v1-exit-gate)
- [ADR-0014](0014-validator-key-management.md), [ADR-0024](0024-g3-ledger-foundations.md) §4,
  [ADR-0026](0026-g6-consensus-foundations.md)
- [fee-model](../06-tokenomics/fee-model.md), [staking](../06-tokenomics/staking.md),
  [governance-model](../07-governance/governance-model.md)
