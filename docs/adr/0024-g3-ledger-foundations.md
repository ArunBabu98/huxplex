# ADR-0024: Ledger foundations for G3 — output disclosure, redb, an owned sparse Merkle tree, transparent v1 semantics

- Status: Accepted; amended by [ADR-0027](0027-g7-economy-and-devnet-foundations.md) (2026-12-29):
  §4's deferred fee burn is decided: HUX may fall by a burn, by at least each transaction's fee
- Date: 2026-12-15
- Deciders: Founding architect, protocol, storage

## Context

G3 builds the single-shard HRM ledger ([HRM spec](../15-specifications/03-hrm-state-transition.md),
[action plan § G3](../16-action-plan.md)). Starting it exposed four questions the specs and earlier
ADRs either left open or answered in ways that no longer fit. Each one is consensus-critical or
fixes the trusted base, so each one is decided here, before any code depends on it
(principle 16).

### 1. A block cannot be replayed from what it carries

G2b froze `TxBody.created` as a list of **commitments**, which is correct: a commitment is what
the CommitmentSet holds, and a commitment-only body is the shape a shielded mode needs later. But
the state transition has to check per-label balance (HRM spec §2 step 7) and record each new
resource's contents, so that a later transaction can spend it. A commitment is a hash, and it
reveals neither the quantity nor the label. **Nothing in the frozen `Transaction` or `Block`
carries the created resources themselves**, so no node could validate a block it did not author.
The older [transaction-model](../02-architecture/transaction-model.md) shape (`created: [Resource]`)
did carry them; the G2b freeze dropped them without anyone noticing, because G2b had no STF to
notice with.

### 2. RocksDB is C++ in the trusted base

[storage.md](../02-architecture/storage.md), [ADR-0005](0005-build-strategy.md) and the executive
summary name RocksDB. `rocksdb` 0.25 builds `librocksdb-sys` through `bindgen`: libclang on all
three CI legs and inside the digest-pinned reproducible-build container (G0-7), C++ compiled on
every clean build, and the trusted base grows by a C++ storage engine. That is the shape of the
`aws-lc-rs` exception ([ADR-0019](0019-transport-authentication.md) addendum, five conditions),
but `aws-lc-rs` was accepted because **no pure-Rust alternative existed** for ML-DSA in TLS.
Storage has alternatives.

### 3. The state root's byte layout would belong to someone else

[ADR-0010](0010-hash-function-domains.md) rule 1: every hash invocation is specified in our crypto
spec. Penumbra's `jmt` 0.12 is production-proven, but its node encoding and domain prefixes
(`JMT::LeafNode`, `JMT::IntrnalNode`) are defined by the crate. Adopting it means transcribing its
internals into our spec and tracking them across its releases. It also needs an incremental-hasher
adapter around our one-shot [`Hasher`](../../crates/hux-crypto/src/traits.rs), and it brings
dependencies.

### 4. Three HRM open questions block the STF

The HRM spec leaves open how signature logic names its key, what `spender_binding` binds (G2b
D4 fixed only its position), and how mint and burn are authorized (G3-T3's "except through an
explicitly authorized mint/burn resource").

## Options

1. **Outputs.** **A** — a disclosure section `outputs: [Resource]` after the witnesses, outside
   `TxId`, each output required to hash to `body.created[i]`. **B** — `TxBody.created` becomes
   `[Resource]`, and commitments are derived.
2. **Storage.** **A** — **redb**, pure Rust, a single-file ACID store with atomic commits, behind a
   `StateStore` trait. **B** — RocksDB as documented, with the ADR-0019-style conditions.
3. **Tree.** **A** — our own specified sparse Merkle tree, JMT-shaped. **B** — the `jmt` crate.
4. **Semantics.** **A** — pay-to-public-key signature logic, a public per-network
   `spender_binding`, and genesis-only supply with strict per-label balance. **B** — pay-to-key-hash,
   with the key revealed at spend.

## Decision

**Option A on all four**, as proposed in the G3 plan and accepted by the owner on 2026-12-15.

### 1. Output disclosure

```text
Transaction = body: TxBody ‖ witnesses: len ‖ WireSignature… ‖ outputs: len ‖ Resource…
```

- `outputs.len() == body.created.len()` and `outputs[i].commitment() == body.created[i]`,
  **checked at decode**, wherever the transaction is nested. A `Transaction` value whose outputs
  do not open its commitments cannot exist.
- `outputs` is **outside `TxId`**, and that adds no malleability. By collision resistance, each
  commitment has exactly one opening, so a transaction that decodes has exactly one `outputs`. The
  body already commits to it.
- `outputs` is **not prunable**. Witnesses are, because finality attests to them; outputs are the
  data the next state is computed from. After application the ledger holds them as live resources.
- `TxId`, every body byte and every pinned `TxId` are **unchanged**. The `transaction_v1` and
  `block_v1` golden encodings gain the section and are re-pinned. Nothing is deployed, so there is
  no v0 to migrate, and the change is recorded in the G2b plan rather than hidden as a refactor.

Option B was rejected because it puts the outputs inside `TxId`. That is the shape a shielded mode
([R-B8](../11-research/open-problems.md)) has to undo, and it hashes every output twice.

### 2. redb behind `StateStore`

The ledger persists through a `StateStore` trait. It has two implementations: an in-memory store
for tests and property checks, and **redb 2.6.4**. That is the newest redb whose MSRV (1.85)
admits our pinned rustc 1.88; redb ≥ 3 needs 1.89 and ≥ 4.2 needs 1.90, which makes moving up a
toolchain decision of its own. Each block commits in **one redb write transaction**. That is
redb's atomicity unit, and it is what G3-T5 (crash consistency) tests.

RocksDB is not ruled out for later: it stays a possible second `StateStore` once measured load
says it is needed. That keeps [storage.md](../02-architecture/storage.md)'s "keep the backend
behind a trait" recommendation intact.

### 3. An owned, specified sparse Merkle tree

A JMT-shaped binary sparse Merkle tree over 256-bit keys, with bits read MSB-first:

```text
root(∅)          = 0³²                                   (EMPTY — not a hash output)
root({k})        = H("huxplex:smt:leaf:v1", k)           (a one-key subtree collapses to a leaf)
root(S), |S| ≥ 2 = H("huxplex:smt:node:v1", root(S₀) ‖ root(S₁))
                   where S₀, S₁ split S on the next key bit
```

The root is a function of the **set**, not of the insertion history, so determinism under
permutation (G3-T2) holds by construction and is then tested. Distinct sets have distinct roots,
assuming collision resistance and the leaf/node domain split. The implementation is incremental,
updated in O(depth) per key; it is checked against a naive recursive reference and pinned by golden
roots. Every byte is in the [crypto spec](../15-specifications/02-cryptography-spec.md), hashed
through `hux-crypto`'s BLAKE3 in `derive_key` mode, as ADR-0010 requires.

### 4. Transparent v1 semantics

- **Signature logic** is a registered `logic_ref`:
  `SIGNATURE_LOGIC_V1 = H("huxplex:builtin-logic:v1", "signature")`. A resource under it holds its
  owner's public key as `data = Codec(WirePublicKey)`. To consume it, a `LogicProof::Signature
  { witness: i }` must point at a witness that verifies under that key over `Codec(TxBody)` in
  `huxplex-{network}:tx:v1`. The key is public from creation. Pay-to-key-hash would hide it until
  spend, but it needs a key field in the transaction, and ML-DSA's security does not depend on
  hiding the key.
- **`spender_binding = H("huxplex:spender-binding:v1", network)`**: public, and the same for every
  resource on a network. v1 is transparent. An unlinkable nullifier needs a secret nullifier key
  and a ZK proof that the nullifier was derived from it (R-B8), and v1 has no ZK (v1 scope §3). The
  binding's position and width were frozen at G2b, so a shielded suite changes what is bound
  without changing the layout.
- **Supply is created only at genesis.** Every transaction balances **exactly** per label (HRM
  §2.7); v1 has no mint or burn path. G3-T3's "except through an explicitly authorized mint/burn
  resource" is therefore vacuous in v1, and it is tested as strict conservation. Fee burn arrives
  with the economy work (v1 scope §2, *Economy*) as its own decision.

## Consequences

- ➕ Every block carries what replay needs, and `TxId` still excludes signatures, so
  post-finality pruning is unchanged.
- ➕ The trusted base gains no C or C++, and the reproducible-build recipe (G0-7) is unchanged.
- ➕ The state root has one specification, ours, with golden roots on all three architectures.
- ➕ Every v1 semantic choice has a named upgrade path: shielded suite, fee burn, program logic (G4).
- ➖ Two golden vectors are re-pinned (`transaction_v1`, `block_v1`) and the fuzz seeds move with
  them. The pinned `TxId`, commitment and `BlockId` do not change.
- ➖ We own a Merkle tree, and a bug in it is a consensus bug. That is mitigated by the reference
  implementation, the property tests and golden roots, but not eliminated.
- ➖ redb is pinned to 2.6.x until the toolchain moves to ≥ 1.90.
- ➖ The documents that name RocksDB (storage.md, ADR-0005, the executive summary,
  repository-structure.md, the backlog) now describe a backend v1 does not use. Each gets a pointer
  here rather than a rewrite.
- ⚠️ Owner signature logic puts a 1,312-byte public key in every live resource. Accepted for v1
  (devnet scale); a key registry or pay-to-key-hash is a suite-version change if state growth says
  so.

## Links

- [G3 plan](../18-implementation-plan/06-g3-hrm-state.md): tasks, the further decisions D5–D10,
  and the gate tests
- [HRM spec](../15-specifications/03-hrm-state-transition.md) (open questions 1 and 2 answered
  for v1), [data-model §3.2](../15-specifications/01-data-model-and-encoding.md)
- [ADR-0003](0003-state-model-hrm.md), [ADR-0010](0010-hash-function-domains.md),
  [ADR-0011](0011-canonical-serialization.md), [ADR-0022](0022-g2-split-wire-and-consensus-encoding.md)
- Supersedes, **for v1**, the RocksDB choice in [storage.md](../02-architecture/storage.md) and
  [ADR-0005](0005-build-strategy.md)'s library list
