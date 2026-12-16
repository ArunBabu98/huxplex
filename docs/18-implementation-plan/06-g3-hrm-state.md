# 06 — G3 · HRM state and the single-node ledger

> **Entry:** G2b (closed 2026-12-15). **Unblocks:** G4 (execution) and G6 (consensus).
> Implements the [HRM state-transition spec](../15-specifications/03-hrm-state-transition.md)
> for a **single shard**, with signature logic only. HuxVM program logic is G4's, and per
> [v1 scope](../15-specifications/06-v1-scope.md) §2 it may be stubbed here.
>
> The foundations are fixed by **[ADR-0024](../adr/0024-g3-ledger-foundations.md)** (accepted
> 2026-12-15). That ADR covers output disclosure, redb behind `StateStore`, an owned sparse Merkle
> tree, and the transparent v1 semantics. This file is the *how*: which file, in what order,
> proven by which test.
>
> **Status: 🟢 CLOSED 2026-12-16 in CI**, run [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402) on PR
> [#30](https://github.com/ArunBabu98/huxplex/pull/30) at `2090586`, on rustc 1.88.0. Every job
> passed. The test legs ran on `uname -m` = `x86_64`, `aarch64` and `arm64`, each **358 passed · 0
> failed · 59 ignored** (355 + 3 doctests), with the G3 gate suite OK on each. All five gate tests,
> G3-T1 to G3-T5, are green; the ledger replays from genesis to a pinned root, and a snapshot
> restores. All ten tasks S1–S10 are done. Decisions D1–D4 are ADR-0024's (accepted 2026-12-15),
> and **D5–D13 were accepted by the owner on 2026-12-16**. The PR's head after S10 (`05ced58`,
> docs only) is green on the same matrix: run [49629392879](https://github.com/ArunBabu98/huxplex/actions/runs/49629392879).

## Why this gate is load-bearing

Every later gate assumes a ledger that two nodes compute identically. G4's parallel executor is
correct only if transaction order does not change the root (G3-T2). G6's validators vote on a
`state_root`, so a root that depends on anything but the set of live resources and spent
nullifiers forks the chain. Post-finality pruning, the answer to PQ signature bloat (risk #2), is
real only once a ledger can drop witnesses and still validate (G3-T4). And a storage engine that
can half-apply a block (G3-T5) fails silently, which no later gate can see.

## The shape to build

```
crates/hux-crypto/src/hash/domain.rs        # + seven domains                               (S2)
crates/hux-types/src/consensus/
├── transaction.rs                          # + outputs: the disclosure section             (S1)
└── block.rs                                # + tx_root over the body's TxIds               (S4)

crates/hux-state/                           # NEW — layering: hux-state → hux-types → hux-crypto
├── src/smt.rs                              # sparse Merkle set, incremental + reference    (S3)
├── src/params.rs                           # LedgerParams: weight coefficients and limits  (S5)
├── src/logic.rs                            # signature logic, the v1 builtin               (S5)
├── src/stf.rs                              # validate / apply one transaction              (S5)
├── src/ledger.rs                           # blocks, genesis, roots                        (S6)
├── src/store/{mod,memory,redb,audit}.rs    # StateStore: in-memory and redb; the audit     (S7)
└── src/snapshot.rs                         # export / restore (D13); pruning is in `store`  (S8)
crates/hux-state/tests/                     # G3-T1…T5, replay; run by scripts/g3-gate.sh   (S9)
```

## Decisions

**D1–D4 are [ADR-0024](../adr/0024-g3-ledger-foundations.md)'s**, accepted 2026-12-15:

| # | Decision |
|---|---|
| **D1** | `Transaction = body ‖ witnesses ‖ outputs`; `outputs[i]` opens `body.created[i]`, checked at decode; outside `TxId`; not prunable |
| **D2** | redb 2.6.4 behind a `StateStore` trait, plus an in-memory store; one redb write transaction per block |
| **D3** | An owned sparse Merkle set: `EMPTY = 0³²`, a one-key subtree collapses to `H(smt:leaf, k)`, otherwise `H(smt:node, left ‖ right)` |
| **D4** | Signature logic is the builtin `SIGNATURE_LOGIC_V1`, owner key in `data`; `spender_binding = H(spender-binding, network)`; genesis-only supply, exact per-label balance |

**D5–D13 follow from D1–D4 and the frozen layouts.** They are recorded here so each is made once.
D12 and D13 were added with S8. **All nine were accepted by the owner on 2026-12-16**, in the
review of PR [#30](https://github.com/ArunBabu98/huxplex/pull/30):

| # | Question | Decision | Why |
|---|---|---|---|
| **D5** | How is `tx_root` built? (data-model §3.3 leaves it to G3) | Binary Merkle over the body's `TxId`s in block order. `leaf = H(txroot:leaf, TxId)`, `node = H(txroot:node, l ‖ r)`; an odd last node is **promoted**, never duplicated; an empty body is `0³²` | Duplicating the odd node is Bitcoin's CVE-2012-2459: two bodies, one root. `TxId` covers outputs through `body.created`. Witnesses are deliberately **not** committed, because finality (the QC) attests them, and a header has to stay verifiable after they are pruned |
| **D6** | What is `state_root`? | `H(state-root, commitment_root ‖ nullifier_root)`: two sparse Merkle sets, one per HRM set | The nullifier set must be authenticated too, or two nodes can disagree on what is spent while agreeing on the root. Two sets keep each tree a plain set, and the composition is the per-shard shape ADR-0006 needs later |
| **D7** | May a transaction consume nothing? | **No.** At least one consumed resource | Every transaction then spends a nullifier, so no two valid transactions on a chain share a `TxId`. A transaction consuming nothing could create zero-quantity resources for free, signed by no one |
| **D8** | What may a transaction create? | Each output must be **fresh**: its commitment not live, its nullifier not spent, and no repeat within the transaction. It must be **well-formed for its logic**: in v1 that means `SIGNATURE_LOGIC_V1` with a decodable owner key of the transaction's scheme. It must be **non-ephemeral** | Re-creating a spent resource would make an unspendable live commitment. A resource under an unknown logic could never be spent in v1. Ephemeral resources exist for intents, which v1 scope §3 excludes |
| **D9** | Program logic before G4? | `LogicProof::Program` is refused with a named error (`ProgramLogicUnavailable`), not treated as satisfied | "MAY be stubbed" (v1 scope) means stubbed **closed**. A stub that accepts is a spend-anything bug waiting for G4 to forget it |
| **D10** | How is `TxWeight` accounted? | The declared `body.weight` must **equal** the computed one: `bytes = len(Codec(Transaction))`, `inputs = |consumed|`, `outputs = |created|`, `wasm_gas = 0`, `causal_complexity = 0`. Per-transaction and per-block caps on each dimension and on the scalar weight are `LedgerParams`, with the coefficients from data-model §3.4 | Exact, so the recorded weight vector is honest research data (transaction-model *MVP*). `wasm_gas` is G4's. `causal_complexity` is 0 because the frozen `TxBody` has no causal stamp: causality is a block property (D11). `bytes` contains its own varint, and the builder reaches the fixed point in at most two steps |
| **D11** | Ledger vs consensus | The ledger checks header **linkage** (height, parent, `shard_id = 0`), **roots** (`tx_root`, `state_root`), **non-regression** of the causal stamp against the parent (pointwise `vclock`, `hlc`), and that only genesis lacks a QC. It does **not** verify QCs, proposers or leader rules | Those need a validator set, which is G6's. The ledger is a pure function of `(state, block)`, which is what G6 calls |
| **D12** | What does pruning drop, and when? (HRM §6, storage.md) | Every transaction's `witnesses`, in every stored block **at or below a height the caller declares final**, rewritten atomically in the store, with the mark recorded (`pruned_through`; incremental and monotone; refused above the tip). Headers, bodies, outputs and QCs stay, so block ids, `TxId`s and `tx_root`s are unchanged | Witnesses are outside `TxId` and `tx_root` (G2-T3, D5), so pruning cannot move an identity or a root. Outputs stay (D1): they are the data the next spend needs. Finality is G6's to know, so the ledger takes it as an argument and does not guess. A pruned block cannot be re-validated, so history before the mark no longer replays and new nodes join by snapshot (D13) |
| **D13** | How does a node join without the history? | A **snapshot**: `version ‖ tip header ‖ live resources ascending by commitment ‖ spent nullifiers ascending`, canonical (order checked at decode, so one state has one encoding). No tree nodes. Restore takes the `BlockId` the caller trusts: the header must be that block, and both trees rebuilt from the keys must give its `state_root`. Only into an empty store, as one atomic commit with the header as tip and no block below | A `state_root` binds the sets exactly (D3), so a snapshot needs no proof but the trusted id. Tree nodes are derived data: rebuilding them is also the check. Trust comes from finality (G6); until then the caller supplies it. One encoding per state lets G6 sign and gossip a snapshot by its hash |

## Tasks

| ID | Task | Acceptance |
|---|---|---|
| **S1** ✅ | **Output disclosure** (D1) in `hux-types`. `Transaction.outputs`; the decode check through a private wire struct. Re-pin `transaction_v1` and `block_v1` by **splicing** the section into the committed bytes, so the witnesses stay byte-identical | Golden `TxId`, commitment and `BlockId` unchanged; a wrong, missing, extra or reordered output is refused at decode, alone and nested in a block; G2-T1…T4 still green; the fuzz seeds follow |
| **S2** ✅ | **Seven hash domains** (`smt:leaf`, `smt:node`, `txroot:leaf`, `txroot:node`, `state-root`, `spender-binding`, `builtin-logic`), appended to `HashDomain::ALL`; crypto spec table | Domain sweep test: every pair of domains gives different outputs on the same input |
| **S3** ✅ | **Sparse Merkle set** (D3), `hux-state/src/smt.rs`: insert, remove and contains in O(depth) over a `NodeSource` with a write overlay, plus a naive recursive `reference_root` | Differential: 200 random histories, 12,000 insert/remove steps, agree with the reference after every step; root independent of order; golden roots for ∅, one key, two keys diverging at bit 0 and at bit 255; a rebuilt tree has identical stored nodes |
| **S4** ✅ | **`tx_root`** (D5) in `hux-types` | Empty, one, two, three (promotion) and many: golden roots; a body differing only in order has a different root; no two lengths collide (`[a,b,c]` vs `[a,b,c,c]`) |
| **S5** ✅ | **The STF** (HRM §2, D4, D7–D10): `LedgerParams`, signature logic, `validate(view, tx)` as a pure function, `apply` | One named error per HRM §2 step and per decision; **G3-T1** (three shapes) and **G3-T3** |
| **S6** ✅ | **Blocks and genesis** (D5, D6, D11): apply a block into an overlay, check the roots, commit or discard | **G3-T2**; replay from genesis to a fixed, golden `state_root` |
| **S7** ✅ | **`StateStore`** (D2): an in-memory store and redb, one write transaction per block; resources, nullifiers, tree nodes, blocks and the tip | Reopen equals before; **G3-T5** (kill at randomized points, in a child process) |
| **S8** ✅ | **Pruning and snapshots**: drop witnesses of blocks at or below a finalized height; export and restore a canonical snapshot | **G3-T4**; the snapshot decoder has a fuzz target (`scripts/fuzz.sh check` requires one) |
| **S9** ✅ | **Gate suite** `crates/hux-state/tests/` and CI | All five gate tests green on the three-architecture matrix |
| **S10** ✅ | **Specs**: the HRM spec from 🟡 to 🟢 for what is built; data-model §3.2–3.4; crypto spec domains; v1 scope boxes; completion docs | Each document says what is built, what is stubbed, and where |

### Sequencing

S1 ∥ S2 → S3 → S4 → S5 → S6 → S7 → S8 → S9 → S10. S1 comes first because the STF cannot be
written against a transaction that does not carry its outputs. S3 comes before S5 because the STF
is tested against roots, and the root code must be trusted before it becomes the oracle.

## 🎯 Gate tests

| ID | Property | Shape that matters |
|---|---|---|
| **G3-T1** | **No double-spend**: consuming one resource twice fails within one transaction, within one block, across two blocks, and as two concurrent submissions | The intra-block case: two transactions, each valid alone, in one block |
| **G3-T2** | **Determinism under permutation**: non-conflicting transactions in any order give one `state_root` | Property-tested over random permutations. The root is a function of the set by construction (D3); the test proves the STF does not leak order around it |
| **G3-T3** | **Kind balance is conserved**: no transaction changes any label's total supply | Adversarial: random transactions built to violate balance by ±1, by overflow (`u128` sums), and by label confusion; total supply per label measured after every block |
| **G3-T4** | **Pruning preserves the root**: drop every witness of finalized blocks, and `state_root` is unchanged; the chain validates onward from a snapshot | The restored node and a node replaying full history agree on every later root |
| **G3-T5** | **Crash consistency**: kill the process at randomized points during commit; on restart the ledger is at a consistent height | No partial block: the stored tip's `state_root` equals the root recomputed from the stored sets |

## As built

| Task | Where | Note |
|---|---|---|
| S1 | `hux-types/src/consensus/transaction.rs`, `tests/consensus_encoding.rs` | `outputs` checked in a private `TransactionWire` → `TryFrom`; error `OutputsMismatch`. Golden vectors re-pinned by splicing the section into the committed bytes (`transaction_v1` 2,567 → 2,736 B, `block_v1` 10,121 → 10,290 B), so the witnesses are byte-identical and the pinned `TxId` / commitment / `BlockId` files are untouched. Data-model §3.2 updated |
| S2 | `hux-crypto/src/hash/domain.rs` | Covered by the existing sweep (`kat_blake3.rs`): eleven domains, pairwise distinct digests under both hashers. Crypto spec gained the **hash-domain registry** table, which ADR-0010 rule 1 required and G2b had not added |
| S3 | `hux-state/src/smt.rs`, `tests/smt.rs` | `SparseMerkleSet` over a `NodeSource`; overlay committed by `take_changes`; every load checked against its parent's digest. `MemoryNodes` is the in-memory source |
| S4 | `hux-types/src/consensus/block.rs`, `tests/tx_root.rs` | `tx_root(&[TxId])`, `Block::compute_tx_root` |
| S5 | `hux-state/src/{params,logic,stf,state,builder}.rs`, `store/{mod,memory}.rs`; `tests/{stf,no_double_spend,conservation}.rs` | `validate` is a pure function of `(params, StateView, tx)`, with ten ordered checks and one named `InvalidTx` per check. `StfError` keeps *invalid* apart from *store failed*. `PendingState` is the overlay a block is applied into. `StateStore` with `MemoryStore`. `builder` reaches the D10 weight fixed point |
| S6 | `hux-state/src/ledger.rs`, `store/mod.rs` (`check_extends`), `smt.rs` (`take_diff`); `tests/ledger.rs` | `Ledger<S: StateStore>`: `genesis` / `init_genesis` from a `GenesisConfig`, `check_block` (evaluate without committing), `apply_block`, `propose`. Six header checks (suite, height, parent, shard, QC for the parent, causal non-regression), then `tx_root`, block weight limits from **computed** weights, every transaction in order, `state_root`. Fourteen named `InvalidBlock` variants. The store keeps every block by height and the tip |
| S8 | `hux-state/src/snapshot.rs`, `store/{mod,memory,redb}.rs`, `ledger.rs`; `tests/snapshot.rs`, `tests/vectors/snapshot_v1.hex`; `fuzz/fuzz_targets/decode_snapshot.rs` | `StateStore` gained `prune_witnesses`, `pruned_through` and `restore`; `Ledger::prune_witnesses(finalized)` and `Ledger::snapshot()`. `Snapshot` (`Codec`, ≤ 256 MiB): `new`, `export` (self-checked against the reference root), `restore(store, trusted)`. The redb format gains `meta["pruned_through"]` |
| S9 | `scripts/g3-gate.sh`; `.github/workflows/ci.yml` (matrix job, step "G3 gate suite"); `docs/10-development/ci-cd.md` | Each gate by name: G3-T1 (4 tests), T2 (1), T3 (1), T4 (4), T5 (1, repeated), and replay to a pinned root (2). The count each filter must run is checked against the run and against the `fn g3_tN_` definitions, both ways, so a renamed or added gate test cannot go unrun. In CI, G3-T5 runs five more times per runner. **Accepted only when green on the matrix** |
| S7 | `hux-state/src/store/{redb,audit}.rs`, `smt.rs` (`walk`); `tests/{redb,crash}.rs` | `RedbStore`: one redb write transaction per block, `Durability::Immediate` with two-phase commit; refusals before the transaction opens. Format version 1 documented in the module, with its tables public. `audit()` checks any store against itself. `StateStore` gained three `scan_` methods |
| S10 | `docs/15-specifications/{03-hrm-state-transition,01-data-model-and-encoding,06-v1-scope,README}.md`; `docs/02-architecture/state-management.md`; the completion docs | The HRM spec is rewritten to match the code and marked 🟢 per section, with a table of where each part is built and which test proves it. It covers the sets and roots (D3, D6), the ten ordered checks with their errors, application, weight (D10) with the devnet limits, signature logic (D4), program logic stubbed closed (D9), the eight block checks and `tx_root` (D5, D11), genesis, determinism (G3-T2), pruning and snapshots (D12, D13), block-level causality, and the storage properties G3-T5 checks. Still 🟡: program logic (G4), the causal frontier and slashing (G6), more than one shard. Data-model §3.1, §3.3 and §3.4 give `spender_binding`, the two roots and weight accounting, and its two open questions are answered. The crypto spec's domain registry already listed the seven G3 domains (S2). v1 scope: the four ledger boxes ticked, 11 of 21 |

**Three things S5 added beyond the plan's wording**, each because it was needed to make a gate test
mean something:

1. **Optimistic concurrency in the store.** `StateChanges` carries the roots it was computed
   against, and `commit` refuses a stale one (`StoreError::Stale`). Without it, G3-T1's
   "two concurrent submissions" shape would rest on caller discipline: two overlays opened on one
   state would both commit, and the second would overwrite the first.
2. **Every witness must be used** (`UnusedWitness`). An unreferenced witness bloats the block and
   is unaccounted for by any proof.
3. **`UnsupportedSuite` is unreachable today**: with suite v1 the only version, every role
   resolves. The test asserts that and counts it, rather than skipping it silently; it becomes
   reachable when a second version registers a row this build does not implement.

**Three things S6 added beyond the plan's wording**, again each needed for a gate test to mean
something:

1. **The store checks the chain too.** `StateChanges` names its base tip as well as its base roots,
   so a commit on a moved tip is `Stale` even when the roots match (two empty blocks on one tip).
   And `commit` refuses, as `StoreError::Inconsistent`, a block that does not extend the tip or
   whose `state_root` is not the new roots'. That repeats the ledger's checks. It is there so
   that no caller can make the stored tip disagree with the stored sets, the property G3-T5
   checks after a crash.
2. **State changes are an exact diff.** `SparseMerkleSet::take_diff` drops overlay entries that
   change nothing in the store, and `PendingState::into_changes` drops resources created and
   spent within the block. Raw overlay changes are order-dependent: a node created and deleted in
   one order is never touched in another. So G3-T2 compares the **whole** commit, not just the
   root, and it failed on raw changes before this.
3. **QC checks stop at linkage** (D11). A block's QC must name the parent's id and height.
   Signatures and quorum are G6's: the ledger has no validator set to check them against.

**Four things S7 added beyond the plan's wording:**

1. **A full audit, for any store.** G3-T5's check ("the stored tip's `state_root` equals the root
   recomputed from the stored sets") needs a reader that trusts nothing. `audit()` walks both
   trees from their stored roots, loading every node against its parent's digest. It requires
   the trees to be canonical, with every leaf on its key's path. It finds exactly the stored rows
   and exactly the stored nodes (no orphan, nothing missing), and the tip carrying the stored
   roots. It is O(state): for startup after an unclean shutdown, tests and snapshots, never the
   block path. Every S5/S6 test now audits its store too.
2. **Enumeration on the trait** (`scan_resources`, `scan_spent`, `scan_nodes`). The audit needs
   it, and S8's snapshot export will.
3. **Atomic creation, found by G3-T5.** The first crash runs failed: a child killed while redb was
   initializing a brand-new file left a file no later open would accept ("I/O error: invalid
   data"). Consensus state was never at risk, since there was none yet, but a node killed
   during its first start could not start again. A new store is now initialized under a staging
   name, committed, renamed into place and the directory synced. The path holds either no file
   or a whole store. Mutation MA (creation in place) brings the failure back.
4. **Two-phase commit.** redb documents an attack in which a process that controls flush order
   and can crash the writer makes a single-phase commit apply partially. Two-phase commit closes
   it for one more fsync per block.

**Four things S8 found or added:**

1. **A pruned block fails on its weight first.** A replica refuses a pruned block with
   `WeightMismatch` (declared 5,340 B, computed 2,917 B) before it reaches the missing witness.
   That is correct: D10 charges a transaction for its bytes as proposed, signatures included. The
   weight is in the signed body, so it cannot be re-declared without changing the `TxId`, the
   `tx_root` and the block id. Pruned history is final as it is.
2. **Export checks itself.** `Snapshot::export` recomputes the root from the exported keys,
   straight from the definition, and refuses (`Corrupt`) unless it is the tip's: a store that
   disagrees with itself never sends its disagreement to a peer.
3. **G3-T5 now prunes too.** The crash test's child prunes two blocks behind its tip, so kills
   also land in pruning transactions. After every kill no block is half-pruned: each block at
   or below the stored mark has no witnesses, and each above it has all of them. Mutation N13
   (a prune split over two transactions) is caught on the first run.
4. **The snapshot decoder is fuzzed**, the ninth target: seeded from the golden vector, through
   the canary, and fuzzed for 60 s (1.08 × 10⁶ runs) without a crash or a non-canonical accept.

**Verified, not assumed** (2026-12-15/16, `aarch64-apple-darwin`):

| Check | Result |
|---|---|
| `scripts/verify-layer0.sh` | 14 / 14 |
| Workspace tests | **317 passed · 0 failed · 59 ignored** (300 before G3) |
| `cargo deny check` | advisories, bans, licenses, sources: ok |
| Fuzz canary on the re-pinned seeds | all 9 seeds reach their own decoder |
| S1 mutated: the decode-time `check_outputs` removed | `outputs_must_open_the_created_commitments_in_order` **fails** |
| S3 golden roots | derived from the formula via the raw primitive and the **literal** domain strings, then pinned: one key `8ec82e9f…`, split at bit 0 `bd512a2e…`, split at bit 255 `6097019713…` |
| S3 mutated: no collapse on remove | 3 tests **fail** (differential, overlay, canonical storage) |
| S3 mutated: collapse without deleting the node | the same 3 **fail**: orphaned nodes are caught, not just wrong roots |
| S3 mutated: no digest check on load | the integrity test **fails** |
| S4 mutated: odd node duplicated (Bitcoin's rule) | 3 tests **fail**, including the CVE-2012-2459 case |
| S5: every `InvalidTx` variant | each produced by its own fault on an otherwise valid, re-weighed and re-signed transaction; an exhaustive `match` makes an untested new variant a compile error |
| **G3-T1**, four shapes | within a transaction, within a block (both orders), across blocks (and a replay), concurrent submissions (stale commit, then a plain double spend): **green** |
| **G3-T3**, 400 adversarial steps | 211 honest transfers accepted; 189 forgeries refused (168 unbalanced, 21 overflow); supply per label constant and roots equal to the reference after every step: **green** |
| Weight fixed point | 1–12 outputs, crossing the 2→3-byte varint boundary at 16,384 B: sealed = computed every time |
| S5 mutated: balance summed across labels / burns allowed / wrapping sums | G3-T3 **fails** each time |
| S5 mutated: overlay ignored by lookups | the intra-block G3-T1 case **fails** |
| S5 mutated: no stale check in commit | the concurrent G3-T1 case **fails** |
| S5 mutated: signatures not verified / spent nullifier not checked | the per-variant test **fails** |
| Workspace tests | **327 passed · 0 failed · 59 ignored**; `verify-layer0.sh` 14 / 14 |
| S6: every `InvalidBlock` variant | each produced by its own fault on an otherwise valid block, and the store compared **whole** before and after: a refused block writes nothing |
| **G3-T2**, 24 random orders of 12 transactions | one `state_root`, and identical roots, resources, nullifiers and tree-node writes; 24 distinct `tx_root`s, so the orders really differed: **green** |
| `take_diff`, 40 bases × two routes | a detour (keys added and dropped, base keys removed and restored) gives the same diff as the direct route, with no no-op entry; applied, it equals a fresh build |
| Replay from genesis | a second node applying the stored blocks matches the source's tip and roots at every height. Final `state_root` `297c5ac0…` and tip `1bb9ae39…` **pinned** (the exit criterion's "fixed root") |
| S6 mutated: raw overlay changes / created-and-spent resources kept | G3-T2, the `take_diff` test, and the intra-block chain test **fail** |
| S6 mutated: no `tx_root` check / no `state_root` check / vclock ignored / QC id or height unchecked | the per-variant test **fails** each time |
| S6 mutated: `base_tip` ignored / store skips `check_extends` | the store-checks test **fails** |
| S6 mutated: `state_root` ignores the NullifierSet | the pinned replay **fails** |
| Workspace tests | **336 passed · 0 failed · 59 ignored**; `verify-layer0.sh` 14 / 14; `cargo deny` ok |
| S7 conformance | the fixture chain replayed onto redb holds, after every block, exactly what the in-memory store holds: roots, tip, blocks, every resource, nullifier and tree node, and the same audit |
| S7 reopen and refusals | reopening gives back every row and the chain continues; a stale or inconsistent commit leaves the **file** unchanged, checked after reopening; a second handle is refused |
| S7 damage | nine kinds of damage, each caught by the audit for its own reason (missing or extra row, a resource under another commitment, a forgotten nullifier, an orphan, a missing or altered node, the state a block ahead of its tip, a block above the tip). A foreign format and torn roots are refused on open. An undamaged copy passes |
| **G3-T5**, 24 `SIGKILL`s a run, **15 runs** (360 kills) | every reopen opens, passes the audit, has a tip that is the chain's block, keeps every acknowledged commit, and lets at most the one in-flight commit through unacknowledged (0–3 times a run): **green** |
| S7 mutated: creation in place / one block over two transactions / commits not durable | G3-T5 **fails** (unopenable file; audit: digest mismatch; an acknowledged commit lost) |
| S7 mutated: cached tip not moved / consumed resources not deleted | the refusal and conformance tests **fail** |
| S7 mutated: audit ignores orphans / row–tree mismatch / the tip; walk allows non-canonical nodes / off-path leaves; lax position decoding | the damage, walk or unit tests **fail** each time |
| Workspace tests | **348 passed · 0 failed · 59 ignored**; `verify-layer0.sh` 14 / 14; `cargo deny` ok (redb: MIT OR Apache-2.0, no dependencies) |
| **G3-T4**, pruning, on both stores | through height 3 of the fixture chain: roots, tip, every block id, `TxId`, `tx_root` and output unchanged; every pruned block still canonical; witnesses gone at and below the mark and blocks above it identical; the state's snapshot byte-identical; > 2,000 B saved per witness; a lower mark prunes nothing, one above the tip is refused; the chain goes on. On redb, durable across reopening, and pruning resumes from the stored mark: **green** |
| **G3-T4**, restore, on both stores | the height-2 snapshot, **through its encoding**, restored with the trusted id: at heights 3–5 the restored node and the full-history node agree on roots and tip, and the restored store audits clean; the final snapshot equals the source's to the byte. A restore on disk is durable before any block follows: **green** |
| S8 refusals and encoding | an untrusted block; a resource dropped or added, a nullifier or all nullifiers dropped; a non-empty store, refused by the restore and by the store itself: all refused, writing nothing. Unknown version, out-of-order or repeated resources or nullifiers, a trailing byte: refused at decode. A self-inconsistent store, or one with no tip, never exports |
| Snapshot freeze | `snapshot_v1.hex` (3,178 B, the fixture chain at height 5, tip `1bb9ae39…`) pinned byte for byte, and it restores |
| G3-T5 with pruning, **15 runs** (360 kills) | as before, and no block half-pruned after any kill: **green** |
| Fuzz | `fuzz.sh check`: 9 targets; `canary`: all 10 seeds reach their own decoder; `run 60 decode_snapshot`: 1,078,395 runs, no crash |
| S8 mutated: witnesses counted not dropped / a lower mark lowers it / pruning past the mark / pruning above the tip | G3-T4 pruning **fails** each time |
| S8 mutated: restore ignores the trusted id / the `state_root`; the store accepts a restore into a full store | the refusal test **fails** each time |
| S8 mutated: order or version unchecked / export trusts the store | the encoding or export test **fails** |
| S8 mutated: redb mark not persisted / redb restore drops the tip / a prune over two transactions | the on-disk pruning test, the restore-reopen test, and G3-T5 **fail** |
| Workspace tests | **358 passed · 0 failed · 59 ignored**; `verify-layer0.sh` 14 / 14; `cargo deny` ok |
| S9 `g3-gate.sh 3`, locally | all six rows ok (13 tests, G3-T5 3×) in 66 s |
| S9 mutated: an extra `g3_t4_` test not in the table / a row requiring more tests than its filter runs / a failing gate test | the script **fails** each time, naming the row |
| **S9 in CI**, run [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402) at `2090586` | every job green: three test legs (`x86_64`, `aarch64`, `arm64`), each 358 · 0 · 59 with the gate suite OK; clippy, rustfmt, doc build, static gates, the reproducible build, and `cargo-deny` (Security run 49619968643) |
| G3-T5 in CI, 6 runs per leg (once in the test step, 5× in the gate suite) | 18 runs, 432 `SIGKILL`s, every reopen consistent. The 15 gate-suite runs print their statistics: 7–10 kills a run before the first commit, 20–24 before the chain's end, and the commit in flight surviving unacknowledged 0 times on both Linux legs and 0–2 times on macOS, never more than the one in flight |
| Fuzz in CI | 9 targets, 60 s each: 1.6–8.6 million inputs per decoder, `decode_snapshot` 2,480,615; no crash, hang or non-canonical decode |

## G3 exit

**Exit** (action plan): the ledger replays from genesis to a fixed root; all five tests green;
snapshot restore works. Green in CI on the three-architecture matrix (standing rule #1).

- [x] **Replay from genesis to a fixed root**: a second node applying the stored blocks matches
  the source at every height; final `state_root` `297c5ac0…` and tip `1bb9ae39…` pinned
  (`tests/ledger.rs`, the gate suite's *exit* row).
- [x] **All five gate tests green**: G3-T1 to G3-T5, by name, through `scripts/g3-gate.sh`.
- [x] **Snapshot restore works**: on both stores, through the encoding, agreeing with full history
  on every later root (G3-T4); the format frozen by `snapshot_v1.hex` and fuzzed.
- [x] **Green in CI on the three-architecture matrix**: run [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402) at `2090586`,
  `x86_64` / `aarch64` / `arm64`, 358 · 0 · 59 on each, the gate suite OK on each.
- [x] **Specs say what is built** (S10): the HRM spec 🟢 per section, with what is stubbed and
  where.
- [x] **D5–D13 accepted by the owner**, 2026-12-16, in the review of PR #30. A later change to
  D3, D5 or D6 moves the pinned roots and golden vectors, and one to D10 moves every
  transaction's weight: each needs an ADR.

**G3 is closed. G4 (execution) and G6 (consensus) are unblocked.**
