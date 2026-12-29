# 16 — Development Action Plan (Gated)

> **Purpose.** This is the build order. It converts the blueprint into a sequence of
> **gates**, each with a small set of **high-concept tests** that must pass before dependent
> work is allowed to start.
>
> **The rule this document exists to enforce:** a gate is not "done" when the code is
> written. It is done when its high-concept tests pass in CI. Until then, **no downstream
> gate may begin.** This is the mechanism against risk #1 in the executive summary — *scope
> collapse*, the most common way ambitious L1s die.

**Companion documents:** [`15-specifications/06-v1-scope.md`](15-specifications/06-v1-scope.md)
(what v1 is), [`09-roadmap/`](09-roadmap/) (calendar phases),
[`17-landscape-2026.md`](17-landscape-2026.md) (what the rest of the world is building),
[`brainstorming/`](brainstorming/) (founder's north star).

---

## 0. Ground truth as of this plan

Verified by reading `src/` and running the test suite, not by reading docs.

| Fact | Evidence |
|---|---|
| ~1,260 lines of implementation across `crates/hux-crypto/src/` and `crates/hux-network/src/`, plus ~2,270 lines of `#[cfg(test)]` API-contract modules for unimplemented primitives | `wc -l` over `src/`, excluding `lb_vrf`/`pq_ssle`/`slh_dsa`/`zk_stark` |
| ~2,930 lines of **tests** in `crates/*/tests/`, plus the co-located gated suites inside the contract modules | `wc -l crates/*/tests/*.rs` |
| **Build is green** — **271 passed, 0 failed, 59 ignored**, plus 3 doctests (2026-10-08) — on `x86_64`, `aarch64` and `arm64` in CI; reproducible builds verified in a digest-pinned container, AWS-LC's C included | CI run [37746269760](https://github.com/ArunBabu98/huxplex/actions/runs/37746269760) at `7433a79`, `uname -m` checked per leg (274 / 0 / 59 each, doctests included); `./scripts/verify-layer0.sh --full` locally (14/14) |
| 59 ignored tests are conformance suites for three primitives outside Layer 0 | `lb_vrf` 17 + `pq_ssle` 16 (G6+), `zk_stark` 26 (G10) — each `#[ignore]` names its gate. SLH-DSA's 22 were un-ignored at G1 · C7 |
| No ledger, no consensus, no VM, no storage, no tokens, no agents | absence across `crates/` — the transport now exists (G5) |
| Connectors are now specified but unbuilt | [07-connector-protocol](15-specifications/07-connector-protocol.md), [ADR-0015](adr/0015-connector-architecture.md), [ADR-0016](adr/0016-evidence-and-attestation.md) |

> **G0 was completed on 2026-09-12.** Previously `cargo test` did not compile at all
> (3 × `E0433`, 5 × `E0432`, 1 × `E0121`), so none of the authored tests protected anything.
> The root cause of the architecture failure was `mlkem768::avx2::*` hardcoded in
> what is now `crates/hux-crypto/src/kem/ml_kem.rs` — AVX2 is x86-64 only and does not exist on `aarch64`.
> See G0 below for what changed and what remains.

> **Where the project actually stands**, audited against this plan on 2026-10-08:
> [`20-completion/`](20-completion/). Short version — **Layer 0 is complete.** G0 closed in CI
> 2026-09-23. G1 (C1–C11, B5), G2a ([ADR-0022](adr/0022-g2-split-wire-and-consensus-encoding.md))
> and G5 (N0b–N11, with [ADR-0021](adr/0021-peer-identity-across-libp2p.md)'s identity mechanism)
> **closed 2026-10-08**, green on the three-architecture matrix (run [37746269760](https://github.com/ArunBabu98/huxplex/actions/runs/37746269760)). **G2b**, the consensus
> encoding, **closed 2026-12-15** (run [49515471559](https://github.com/ArunBabu98/huxplex/actions/runs/49515471559), on rustc 1.88 per
> [ADR-0023](adr/0023-toolchain-1-88-and-libp2p-0-57.md); [plan](18-implementation-plan/05-g2b-consensus-encoding.md)).
> **G3**, the single-shard ledger, **closed 2026-12-16** (run [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402)): all five
> gate tests green on the matrix, replay to a pinned root, snapshot restore; decisions in
> [ADR-0024](adr/0024-g3-ledger-foundations.md) (D1–D4) and the
> [G3 plan](18-implementation-plan/06-g3-hrm-state.md) (D5–D13), all accepted.
> **G4**, HuxVM execution, **closed 2026-12-18** (run [50278994305](https://github.com/ArunBabu98/huxplex/actions/runs/50278994305)): an RV64IM
> interpreter of our own, programs as resources, parallel validation with sequential semantics;
> all five gate tests green on the matrix; the gas schedule V1 frozen. Decisions in
> [ADR-0025](adr/0025-g4-huxvm-foundations.md) and the
> [G4 plan](18-implementation-plan/07-g4-huxvm-execution.md), all accepted.
> **G6**, Q-BFT consensus, **closed 2026-12-29** (run [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398)):
> Tendermint over the frozen phases in a core of our own, a write-ahead signer, double-sign
> evidence, four validators on QUIC; all five gate tests and an adversarial soak green on the
> matrix. Decisions in [ADR-0026](adr/0026-g6-consensus-foundations.md) and the
> [G6 plan](18-implementation-plan/08-g6-qbft-consensus.md), all accepted.

**Read this honestly:** the repository is a *spec-test-first* project. The founder has
written extensive conformance tests ahead of the implementations — including full FIPS 205
size and behaviour tests for SLH-DSA that no code satisfies yet. That is an unusual and
genuinely strong position: **the gates below are, in several cases, already authored.** The
work is to make them pass.

---

## 1. How to read a gate

Every gate has the same five parts:

| Part | Meaning |
|---|---|
| **Unblocks** | What may begin once this gate passes |
| **Entry** | What must already be true to start |
| **Work** | The implementation items |
| **🎯 High-concept tests** | The decisive properties. Few, named, falsifiable. Passing these *is* the definition of done |
| **Exit** | The mechanical checklist |

A **high-concept test** is not a unit test. It is a property that, if it fails, means the
layer is conceptually wrong rather than merely buggy. Each is written so that it can only
pass for the right reason.

---

## 2. The gate graph

```mermaid
graph TD
    G0["G0 · Repo health<br/>build is green"] --> G1["G1 · Crypto core<br/>+ agility registry"]
    G1 --> G2A["G2a · Wire encoding<br/>GossipMessage, DhtEntry"]
    G1 --> G2B["G2b · Consensus encoding<br/>Resource, Tx, Block, Vote"]
    G2B --> G3["G3 · HRM state<br/>single-node ledger"]
    G2A --> G5["G5 · Transport<br/>libp2p/QUIC + PQ handshake"]
    G3 --> G4["G4 · HuxVM execution"]
    G3 --> G6
    G4 --> G6["G6 · Q-BFT consensus"]
    G5 --> G6
    G6 --> G7["G7 · Devnet<br/>★ v1 EXIT"]
    G7 --> G8["G8 · Economy<br/>staking, fees, slashing"]
    G7 --> G9["G9 · Identity, DID, Visas"]
    G8 --> G10
    G9 --> G10["G10 · Intents & agent economy"]
    G10 --> G11["G11 · Connectors & evidence"]
    G8 --> G12["G12 · Governance & constitution"]

    classDef v1 fill:#1f6f43,stroke:#0d3b24,color:#fff
    classDef l0 fill:#1f6f43,stroke:#0d3b24,color:#fff,stroke-width:3px
    classDef north fill:#5b3fa8,stroke:#2f1f5c,color:#fff
    class G0,G1,G2A,G2B,G3,G4,G5,G6,G7 v1
    class G0,G1,G2A,G5 l0
    class G10,G11,G12 north
```

**Green = the v1 critical path; thick-bordered = Layer 0** (G0, G1, G2a, G5). Purple = the
founder's north star; not before G7.

### Critical path and parallelism

```
G0 → G1 → G2b → G3 → G4 → G6 → G7     (the binding sequence)
      └─→ G2a → G5 ──────────┘          (transport runs in parallel with G3/G4)
```

**Layer 0 is `G0 + G1 + G2a + G5`** — the thick-bordered nodes above
([ADR-0022](adr/0022-g2-split-wire-and-consensus-encoding.md)). G2 splits along the wire/state
line: G2a is the two types that go on the wire and gates G5; G2b is the consensus types and gates
G3. **One `Codec` across both** — the split is which types are encoded when, never two encoders.

- **G5 (transport) is the only meaningful parallel track before G7.** If there are two
  people, one takes G3→G4, the other takes G5.
- **G8 and G9 are parallel** after G7.
- Everything in G10–G12 is sequential and late. Attempting them earlier is the failure mode.

---

# Part I — The v1 critical path

## G0 · Repository health — 🟢 **CLOSED 2026-09-23**

> **The gate nobody wants to write and everybody needs.** Before this gate `cargo test` did
> not compile, which meant *none* of the authored tests protected anything.

**Unblocks:** everything. **Entry:** none.

### Work

| # | Item | Status |
|---|---|---|
| 1 | **ML-KEM backend selection.** `crates/hux-crypto/src/kem.rs` called `mlkem768::avx2::*` unconditionally — AVX2 is x86-64 only and does not exist on `aarch64` | ✅ Switched to libcrux's top-level *multiplexing* entry points, which detect CPU capability at runtime and fall back to portable. `Cargo.toml` now enables `simd256` on x86-64 and `simd128` (NEON) on aarch64, so both architectures get a fast backend. All backends are output-identical, so no test vector changed |
| 2 | **Four phantom modules.** `slh_dsa`, `lb_vrf`, `pq_ssle`, `zk_stark` were imported by tests but declared only in a comment | ✅ Created as `#[cfg(test)]` API-contract modules with `unimplemented!()` bodies, so the suites type-check against a fixed signature while **no unimplemented cryptography is reachable from the public API**. Their tests are `#[ignore]`d with gate labels — 81 as of `63ad3d5`, after three vacuously-gated size assertions were un-ignored. No test was deleted |
| 3 | `E0121` — placeholder `_` in a return type | ✅ `make_validator_set` now returns `Vec<(SslePublicKey, SsleSecretKey)>` |
| 4 | Split the 3,607-line crypto module into `tests/` | ✅ Done via the workspace migration — `lib.rs` is now 36 lines; suites live in `crates/*/tests/` |
| 5 | CI on both `x86_64` and `aarch64` | ✅ **Green on three** (`ubuntu-latest` x86_64, `ubuntu-24.04-arm` aarch64, `macos-latest` arm64), 115 · 0 · 81 each. The matrix was wired but *unable to run* — `ci.yml` fires only on `push: [master]` and `pull_request`, and the Layer-0 branch had no PR; [PR #9](https://github.com/ArunBabu98/huxplex/pull/9) fixed that |
| 11 | *(added 2026-09-23)* **G0-8 — the negative case.** A matrix that can only pass does not prove it catches anything | ✅ `scripts/check-arch-portability.sh` (nobody wrote a backend path) + `scripts/check-arch-negative.sh` (the build rejects one if they do — `E0433`, verified) |
| 6 | *(added)* the crate root declared modules privately, making the whole library dead code | ✅ Now `pub mod`, with `#![forbid(unsafe_code)]` enforcing Principle #8. Warnings went 24 → 0 |
| 7 | *(added)* `PeerId::from_ml_dsa_pk` used `std::io::Read::read`, whose short reads would silently zero-pad a peer identity | ✅ Now uses `XofReader::read`, which always fills the buffer. PeerId values unchanged (tests confirm) |
| 8 | *(added 2026-09-22)* **Workspace split** — single crate → `crates/hux-crypto`, `crates/hux-network` ([ADR-0005](adr/0005-build-strategy.md) amendment) | ✅ Done — 112 tests unchanged at the time of the move (115 today), layering gate added to CI though **not yet executed there** |
| 9 | *(added 2026-09-22)* **`PrivateKey` derives `Debug`** — prints 2,560 B of secret key to any log or panic message | ✅ Fixed — redacted `Debug`, `ZeroizeOnDrop`, constant-time `Eq`, private bytes behind `expose_secret()` |
| 10 | *(added 2026-09-22)* **Pin the C toolchain** — `aws-lc-rs` compiles C/asm, so `rust-toolchain.toml` no longer determines output bytes ([ADR-0019](adr/0019-transport-authentication.md) condition 3) | ⏸️ Deferred to **G5** — `aws-lc-rs` is not in the tree yet; the G0-T2 baseline is established without it |

### 🎯 High-concept tests

| ID | Property | Status |
|---|---|---|
| **G0-T1** | `cargo test --all-targets --all-features --locked` compiles and passes on x86-64 **and** aarch64 | 🟢 **green in CI** — **115 · 0 · 81** on `x86_64`, `aarch64` and `arm64`. Stronger than the bare criterion: the walkthroughs' derived values (HD purpose seeds, `PeerId`s, shared secrets) are **byte-identical** across all three, so the simd256/simd128/portable backends provably agree |
| **G0-T1 (negative)** | A deliberate architecture-specific call (`mlkem768::avx2::*`) must **fail** the aarch64 job | 🟢 **green** — `scripts/check-arch-negative.sh` injects it into a throwaway copy and asserts `error[E0433]`. Paired with a static guard, since one proves nobody wrote the call and the other proves the build would notice |
| **G0-T2** | `cargo build --release` produces bit-identical artifacts across two clean checkouts | 🟢 **Established** — `scripts/check-reproducible.sh`, in CI and in `verify-layer0.sh --full`. Recipe: pinned toolchain + `--locked` + `SOURCE_DATE_EPOCH` + `--remap-path-prefix` + a **canonical build path** ([ci-cd.md](10-development/ci-cd.md)) |
| **G0-T3** | Every `#[ignore]`d test names the gate that will un-ignore it | 🟢 All 81 carry `GATE: G1 / G6+ / G10` in the ignore reason |

**Ignored-test inventory:** `slh_dsa_128s_tests` 22 (G1) · `lb_vrf_tests` 17 (G6+) ·
`pq_ssle_tests` 16 (G6+) · `zk_stark_tests` 26 (G10).

**G0 is closed.** The only item still outstanding is G0-7, the C-toolchain pin, which is
deliberately deferred to G5 because `aws-lc-rs` is not in the tree yet. Record of what closed it:
[`18-implementation-plan/01-g0-repository-health.md`](18-implementation-plan/01-g0-repository-health.md)
and [`20-completion/01-outstanding-work.md`](20-completion/01-outstanding-work.md) Phase A.

> **What closing G0 buys.** From here nothing merges unless three architectures agree, the build
> is reproducible, the layering holds, no direct backend path was written, and a deliberate
> regression would be caught. That is the machinery every gate below depends on. **G1 may begin.**

> **Standing rule from this gate:** never call an architecture-specific backend path
> (`mlkem768::avx2::*`, `::neon::*`) directly. Always use the top-level dispatching entry
> point. Architecture portability is a decentralization property — a PQ chain whose crypto
> builds on only one ISA cannot have a diverse validator set.

---

## G1 · Crypto core and the agility registry — 🟢 **CLOSED 2026-10-08**

> The executive summary names crypto-agility as *"the top architectural priority, above any
> single algorithm choice."* Build the registry **before** the algorithms, or every later
> layer will hardcode an algorithm ID.

**Unblocks:** G2. **Entry:** G0.

### Work

1. **Versioned algorithm registry.** Every signed or hashed object carries an algorithm
   identifier; verification dispatches through the registry. No direct calls to a named
   scheme outside the registry.
   - ⚠️ **Decide the *role* dimension before writing the registry.** Resolution must be
     `(role, suite version) → primitive`, where role ∈ {transaction, quorum-cert, identity,
     governance}. Transaction authorization and quorum certification are different design
     problems (arXiv:2609.24689), and adding the dimension after every object type embeds an
     algorithm ID is a **state migration**, not a parameter change. This is the one item on
     the 2026 L0 review with a closing window — see
     [`brainstorming/01-layer0-technology-review-2026.md`](brainstorming/01-layer0-technology-review-2026.md) §2.1.
   - Re-run **R-A2** (ML-DSA-44 vs -65) **per role** on this gate's benchmarks, not globally.
2. **SLH-DSA-128s** — satisfy the FIPS 205 test module (PK 32 B, SK 64 B, sig 7,856 B). Per
   [ADR-0002](adr/0002-cryptographic-parameter-set.md) this is the long-lived
   identity/root-of-trust scheme; ML-DSA-44 stays the hot per-block signer.
   Implementation: **`fips205`** (pure Rust, no `unsafe`); RustCrypto **`slh-dsa`** as a CI
   differential oracle (decided 2026-09-22 — see
   [repository-structure](10-development/repository-structure.md) §*Dependency policy*).
3. **Byte-exact KAT fixtures** committed for ML-DSA-44, ML-KEM-768, SLH-DSA-128s, and the
   hash domains ([ADR-0010](adr/0010-hash-function-domains.md)).
4. Hybrid X25519 + ML-KEM-768 key agreement (needed by G5).
5. **Defer** `lb_vrf`, `pq_ssle`, `zk_stark` — v1 scope explicitly excludes them. Keep their
   tests `#[ignore]`d with `// GATE: G6+` / `// GATE: G10`.

### 🎯 High-concept tests

| ID | Property | Why it is decisive |
|---|---|---|
| **G1-T1** | **Algorithm rotation without state migration.** Register a second signature scheme, flip the registry default, and verify that objects signed under the *old* ID still verify while new objects use the new ID — with zero changes to any state structure | This is the entire crypto-agility thesis, reduced to one test. If it fails, Huxplex's central differentiator does not exist |
| **G1-T2** | **Cross-context replay must fail.** A signature valid under context `…:tx:v1` must fail verification under `…:block:prepare:v1`, and every ordered pair of the defined contexts must fail | Already partly tested 🟢. Domain separation is the property most likely to be silently broken by refactoring — pin it with an exhaustive pair sweep, not spot checks |
| **G1-T3** | **KAT byte-exactness.** Given fixed seeds, keys and signatures match committed fixtures byte-for-byte across both architectures | Guards against a backend swap (see G0-T1) silently changing outputs — which would fork the chain |
| **G1-T4** | **Unknown algorithm ID is rejected, never ignored.** An object bearing an unregistered ID fails closed with a distinct error | Fail-open on algorithm ID is how agility frameworks become downgrade attacks |
| **G1-T5** | **Hybrid handshake retains PQ security if the classical half is broken.** With X25519 output forced to a constant, derived session keys still differ per session | Proves the hybrid is genuinely hybrid rather than classical-with-decoration |
| **G1-T6** | **Role confusion is rejected.** A signature produced under the transaction role fails verification when presented as a quorum-certificate signature, and vice versa — for every ordered pair of roles | The role dimension is worthless if the verifier will accept any role's primitive. This is G1-T2's argument applied to the axis added in 2026 |

**Exit:** registry is the only path to a primitive; SLH-DSA test module un-ignored and green;
KATs committed; G1-T1 demonstrated in CI.

---

## G2 · Canonical encoding and the data model — **split into G2a / G2b** · G2a 🟢 **CLOSED 2026-10-08** · G2b 🟢 **CLOSED 2026-12-15**

> Two nodes that serialize the same object differently will fork. This gate is small,
> unglamorous, and load-bearing for everything after it.

> **Split 2026-09-30 by [ADR-0022](adr/0022-g2-split-wire-and-consensus-encoding.md).** G5 needs
> canonical encoding for the two types that go **on the wire**; it never touches `TxId`,
> nullifiers or BLAKE3. Splitting along the wire/state line lets G5 depend on a small, bounded
> prerequisite instead of the whole gate — and puts **G2a inside Layer 0**, which is what makes
> the Layer-0 definition achievable at all.
>
> | | Types | Tests | Entry | Unblocks |
> |---|---|---|---|---|
> | **G2a** wire | `GossipMessage`, `DhtEntry`, carrying the `(role, version)` descriptor | G2-T1, G2-T2, G2-T4 | G1 | **G5** |
> | **G2b** consensus | `Resource`, `Transaction`, `Block`, `Vote`; BLAKE3, `TxId`, witness exclusion | G2-T1, G2-T2, **G2-T3**, G2-T4 | G1 | G3 |
>
> **One `Codec` across both.** The split is *which types are encoded when*, never two encoders —
> two would be two dialects, which is the fork risk the gate exists to prevent.

**Unblocks:** G3 (via G2b), G5 (via G2a). **Entry:** G1.

### Work

Implement [`15-specifications/01-data-model-and-encoding.md`](15-specifications/01-data-model-and-encoding.md)
and [ADR-0011](adr/0011-canonical-serialization.md): canonical `Codec` (postcard), canonical
*decode* (reject non-canonical encodings), and the core types — `Resource`, `Transaction`,
`Block`, `Vote`, `GossipMessage`, `DhtEntry`.

### 🎯 High-concept tests

| ID | Property | Why it is decisive |
|---|---|---|
| **G2-T1** | **Round-trip and re-encode stability.** For every consensus type, `decode(encode(x)) == x` **and** `encode(decode(bytes)) == bytes` | The second half is the one that matters: it forbids two byte-strings decoding to the same value, which is the classic consensus-fork bug |
| **G2-T2** | **Non-canonical encodings are rejected at decode.** Hand-crafted alternate encodings of a valid object are refused | Without this, an attacker mints two valid `TxId`s for one transaction |
| **G2-T3** *(G2b only)* | **`TxId` excludes witnesses.** Mutating only the signature field leaves `TxId` unchanged | Prerequisite for post-finality signature pruning, which is load-bearing for PQ signature bloat (risk #2). `TxId` does not exist at G5, so this belongs to G2b |
| **G2-T4** | Differential fuzz: 10⁶ random byte-strings never panic and never decode into two distinct values | Decoders are the largest untrusted-input surface in the node |

**Exit:** all consensus types canonical; fuzz target in CI; G2-T3 proven.

---

## G3 · HRM state and the single-node ledger — 🟢 **CLOSED 2026-12-16**

**Unblocks:** G4, G6. **Entry:** **G2b** (the consensus-encoding half — [ADR-0022](adr/0022-g2-split-wire-and-consensus-encoding.md)).

### Work

Implement [`15-specifications/03-hrm-state-transition.md`](15-specifications/03-hrm-state-transition.md):
`CommitmentSet` + `NullifierSet` over a Jellyfish Merkle Tree with a `state_root`;
signature-logic transaction STF (the eUTXO subset — HuxVM program-logic may be stubbed);
RocksDB persistence; multi-dimensional `TxWeight`.

*As built* ([ADR-0024](adr/0024-g3-ledger-foundations.md)): a Jellyfish-shaped sparse Merkle set
in owned code per set, and redb behind a `StateStore` trait in place of RocksDB. Program logic is
stubbed closed (refused).

**Single shard only.** Stay forward-compatible with S-EUTXO; build nothing for it.

### 🎯 High-concept tests

| ID | Property | Why it is decisive |
|---|---|---|
| **G3-T1** | **No double-spend.** Consuming the same resource twice — in one block, across two blocks, and via two concurrent submissions — fails in all three cases | The nullifier set is the ledger's only real job. Test all three shapes; the intra-block case is the one implementations miss |
| **G3-T2** | **Determinism under permutation.** Applying a set of non-conflicting transactions in any order yields an identical `state_root` | Without this, G4's parallel execution and G6's consensus cannot agree. Property-test over random permutations |
| **G3-T3** | **Kind-balance is conserved.** No transaction creates or destroys value except through an explicitly authorized mint/burn resource | The economic invariant. Fuzz it adversarially, do not merely assert it |
| **G3-T4** | **Pruning preserves the root.** Drop all witness/signature data for finalized blocks; `state_root` is unchanged and the chain still validates from a snapshot | Proves the answer to risk #2 (PQ signature bloat) actually works, at the point where it is cheap to fix |
| **G3-T5** | **Crash consistency.** Kill the process at randomized points during commit; on restart the ledger is at a consistent height with no partial application | Storage engines fail here, and it is undiscoverable later |

**Exit:** ledger replays from genesis to a fixed root; all five tests green; snapshot restore
works.

---

## G4 · HuxVM execution

**Unblocks:** G6. **Entry:** G3.

> **Planned 2026-12-16, revised 2026-12-17:** [G4 plan](18-implementation-plan/07-g4-huxvm-execution.md),
> on [ADR-0025](adr/0025-g4-huxvm-foundations.md), accepted 2026-12-17. It changes this section in
> three ways.
>
> - **The engine.** It is an RV64IM interpreter we own, chosen by spike S0 over Wasm on wasmi
>   ([report](18-implementation-plan/07a-g4-vm-spike.md); the owner chose it 2026-12-17).
> - **The split.** It is replaced. HRM transactions declare their inputs, and programs see only
>   their own transaction, so blocks can be validated in parallel with sequential semantics and
>   no scheduler. **G4-T4 and G4-T5 return to G4** in that form, and TCHAO is not needed for v1.
> - **AI.** Inference never runs in consensus: the chain verifies evidence rather than
>   recomputing it.
>
> The text below is the pre-plan baseline.

### Work

Deterministic WASM ([ADR-0008](adr/0008-vm-engine.md)) with gas metering and typed host
functions; the TCHAO conflict-graph scheduler
([ADR-0009](adr/0009-parallel-execution.md)).

> **Open scope question from v1-scope §Open Questions:** whether HuxVM belongs in v1 at all,
> or whether signature-logic-only is the honest MVP. **Recommendation: split.** Ship
> **G4a** (gas-metered deterministic execution, sequential) inside v1; defer **G4b** (TCHAO
> parallel scheduling) to v1.x. Parallelism is a performance property, and v1's deliverable
> is *data*, not throughput.

### 🎯 High-concept tests

| ID | Property | Why it is decisive |
|---|---|---|
| **G4-T1** | **Bit-identical execution across platforms.** The same program and inputs produce identical output, gas, and `state_root` on x86-64 and aarch64 | Non-determinism in a VM is a consensus fork with a long fuse. Floats, NaN, memory growth, and iteration order are the usual culprits |
| **G4-T2** | **Gas is exhaustible and gas exhaustion is clean.** An infinite loop halts at the limit, charges the full limit, and leaves state untouched | The only defence against a hostile program halting the chain |
| **G4-T3** | **No ambient authority.** A program cannot read the clock, the filesystem, the network, or entropy except through a typed host function; attempts fail deterministically | This is the substrate-level enforcement principle from the founder's notes, applied to code rather than agents |
| **G4-T4** *(G4b)* | **Parallel ≡ sequential.** For random transaction batches, TCHAO's parallel result equals the sequential result, and conflicting transactions are never co-scheduled | The correctness condition for the entire parallel-execution claim |
| **G4-T5** *(G4b)* | Measured speedup is reported, and **≥ 1.0×** on a realistic mixed workload | Guards against shipping a scheduler that is a net loss — and produces a v1 research metric |

**Exit:** G4a tests green; deterministic across architectures; gas schedule documented.

---

## G5 · Transport and the P2P layer — 🟢 **CLOSED 2026-10-08**

> Runs **in parallel** with G3/G4. Today `crates/hux-network/` defines message *types* only — there
> is no swarm, no transport, no peer state machine.

**Unblocks:** G6. **Entry:** **G2a** (not the whole of G2 — [ADR-0022](adr/0022-g2-split-wire-and-consensus-encoding.md)).

### Work

Implement [`15-specifications/05-network-wire-protocol.md`](15-specifications/05-network-wire-protocol.md)
and [ADR-0012](adr/0012-network-transport.md): libp2p/QUIC transport; hybrid
X25519 + ML-KEM-768 handshake with ML-DSA-44 authentication; GossipSub with the existing
signed envelopes; Kademlia DHT with signed entries; peer scoring and rate limits.

**🔬 Entry spike — ✅ CLOSED 2026-09-23.** *Does `libp2p-quic` accept a custom rustls
configuration carrying an ML-DSA-44 certificate and a custom cert verifier — or must quinn be
driven directly, or `libp2p-tls` forked?*

**Answer: quinn is driven directly behind libp2p's `Transport` trait** (outcome 3). `libp2p-quic`
keeps its TLS configs in private fields with no setter; the `libp2p-tls` fork route is closed too,
because `make_*_config` take a `libp2p_identity::Keypair` and `KeyType` has **no ML-DSA variant**,
so the fork cascades into `libp2p-identity`. The certificate-extension fallback was **not**
needed, and the exporter-binding phase stays correctly excluded. Full finding:
[`18-implementation-plan/03-g5-transport.md`](18-implementation-plan/03-g5-transport.md).

Two decisions came out of it, both now recorded:

- **[ADR-0021](adr/0021-peer-identity-across-libp2p.md)** — libp2p types the swarm on its own
  `PeerId`, which cannot hold an ML-DSA key. Resolved *without* amending ADR-0012 rule 5: the
  libp2p `PeerId` is an identity-coded multihash wrapping Huxplex's, i.e. **one identity in two
  encodings**, no fork, no binding to prove.
- **[ADR-0019 amendment](adr/0019-transport-authentication.md)** — the ADR's load-bearing
  assumption is confirmed at the source (`rustls` 0.23.45 defines `ML_DSA_44 => 0x0904`), and
  owning the rustls config makes ALPN, mutual auth, 0-RTT-off and the **G5-T6** amplification
  margin directly expressible rather than coaxed out of a config built for another purpose.

Then implement [ADR-0019](adr/0019-transport-authentication.md):

- **Native ML-DSA-44 TLS certificates**, mutual auth, self-signed, verifier checks the
  self-signature then `SHAKE-256(spki)[..32] == expected PeerId`. No CA, no trust store, no
  revocation.
- **`KeyPurpose::Transport`** (`m/44'/931931'/4'/0'/{i}'`) 🟢 — never the consensus hot key.
- **ALPN `huxplex/{network}/1`** — network separation enforced by QUIC before Huxplex code runs.
- **1-RTT resumption on, 0-RTT early data off.**
- **Pad the client Initial** so the responder's ≈7,970 B first flight stays inside RFC 9000
  §8.1's 3× budget.
- Pin `rustls` to an exact version (≥ 0.23.44, `aws-lc-rs` provider) and add it to `deny.toml`
  review — it is a deliberate principle-8 exception.

Plus, from the 2026 L0 review:

- **Treat block propagation as a separate path from gossip**: GossipSub for
  mempool/intents/control, erasure-coded broadcast for blocks and DAG batches (wire spec §5.1
  guardrail; full ADR at G6). MVP may gossip blocks; the spec must not assume it forever.

### 🎯 High-concept tests

| ID | Property | Why it is decisive |
|---|---|---|
| **G5-T1** | **Authenticated handshake, no downgrade.** A peer offering only classical key agreement is rejected; a MITM substituting its own ML-DSA certificate fails the `PeerId` check; a peer presenting no client certificate never reaches an application stream; a cross-network ALPN is refused by QUIC | The PQ transport claim, tested at the only place it can be falsified. Mutual auth and ALPN separation are part of the claim, not extras |
| **G5-T2** | **`PeerId` is bound to the key.** `PeerId = SHAKE-256(pk)[..32]`; a peer cannot present a `PeerId` it does not hold the key for | Sybil resistance starts here 🟢 (already type-level tested) |
| **G5-T3** | **Gossip amplification is bounded.** Under a flood of malformed and unsigned messages, per-peer bandwidth stays bounded and the offender is scored down and disconnected | ML-DSA's 2,420-byte signatures make gossip amplification an unusually cheap DoS on this chain specifically |
| **G5-T4** | **Message propagation under partition.** With 20% packet loss and a healed partition, all honest nodes converge on the same message set | The property consensus will silently assume |
| **G5-T5** | **Signed DHT entries reject forgery and replay.** A record signed for one key cannot be republished under another, nor replayed after expiry | 🟢 struct-level tests exist; extend to the live DHT |
| **G5-T6** | **The handshake respects QUIC's amplification limit.** An unvalidated client address never receives more than 3× the bytes it sent, measured on the wire — asserted as a property of the *responder's first flight*, and re-asserted whenever the suite changes | ≈7,970 B against a ≈8,100 B budget is a **thin margin by design** (ADR-0019 §6). It will be broken silently by a larger parameter set, a second certificate, or an SLH-DSA proof (7,856 B alone). Only a test keeps it honest |
| **G5-T7** | **Transport signatures and protocol signatures cannot be confused.** A TLS `CertificateVerify` signature must not verify as any Huxplex protocol signature, and no `huxplex-…:v1` signature may be accepted by the TLS layer — for every context in the registry | Two ML-DSA keys from one hierarchy now sign under two different disciplines (TLS's context and ours). FIPS 204 separates them structurally; ADR-0019 §4 requires proving it rather than assuming it |

**Exit:** 5 nodes discover each other, gossip, and sustain a signed session over QUIC; abuse
tests green.

---

## G6 · Q-BFT consensus

**Unblocks:** G7. **Entry:** G3, G4a, G5. *(This is the join point — the plan's riskiest
gate.)*

### Work

Implement [`15-specifications/04-consensus-spec.md`](15-specifications/04-consensus-spec.md):
three-phase commit with quorum certificates over the block-phase contexts; DAG mempool
([ADR-0004](adr/0004-consensus-selection.md)); anti-double-sign signer guard;
slashing conditions; **round-robin leader** — LB-VRF and PQ-SSLE are explicitly deferred.

### 🎯 High-concept tests

| ID | Property | Why it is decisive |
|---|---|---|
| **G6-T1** | **Safety under f Byzantine nodes.** With n = 3f+1 and f nodes running an equivocating build, no two honest nodes ever commit conflicting blocks at the same height | The one property a consensus protocol cannot trade away. Run adversarial nodes, not simulated faults |
| **G6-T2** | **Liveness after partition heals.** Under a partition preventing quorum, the chain halts without forking; on heal it resumes from the last committed height | Correct BFT behaviour is *stop*, not *guess*. Verifies the chain prefers safety |
| **G6-T3** | **The signer guard is unconditional.** A validator process cannot be induced to sign two different blocks at the same height/round — including across a restart with a warm mempool | Double-signing is the slashable event; the guard must survive crash-restart, which is when it usually doesn't |
| **G6-T4** | **Every consensus message is context-bound.** A `Prepare` vote replayed as a `Commit`, or replayed into a different height/epoch, is rejected | Connects G1-T2 to the live protocol — the actual payoff of domain separation |
| **G6-T5** | **PQ signature overhead is measured and reported.** Bytes-per-block and verify-time attributable to ML-DSA are exported as metrics | v1's deliverable is *data*. This is the headline number the research report is built on |

**Exit:** 4-node cluster survives an adversarial soak; safety and liveness tests green;
metrics exported.

---

## G7 · Devnet — ★ the v1 exit gate

**Unblocks:** G8, G9. **Entry:** G6.

This gate **is** [`15-specifications/06-v1-scope.md`](15-specifications/06-v1-scope.md).
Do not restate it — satisfy it.

### 🎯 High-concept tests

| ID | Property | Why it is decisive |
|---|---|---|
| **G7-T1** | **24-hour soak.** 3–5 nodes produce and finalize blocks for ≥ 24 h with zero safety faults and no unbounded memory or state growth | The v1 exit criterion, verbatim |
| **G7-T2** | **A new node syncs from genesis** to the current head and reaches an identical `state_root` | Proves the chain is a *protocol* others can join, not one process's memory |
| **G7-T3** | **Restart-from-snapshot equivalence.** A node restored from a pruned snapshot produces the same roots as one replaying full history | Ties together G3-T4 pruning and G7-T2 sync — the combination is where bugs hide |
| **G7-T4** | **The research report is publishable.** PQ signature overhead, block time, state growth, and execution speedup are exported, plotted, and written up | *"The chain is a dataset generator."* If no report can be written, v1 produced nothing |
| **G7-T5** | **Zero agent-economy code on the consensus-critical path.** A dependency audit shows no `identity`, `visa`, `agent`, `intent`, or `connector` crate is reachable from consensus or execution | The structural defence against scope collapse. Automate it as a CI check, not a promise |

**Exit:** all of §2 of the v1 scope contract checked; report published; **G7-T5 enforced in
CI from this point forward.**

---

# Part II — After v1

> Nothing below may start before G7 passes. The founder's notes describe almost entirely
> this territory; they are the north star, **not** the build order.

## G8 · Economy — staking, fees, slashing

**Unblocks:** G10, G12. **Entry:** G7. Parallel with G9.

| ID | 🎯 High-concept test |
|---|---|
| **G8-T1** | **Slashing is provable and bounded.** Every slash is triggered by a self-contained cryptographic proof any node can verify independently, and no reachable sequence slashes an honest validator |
| **G8-T2** | **Fee market resists spam without pricing out honest users.** Under sustained spam, fees rise, the attack becomes uneconomic, and honest transactions still land within a bounded delay |
| **G8-T3** | **Conservation under adversarial load.** Total supply changes only via authorized mint/burn; fuzz the fee, stake, reward and slash paths together |
| **G8-T4** | **SNTNC cannot influence consensus.** Static and dynamic analysis proves no merit value reaches leader selection, vote weight, or ordering ([ADR-0007](adr/0007-sentience-framing.md)) |

## G9 · Identity, DID, and Work Visas — L3

**Entry:** G7. Parallel with G8. Implements [ADR-0013](adr/0013-did-huxplex-method.md).

**Adopt the 14-field visa schema** from the founder's notes
([`brainstorming/`](brainstorming/00-arun-babu-founding-notes.md) §Step 4) rather than the
4-field sketch in [`ai-agent-framework.md`](04-ai-economy/ai-agent-framework.md) — in
particular the deny-by-default negative capabilities (`subscription: No`,
`recurring_payment: NO`, `transfer_to_another_person: NO`).

| ID | 🎯 High-concept test |
|---|---|
| **G9-T1** | **The policy wins.** For randomly generated (visa, action) pairs, *every* action outside the visa is rejected — including ones the agent asserts are beneficial. This is the founder's ₹1,25,000 case as a property test, and it is the project's defining invariant |
| **G9-T2** | **Scope attenuation is monotonic.** Every delegation hop narrows authority; no chain of delegations, of any depth, yields a capability the root issuer did not hold. Fuzz over random delegation DAGs including cycles |
| **G9-T3** | **Revocation is sub-epoch and total.** After revocation, no in-flight action under that visa can settle — including one already in the mempool |
| **G9-T4** | **Enforcement is substrate-level, not advisory.** With a deliberately malicious agent client that ignores all constraints locally, zero out-of-scope actions reach finalized state |
| **G9-T5** | **Expiry is enforced against consensus time**, not wall-clock, and cannot be extended by the holder |
| **G9-T6** | **No raw biometrics on-chain.** Any personhood proof reveals nothing beyond a boolean and a nullifier (risk #8) |

> **G9-T1 and G9-T4 together are the whole thesis of Huxplex.** If they cannot be made to
> pass, the project's central claim is false and that is worth knowing early.

## G10 · Intents and the agent economy — L4

**Entry:** G8, G9. **Blocked by an ADR:** the two intent models must be reconciled first —
the blueprint's *unbalanced partial transaction* versus the notes' *objective + constraints
+ execution policy*. See [`brainstorming/README.md`](brainstorming/README.md) §3.1.

| ID | 🎯 High-concept test |
|---|---|
| **G10-T1** | **Hard constraints are inviolable; soft preferences are free.** Over random candidate sets, no solution violating a hard constraint is ever accepted, and among valid solutions the agent may optimize freely |
| **G10-T2** | **Intent lowering is faithful.** A user-facing intent lowers to a settlement transaction whose effects are within the declared constraints — verified by re-deriving constraints from the transaction |
| **G10-T3** | **Solvers cannot extract beyond their declared fee.** Adversarial solvers over random intents never capture surplus outside the fee, and front-running a pre-committed intent fails |
| **G10-T4** | **Long-running intents remediate correctly.** On constraint breach after settlement (the delayed-delivery case), the agent executes only the remediation its authorization permits |
| **G10-T5** | **Unverifiable work is never claimed as proven.** Tasks outside the verifiable class settle via escrow/dispute and are labelled as such — no zk claim is attached to subjective work |

## G11 · Connectors and the evidence model

**Entry:** G10. **Specified:** [`15-specifications/07-connector-protocol.md`](15-specifications/07-connector-protocol.md)
(HCP/1) — sessions, authorization envelopes, evidence classes, event streams, profiles, and the
full conformance suite G11-T1…T14. Two ADRs should still be extracted from it (the
build-on-MCP decision; the evidence-class model) to record *why this and not that*.

> **Classify this gate correctly.** Connectors are **not** bridges. A bridge is a custody
> and authority boundary — it holds value and its signature mints value, so compromise is
> unbounded theft. A connector holds nothing, cannot create authority (the visa is evaluated
> at L3 *before* the connector is invoked), and its worst case is *lying about an external
> fact* within an already-bounded envelope. It is an **oracle boundary**, and against the
> realistic alternative — an agent holding the user's card with unbounded API access — it is
> a security *improvement*.
>
> The genuine risks here are **liability, scope and maintenance**, not theft:
> who is merchant-of-record and who carries fraud liability; the notes' connector list
> (commerce → payment → shipping → robots → drones → government) is a wish list, not a
> roadmap; and every external API rots, which is the recurring cost that kills adapter
> layers. **One exception takes bridge-grade caution:** a connector that custodies on-chain
> value (stablecoin settlement) is custody-shaped and must be gated as a bridge.
>
> Discipline for this gate: **one connector category, done completely**, before a second is
> started.

| ID | 🎯 High-concept test |
|---|---|
| **G11-T1** | **Evidence is required, not optional.** No external action can be marked fulfilled on the strength of an agent's *claim*; a signed connector attestation is structurally required |
| **G11-T2** | **A compromised connector has bounded blast radius.** A fully malicious connector cannot exceed the visa limits of the intents routed through it, cannot forge another connector's attestations, and cannot affect unrelated state |
| **G11-T3** | **Evidence semantics are explicit.** A receipt hash proves *integrity*, not *authorization* or *completeness*, and the schema forces each claim to be labelled — the confusion identified in the 2026 evidence-model literature ([`17-landscape-2026.md`](17-landscape-2026.md) §5) |
| **G11-T4** | **Payment authority is separable from commerce authority.** Neither connector can perform the other's action, and Huxplex never holds the user's external credentials |
| **G11-T5** | **External failure is recoverable.** Connector timeouts, duplicate deliveries and out-of-order callbacks leave Huxplex state consistent — idempotency keyed on intent + nonce |

> The full suite is **G11-T1…T14** in
> [`15-specifications/07-connector-protocol.md`](15-specifications/07-connector-protocol.md) §16.
> The two decisive additions: **G11-T6** (a colluding agent *and* connector still cannot exceed
> the visa — the test for "must not override bounded authority") and **G11-T7** (a session
> survives node restart, agent-process death and connector disconnection — the test for "must
> stay open for the complete lifecycle").

## G12 · Governance and the constitutional layer

**Entry:** G8.

| ID | 🎯 High-concept test |
|---|---|
| **G12-T1** | **Constitutional invariants are unamendable.** No sequence of validly-passed proposals, of any length, can alter a constitutional invariant or the veto mechanism itself. Model-check it |
| **G12-T2** | **The human veto provably halts.** A SVRGN veto stops any non-constitutional proposal, including one already mid-execution |
| **G12-T3** | **Machine voting power is bounded.** Under simulated 100× agent population growth, agent-controlled voting power stays under the constitutional cap |
| **G12-T4** | **Upgrades are safe under partial adoption.** A protocol upgrade adopted by a bare majority either activates cleanly or does not activate — it never forks state |

---

## 3. Sequencing summary

| Gate | Depends on | Track | Phase |
|---|---|---|---|
| G0 Repo health | — | critical | now |
| G1 Crypto + agility | G0 | critical | 0 |
| G2 Encoding | G1 | critical | 0 |
| G3 HRM ledger | G2 | critical | 0–1 |
| G4a Execution | G3 | critical | 1 |
| G5 Transport | G2 | **parallel** | 0–1 |
| G6 Q-BFT | G3, G4a, G5 | critical | 1 |
| **G7 Devnet ★ v1** | G6 | critical | 1 |
| G8 Economy | G7 | parallel | 1–2 |
| G9 Identity + Visas | G7 | parallel | 2 |
| G4b TCHAO | G4a | deferred | 1.x |
| G10 Intents/agents | G8, G9 | north star | 3 |
| G11 Connectors | G10 | north star | 3–4 |
| G12 Governance | G8 | north star | 2–3 |

## 4. Standing rules

1. **A gate is done when its high-concept tests pass in CI.** Not when the code is written,
   not when it works locally.
2. **G7-T5 is permanent.** Once v1 ships, the CI check forbidding agent-economy code on the
   consensus path stays forever. Moving something onto that path requires an RFC.
3. **Adding to a gate requires an RFC**, exactly as
   [`06-v1-scope.md §5`](15-specifications/06-v1-scope.md) requires.
4. **Every deferred test carries its gate.** `// GATE: Gn` — the ignored-test inventory is
   the real backlog.
5. **Write the ADR before the code** for G10, G11 and G12. All three are blocked on
   decisions that have not been made.
6. **If a high-concept test cannot be made to pass, that is a finding, not a failure.**
   G9-T1 and G9-T4 in particular are falsification tests for the project's core claim.
   Report them honestly.

---

### Open Questions

- **G4 split:** is signature-logic-only genuinely enough for v1, deferring all of HuxVM to
  v1.x? This plan recommends shipping G4a and deferring G4b, but the stronger position —
  defer all of G4 — would shorten the critical path to G0→G1→G2→G3→G6→G7.
- **G6 is the join point** for three upstream gates and is the plan's schedule risk. Is
  there a useful intermediate milestone — for example, single-validator block production
  after G3 — that de-risks it by exercising the block pipeline before consensus lands?
- **G11's blast radius:** can a connector ever be permissionless, or must the connector set
  be governance-gated indefinitely? The bridge precedent argues for permanently gated.
- **Who verifies G9-T2** (scope attenuation over arbitrary delegation DAGs)? This may need
  a model checker rather than property tests.
- Should G0 also establish a **reproducible-build attestation** in CI, given the mission's
  neutrality criterion, or is that Phase 2 work?
