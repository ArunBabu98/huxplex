# 06 — v1 Scope Contract ("Definition of Done")

> Normative for *scope*, not bytes. This is the frozen contract for what **v1** is — and, just as
> importantly, what it is **not**. Its single job is to make scope creep (risk #1, "scope
> collapse") cost something: if work isn't in the "In" list, it is out of v1 by definition, and
> moving it in requires editing this file via RFC. Aligned with the readme's v1 and
> [09-roadmap/phase1-testnet](../09-roadmap/phase1-testnet.md).

## 1. The one-sentence definition

> **v1 is a 3–5 node devnet that produces blocks under Q-BFT, signing every block and vote with
> ML-DSA-44 over domain-separated contexts, executing transactions against a single-shard HRM
> ledger with post-finality signature pruning, and exporting research metrics — with ZERO
> AI-economy or "sentience" features on the consensus-critical path.**

This restates the executive summary's "what good looks like in 12 months." Everything below
elaborates it into a checklist.

## 2. In scope for v1 (the Definition of Done)

A v1 release is "done" when **all** of these are true and tested:

> **Progress against this list, re-audited 2026-12-29: 13 of 21 boxes**, each green in CI on the
> three-architecture matrix: the cryptography and encoding section in full, the transport, the
> four ledger boxes (G3, run [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402)), and two consensus boxes, the three-phase
> commit and the round-robin leader (G6, run [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398)). Two
> consensus boxes are half-met; the devnet, economy and operability are unbuilt. (The
> 2026-09-23 audit counted 3, the three primitives; the 2026-12-15 audit 7; the 2026-12-18
> audit 11.)
> Evidence: [`../20-completion/`](../20-completion/).
>
> **G4 adds no box, and changes two.** The ledger section allowed program logic to be stubbed,
> and G3 stubbed it closed. G4 builds it instead: HuxVM program logic, its gas in `TxWeight`,
> and parallel validation, green on the matrix (run [50278994305](https://github.com/ArunBabu98/huxplex/actions/runs/50278994305), PR [#31](https://github.com/ArunBabu98/huxplex/pull/31);
> [ADR-0025](../adr/0025-g4-huxvm-foundations.md), [08 — HuxVM](08-huxvm.md)). The two boxes
> below say so. G4 also measures the parallel-execution speedup the metrics box and exit
> criterion 3 need (G4-T5), but exporting metrics is G7's, so that box stays open.
>
> **G6 builds consensus** (Tendermint over the frozen phases, [ADR-0026](../adr/0026-g6-consensus-foundations.md),
> [04 — Consensus](04-consensus-spec.md)), closed in CI 2026-12-29 (run [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398),
> PR [#34](https://github.com/ArunBabu98/huxplex/pull/34)). It ticks two boxes: the three-phase commit and the round-robin leader. It half-meets two more and
> says so below: the signer guard and slashing (the guard and double-sign evidence are built; no
> stake moves; invalid proposals are recorded locally, not as evidence), and key custody (the signer, its guard
> and vote-key epochs are built; the signer is in-process). It meters the PQ signature overhead
> and block time and renders them as OpenMetrics text (G6-T5), but serving them is G7's, so the
> metrics box stays open. Four validators finalize blocks on real QUIC in-process; a devnet of
> separate processes is G7's.
>
> The count is of boxes, not effort. The eight left are the devnet, the economy, operability
> and the two half-met consensus boxes; the devnet's 24-hour soak and the research report alone
> are large, so 13 of 21 overstates how far through v1 the work is.

### Cryptography & encoding (mostly 🟢 today)
- [x] ML-DSA-44 sign/verify with context strings (exists)
- [x] ML-KEM-768 + HKDF session derivation (exists)
- [x] BIP32 → ML-DSA seed derivation (exists)
- [x] Byte-exact KAT fixtures committed (crypto spec §7 task R-CRYPTO-KAT): G1 · C10, CI 2026-10-08
- [x] Canonical `Codec` (postcard) + canonical-decode for all consensus types
      ([ADR-0011](../adr/0011-canonical-serialization.md)): G2a 2026-10-08, G2b 2026-12-15, every
      decoder fuzzed
- [x] Hash domains wired per [ADR-0010](../adr/0010-hash-function-domains.md): SHAKE-256 (G1),
      BLAKE3-256 in `derive_key` mode per role (G2b · E1)

### Ledger & execution
- [x] HRM single-shard state: CommitmentSet + NullifierSet with JMT `state_root`
      ([03](03-hrm-state-transition.md)): G3, CI run [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402). Both sets are sparse Merkle sets of the
      Jellyfish shape, owned code rather than the `jmt` crate
      ([ADR-0024](../adr/0024-g3-ledger-foundations.md) §3), on redb (§2). G3-T1, T2, T5
- [x] Transaction STF with signature-logic (eUTXO subset); HuxVM program-logic MAY be stubbed:
      G3, ten ordered checks ([03 §2](03-hrm-state-transition.md)), with program logic stubbed
      **closed** (G3 plan D9). G3-T1, T3. **Program logic is built at G4**, not stubbed:
      programs are code resources run by HuxVM, an RV64IM interpreter of our own
      ([03 §3.2](03-hrm-state-transition.md), [08](08-huxvm.md)); the STF has thirteen ordered
      checks. G4-T1, T2, T3
- [x] Post-finality signature pruning (witnesses excluded from `TxId`): witness exclusion proven
      (G2-T3, G2b); pruning and snapshot restore built at G3 (plan D12–D13), the finalized height
      supplied by the caller until G6. G3-T4
- [x] Multi-dimensional `TxWeight` accounting: G3, all five dimensions computed, declared weight
      required to equal it, per-transaction and per-block limits (plan D10). `wasm_gas` is
      program gas from G4, held equal to what the programs consume (G4 D8); `causal_complexity`
      is 0 because transactions carry no causal stamp

### Consensus & networking
- [x] Q-BFT three-phase commit with QCs over the block-phase contexts ([04](04-consensus-spec.md)):
      **built at G6**, Tendermint over the frozen `PrePrepare`, `Prepare` and `Commit` phases, a
      `Commit` QC per decision carried by the next block (G6-T1, T2, T4); G6, CI 2026-12-29
      (run [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398))
- [ ] Anti-double-sign signer guard + slashing for double-sign and causal regression: **half-met
      at G6**. The guard is built and unconditional across a crash (`hux-signer`, G6-T3), and
      double-sign evidence is detected, verified, gossiped and persisted. No stake moves (v1 has
      no staking), and a causal regression is an invalid proposal, refused by every honest
      validator and recorded locally, which no other node can check without the parent state
      ([04 §10](04-consensus-spec.md)). **G7 · S2 (2026-12-29):** the stamp is exact, so a causal
      regression is now evidence, `Evidence::CausalRegression`, checkable from two headers and
      the validator set. **G7 · S4 (2026-12-29):** both kinds of evidence are slashed: a node
      turns evidence it keeps into a transaction that burns the offender's genesis bond, once
      (G7-E2 live from G6's two-faced validator, G7-E3 from headers alone). Built; the box closes
      with G7 in CI
- [x] Round-robin / classical-randomness leader (LB-VRF deferred): **built at G6**,
      `leader(h, r) = validators[(h + r) mod n]`; G6, CI 2026-12-29
- [x] libp2p/QUIC transport + PQ-hybrid handshake + signed gossip/DHT
      ([05](05-network-wire-protocol.md)): G5, CI 2026-10-08
- [ ] 3–5 nodes produce and finalize blocks on a local devnet: four validators finalize blocks
      with transactions on real QUIC in one process (G6, `hux-node/tests/cluster.rs`, the soak);
      a devnet of separate processes is G7's

### Economy (minimal, on-chain but simple)
- [ ] Basic staking with HUX; slashing wired to the conditions above: **built at G7 · S4**
      (2026-12-29), closing with G7. Each validator bonded at genesis with HUX under the stake
      logic, one bond each, unspendable by its owner; evidence of either condition burns it
      whole, in a transaction carrying the evidence (`LogicProof` kind 4). Votes are not
      stake-weighted and nothing unbonds in v1 ([03 §3.3, §5](03-hrm-state-transition.md))
- [ ] Burn-based fee accounting (the $PLEX/HUX burn research instrument): **built at G7 · S3**
      (2026-12-29), closing with G7. A fee of `gas_price ×` fee-model's scalar weight, paid by a
      HUX imbalance and burned whole; every other label conserved; each block's burn metered
      (`hux_burned_total`). G7-E1 holds it ([03 §2.1](03-hrm-state-transition.md) check 9)
- [ ] Soulbound merit (SNTNC) accrual MAY exist **only** as an off-critical-path, opt-in record
      ([ADR-0007](../adr/0007-sentience-framing.md)) — it MUST NOT affect consensus

### Operability & research output
- [ ] Validator key custody per [ADR-0014](../adr/0014-validator-key-management.md): **half-met
      at G6** for the `QuorumCert` key: vote keys in height-scheduled epochs authorized by one
      offline registration, derived per chain, held only by the signer, capped at 50,000
      signatures and deleted when their epoch passes ([04 §2, §8](04-consensus-spec.md)). The
      signer runs in the node's process; a remote signer is later
- [ ] Metrics export: PQ signature overhead, block time, parallel-execution speedup, state growth.
      The speedup is measured by G4-T5 and printed in CI on every architecture; the PQ signature
      overhead and block time are metered per height by G6 and rendered as OpenMetrics text
      (G6-T5); serving them is G7's
- [ ] Basic governance parameter voting (param changes only): **built at G7 · S5** in the ledger
      and the node: the gas price, `min_bond` and the per-block limits live in state, changed by
      a quorum of validators' `Transaction` keys, in force from the next block
      ([03 §3.4](03-hrm-state-transition.md)). Ticked when G7 closes in CI

## 3. Explicitly OUT of scope for v1

These are real project goals but are **forbidden in v1** to protect the schedule and the
consensus-critical path:

- ❌ The AI agent economy: intents/solvers marketplace, Work Visa enforcement, agent reputation
  markets (identity/credential *types* may exist; the *economy* does not)
- ❌ "Proof of Sentience" / novelty scoring as anything consensus-affecting
- ❌ zk-STARK task proofs / ZK proof-of-personhood
- ❌ Multi-shard / cross-shard atomicity (single shard only; stay forward-compatible)
- ❌ Cross-chain bridges (risk #9 — deferred indefinitely)
- ❌ Biometric DIDs / human personhood registration
- ❌ Hive-Mind governance lifecycle beyond parameter voting; biological veto wiring beyond a
  treasury cap stub
- ❌ Public testnet/mainnet launch, token sale, or any production use
- ❌ LB-VRF / PQ-SSLE leader election (classical fallback is fine for v1)
- ❌ Dynamic economic auto-balancing, AI governors, yield curves

## 4. Exit criteria (how we know v1 is done)

1. A 3–5 node devnet runs for ≥ 24h producing and finalizing blocks without a safety fault.
2. All §2 checkboxes are checked, each backed by tests in CI.
3. A short **research report** is published from the exported metrics (PQ overhead, throughput,
   parallel speedup) — v1's actual deliverable is *data*, per the readme's "the chain is a dataset
   generator." The parallel speedup is G4-T5's measurement (ADR-0025 §1): on a block at the
   weight limits, 1.53–1.57× on the reference machine, and in CI 1.07–1.24× on `x86_64`,
   1.54–1.58× on `aarch64` Linux and 1.29–1.64× on macOS. Parallel validation is in v1, so no RFC was needed.
4. A security self-review of the consensus + crypto path is complete (external audit is a
   *mainnet* gate, not a v1 gate).

## 5. Changing this contract
Adding anything to §2 or removing anything from §3 is a scope change: it REQUIRES an
[RFC](../rfc/) and an update to this file and the [roadmap](../09-roadmap/). "While we're here"
additions are exactly the failure mode this document exists to prevent.

---

### Open Questions
- Is even *basic staking + slashing* too much for a first devnet milestone, or the right minimum
  to study the economic questions? (Could split into v1a "chain" / v1b "economy".)
- ~~Should HuxVM program-logic be in v1 at all, or is signature-logic-only the honest MVP (with
  HuxVM as v1.x)?~~ **Answered by [ADR-0025](../adr/0025-g4-huxvm-foundations.md) §1
  (2026-12-17): in v1**, with parallel validation, which exit criterion 3 needs. It was already
  permitted by §2 ("MAY be stubbed"), so the scope did not change.
- What exact metrics constitute a publishable v1 research report (defines "done" criterion #3)?
