# ADR-0009: Block-STM optimistic parallelism, HAOT as a hint

- Status: Accepted; amended by [ADR-0025](0025-g4-huxvm-foundations.md) (2026-12-17): not needed for HRM v1
- Date: 2026-06-19
- Deciders: Founding architect, execution

## Context

PQ verification + execution are CPU-heavy (ML-DSA verify ~38× Ed25519). HRM resources are
naturally independent, so parallel execution can recover throughput. The vision proposes TCHAO:
predict access sets via a Historical Access Object Table (HAOT), build a conflict graph, color it
into parallel groups. The risk: prediction misses cause incorrect "parallel" execution.

## Options

- **A — Pessimistic / declared access sets (Solana/Sui-style).** Transactions declare touched
  resources; scheduler trusts declarations. Simple, sound. *Cons*: less flexible; declaration
  burden; violators must be rejected.
- **B — Optimistic STM (Aptos Block-STM).** Execute in parallel speculatively, detect read/write
  conflicts, re-execute conflicting txs. No declarations. *Cons*: more complex.
- **C — HAOT prediction + fallback (the vision).** Predict access sets, validate, re-run on miss.
  Correctness depends on getting the fallback right.

## Decision

**Block-STM optimistic parallelism (B) as the production engine**, with **HAOT (C) used only as a
scheduling *hint*** to reduce re-execution — never as a correctness dependency. **Start serial**
in the MVP (correctness first), then parallelize.

Reasoning: Block-STM is proven (Aptos), needs no perfect prediction, and fits HRM's disjoint-
resource model exactly. Using HAOT as an optimization (not a correctness requirement) keeps the
vision's insight (historical access patterns reduce conflicts) without betting correctness on
prediction accuracy. The deterministic merge is the crux and must be order-independent + tested.

## Consequences

- ➕ Correctness independent of prediction accuracy; throughput recovers PQ overhead across cores.
- ➕ HAOT still adds value (fewer re-executions) without risk.
- ➖ Block-STM is non-trivial; the deterministic merge must be proven order-independent
  (differential + property tested — T27 adjacency).
- ➖ Serial MVP leaves throughput on the table early (acceptable; correctness first).
- Follow-on: benchmark Block-STM vs declared-access under HRM + PQ load (R-B2).

## Amendment — 2026-12-17: not needed for HRM v1 (ADR-0025)

[ADR-0025](0025-g4-huxvm-foundations.md) §1 validates blocks in parallel **without** Block-STM or
TCHAO. An HRM transaction declares the commitments it consumes, and a program sees only its own
transaction. So signatures and programs are pure functions of a transaction and content-addressed
inputs. They are computed in parallel as a memo, and then the sequential state transition is
applied in block order. That is exact by construction. It needs no read/write-set prediction, no
conflict detection and no re-execution.

This ADR stays the plan for a later model in which execution reads shared mutable state, for
instance if programs gain state reads. Nothing in v1 does. The benchmark this ADR asked for
(Block-STM against declared access, R-B2) is replaced by G4-T5's measured speedup of the
declared-access design.

## Links
- [execution-engine](../02-architecture/execution-engine.md), [testing-strategy](../10-development/testing-strategy.md)
</content>
