# ADR-0008: HuxVM — wasmi → wasmtime, behind a `Vm` trait

- Status: Superseded by [ADR-0025](0025-g4-huxvm-foundations.md) (2026-12-17); accepted 2026-06-19
- Date: 2026-06-19
- Deciders: Founding architect, execution

## Context

HuxVM must run resource-logic and agent programs **deterministically** (no FP/SIMD/threads/
syscalls, gas-metered, bounded loops). We need an engine that is determinism-friendly, has good
gas/fuel metering, and a viable performance path, while keeping the option to change engines.

## Options

- **A — `wasmtime`.** Mature, fast (Cranelift JIT), fuel/epoch metering, strong sandbox. *Cons*:
  must carefully disable nondeterministic features (FP/SIMD/threads); larger dependency.
- **B — `wasmi` (interpreter).** Tiny, simple, trivially deterministic, easy gas. *Cons*: slower.
- **C — Custom bytecode VM.** Full control, minimal surface. *Cons*: reinventing a VM; high risk.
- **D — RISC-V (PolkaVM-style).** Future-proof toolchain, good metering. *Cons*: newer, smaller
  ecosystem.

## Decision

**Start with `wasmi` (B) for the MVP, migrate to `wasmtime` (A) for Production**, both behind a
`Vm` trait so the engine is swappable (agility extends to infrastructure). Watch **RISC-V/PolkaVM
(D)** as a Future option.

Reasoning: correctness/determinism first — `wasmi`'s interpreter makes determinism trivial to
guarantee while the rest of the chain stabilizes. Switch to `wasmtime` (restricted profile: no FP/
SIMD/threads, fuel metering, module validation rejecting disallowed opcodes) once performance
matters. The `Vm` trait prevents lock-in.

## Consequences

- ➕ Determinism is easy to guarantee early; performance path exists later; no engine lock-in.
- ➕ Crypto exposed as gas-metered host functions works with either engine.
- ➖ Two integrations over time (wasmi then wasmtime); module-validation (opcode allowlist) is
  consensus-critical and must be identical across engines (differential-tested).
- Follow-on: restricted predicate language vs full WASM for `logic` (R-B10).

## Amendment — 2026-12-17: superseded by ADR-0025

[ADR-0025](0025-g4-huxvm-foundations.md) §2 replaces this decision. HuxVM does not run Wasm: it
runs **RV64IM**, the RISC-V base integer instructions with multiply and divide, in an interpreter
we own in `hux-vm`. Neither `wasmi` nor `wasmtime` is a dependency.

The reason is measured, not preferred. Spike S0 built both
([report](../18-implementation-plan/07a-g4-vm-spike.md)). Wasm on `wasmi =2.0.6` passed every
must-have, but its consensus path was about 95,700 lines with 504 `unsafe`, against 867 lines and
none for the interpreter. Its worst deploy cost about 60× more per byte. Its default dispatch
could overflow the host's native stack in an unoptimised build.

What this ADR got right carries over. The engine sits behind a `Vm` trait. Floats, SIMD, threads
and syscalls are absent. Validity is an allowlist that is consensus-critical and must be identical
across implementations. What changes is that validity, gas and the stack bound are defined by
us, not by an engine (ADR-0025 §2–§3). A second engine, if one is ever written, implements the
HuxVM spec. The follow-on question this ADR left, a restricted predicate language against full
Wasm (R-B10), is closed: the fallback predicate language (A6) was not needed.

## Links
- [execution-engine](../02-architecture/execution-engine.md)
</content>
