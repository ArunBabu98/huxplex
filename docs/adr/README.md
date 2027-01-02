# Architecture Decision Records (ADRs)

ADRs capture **significant, hard-to-reverse decisions** with their context and consequences, so
future maintainers inherit the *reasoning*, not just the conclusion (Principle #16).

## Index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-canonical-architecture-reconciliation.md) | Reconcile readme vs. essay architecture | Accepted |
| [0002](0002-cryptographic-parameter-set.md) | Cryptographic parameter set + agility-first | Accepted |
| [0003](0003-state-model-hrm.md) | HRM as the canonical state model (eUTXO as subset) | Accepted |
| [0004](0004-consensus-selection.md) | Q-BFT: HotStuff-derived BFT over a DAG mempool | Accepted; amended by ADR-0026 (v1: Tendermint over the frozen phases; DAG mempool deferred) |
| [0005](0005-build-strategy.md) | Custom Rust workspace, not Substrate | Accepted |
| [0006](0006-sharding-strategy.md) | Single chain first, S-EUTXO shard-ready | Accepted |
| [0007](0007-sentience-framing.md) | "Sentience" as a bounded, off-consensus proxy metric | Accepted |
| [0008](0008-vm-engine.md) | HuxVM: wasmi → wasmtime, behind a `Vm` trait | Superseded by ADR-0025 |
| [0009](0009-parallel-execution.md) | Block-STM optimistic parallelism, HAOT as hint | Accepted; amended by ADR-0025 (not needed for HRM v1) |
| [0010](0010-hash-function-domains.md) | Hash function per domain (SHAKE-256 default, BLAKE3 for bulk state) | Accepted |
| [0011](0011-canonical-serialization.md) | Canonical deterministic serialization (postcard + `Codec` trait) | Accepted |
| [0012](0012-network-transport.md) | Network transport: rust-libp2p/QUIC + PQ-hybrid handshake | Accepted |
| [0013](0013-did-huxplex-method.md) | `did:huxplex` self-certifying, chain-anchored DID method | Accepted |
| [0014](0014-validator-key-management.md) | Validator key management & custody (hot/cold tiers) | Accepted; amended by ADR-0026 (`ValidatorId` from the identity key; vote-key epochs) |
| [0015](0015-connector-architecture.md) | Connector architecture — wrap MCP, never widen authority | Accepted |
| [0016](0016-evidence-and-attestation.md) | Evidence model — typed claims, classed trust, no truth by signature | Accepted |
| *0017* | *(reserved — reconcile the two intent models; blocks G10)* | — |
| [0018](0018-signature-role-profiles.md) | Signature role profiles — the suite descriptor is `(role, version)` | Accepted |
| [0019](0019-transport-authentication.md) | Transport authentication — native ML-DSA TLS certificates over QUIC | Accepted |
| *0020* | *(reserved — block propagation: erasure-coded broadcast; at G6)* | — |
| [0021](0021-peer-identity-across-libp2p.md) | Peer identity across the libp2p boundary — one identity, two encodings | Accepted |
| [0022](0022-g2-split-wire-and-consensus-encoding.md) | Split G2 into wire (G2a) and consensus (G2b) encoding; Layer 0 = G0+G1+G2a+G5 | Accepted |
| [0023](0023-toolchain-1-88-and-libp2p-0-57.md) | rustc 1.88 and libp2p 0.57, for the GossipSub PRUNE DoS fix; bip32 0.6; no deny ignores | Accepted |
| [0024](0024-g3-ledger-foundations.md) | G3 foundations: transaction output disclosure, redb behind `StateStore`, an owned sparse Merkle tree, transparent v1 semantics | Accepted; amended by ADR-0027 (HUX burned as fees) |
| [0025](0025-g4-huxvm-foundations.md) | G4 foundations: parallel validation with sequential semantics, an RV64IM interpreter we own (chosen by spike S0 over Wasm/wasmi), our own allowlist, gas and stack we own, programs as resources, verify rather than recompute | Accepted (2026-12-17) |
| [0026](0026-g6-consensus-foundations.md) | G6 foundations: Tendermint over the frozen phases (amends ADR-0004), a consensus core we own, `ValidatorId` from the identity key and pre-authorized vote-key epochs (amends ADR-0014), an unconditional signer, slashing as evidence, a static set | Accepted (2026-12-21); amended by ADR-0027 (a `Transaction` key in the registration; slashing burns bonds) |
| [0027](0027-g7-economy-and-devnet-foundations.md) | G7 foundations: HUX as the fee label, fees burned (amends ADR-0024 §4), genesis bonds and slashing by evidence including causal regression, parameters voted by a validator quorum, a strict causal stamp, the signer as a process, a devnet of processes on one machine | Accepted (2026-12-29) |

## Process

- Number sequentially; never delete an ADR — supersede it (status `Superseded by ADR-XXXX`).
- Status: `Proposed` → `Accepted` / `Rejected` → (later) `Superseded` / `Deprecated`.
- Significant changes go through an [RFC](../rfc/) first; the resulting decision is recorded as an ADR.
- Template below.

## Template

```markdown
# ADR-XXXX: <title>
- Status: Proposed | Accepted | Rejected | Superseded by ADR-YYYY
- Date: YYYY-MM-DD
- Deciders: <roles>

## Context
What problem/forces are at play? What constraints?

## Options
A / B / C with advantages, disadvantages, complexity, security & scalability implications.

## Decision
What we chose and why (which forces won).

## Consequences
Positive, negative, and follow-on work / risks accepted.

## Links
Related docs, RFCs, open problems.
```
</content>
