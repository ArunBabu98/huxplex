# 15 — Normative Specifications

> The precision layer between the blueprint and the compiler. Where [`02-architecture/`](../02-architecture/)
> says *what and why* in prose, these documents say *exactly how* — byte layouts, context
> strings, state-transition rules, wire formats, and the frozen v1 scope — at a level two
> independent engineers could implement against and get **byte-identical** results.

## Why this section exists

The blueprint is complete as narrative but under-specified for implementation. Consensus requires
that every node agree on exact bytes; "approximately the same encoding" is a chain split. This
section is the **conformance contract**: when code and a spec here disagree, that is a bug in one
of them, and the discrepancy MUST be resolved (not papered over).

## Normative language

These documents use [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) / RFC 8174 keywords:
**MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHOULD**, **MAY**. A lowercase "must" is
prose, not a normative requirement.

## Status of each spec

| Spec | Covers | Grounding |
|---|---|---|
| [01 — Data model & encoding](01-data-model-and-encoding.md) | Canonical types, postcard codec, versioning, determinism rules | 🟢 implemented: the `Codec` and wire types (G2a), the consensus types frozen with golden vectors (G2b), `tx_root` and weight accounting (G3) |
| [02 — Cryptography](02-cryptography-spec.md) | ML-DSA-44 / ML-KEM-768 / HKDF / SHAKE / BIP32, the **context-string registry**, key sizes, test vectors | 🟢 mostly implemented — this spec is derived from `src/crypto` and `src/network` |
| [03 — HRM state transition](03-hrm-state-transition.md) | Resources, nullifiers, validity predicates, the transition function, parallel validation | 🟢 implemented for a single shard: signature logic (G3, `crates/hux-state`, CI run [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402)), program logic and parallel validation (G4, CI run [50278994305](https://github.com/ArunBabu98/huxplex/actions/runs/50278994305)) |
| [04 — Consensus](04-consensus-spec.md) | Validator identity and vote keys, the messages, verification, the Tendermint core over the frozen phases, the signer, the node, evidence | 🟢 implemented (G6, `crates/hux-consensus`, `hux-signer`, `hux-node`; written from the code); G6 closed in CI 2026-12-29, run [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398) |
| [05 — Network wire protocol](05-network-wire-protocol.md) | Handshake sequence, peer lifecycle, gossip/DHT framing | 🟢 implemented (G5, `crates/hux-network`, closed 2026-10-08) |
| [06 — v1 scope contract](06-v1-scope.md) | The frozen "Definition of Done" for v1 — what is in, what is explicitly out | 🟡 the anti-scope-creep contract |
| [07 — Connector protocol (HCP/1)](07-connector-protocol.md) | How the substrate and agents cause and observe effects in external systems: sessions, authorization envelopes, evidence classes, event streams, profiles | 🟡 specified, unbuilt — **Phase 3–4, explicitly out of v1** |
| [08 — HuxVM](08-huxvm.md) | The program profile (RV64IM), the container, validity, the machine, gas and its schedule V1, the host interface v1 and its reservations, outcomes, build flags | 🟢 implemented (G4, `crates/hux-vm`, CI run [50278994305](https://github.com/ArunBabu98/huxplex/actions/runs/50278994305)); G4 closed 2026-12-18, V1 frozen |

## Relationship to ADRs

A spec says *what the rule is*; an [ADR](../adr/) says *why we chose it*. Each spec links the ADRs
that justify it. The specs most relevant ADRs:

- [ADR-0002](../adr/0002-cryptographic-parameter-set.md) — crypto suite & agility
- [ADR-0010](../adr/0010-hash-function-domains.md) — which hash where
- [ADR-0011](../adr/0011-canonical-serialization.md) — canonical encoding
- [ADR-0012](../adr/0012-network-transport.md) — transport
- [ADR-0013](../adr/0013-did-huxplex-method.md) — `did:huxplex`
- [ADR-0014](../adr/0014-validator-key-management.md) — validator keys
- [ADR-0024](../adr/0024-g3-ledger-foundations.md) — the G3 ledger: outputs, the sparse Merkle set, transparent v1
- [ADR-0025](../adr/0025-g4-huxvm-foundations.md) — HuxVM: the engine, gas, programs as resources, parallel validation
- [ADR-0026](../adr/0026-g6-consensus-foundations.md) — G6 consensus: Tendermint over the frozen phases, vote-key epochs, the signer

## Change control

Any change to a byte layout, context string, key size, or state-transition rule is a
**consensus-affecting change**: it MUST go through an [RFC](../rfc/), be recorded in an
[ADR](../adr/) if it reverses a prior decision, bump the relevant `:vN` version, and update both
the spec and the conformance tests in the same PR (enforced by the
[PR checklist](../../.github/pull_request_template.md)).

---

### Open Questions
- Which spec should be frozen first? (Recommendation: 02-cryptography, since it is already 🟢 in
  code and only needs byte-exact KAT fixtures committed.)
- Do we need a machine-readable schema (e.g. a `.proto`-like IDL) for the data model, or is the
  Rust `Codec` trait + this prose sufficient for a single implementation?
