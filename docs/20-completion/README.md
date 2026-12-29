# 20 — Completion status

> **What this folder is.** A dated, evidence-backed answer to one question: *is Layer 0 for
> version 1 complete?* Everything here is verified by running the tree, not by reading the
> blueprint. Where a claim elsewhere in `/docs` disagrees with what the machine did, this folder
> records the machine.
>
> It is deliberately separate from [`16-action-plan.md`](../16-action-plan.md) (which says what
> the gates *are*) and [`18-implementation-plan/`](../18-implementation-plan/) (which says how
> the open ones get built). This folder says only *where we actually are*.

## The answer — 2026-10-08

**Layer 0 is complete.** Standing rule #1 of [`16-action-plan.md`](../16-action-plan.md#4-standing-rules)
is that *a gate is done when its high-concept tests pass in CI, not when the code is written*.
G1, G2a and G5 passed in CI on 2026-10-08 — run [37746269760](https://github.com/ArunBabu98/huxplex/actions/runs/37746269760) on PR
[#24](https://github.com/ArunBabu98/huxplex/pull/24) at `7433a79`, on all three architectures.

It took three runs. The first two failed on **CI-only races in the network tests** (R10, R11 in
[`01-outstanding-work.md`](01-outstanding-work.md#review-of-masterhead--2026-10-08)), and the
second of them exposed a real defect — a GossipSub-graylisted attacker was never disconnected —
not just a flaky test. Local runs had been green 11 times out of 11 throughout. That is the
reason the rule says *in CI*.

| Gate | Layer-0 scope | Status |
|---|---|---|
| **G0** · Repository health | workspace, portability, reproducibility, secret hygiene | 🟢 **CLOSED 2026-09-23** — green in CI on three architectures. **G0-7** (C-toolchain pin) now landed with G5: the reproducible job runs in a digest-pinned container and compares the AWS-LC rlib too |
| **G1** · Crypto core + agility registry | `(role, version)` registry, SLH-DSA-128s, KATs, hybrid KEX | 🟢 **CLOSED 2026-10-08** — C1–C11 and B5; G1-T1…T6 green on three architectures (T6's binding half via G2a) |
| **G2a** · Wire encoding | canonical `Codec` + decode for `GossipMessage`, `DhtEntry`, carrying the descriptor | 🟢 **CLOSED 2026-10-08** — G2-T1, T2, T4 green; wire v1 frozen by golden vectors (`DhtEntry` re-cut with `seq` before the close) |
| **G5** · Transport | libp2p/QUIC, ML-DSA TLS certificates, live DHT, GossipSub | 🟢 **CLOSED 2026-10-08** — N0b–N11; G5-T1…T7 and the 5-node exit test green on three architectures |

> **Nothing remains for Layer 0.** PR #24 is green but **not merged**; merging it is the owner's
> call.

## Beyond Layer 0 — 2026-12-15

**G2b (consensus encoding) closed in CI on 2026-12-15**: run [49515471559](https://github.com/ArunBabu98/huxplex/actions/runs/49515471559), PR
[#27](https://github.com/ArunBabu98/huxplex/pull/27) at `b42115a`. All nine tasks E1–E9 are
done, including E8, which fuzzes every decoder in CI. Every job passed on rustc 1.88.0; the test
legs ran on `x86_64`, `aarch64` and `arm64`, each **300 passed · 0 failed · 59 ignored**. See the
[G2b plan](../18-implementation-plan/05-g2b-consensus-encoding.md#g2b-exit).

On the way, the toolchain moved from 1.85.0 to **1.88.0** and libp2p from 0.56 to **0.57**
([ADR-0023](../adr/0023-toolchain-1-88-and-libp2p-0-57.md), PR
[#28](https://github.com/ArunBabu98/huxplex/pull/28)). This fixed fourteen RustSec advisories,
including a GossipSub memory-exhaustion DoS, that had been failing the weekly `Security` run
since 2026-11-23.

**Merged 2026-12-15 in order #24 → #28 → #27** (`0b582a6`, `ef4105e`, `b045e76`); `master`'s CI
and Security runs on `b045e76` are green.

## G3 — closed 2026-12-16

**G3 (HRM state, the single-node ledger) closed in CI on 2026-12-16**: run
[49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402), PR [#30](https://github.com/ArunBabu98/huxplex/pull/30) at
`2090586`. All ten tasks S1–S10 are done. Every job passed on rustc 1.88.0, and the test legs ran
on `x86_64`, `aarch64` and `arm64`, each **358 passed · 0 failed · 59 ignored**. The gate suite
ran G3-T1 to G3-T5 by name on each, and the crash test (G3-T5) took 432 `SIGKILL`s with every
reopen consistent. The ledger replays from genesis to a pinned root, and a node restored from a
snapshot agrees with full history. The [HRM spec](../15-specifications/03-hrm-state-transition.md)
is 🟢 for what is built. The owner accepted plan decisions D5–D13 on 2026-12-16: `tx_root`,
`state_root`, freshness, the program-logic stub, weight accounting, the ledger/consensus split,
pruning and snapshots. Decisions D1–D4 are in [ADR-0024](../adr/0024-g3-ledger-foundations.md),
accepted 2026-12-15. G4 (execution) and G6 (consensus) are unblocked. Tasks, evidence and the 49 mutations
that were caught: the [G3 plan](../18-implementation-plan/06-g3-hrm-state.md#g3-exit).

**Against the v1 Definition of Done:** 11 of 21 boxes
([`06-v1-scope.md`](../15-specifications/06-v1-scope.md) §2). By effort, v1 is perhaps a third
done. This is a judgement, not a measurement: what remains is G4, G6 and G7, with no execution
engine or consensus yet, and consensus is the largest and riskiest gate. *(As of G3's close; G4
is below.)*

## G4 — closed 2026-12-18

**G4 (HuxVM execution) closed in CI on 2026-12-18**: run
[50278994305](https://github.com/ArunBabu98/huxplex/actions/runs/50278994305), PR [#31](https://github.com/ArunBabu98/huxplex/pull/31) at
`d739ec1`, on rustc 1.88. Every job passed. The test legs ran on `x86_64`, `aarch64` and `arm64`,
each **491 passed · 0 failed · 62 ignored**. Tasks S0–S11 are done, with S9a and S10a.
G4-T1 to G4-T5 ran by name on each runner (`scripts/g4-gate.sh`), and the gas calibration held
every price within V1 on each. **The gas schedule V1 is frozen**: a different price is a new
schedule and a protocol version change. Since the freeze, a CI runner that implies a price above
V1's raises a warning and a finding instead of failing
([ADR-0025, seventh amendment](../adr/0025-g4-huxvm-foundations.md)). Tasks, evidence and the
exit: the [G4 plan](../18-implementation-plan/07-g4-huxvm-execution.md#g4-exit). The closing
commit, `b19e3ee`, with V1 frozen, is green on the same matrix: run
[50283793383](https://github.com/ArunBabu98/huxplex/actions/runs/50283793383).

- **What exists.** `crates/hux-vm`: an RV64IM interpreter of our own, with no external engine
  and no `unsafe`; its validity rule, gas metering, host interface v1, and an independent
  reference interpreter as its oracle. In `crates/hux-state`: programs as code resources,
  program logic in the STF (thirteen ordered checks), program gas, and parallel validation with
  sequential semantics. Specified in [08 — HuxVM](../15-specifications/08-huxvm.md) and
  [03 §3.2, §4.1](../15-specifications/03-hrm-state-transition.md).
- **What it proved.** Bit-identical verdicts, gas and roots on `x86_64`, `aarch64` and `arm64`
  (G4-T1); gas that every hostile loop exhausts cleanly (G4-T2); no reach beyond the seven host
  functions (G4-T3); parallel validation equal to sequential on 48 seeded blocks at every worker
  count (G4-T4); and a measured speedup of 1.07–1.24× (`x86_64`), 1.54–1.58× (`aarch64` Linux)
  and 1.29–1.64× (macOS) across CI runs, on a block at the weight limits (G4-T5). The riscv-tests rv64ui and rv64um suites pass
  on the reference, and three fuzz targets compare the fast paths with their oracles.
- **What is not done.** Nothing in G4's exit. Two things to watch: `x86_64`'s speedup margin is
  thin, because Apply runs on one thread by definition; and CI's `x86_64` runners mix CPU
  generations, so a finding against the frozen V1 is possible and would be addressed by a later
  schedule.

**Against the v1 Definition of Done:** still 11 of 21 boxes. G4 adds none: the ledger box
already allowed program logic to be stubbed, and G4 builds it instead. The parallel speedup that
exit criterion 3 needs is now measured; exporting it is G7's. What remains is G6 and G7.

## G6 — closed 2026-12-29

**G6 (Q-BFT consensus) closed in CI on 2026-12-29**: run [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398),
PR [#34](https://github.com/ArunBabu98/huxplex/pull/34) at `ef1e999`, on rustc 1.88. Every job
passed. The test legs ran on `x86_64`, `aarch64` and `arm64`, each **719 passed · 0 failed · 64
ignored**, and the G6 gate suite ran on each: G6-T1 to G6-T5 by name, both D20 replay pins, and
the 5-minute adversarial soak. Tasks S1–S11 are done; S0, the spike, was not run, by the owner's
choice. Tasks, decisions D1–D42, evidence and the exit: the
[G6 plan](../18-implementation-plan/08-g6-qbft-consensus.md#g6-exit). The closing commit's own
run ([52466080619](https://github.com/ArunBabu98/huxplex/actions/runs/52466080619)) failed on x86_64. The two faults it found were fixed: D42, test builds
optimising `hux-crypto`, and the S9 test's race. Run [52489085120](https://github.com/ArunBabu98/huxplex/actions/runs/52489085120) at
`04a8736` is green on every job, 719 · 0 · 64 on each architecture. Foundations:
[ADR-0026](../adr/0026-g6-consensus-foundations.md), which amends ADR-0004 and ADR-0014.

- **What exists.**
  - `crates/hux-consensus`: Tendermint's Algorithm 1 as a pure state machine of our own over the
    frozen G2b phases (`PrePrepare` = proposal, `Prepare` = prevote, `Commit` = precommit), with
    no fast path; the validator set built from a chain spec; the message pipeline that refuses
    each fault by name; certificate and evidence verification; the catch-up batch check; and a
    deterministic simulator.
  - `crates/hux-signer`: a signer that writes ahead before it signs and refuses a second vote at
    any slot, across a crash.
  - `crates/hux-node`: the engine, the network driver, the consensus store, the mempool and the
    metrics.
  - `crates/hux-types`: registrations, the chain spec, gossip, evidence and the block protocol,
    each pinned by a golden vector.
  - `crates/hux-network`: the consensus topic, the block protocol, connection replacement for a
    restarted peer (D28) and an explicit node shutdown (D33).
  - Specified as built in [04 — Consensus](../15-specifications/04-consensus-spec.md), with
    entries in [01](../15-specifications/01-data-model-and-encoding.md),
    [02](../15-specifications/02-cryptography-spec.md) and
    [05](../15-specifications/05-network-wire-protocol.md).
- **What it proved**, in CI on each architecture and, for the 1-hour soak and the repeats,
  locally.
  - G6-T1: no fork with a two-faced validator, in the simulator (`n` = 4 and 7, nine
    strategies, seeded runs) and live on QUIC, with evidence naming it and only it.
  - G6-T2: a 2 | 2 partition halts without forking and resumes on heal.
  - G6-T3: the signer under SIGKILL, and a live leader restarted with a different mempool,
    never sign twice.
  - G6-T4: every replayed or relabelled vote refused by name and counted.
  - G6-T5: the PQ signature overhead metered per height and checked against an independent
    count. Signatures were 77 % of consensus traffic and 96 % of an empty block; the closing
    run's committed blocks measured the same on all three architectures (130,148 B over 12
    heights, 83.7 % signatures).
  - The live gate tests each ran 15 times in a row.
  - The soak: an adversary rotating four strategies through partitions and crash-restarts. The
    1-hour run passed on 2026-12-27 (60 cycles, 5,457 heights over 38 key epochs, 10,006
    pieces of evidence, all naming the adversary), after four failures, each a fault now fixed:
    D35, D36, and two in the test's own adversary and diagnosis.
  - A fuzz target drives the simulator. Mutation runs, one at a time, are recorded per task.
- **What is not done.**
  - **The causal frontier** of [HRM spec §8](../15-specifications/03-hrm-state-transition.md),
    assigned to G6, was not built: a stamp is checked only for non-regression. Nothing in v1
    reads it ([01 — open items](01-outstanding-work.md#open-items) 6).
  - **The Quint and TLA+ specifications** have not been read against the core, which the plan's
    risk table intended ([04 §7](../15-specifications/04-consensus-spec.md)).
  - **No stake moves.** Evidence is recorded, and invalid proposals are recorded locally (D34).
  - **The soak at 30-second cycles** once ran out of time while a restarted node rejoined
    (12 s, with an adversary that casts no votes). CI and D18 use 60-second cycles.
  - **Not built in v1:** amnesia evidence, a dynamic validator set, signature aggregation, and
    leader election beyond round-robin (LB-VRF's and PQ-SSLE's 33 conformance tests stay
    ignored as `GATE: G6+`, deferred out of v1).
  - Serving the metrics is G7's.
  - Two open items G6 was to settle are still open
    ([01 — open items](01-outstanding-work.md#open-items) 1 and 3).
  - Follow-ups: re-broadcast resends every round of the height, which amplifies an overload
    (D42); the mempool topic is not judged (D40); a validator's own re-sends are forwarded
    without a rate limit; the macOS job's `macos-15` pin is lifted once `macos-latest` takes
    jobs; one cycle-1 soak stall on `aarch64`, before D41, passed on re-run, has not recurred,
    and is unexplained (possibly D42's cause).

**Against the v1 Definition of Done:** 13 of 21 boxes. G6 ticks two: the three-phase commit and
the round-robin leader. The signer guard and slashing, and validator key custody, are
half-met and stay unticked ([06 §2](../15-specifications/06-v1-scope.md)). What remains after G6
is G7, and the economy and operability boxes.

## What was proven, and how

**In CI, 2026-10-08** — run [37746269760](https://github.com/ArunBabu98/huxplex/actions/runs/37746269760), `7433a79`: `uname -m` = `x86_64`, `aarch64`, `arm64`;
**274 passed · 0 failed · 59 ignored** on each (the 271 below plus 3 doctests); the reproducible
job ran in `rust:1.85.0-bookworm@sha256:0ff31c9f…` and found `libaws_lc_sys` and the three
`libhux_*` rlibs byte-identical across two clean checkouts.

**Locally, 2026-10-08**, `aarch64-apple-darwin` (Apple M4), rustc 1.85.0:

- `./scripts/verify-layer0.sh --full` — **14 of 14 checks PASS** (13 without `--full`)
- `./scripts/check-reproducible.sh` — **byte-identical** `libhux_crypto`, `libhux_types`,
  `libhux_network` **and `libaws_lc_sys`** (AWS-LC's compiled C) from two independent clean copies
- `cargo deny check advisories licenses bans sources` — **ok**
- `cargo test --all-targets --all-features --locked` — **271 passed · 0 failed · 59 ignored**.
  Every remaining ignore is `GATE: G6+` (33) or `GATE: G10` (26) — none is Layer 0.

### Per gate

| Gate test | Where | Result |
|---|---|---|
| G1-T1 rotation without migration | `hux-crypto/src/suite/registry.rs` | v2 table flips `QuorumCert` to SLH-DSA; v1 objects still verify; no other role moves |
| G1-T2 cross-context replay | `hux-crypto/tests/context_registry.rs` | 26 contexts × both networks, **650 ordered pairs**, enumerated from the registry |
| G1-T3 KAT byte-exactness | `tests/kat/*.kat` | ML-DSA-44, ML-KEM-768, SLH-DSA-128s, hybrid — **reproduced by RustCrypto** (and aws-lc for ML-DSA) |
| G1-T4 unknown ids fail closed | `tests/suite_registry.rs` | green since C3 |
| G1-T5 hybrid survives a broken classical half | `src/kem/hybrid.rs` | X25519 forced constant; every ML-KEM bit still reaches the key |
| G1-T6 role confusion | `hux-network/tests/wire_encoding.rs` | relabelled role refused, and the signature does not verify over the relabelled preimage |
| G2-T1 / T2 / T4 | `hux-network/tests/wire_encoding.rs` | round trip both ways; overlong varints, trailing bytes, unknown ids, mis-sized keys, every truncation refused; 10⁶ random + 2×10⁴ mutated inputs |
| G5-T1 no downgrade | `hux-network/tests/transport.rs` | classical-only KEX, MITM cert, missing client cert, wrong ALPN — all refused in the handshake |
| G5-T2 `PeerId` bound to key | `transport.rs`, `network.rs` | impostor with a copied certificate refused, both directions |
| G5-T3 amplification bounded | `network.rs` | one attacker per offence kind bursts then goes quiet; each recognised as its kind, banned, disconnected; nothing forwarded |
| G5-T4 loss + partition | `network.rs` | 20% datagram loss, then a partition healed — all 5 nodes converge |
| G5-T5 live DHT | `network.rs` | squatting, re-keying, cross-network records **and replay of a superseded record** refused by every node |
| G5-T6 3× amplification | `transport.rs` | **measured on the wire**: 2,744 B in → 8,232 B budget; margin **147–161 B** over 15 runs |
| G5-T7 TLS ≠ protocol signatures | `transport.rs`, `hux-crypto/tests/ml_dsa_differential_aws_lc.rs` | every registry context, both directions; the TLS context pinned empty |
| G5 exit | `network.rs` | 5 nodes discover via Kademlia, mutually authenticate, gossip, sustain sessions |

## What the work found

Implementation contradicted the plan in five places, each recorded where it lives:

1. **G5-T6's margin was ≈ 20 B, not ≈ 130 B**, and briefly negative — quinn sends a
   `NEW_CONNECTION_ID` packet inside the pre-validation window and, by design (quinn #1082), sends
   a full datagram whenever *any* budget remains. Fixed by 4-byte connection IDs and Initial
   padding of 1,372 B (the largest that fits a 1,420-byte IPv6 tunnel MTU). ADR-0019 amended.
2. **TLS resumption silently never happened** with a per-dial client config: rustls resumes only
   under the same verifier `Arc`. Fixed by caching dial configs per peer; N7's test now proves
   resumption on the wire rather than assuming it.
3. **libp2p 0.56, not 0.57**, keeps the pinned rustc 1.85 — ADR-0021's identity mechanism works
   unchanged on `libp2p-identity` 0.2.14. `multibase` is held at 0.9.2 because `base45` 3.2
   requires rustc 1.88 without declaring it.
4. **The context registry existed only as test lists**, one of which still called the retired
   `tls:handshake` context canonical. It is now code (`hux_crypto::context`).
5. **DHT records and their role.** A record is keyed by its signer's `PeerId`, so a node signs its
   own with the key its `PeerId` comes from — the **`Transport`**-purpose key — while spec §5 puts
   `dht:entry` under the **`Transaction`** role. Open; see
   [`01-outstanding-work.md`](01-outstanding-work.md#open-items).

**The wider v1** — the devnet of [`15-specifications/06-v1-scope.md`](../15-specifications/06-v1-scope.md)
— remains well beyond Layer 0. G2b is closed (2026-12-15); G3 is closed (2026-12-16); G4 is
closed (2026-12-18); G6 is closed (2026-12-29); G7 has no code. Layer 0 is the
*floor* of v1.

## Contents

| File | What it holds |
|---|---|
| [`00-layer0-v1-completion-report.md`](00-layer0-v1-completion-report.md) | The 2026-09-23 audit — evidence, gate-by-gate findings, verdict. A dated record, with an update banner |
| [`01-outstanding-work.md`](01-outstanding-work.md) | The path that was followed, task by task, as built; open items |

## How to refresh this folder

These documents are a snapshot, and a snapshot rots. Re-run the evidence before trusting a
figure older than a few commits:

```bash
./scripts/verify-layer0.sh --full          # every check, including the two release builds
cargo test --all-targets --all-features --locked   # the 271 / 59 counts
cargo deny check advisories licenses bans sources
gh run list --branch "$(git branch --show-current)"   # has CI actually run?
```

Update the dated header of each file when you do.
