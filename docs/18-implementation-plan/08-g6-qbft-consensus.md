# 08 — G6 · Q-BFT consensus (Tendermint over the frozen phases, PQ-signed)

> **Entry:** G3 (closed 2026-12-16), G4 (closed 2026-12-18; its PR #31 is not yet merged, so
> this branch is stacked on it), G5 (closed 2026-10-08). **Unblocks:** G7, the devnet and v1's
> exit gate.
> Implements the [consensus spec](../15-specifications/04-consensus-spec.md): blocks proposed,
> voted and finalized by a known validator set, every message ML-DSA-signed under its phase's
> context, with a signer that cannot equivocate and evidence when someone else does.
>
> The foundations are **[ADR-0026](../adr/0026-g6-consensus-foundations.md)**, **accepted by the
> owner 2026-12-21**:
> - Tendermint as the v1 commit rule, mapped onto the frozen G2b phases, with no fast path;
> - a consensus core we own, as a pure state machine;
> - `ValidatorId` from the identity key, and vote keys in pre-authorized, height-scheduled epochs;
> - a separate signer that persists before it signs;
> - slashing as evidence, without stake;
> - a static validator set;
> - blocks fetched by request rather than gossiped;
> - time that nothing consumes.
>
> This file is the *how*: which file, in what order, proven by which test.
>
> **Status: 🟡 in progress.** Plan written 2026-12-18. ADR-0026 accepted by the owner
> 2026-12-21, as proposed; the owner chose the core we own without the spike, so S0 is not run.
> Amended once the same day, during S1 (a registration names its chain; the genesis marker).
> **S1 done 2026-12-21**; **S2 done 2026-12-21**; **S3 done 2026-12-26**; S4 next.

## Why this gate is load-bearing

Every earlier gate makes one node right. This one makes several nodes agree, under an adversary
who controls up to `f` of them and the network's timing. Consensus failures are the expensive
kind. A safety bug forks the chain with every node "correct" by its own lights (G6-T1). A
liveness bug turns a partition into a split brain if it guesses instead of halting (G6-T2). A
signer that double-signs after a crash is the classic slashing incident, and it happens at
restart, which is exactly when nobody is watching (G6-T3). A vote that verifies in the wrong
phase or height undoes G1's domain separation in the one place it was built for (G6-T4). And
v1's deliverable is data: if the ML-DSA overhead is not measured here, the research report has
nothing to say (G6-T5).

G6 is also where three gates join (the action plan's schedule risk). The ledger (G3, G4) is a
pure function of `(state, block)` that checks linkage and roots but not certificates or proposers
(G3 D11). The network (G5) moves signed messages between authenticated peers. G6 is everything
in between.

## The shape to build

```
crates/hux-types/src/consensus/validator.rs  # NEW — ValidatorId derivation, ValidatorRegistration (D3)  (S1)
crates/hux-types/src/consensus/evidence.rs   # NEW — Evidence::DoubleSign, canonical, golden (D5)        (S1)
crates/hux-state/src/{logic,ledger}.rs       # the chain-spec marker; GenesisConfig::chain_spec          (S1)
crates/hux-types/src/consensus/proposal.rs   # NEW — the proposal envelope: PrePrepare, header, POL (D1) (S5)
crates/hux-consensus/                        # NEW — layering: hux-consensus → hux-types → hux-crypto
├── src/set.rs                               # the validator set, epochs, quorum, leader(h, r) (D3, D6)  (S1)
├── src/qc.rs                                # QC and vote verification against the set at a height     (S1)
├── src/keeper.rs                            # the vote keeper: counts per (round, phase, value)        (S3)
├── src/machine.rs                           # Tendermint, line by line: (state, input) → outputs (D1)  (S3)
├── src/evidence.rs                          # double-sign detection (D5)                               (S3)
└── tests/sim/                               # the deterministic simulator; G6-T1, G6-T2 (D15)          (S4)
crates/hux-signer/                           # NEW — the keys and the guard; its own store (D4)         (S2)
crates/hux-network/src/{topic,block_sync}.rs # the consensus topic; block fetch and catch-up (D7, D11) (S5)
crates/hux-node/                             # NEW — mempool, persistence, timers, wiring, metrics      (S6–S9)
└── tests/                                   # the live cluster: G6-T1…T5 against real nodes (D16)      (S8)
scripts/g6-gate.sh                           # NEW — the gate suite, as g3/g4-gate.sh                   (S10)
docs/15-specifications/04-consensus-spec.md  # rewritten as built (S11)
```

Layering (D19): `hux-node → {hux-network, hux-state, hux-signer, hux-consensus} → hux-types →
hux-crypto`. `hux-consensus` knows nothing of stores, sockets or clocks. It decides what to sign,
send and commit, given verified messages, timeouts and the ledger's verdict on a block.
`hux-signer` knows nothing of the protocol beyond the guard's ordering. `hux-node` is where they
meet.

## Decisions

**D1–D8 are [ADR-0026](../adr/0026-g6-consensus-foundations.md)'s**, accepted 2026-12-21:

| # | Decision |
|---|---|
| **D1** | **Tendermint** (BKM 2018), classic `n ≥ 3f + 1`, quorum `⌊2n/3⌋ + 1` by count, **no fast path**, over the frozen phases: `PrePrepare` = the signed proposal, `Prepare` = prevote, `Commit` = precommit, `nil` = the all-zero `BlockId`. The proof-of-lock (a `Prepare` QC) travels with a re-proposal. Prevote only for a block the ledger accepts. A block carries its parent's `Commit` QC. **Amends ADR-0004**: the 2-chain rule and the DAG mempool are not v1's |
| **D2** | **A core we own** (`hux-consensus`): a pure state machine, each transition citing the rule of the paper's Algorithm 1 it implements; Malachite's Quint specification and the TLA+ specification as references, not dependencies. The owner chose it on 2026-12-21 without spike S0 |
| **D3** | **`ValidatorId = SHAKE-256(identity_pk)[..32]`**, the SLH-DSA identity key. Vote keys are `QuorumCert`-purpose ML-DSA-44 keys in epochs `e = height / EPOCH_HEIGHTS` (devnet 10,000), `K` of them (devnet 64) pre-authorized by one identity-signed registration in the chain spec. **Amends ADR-0014; closes G2b open item 2** |
| **D4** | **`hux-signer`**: the only holder of vote keys. It enforces a strictly advancing `(height, round, phase)`, returns the stored signature for an identical vote, writes and syncs before returning, refuses past 50,000 signatures per key and past its last epoch. The lock is derived from its log |
| **D5** | **Slashing is evidence in v1**: `Evidence::DoubleSign`, verifiable with the set alone, detected, gossiped, persisted and exported; invalid proposals recorded locally. "Conflicting commit" is removed from the spec (it slashes honest unlocking). **No stake moves in G6** |
| **D6** | **A static set** in the chain spec, its hash committed in the genesis state; `leader(h, r) = validators[(h + r) mod n]` in `ValidatorId` order |
| **D7** | **Votes, evidence and proposal envelopes in gossip; block bodies and catch-up by request-response**, because a 16 MiB block does not fit a 4 MiB envelope. ADR-0020 (erasure-coded broadcast) stays reserved |
| **D8** | **Time is advisory**: the ledger's non-regression check only; no bound against a local clock; timeouts are local timers |

**D9–D20 follow from D1–D8 and the frozen layouts.** They are recorded so each is made once, and
are open to the owner's review with ADR-0026.

| # | Question | Decision | Why |
|---|---|---|---|
| **D9** | What crosses the core's boundary? | **In:** `Proposal(envelope)`, `Vote`, each already **verified** (D10) and wrapped in a type only verification constructs; `Timeout(height, round, step)`; `BlockVerdict(id, valid)` from the ledger; `BlockAvailable(id)`. **Out:** `Sign(vote)` (the node asks the signer, then broadcasts), `Broadcast`, `Fetch(id)`, `Validate(id)`, `ScheduleTimeout`, `Decide(height, block, commit_qc)`, `Evidence`. Timeout durations are node configuration (devnet: propose 1 s + 0.5 s × round; prevote and precommit 0.5 s + 0.25 s × round) | Pure in, pure out: the same core runs in the simulator and in a node, and every input that could be forged is verified before it exists |
| **D10** | How is a consensus message checked? | In this order, with a named refusal each, before the core sees it: decode (canonical, bounded); suite supported and role `QuorumCert`; voter in the set; height within the window the node tracks (`current − 1 ..= current + 1`); the voter's key for `epoch(height)`; the signature under the vote's **own phase** context and the node's network; for an envelope, its `PrePrepare` signer is `leader(h, r)` and its proof-of-lock is a valid `Prepare` QC for the same `block_id` at `vr < r`. Duplicates are dropped; a conflicting second vote from one voter is evidence (D5), not counted | The spec's §3 "MUST verify" list, in a fixed order, so G6-T4 can test each step by name |
| **D11** | How do blocks and catch-up move? | `/huxplex/{network}/block/1.0.0` over libp2p request-response: `GetBlock(BlockId) → Block` (checked: header id, `tx_root`) and `GetCommitted(from, max ≤ 64) → [(Block, Commit QC)]` (each checked by D10's QC rules and the ledger). Responses bounded by `MAX_BLOCK_LEN`; a peer that answers wrongly is scored down (G5's policy). A node more than one height behind stops voting and syncs | One mechanism for proposals and recovery; nothing unbounded |
| **D12** | What is the v1 mempool? | Linear, in `hux-node`: transactions arrive on the existing `shard/0/mempool` topic, are checked with the STF's `validate` against the tip, deduplicated by `TxId`, capped (devnet: 8,192 transactions or 64 MiB), FIFO, and re-checked after every commit. The proposer builds with `Ledger::propose` up to the block limits | The spec's allowed simple mempool; the ledger already builds blocks |
| **D13** | What does a node persist, and where? | The ledger's store, unchanged (blocks and state, G3). A **consensus store** beside it: the tip's `Commit` QC, candidate blocks for the current height, and evidence. The **signer's store**, separate (D4). A restart reads these three and resumes at the tip's next height | Nothing safety-critical lives only in memory; the stores' crash behaviour is tested like G3-T5's |
| **D14** | Are empty blocks produced? | Yes. After a commit, the next height starts after `timeout_commit` (devnet 1 s), and the leader proposes whatever the mempool holds, possibly nothing | A steady block time is what G6-T5 and G7 measure; liveness is visible |
| **D15** | How is safety tested beyond a few runs? | A **deterministic simulator** in `hux-consensus`'s tests drives `n` cores (4 and 7) with a seeded scheduler and virtual time. It delays, drops, duplicates and reorders messages, partitions and heals, and runs `f` Byzantine nodes with named strategies: equivocating proposer, double voter, `nil`-and-value voter, withholder, stale replayer, invalid-block proposer, lock-ignorer. After **every** step it checks agreement, validity and the no-double-sign of honest nodes. After GST it checks that a height commits within a bound. A failing seed is printed and replays exactly | The real network cannot reach rare interleavings on demand; a simulator can, thousands of times per CI run, reproducibly |
| **D16** | How are real adversaries run? (G6-T1's "not simulated faults") | **In-process nodes on real QUIC** (G5's `Node`, localhost), each with its own stores and signer. A **Byzantine node** replaces its core with an adversary driver that holds its keys directly, with no guard, and equivocates to disjoint halves of its peers. Partitions use G5's `DatagramFilter`. Tests wait on conditions, never on sleeps, and are repeated ≥ 15× locally and mutation-checked before CI | Real messages, real signatures, real timing; the network-test lessons of G5 applied from the start |
| **D17** | What does G6-T5 measure? | Per committed block: bytes of ML-DSA signatures in the block (transaction witnesses, the parent QC) and in the consensus traffic it took (proposal, votes, each gossip envelope), against all bytes; time verifying ML-DSA (votes, QCs, witnesses) against the height's wall time. A registry in `hux-node` renders OpenMetrics text; the gate prints it per architecture. Serving it over HTTP is G7's (v1 scope: exporting is G7's) | The research report's headline number, measured where it is spent; the envelope's second signature counted, not hidden |
| **D18** | What is the soak? | The exit's "adversarial soak": 4 live nodes, one Byzantine with rotating strategies, with partitions, heals and one crash-restart per minute. 5 minutes per architecture in the gate; a 1-hour run on the reference machine reported before G6 closes. G7's 24 hours is G7's | Long enough to cross many heights, rounds and epochs (a short `EPOCH_HEIGHTS` in the soak's chain spec forces rotations), short enough for CI |
| **D19** | Layering | `LAYERS`: `hux-crypto`, `hux-types`, `hux-consensus`, `hux-signer`, `hux-vm`, `hux-state`, `hux-network`, `hux-node`. `hux-consensus` and `hux-signer` must not depend on each other (enforced by `check-layering.sh` since S2) or on the ledger's store, a socket or a runtime; the signer's own log is D21's | The core stays pure by construction, and the signer stays the only key holder |
| **D20** | What is pinned? | Golden vectors for every new layout: `ValidatorRegistration`, `Evidence`, the proposal envelope, the block protocol's messages. A replay: a 4-node simulated chain of 64 heights from a fixed seed and chain spec, pinned by its final `state_root` and tip `BlockId`, identical on the three architectures | G4-T1's discipline applied to consensus: any change to what is signed or committed moves a pin |
| **D21** | How does the signer persist, and in what order does it answer? (added at S2, 2026-12-21) | **Its own redb file**, format `huxplex-signer/1`, each write one transaction with immediate durability and two-phase commit, as the ledger's (G3). Tables: signed votes by slot `(height, round, phase)`, kept for the last two heights signed, the newest being the high-water mark (no second copy of it to disagree); signatures per epoch; key seeds per epoch; meta (format, network, the registration). A store is bound to one registration and network, and opening it for another is refused. **A request is answered in this order**, each refusal named: a slot already signed returns the stored vote if the block is the same, and is refused as conflicting if not; a slot at or below the high-water mark is refused; the slot's epoch must be registered, not retired, and imported; its key must have signed fewer than **50,000** times (at most 50,000 per key: ADR-0026 §4 rule 4). Only then is the vote signed, and the signature leaves the signer only after the transaction recording it (the vote, the count, and the deletion of older epochs' seeds) has committed. Keys are imported as seeds derived at `m/44'/931931'/1'/{c}'/{e}'` and checked against the registration's public keys. The decision is a pure function (`guard.rs`), tested by property; the store is tested by SIGKILL | The guard's safety lives in one small function that random sequences can hammer, apart from the I/O that crashes can interrupt. The order makes a restart's re-broadcast succeed and its rebuilt, different proposal fail. D19's "no store" means the ledger's: the log is the signer's own, and nothing else can open it |
| **D22** | How does the core hold Algorithm 1, and what bounds it? (added at S3, 2026-12-21) | **One core per height.** `Core::new(set, me, height, signed)` starts or resumes a height; after `Decide` it takes no further input, and the node starts the next height with a new core, which is line 53's reset by construction. An input for another height is ignored with a named reason; the window `current − 1 ..= current + 1` (D10) and the buffering of the next height's messages are the node's pipeline (S5, S7). **The lock is derived from this validator's own votes** (ADR-0026 §4): the core records every vote it asks to sign, and at a restart it is given what the signer holds at the height (`signed_at`). The lock is the highest-round non-`nil` `Commit` among them; the round and step resume from the newest. `validValue` is not persisted: losing it at a crash costs liveness only, as the proposer then proposes afresh. A signed vote is counted only when it comes back as an input, as anyone's would. **A proposal reaches the core verified** by `verify_proposal` (D10's envelope steps: a `PrePrepare` from `leader(h, r)`, not `nil`, and when `vr` is given a `Prepare` QC for the same block at `vr < r`); the envelope's wire form is S5's. Line 28's `2f + 1` prevotes at `vr` come from that proof or from the core's own tally. **D9's boundary, refined:** a proposer whose `validValue` is `nil` asks the node for a value (`GetValue` out, `Value` in), since the core cannot build blocks. `Fetch`/`BlockAvailable` fold into `Validate`/`Verdict`: every rule that needs a block needs it **valid**, and a verdict implies the node holds it. **Retention:** at rounds up to the current one, every voter's first vote per `(round, phase)` is kept. Above it, only each voter's **highest** round is kept, so a Byzantine validator cannot fill memory with future rounds. Line 55 then skips to the `(f + 1)`-th highest round among the voters seen above the current one: at least one honest validator has reached it, which is the guarantee line 55 gives. **A second, different vote** from one voter for one `(round, phase)` is not counted; the first stays, and the pair is reported once as `Evidence::DoubleSign` (D5). **One deviation, for liveness:** the proposer schedules `timeoutPropose` too (as CometBFT does; line 18 schedules it only for the others), so a proposer whose node never returns a value prevotes `nil` rather than wait for a round skip | Each choice keeps Algorithm 1's safety argument unchanged: the lock comes from votes the signer already guards, and retention, the round skip and the proposer's timeout only decide when a round moves, never what is voted. One core per height makes the reset and the restart the same code path |

## Tasks

| Task | What | Done when |
|---|---|---|
| **S0** *(not run: the owner chose the core we own, 2026-12-21)* | **Spike: own core vs Malachite's** (D2). Both driven on the frozen types through the same simulator scenarios, for one height with a round change | A report like [07a](07a-g4-vm-spike.md): lines of code on the consensus path, what had to be wrapped, test reach, dependencies, maintenance; a recommendation |
| **S1** ✅ | **Identity and the validator set** (D3, D6): `ValidatorId` derivation; `ValidatorRegistration` (canonical, golden); the chain spec and its genesis commitment; epochs; quorum; `leader(h, r)`; QC and vote verification against the set at a height | A wrong-epoch key, a non-member, a duplicate signer, a short quorum, a mixed-phase QC and a wrong network are each refused by name; registration signed and checked with SLH-DSA ✅ 2026-12-21, in four commits after the [first amendment](../adr/0026-g6-consensus-foundations.md#amendment--2026-12-21-a-registration-names-its-chain-and-the-genesis-marker) (`c487ad8`): **`hux-types`** (`a7ed71f`): `ValidatorId::from_identity_key`, `ValidatorRegistration` (naming its chain and `epoch_heights`), `ChainSpec` (no shared vote key or transport id), `BlockId::NIL`, the hash domain `huxplex:chain-spec:v1`; **`Evidence::DoubleSign`** (`9496c98`), moved here from S3 because its verification is the set's; **`hux-consensus`** (`d208e30`): `ValidatorSet` (registrations verified with SLH-DSA once; key per epoch; quorum ⌊2n/3⌋ + 1; `leader(h, r)`), one signature check shared by votes, certificate signers and evidence, `Verified*` types only verification builds; **the genesis marker** in `hux-state` (`23cab06`), with `GenesisConfig::chain_spec`. Each refusal in this row is a named test in `hux-consensus/tests/validator_set.rs`; quorum intersection is checked for every `n` ≤ 256. Golden: `registration_v1`, `chain_spec_v1` (+ id), `validator_v1.id`, `evidence_v1`. 11 mutants (2 in `hux-types`, 8 in `hux-consensus`, 1 in `hux-state`), all caught; one needed the fail-closed test it now has. Workspace: 530 passed · 0 failed · 62 ignored locally |
| **S2** ✅ | **The signer** (D4): `hux-signer`, its store, the guard, idempotent re-sign, the per-key cap, epoch retirement | Property tests over random request sequences: never two signatures for one `(height, round, phase)` with different content. A SIGKILL loop at random instants (G3-T5's harness), each restart refusing a conflicting vote: **G6-T3's signer half** ✅ 2026-12-21, after D21 (`1952e54`), in three commits: **per-chain derivation** in `hux-crypto` (`fdc539c`), `derive_mldsa_seed_at` with the account level, pinned by an independently computed vector; **`hux-signer`** (`4896db0`): the pure `Guard` answering in D21's order, `LocalSigner` on its own redb log (atomic creation; one Immediate two-phase transaction per signature, before it is returned; every kept vote re-verified at open), `keygen`, the `VoteSigner` interface; `check-layering.sh` forbids `hux-signer` ↔ `hux-consensus`; **the SIGKILL loop** (`a9c14a6`) in `hux-signer/tests/crash.rs`: 30 kills a run, each reopen checked for no equivocation, every acknowledged vote kept, at most the in-flight vote unacknowledged, exact per-epoch counts and a refused conflicting block, green 15 runs in a row locally. Property tests: `guard.rs` (100 seeds × 5,000 steps), `signer.rs` (random requests across reopens). 15 mutants (3 in `hux-crypto`, 12 in `hux-signer`), 14 caught; the survivor (`<=` → `<` at the mark) is equivalent, since the mark is always a signed slot. Keeping pruned rows on disk survived at first and is now caught. Workspace: 556 passed · 0 failed · 62 ignored locally |
| **S3** ✅ | **The core** (D1, D9): `machine.rs`, `keeper.rs`, `evidence.rs`; the lock derived from signed votes | One unit test per rule of the paper's Algorithm 1, named after the rule; round skip on `f + 1` from a higher round; `nil` handling; the zero-id refusal ✅ 2026-12-26, after D22 (`364e3c5`), in `b8e042f`: `hux-consensus` gains **`verify_proposal`** (D10's envelope steps, each refusal named: not a `PrePrepare`, `nil`, not the round's leader, a valid round without its proof or a proof without one, `vr ≥ r`, a proof for another height, round or block, the leader's signature, the proof's certificate) and **the core**: `machine.rs` (Algorithm 1 for one height, the lock derived from the validator's own votes, restart from the signer's `signed_at`), `keeper.rs` (tallies, the future-round bound, certificates), `evidence.rs` (a double sign reported once per slot). The rule loop's termination is **asserted** (`pass_limit`, `6 (n + 1) + 1` passes), after a mutant that broke it exhausted the machine's memory. `tests/machine.rs`: 45 tests, each named after the line of Algorithm 1 it checks (lines 13–65), with the round skip on `f + 1` from a higher round, `nil`, the zero id, the restored lock, retention and evidence; `tests/proposal.rs`: 9, one per refusal. 36 mutants run one at a time under a memory watchdog, all caught: four needed a new test (a polka at `2f`, the inclusive `lockedRound ≤ vr`, the lock as the highest of two precommits, a restored vote counting toward a quorum), and two redundant checks were removed so each rule is checked once. Workspace: 610 passed · 0 failed · 62 ignored locally |
| **S4** | **The simulator** (D15): G6-T1 and G6-T2 in simulation; liveness after GST; the 64-height replay pin (D20) | Thousands of seeds per CI run with no violation; **mutation-checked**: an off-by-one quorum, a dropped lock check, a proof-of-lock accepted at `2f` votes, a prevote without the ledger's verdict, and an ignored round skip are each caught |
| **S5** | **Messages and the network** (D7, D10, D11): the proposal envelope; the consensus topic; the block protocol; catch-up; decode limits; fuzz targets for every new decoder | Each D10 refusal by name: **G6-T4** in the message pipeline. A node behind by 100 heights catches up through `GetCommitted`, each block checked |
| **S6** | **The mempool** (D12) | Accepted, deduplicated, capped, re-checked after commit; a spent input evicts its transaction |
| **S7** | **The node** (D13, D14): `hux-node` wiring ledger, network, core, signer, mempool, stores and timers; first **one validator** (blocks produced and finalized alone, the action plan's intermediate milestone), then four | A 4-node cluster finalizes 100 heights with transactions; a restarted node resumes at its tip |
| **S8** | **The live gate tests** (D16): G6-T1 with a Byzantine node; G6-T2 with a 2 \| 2 partition and heal; G6-T3 across a crash-restart with a warm mempool; G6-T4 by injecting replayed and relabelled votes into a running cluster | Green ≥ 15× locally in a row, then in CI; each mutation-checked |
| **S9** | **Metrics** (D17): the registry, the OpenMetrics text, **G6-T5** | Per-block ML-DSA bytes and verify time reported, and their sum checked against an independent count over the same blocks |
| **S10** | **Gate suite, fuzz and CI** (D18): `scripts/g6-gate.sh` (rows held to `fn g6_tN_` counts, as `g4-gate.sh`), the soak, the fuzz targets in `scripts/fuzz.sh`, a CI step on the matrix | **Green on the three-architecture matrix**, with the replay pin identical on all three |
| **S11** | **Specs**: the consensus spec rewritten as built (messages, envelope, verification order, leader, the slashing table corrected, key epochs, persistence); data-model and crypto-spec entries for the new types and the `QuorumCert` path; ADR-0004 and ADR-0014 cross-references; v1 scope; completion docs | Each document says what is built, what is not, and where |

**Sequencing:** S1 → S2 → S3 → S4 → S5 → S6 → S7 → S8 → S9 → S10 → S11. S2 and S3 are
independent of each other once S1 lands. The simulator (S4) is green before any live test (S8)
is written, so the live tests find integration faults, not algorithm faults.

## 🎯 Gate tests

| ID | Property | Shape that matters |
|---|---|---|
| **G6-T1** | **Safety under `f` Byzantine nodes**: with `n = 3f + 1` and `f` running an equivocating build, no two honest nodes commit conflicting blocks at one height | **Both** the simulator (`n` = 4 and 7, every strategy of D15, thousands of seeds) **and** a live 4-node cluster with one adversary driver that holds its keys without a guard. The double-signs it makes are detected as evidence by every honest node |
| **G6-T2** | **Liveness after a partition heals**: under a partition preventing quorum, the chain halts without forking; on heal it resumes from the last committed height | Live: 2 \| 2 by datagram filter. No height commits during the partition, the commits on either side are a prefix of one chain, and after the heal the cluster commits new heights within a bound. The simulator covers 1 \| 3 and repeated partitions |
| **G6-T3** | **The signer guard is unconditional**: a validator cannot be made to sign two different blocks at one `(height, round)`, including across a restart with a warm mempool | The signer alone under random requests and SIGKILLs (S2); then a live leader killed after signing its proposal and restarted with different transactions in its mempool. It re-broadcasts the **same** proposal; the guard refuses a new one |
| **G6-T4** | **Every consensus message is context-bound**: a `Prepare` replayed as a `Commit`, or into another height, round, network or epoch, is refused | Each D10 refusal by name, in the message pipeline and in a running cluster, where injected replays are refused and counted, and change nothing |
| **G6-T5** | **PQ signature overhead is measured and reported**: bytes per block and verify time attributable to ML-DSA, exported as metrics | D17's figures from the live cluster, printed per architecture by the gate, and checked against an independent count |

**Exit** (action plan): a 4-node cluster survives an adversarial soak; safety and liveness tests
green; metrics exported. Green in CI on the three-architecture matrix (standing rule #1).

## Risks

| Risk | Mitigation |
|---|---|
| A subtle transcription error in the core (the class of bug found in Fast Tendermint this year) | No fast path (D1); one test per pseudocode line (S3); the simulator's invariants after every step (S4); the named mutants (S4); the Quint and TLA+ specifications read against the code at S11 |
| Live network tests that pass locally and race in CI (G5's lesson) | The simulator carries the properties; live tests wait on conditions, run ≥ 15× locally and are mutation-checked (D16) |
| Liveness timeouts too tight for slow CI runners | Timeouts grow with the round (D9); G6-T2's bound is generous and reported, not tuned to one machine |
| Vote keys exhausted mid-run | The signer refuses rather than reuses (D4); `K` and `EPOCH_HEIGHTS` sized in the chain spec; the soak uses a short epoch to exercise rotation |
| The consensus surface grows past what can be reviewed | D19 keeps the core pure and small; the network and storage live in `hux-node`, where G3's and G5's tests already cover their parts |
| G4's PR is not merged when G6 starts | This branch is stacked on `g4/huxvm-execution`; files are staged by name (the stacked-branch rule); it is rebased when #31 merges |

## Open for the owner

1. ~~**Accept ADR-0026**~~: **accepted by the owner 2026-12-21, as proposed**: (a) Tendermint
   over the frozen phases, amending ADR-0004; (b) the core we own, without spike S0; (c)
   `ValidatorId` from the identity key, with pre-authorized vote-key epochs, amending ADR-0014;
   (d) slashing as evidence only in G6, with "conflicting commit" removed from the spec. The
   v1-scope box "signer guard + slashing" is half-met until staking. S1 started the same day.
2. ~~**D9–D20**~~: taken as written on 2026-12-21, under the owner's standing delegation of
   review choices. Any of them that a task finds wrong is amended in this file, in the commit
   that changes it, and flagged to the owner.
3. ~~**The soak's length in CI**~~ (D18): taken as written on 2026-12-21, the same way: 5 minutes
   per architecture in CI, with a 1-hour local run before the close.
