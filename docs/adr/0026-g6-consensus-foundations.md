# ADR-0026: G6 consensus foundations — Tendermint over the frozen phases, a core we own, validator identity and vote-key epochs, an unconditional signer, evidence before stake

- Status: **Accepted** by the owner, 2026-12-21, as proposed (proposed 2026-12-18). The owner
  chose the core we own (§2) without spike S0. Amended once, 2026-12-21, without moving a
  decision: a registration names its chain, and the genesis marker ([below](#amendment--2026-12-21-a-registration-names-its-chain-and-the-genesis-marker)). Amends
  [ADR-0004](0004-consensus-selection.md) (the v1 commit rule; the DAG mempool deferred) and
  [ADR-0014](0014-validator-key-management.md) (the `QuorumCert` key: its identity, epochs and
  cap). Closes the [G2b plan](../18-implementation-plan/05-g2b-consensus-encoding.md)'s open
  item 2 (how `ValidatorId` is derived). Leaves [ADR-0020](README.md) (erasure-coded block
  propagation) reserved. G6 closed in CI on 2026-12-29 (run
  [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398)).
  Amended by [ADR-0027](0027-g7-economy-and-devnet-foundations.md) (2026-12-29): a registration
  binds a `Transaction` key, and slashing moves stake (bonds burned by evidence in a transaction).
- Date: 2026-12-18
- Deciders: Founding architect, distributed systems, security

## Context

G6 builds consensus: the gate where three upstream gates join, and the one the action plan calls
the riskiest ([`16-action-plan.md` §G6](../16-action-plan.md#g6--q-bft-consensus)). Its five
tests ask for safety under `f` Byzantine nodes run as real adversaries (G6-T1), a chain that
halts rather than forks under partition and resumes on heal (G6-T2), a signer that cannot
equivocate even across a crash (G6-T3), consensus messages bound to their context in the live
protocol (G6-T4), and the PQ signature overhead measured and exported (G6-T5). Its exit is a
4-node cluster that survives an adversarial soak.

Five questions have to be answered before code, because each fixes something a later change
would have to migrate.

### 1. Which commit rule? The frozen layouts already lean one way

ADR-0004 chose "a HotStuff/Jolteon-style 2-chain commit over a Narwhal-style DAG mempool" and
left the exact variant open (consensus spec, open question 1). G2b then froze the consensus
types ([`vote.rs`](../../crates/hux-types/src/consensus/vote.rs),
[`block.rs`](../../crates/hux-types/src/consensus/block.rs)):

- a `Vote` has a `phase` of `PrePrepare`, `Prepare` or `Commit`, each signed under its own
  context, over `(suite, height, round, phase, block_id, voter)`;
- a `QuorumCertificate` is the votes of one phase, signers strictly ascending;
- a `Block` carries `qc`, the certificate of its **parent**, absent only at genesis.

That is the shape of **Tendermint** ([Buchman, Kwon, Milosevic, *The latest gossip on BFT
consensus*, arXiv:1807.04938](https://arxiv.org/abs/1807.04938)): a signed proposal, a prevote
and a precommit per round, and each block carrying the commit certificate of the block before it
(CometBFT's `LastCommit`). Round changes in Tendermint need no message type beyond votes, because
a timed-out step votes `nil`.

The HotStuff family's 2-chain rules (HotStuff-2, Jolteon) need a **timeout certificate** to
change view, a type the frozen layouts do not have. Simplex-style protocols need a `nullify`
vote, also absent. Either would mean a new consensus type before the first block.

The evidence on each, as of late 2026:

- **Tendermint** has the deepest verification record: a TLA+ specification model-checked for
  small systems, a Quint specification behind [Malachite](https://github.com/circlefin/malachite),
  production use in CometBFT, and it is the basis of Circle's Arc ([SoK: formal verification of consensus
  protocols, arXiv:2608.21935](https://arxiv.org/abs/2608.21935)).
- **HotStuff-2**: no production chain was found running it, and the SoK notes that HotStuff's
  tree-structured invariants make liveness harder to prove.
- **Simplex** is simpler and fast, and Commonware ships it in Rust
  ([commonware-consensus](https://docs.rs/commonware-consensus)), with less verification record
  ([From Tendermint to Simplex](https://decentralizedthoughts.github.io/2025-06-18-simplex/)).
- **Fast paths are where errors are found.** A 2026 paper reports an agreement violation in
  *Fast* Tendermint, the `n > 5f` two-step variant, and gives two repairs
  ([arXiv:2610.16442](https://arxiv.org/abs/2610.16442)).

PQ signatures change the cost argument, not the safety argument. HotStuff's linear communication
was designed around BLS aggregation, and no compact PQ aggregate is deployed
([arXiv:2607.17700](https://arxiv.org/abs/2607.17700)), so a QC is `2f + 1` ML-DSA signatures
whichever rule is chosen (frozen at G2b). At the bounded validator sets ADR-0004 already requires
(≤ 100–150), Tendermint's all-to-all votes are affordable.

### 2. Own the core, or adopt one?

[Malachite](https://github.com/circlefin/malachite) is a Rust Tendermint whose core is a pure
state machine with no I/O (crates `core-state-machine`, `core-votekeeper`, `core-driver`),
Apache-2.0, specified in Quint, now maintained by Circle for Arc. It is the obvious alternative
to writing our own, as `wasmi` was in G4.

### 3. Who is a validator, and which key signs a vote?

G2b froze `ValidatorId` as 32 opaque bytes and deferred its derivation (G2b plan, open item 2).
G2b's decision D5 had proposed `SHAKE-256(QuorumCert pk)[..32]`. That changes a validator's
identity every time its hot key rotates.

ADR-0014 makes rotation mandatory, but set its cadence (50,000 signatures or 7 days, about 4×
under the 190,000-signature sign-leakage bound of eprint 2026/1366) for the **`Transaction`**
purpose only. The `QuorumCert` purpose (`m/44'/931931'/1'/0'/{i}'`) was left "reserved, unused"
pending an ADR on aggregation-compatible keys that was never written. Rule 2 of ADR-0014 makes
every rotation a cold operation: the SLH-DSA identity key signs a new registration.

The arithmetic makes this a G6 problem, not a later one. A validator signs a prevote and a
precommit every round, and a proposal every `n`-th. At one round per height and one-second
blocks, that is about 2.25 signatures a second, about **194,000 a day**. So a single vote key
crosses 50,000 signatures in about six hours, and the 190,000 attack bound within G7's 24-hour
soak. A weekly cold rotation, ADR-0014's other trigger, cannot keep up.

The frozen `Vote` carries no key index, so a verifier must be able to find the voter's key from
chain data and the vote's height alone.

### 4. What does "the signer guard is unconditional" require?

ADR-0014 rule 3: a persistent, monotonic high-water mark of `(height, round, phase)`, refusing
anything that does not strictly advance it, "ideally" in front of a separate signer process, so
that a compromised consensus binary still cannot equivocate. G6-T3 adds "across a restart with a
warm mempool": after a crash, the node's mempool differs, so a re-built proposal would differ
from the one already signed.

Tendermint's safety also needs more than no double-signing. A validator that forgets its
**lock** (the value it precommitted) after a restart can later prevote for a conflicting value
without ever signing two messages at one `(height, round, phase)`. If the lock is lost, safety
across restarts is lost with it.

### 5. What can be slashed in v1?

The consensus spec §5 lists four conditions. Two problems:

- **"Conflicting commit"** ("COMMIT votes for two different blocks at the same height") is wrong
  for Tendermint. An honest validator may precommit `v` in round `r` and `v'` in a later round
  `r'` once a newer proof-of-lock releases its lock (Algorithm 1's proposal rule for `vr ≥ 0`). The condition
  as written slashes honest behaviour. The attack it means to catch, *amnesia* (changing value
  without a justifying proof-of-lock), is only provable with the justification, which is forensic
  work (the accountability literature; CometBFT's "light client attack" evidence).
- **Slashing needs stake, and stake needs a layout.** v1 has no staking yet (the economy box of
  the [v1 scope](../15-specifications/06-v1-scope.md) §2), and neither the frozen `Block` nor
  `Transaction` has a field for evidence.

## Options

| # | Option | For | Against |
|---|---|---|---|
| **C1** | **Tendermint** (BKM 2018), classic `n ≥ 3f + 1`, no fast path, on the frozen phases | Fits the frozen types exactly; deepest verification record; production in CometBFT, the basis of Arc; round change by `nil` votes | Not optimistically responsive (waits for timeouts after a bad leader); all-to-all votes, O(n²) |
| C2 | HotStuff-2 / Jolteon 2-chain (ADR-0004's text) | Linear messages with aggregation; responsive | Needs a timeout-certificate type the layouts lack; no production HotStuff-2; harder liveness proofs; its linearity needs the aggregation PQ lacks |
| C3 | Simplex | Simplest; fast; a Rust implementation exists | Needs a `nullify` vote type; least verification record; a new layout before the first block |
| **E1** | **Our own core**: the paper's pseudocode, transcribed line by line into a pure state machine | Every line of consensus is ours to read, test and mutate, as G4's engine is; built on the frozen types, ML-DSA and our errors directly; no async runtime or third-party type model in the consensus path | We write and test ~2–3k lines that Malachite already has |
| E2 | Malachite's core crates | Written and model-checked by Tendermint's specialists; maintained | `0.x`, with API changes between releases; its `Context` model must wrap our frozen types; a large third-party surface on the most critical path, owned by another chain's roadmap |

## Decision

### 1. The v1 commit rule is Tendermint, over the frozen phases (C1)

The algorithm is BKM 2018's, classic: `n ≥ 3f + 1`, quorum `⌊2n/3⌋ + 1` validators (by count:
v1 has no stake), with **no fast path**. The frozen types map one-to-one:

| Tendermint | Frozen type |
|---|---|
| `⟨PROPOSAL, h, r, v, vr⟩` | a `Vote { phase: PrePrepare, height: h, round: r, block_id: id(v) }` signed by the round's leader, carried in a proposal **envelope** with the block and, when `vr ≥ 0`, the **proof-of-lock**: the `Prepare` QC for `id(v)` at round `vr` |
| `⟨PREVOTE, h, r, id(v) \| nil⟩` | a `Vote { phase: Prepare }`; `nil` is the all-zero `BlockId` |
| `⟨PRECOMMIT, h, r, id(v) \| nil⟩` | a `Vote { phase: Commit }` |
| decision on `2f + 1` precommits | the `Commit` QC, stored by every node and carried as `qc` by the next block |

The proof-of-lock travels **with** the proposal rather than being assumed seen. `vr` is outside
the signed bytes, but a claimed `vr` is useless without a real `2f + 1` `Prepare` QC for that
value at that round, which is exactly the condition Algorithm 1 checks before prevoting a
re-proposed value. A relayer
cannot forge one. The all-zero `BlockId` is reserved for `nil`: a block whose id is zero is
refused (probability 2⁻²⁵⁶, defined anyway).

Validity before voting: a validator prevotes `id(v)` only if the ledger's
`check_block` accepts `v` on the parent state (G3, G4). So every block a quorum commits is
already executed, and its header's `state_root` is the agreed post-state.

`header.proposer` names the validator that **built** the block. On a fresh proposal (`vr = −1`)
it must equal the signer of the `PrePrepare`. A value re-proposed under a proof-of-lock keeps its
header, so its proposer may be an earlier round's leader.

**This amends ADR-0004** for v1. The DAG mempool is deferred: the consensus spec §1 already
allows v1 "a simpler linear mempool". The PQ-signature-bloat argument for a DAG is a throughput
argument, measured by G6-T5 and G7, not a safety one. Whether a later version moves to a 2-chain
rule, Simplex or a DAG is a new consensus version with its own ADR. The frozen phases bind v1
only.

### 2. The core is ours (E1)

A new crate, `hux-consensus`, holds the algorithm as a **pure state machine**:
`(state, input) → (state, outputs)`. Inputs are verified messages, timeout expiries and the
ledger's verdict on a block. Outputs are messages to sign and send, timeouts to schedule and
decisions. It has no clock, no I/O, no async and no randomness. Each transition cites the
rule of the paper's Algorithm 1 it implements. Malachite's Quint specification and the Tendermint TLA+
specification are **references** we read the core against, not dependencies.

The reasons are G4's, applied to a smaller and even more critical surface. The algorithm is
fixed by a short paper. The risk is in its transcription and its integration, which tests and
mutations reach better in code we own. A `0.x` third-party core would put another chain's roadmap
on our safety path. If the owner prefers evidence to argument, the plan offers a bounded spike
(S0) that builds both on the frozen types and compares them, as G4's S0 did.

### 3. Validator identity is the identity key; vote keys come in pre-authorized, height-scheduled epochs

- **`ValidatorId = SHAKE-256(identity_pk)[..32]`**, the validator's SLH-DSA-128s `Identity` key,
  as `PeerId` is derived from the transport key. It never changes when vote keys rotate. This
  closes the G2b open item and supersedes its D5 proposal.
- **Vote keys** are ML-DSA-44 `QuorumCert`-purpose keys at `m/44'/931931'/1'/0'/{e}'`, one per
  **key epoch** `e`. The epoch of a vote is a function of its height alone:
  `e = height / EPOCH_HEIGHTS`. A verifier needs no key index in the vote.
- **Registration is cold and batched.** For each validator, the chain spec carries a
  `ValidatorRegistration`: its identity key, its transport `PeerId`, and the public vote keys for
  epochs `0..K`. It is signed once by the identity key under
  `huxplex-{network}:validator:registration:v1`. One cold operation authorizes `K` rotations.
  Rotation then happens on schedule with no further cold step, and every node can check which
  key may sign at any height.
- **Devnet values:** `EPOCH_HEIGHTS = 10,000` (about 2.8 hours at one-second blocks; about
  22,500 signatures at one round per height, leaving room for 2.2 rounds per height on average);
  `K = 64` (about a week at one-second blocks). The chain halts when `K` runs out, by design,
  rather than reuse a key.
- **The signer enforces the bound itself:** it refuses any signature past the 50,000th under one vote key (§4 rule 4).
  That costs this validator its liveness, not the chain's safety, and it is the order security
  requires.
- **Custody:** the offline machine derives the epoch keys and exports their secrets to the
  signer in batches the operator chooses. The signer deletes an epoch's secret once the chain
  passes the epoch. A host compromise then exposes the exported batch, not the identity key.
  Recovering from a compromise mid-devnet means a new chain spec, because the v1 validator set is
  static (§6).

This binds the `QuorumCert` purpose to ADR-0014's cadence and settles ADR-0014's reserved
purpose `1'`. It does **not** decide aggregation: a QC stays `2f + 1` separate signatures
(frozen), and an aggregation-compatible lifecycle remains research (R-A1).

### 4. The signer is a separate component, and it persists before it signs

A new crate, `hux-signer`, owns the `QuorumCert` secret keys and the **guard**. The consensus code
never holds a key: it asks the signer to sign a vote. The signer:

1. refuses any `(height, round, phase)` that does not strictly advance its high-water mark
   (ADR-0014 rule 3);
2. returns the **stored signature** when asked to sign the identical vote again, so a restarted
   node can re-broadcast without refusal and without a second signature;
3. **writes and syncs** the vote to its own store before returning the signature (write-ahead),
   so a crash at any instant leaves it unable to sign a conflicting vote;
4. refuses past 50,000 signatures per key, and past its last authorized epoch (§3).

The consensus **lock** is derived from the signer's log: the highest-round non-`nil` precommit
it signed at the current height is the lock. A restart cannot forget a lock the signer
remembers. The block a lock names is kept in the node's candidate-block store until the height
commits.

In v1 the signer runs **in the node's process**, behind a trait whose only operations are
"sign this vote" and "what have you signed at this height". A remote signer process is a later
implementation of the same trait. Isolation in v1 comes from the crate boundary: the guard has its
own store, and no other crate can reach the keys.

### 5. v1 slashing is evidence: detected, verifiable, recorded; stake comes with staking

- **Double-sign** (two valid votes by one validator for the same `(height, round, phase)` with
  different `block_id`, `nil` included) is the one unambiguous v1 condition. G6 defines
  `Evidence::DoubleSign(Vote, Vote)` as a new canonical type with golden vectors. Any node checks
  it with the validator set alone. Nodes detect it, gossip it, persist it and export it.
- **Invalid proposal** (a signed `PrePrepare` for a block the ledger refuses, causal regression
  included) is detected and recorded locally with the block. Checking it needs the parent
  state, so it is not gossiped in v1.
- **"Conflicting commit" is removed** from the consensus spec as written. Its intent, amnesia,
  needs justification-carrying evidence and is recorded as a research item.
- **No stake moves in G6.** Applying a penalty needs stake (the economy box) and a place for
  evidence in a block or transaction, which the frozen layouts lack. That is the staking work's
  ADR. The v1-scope box "signer guard + slashing" is therefore half-met by G6: the guard and
  the evidence. The plan says so wherever the box is cited.

### 6. The validator set is static and committed at genesis

v1's set is fixed by the **chain spec**: each validator's registration (§3), in `ValidatorId`
order. Proposers rotate round-robin: `leader(h, r) = validators[(h + r) mod n]`. The chain spec's
hash is committed in the genesis state, so a node with a different set computes a different
genesis and cannot join. Changing the set is a dynamic-set feature, later, with stake.

### 7. Blocks travel by request, not in gossip; votes travel in gossip

A proposal's block can exceed the gossip envelope: the devnet block limit is 16 MiB of
transactions, and the envelope is 4 MiB (`MAX_ENVELOPE_LEN`). So:

- **gossip** carries votes, evidence, and proposals as `{signed PrePrepare, header, proof-of-lock}`
  on a new consensus topic;
- a **request-response protocol** fetches a block body by `BlockId` from any peer that has it,
  checked against the header's `tx_root`.

The same protocol serves **catch-up**: committed blocks and their `Commit` QCs by height, for a
node that was partitioned, restarted or late (G6-T2). One mechanism, bounded per request.
Erasure-coded broadcast (ADR-0020, reserved) stays a later optimization, with G6-T5's
measurements as its baseline.

### 8. Time is advisory and nothing consumes it

`header.timestamp` and the causal stamp are checked only as the ledger checks them, for
non-regression against the parent (G3 D11). There is **no upper bound against a local clock**.
Such a bound would make prevoting depend on each node's clock, and nothing in v1 consumes block
time: programs see no block context, and v1 has no time locks (owner's decision, 2026-12-17). If a
later feature consumes time, proposer-based timestamps with explicit synchrony bounds come with
it. Timeouts are local timers, never consensus data.

## Consequences

- ➕ Consensus on the frozen layouts with no new vote or certificate type; one new type
  (`Evidence`) and one new gossip payload (the proposal envelope).
- ➕ The best-verified BFT algorithm, with no fast path. The variants that have broken this year
  are fast-path ones.
- ➕ A consensus core with no clock, I/O or randomness, so it can be driven by a deterministic
  simulator through thousands of adversarial schedules per CI run, as well as by real nodes.
- ➕ Vote-key rotation that respects the leakage bound with one cold operation per `K` epochs, and
  a signer that halts itself rather than breach it.
- ➕ Safety across restarts through the signer's write-ahead log, not through trust in the
  consensus binary.
- ➖ ADR-0004's DAG mempool and 2-chain rule are not what v1 runs. Its throughput argument
  becomes G6-T5's and G7's to measure.
- ➖ Our own consensus code is the largest new trust surface since G4's engine. It is mitigated by
  transcription with line references, a simulator, live adversaries and mutation checks. A
  written proof or model check remains a research deliverable (consensus spec §6).
- ➖ A static set: a compromised validator in the devnet means a new chain spec.
- ➖ Slashing in v1 is evidence without penalty. The v1-scope box stays half-met until staking.
- ➖ Two ML-DSA signatures per gossiped vote (the vote's and the transport envelope's). This is
  measured by G6-T5, not hidden.

## Amendment — 2026-12-21: a registration names its chain, and the genesis marker

G6 · S1 found two things §3 and §6 leave open. Neither moves a decision.

**Votes do not name their chain.** A vote is signed under `huxplex-{network}:block:{phase}:v1`
over a body that names height, round, phase, block and voter, and nothing else (frozen at G2b).
Two chains on the same network, such as two testnet devnets, share every context string. If one
validator's vote keys were registered on both, its votes on one chain would verify on the other.
Most would be harmless, because a `BlockId` is chain-specific once genesis differs. But a `nil`
vote's `BlockId` is the all-zero one on every chain. Replayed onto the other chain, it would count
toward that chain's `nil` quorums, and next to the validator's real vote at the same
`(height, round, phase)` it would look like a double-sign that the validator never made. The
frozen layouts leave one defence: **a vote key signs for one chain only**. So:

- a `ValidatorRegistration` names its **chain** (a short ASCII name, `[a-z0-9-]`, 1–64 bytes)
  and its **`epoch_heights`**. The identity key thereby signs exactly which key may sign which
  heights on which chain, and a registration cannot be moved into another chain's spec;
- a chain spec refuses a vote key that appears twice, whether in one registration or across two;
- **keys are derived per chain**: `QuorumCert` keys at `m/44'/931931'/1'/{c}'/{e}'`, where `c`
  is the chain's index in the operator's configuration (the first chain is `0`, which is §3's
  path unchanged). The keygen arrives with the signer (S2). Reusing a seed's keys across chains
  is then an operator error the tooling does not make, and the residual risk is custody, as for
  any key.

**"Committed in the genesis state" needs a mechanism.** The genesis header's layout and the
state root's formula are frozen (G2b, G3 D6), so the chain spec's id cannot get a field of its
own. It goes into the state instead: genesis creates one **chain-spec marker**, a resource with
`logic_ref = H(builtin-logic, "chain-spec")`, `label` = the chain spec's id
(`H(chain-spec, Codec(ChainSpec))`, BLAKE3 in a new hash domain), quantity `0`, no data, nonce
`0`. Its commitment is in the genesis `state_root`, so a node with a different spec computes a
different genesis `BlockId` and cannot join. No transaction can create or consume a marker: its
`logic_ref` names no deployed program, so the ledger's existing rules already refuse both. Only
genesis adds one. A genesis without a chain spec adds none, so every existing genesis and the
G3 and G4 pins are unchanged.

## Links

- [ADR-0004](0004-consensus-selection.md) (amended), [ADR-0014](0014-validator-key-management.md)
  (amended), [ADR-0018](0018-signature-role-profiles.md), [ADR-0024](0024-g3-ledger-foundations.md)
  (D11, the ledger/consensus split), [ADR-0025](0025-g4-huxvm-foundations.md)
- [Consensus spec](../15-specifications/04-consensus-spec.md), [G6 plan](../18-implementation-plan/08-g6-qbft-consensus.md)
- Buchman, Kwon, Milosevic, *The latest gossip on BFT consensus*,
  [arXiv:1807.04938](https://arxiv.org/abs/1807.04938)
- [Malachite](https://github.com/circlefin/malachite) (Apache-2.0; Quint specification under `specs/`)
- *Revisiting Fast Tendermint: An Agreement Violation and Two Repairs*,
  [arXiv:2610.16442](https://arxiv.org/abs/2610.16442)
- *SoK: Formal Verification of Consensus Protocols*, [arXiv:2608.21935](https://arxiv.org/abs/2608.21935)
- *From Tendermint to Simplex*, [Decentralized Thoughts, 2025-06-18](https://decentralizedthoughts.github.io/2025-06-18-simplex/)
- *Byzantine Fault-Tolerant Post-Quantum Distributed Quorum Signatures*,
  [arXiv:2607.17700](https://arxiv.org/abs/2607.17700)
